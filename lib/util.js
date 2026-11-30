'use strict';
const fs = require('fs');
const zlib = require('zlib');
const net = require('net');

const MON = { jan: 0, feb: 1, fev: 1, mar: 2, apr: 3, abr: 3, may: 4, mai: 4, jun: 5, jul: 6, aug: 7, ago: 7, sep: 8, set: 8, oct: 9, out: 9, nov: 10, dec: 11, dez: 11 };
function monthIdx(s) {
  const k = String(s).toLowerCase().replace(/\./g, '').slice(0, 3);
  return k in MON ? MON[k] : -1;
}

/** Primeiro token que é um IP válido (evita confundir "12:00:01" com IPv6). */
function findIp(str) {
  for (let tok of String(str).split(/[\s,;=\[\]()'"<>]+/)) {
    if (!tok) continue;
    if (net.isIP(tok)) return tok;
    tok = tok.replace(/[:.]+$/, '');
    if (tok && net.isIP(tok)) return tok;
  }
  return '';
}
function isIp(s) { return !!s && net.isIP(s) > 0; }

function unhex(s, force) {
  if (/^[0-9A-Fa-f]{4,}$/.test(s) && s.length % 2 === 0 && (force || !/^\d+$/.test(s))) {
    try { return Buffer.from(s, 'hex').toString('utf8').replace(/\0/g, ' ').trim(); } catch (e) { /* ignore */ }
  }
  return s;
}

/** key=value, key="valor", key='valor'. hexKeys: chaves que o auditd grava em hex quando sem aspas. */
function kv(str, hexKeys) {
  const o = {};
  const re = /([A-Za-z_][\w-]*)=("([^"]*)"|'([^']*)'|(\S*))/g;
  let m;
  while ((m = re.exec(str))) {
    if (m[3] !== undefined) o[m[1]] = m[3];
    else if (m[4] !== undefined) o[m[1]] = m[4];
    else o[m[1]] = hexKeys && hexKeys.has(m[1]) ? unhex(m[5], m[1] === 'cmd' || m[1] === 'proctitle') : m[5];
  }
  return o;
}

const RE_ISO = /^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(\S+)\s+(.*)$/;
const RE_TRAD = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\S+)\s+(.*)$/;

/** Cabeçalho syslog: formato tradicional (sem ano) ou ISO-8601 (rsyslog moderno). */
function parseSyslogHeader(line, now) {
  let m = RE_ISO.exec(line);
  if (m) {
    const t = Date.parse(m[1].replace(',', '.').replace(' ', 'T').replace(/([+-]\d\d)(\d\d)$/, '$1:$2'));
    if (isNaN(t)) return null;
    return { t, host: m[2], rest: m[3] };
  }
  m = RE_TRAD.exec(line);
  if (m) {
    const mo = monthIdx(m[1]);
    if (mo < 0) return null;
    const y = now.getFullYear();
    let d = new Date(y, mo, +m[2], +m[3], +m[4], +m[5]);
    if (d.getTime() > now.getTime() + 86400000) d = new Date(y - 1, mo, +m[2], +m[3], +m[4], +m[5]);
    return { t: d.getTime(), host: m[6], rest: m[7] };
  }
  return null;
}

function splitProg(rest) {
  const m = /^([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$/.exec(rest);
  if (m) return { prog: m[1], pid: m[2] ? +m[2] : 0, msg: m[3] };
  return { prog: '', pid: 0, msg: rest };
}

function sevByKeywords(s) {
  if (/(segfault|oom-killer|out of memory|kernel panic|call trace|i\/o error|ext4-fs error|blocked for more than|hung task)/i.test(s)) return 'high';
  if (/\b(error|failed|failure|denied|refused|critical|fatal|unauthorized|timeout|timed out)\b/i.test(s)) return 'low';
  return 'info';
}

function detectVersion(prog, msg) {
  let m;
  if ((m = /Linux version (\S+)/.exec(msg)) && prog === 'kernel') return { component: 'Kernel Linux', version: m[1] };
  if ((m = /Local version string SSH-[\d.]+-OpenSSH_(\S+)/.exec(msg))) return { component: 'OpenSSH', version: m[1] };
  if ((m = /Starting Fail2ban v(\S+)/i.exec(msg))) return { component: 'Fail2Ban', version: m[1] };
  return null;
}

function readTail(file, maxBytes) {
  const fd = fs.openSync(file, 'r');
  try {
    const st = fs.fstatSync(fd);
    const size = st.size;
    const len = Math.min(size, maxBytes);
    const buf = Buffer.allocUnsafe(len);
    let off = 0;
    while (off < len) {
      const n = fs.readSync(fd, buf, off, len - off, size - len + off);
      if (!n) break;
      off += n;
    }
    let text = buf.toString('utf8', 0, off);
    let truncated = false;
    if (size > len) {
      truncated = true;
      const nl = text.indexOf('\n');
      text = nl >= 0 ? text.slice(nl + 1) : '';
    }
    return { text, size, mtimeMs: st.mtimeMs, truncated, bytes: off };
  } finally { fs.closeSync(fd); }
}

function readGz(file, maxBytes) {
  const st = fs.statSync(file);
  const buf = zlib.gunzipSync(fs.readFileSync(file), { maxOutputLength: Math.min(maxBytes * 10, 400 * 1048576) });
  let text = buf.toString('utf8');
  let truncated = false;
  if (text.length > maxBytes) { text = text.slice(-maxBytes); text = text.slice(text.indexOf('\n') + 1); truncated = true; }
  return { text, size: st.size, mtimeMs: st.mtimeMs, truncated, bytes: text.length };
}

function trimRaw(line) { return line.length > 600 ? line.slice(0, 600) + '…' : line; }

module.exports = { monthIdx, findIp, isIp, unhex, kv, parseSyslogHeader, splitProg, sevByKeywords, detectVersion, readTail, readGz, trimRaw };
