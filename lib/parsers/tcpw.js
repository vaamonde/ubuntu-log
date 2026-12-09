'use strict';
// TCP-Wrappers. Formato esperado (spawn /bin/echo):
// $(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p
const { monthIdx, findIp, isIp, parseSyslogHeader, trimRaw } = require('../util');

const norm = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();

/**
 * Interpreta a saída de `date -u` de forma tolerante: en_US ("Tue Dec  8 07:49:01 PM UTC 2026", com ou sem AM/PM),
 * pt_BR ("ter 08 dez 2026 19:49:01 UTC"), com fuso numérico ("-03") ou ISO. Ordem dos campos livre.
 */
function parseDate(s) {
  s = s.trim();
  let m = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d/.exec(s);
  if (m) {
    const iso = s.replace(/\s*(UTC|GMT)$/i, 'Z').replace(' ', 'T');
    const t = Date.parse(iso + (/(Z|[+-]\d\d:?\d\d)$/.test(iso) ? '' : 'Z'));
    if (!isNaN(t)) return t;
  }
  const tm = /(\d{1,2}):(\d\d):(\d\d)(?:\s*([AaPp])\.?[Mm]\.?)?/.exec(s);
  if (!tm) return NaN;
  let h = +tm[1];
  if (tm[4]) { const pm = /p/i.test(tm[4]); if (pm && h < 12) h += 12; if (!pm && h === 12) h = 0; }
  const toks = (s.slice(0, tm.index) + ' ' + s.slice(tm.index + tm[0].length)).split(/[\s,]+/).filter(Boolean);
  let mo = -1, day = 0, year = 0, off = 0;
  for (const tok of toks) {
    let o;
    if (/^\d{4}$/.test(tok) && !year) year = +tok;
    else if (/^\d{1,2}$/.test(tok) && !day) day = +tok;
    else if ((o = /^([+-])(\d\d):?(\d\d)?$/.exec(tok))) off = (o[1] === '-' ? -1 : 1) * (+o[2] * 60 + (+o[3] || 0));
    else if (mo < 0 && /^[A-Za-zÀ-ÿ.]{3,}$/.test(tok)) { const k = monthIdx(tok); if (k >= 0) mo = k; }
  }
  if (mo < 0 || !day) return NaN;
  if (!year) year = new Date().getUTCFullYear();
  return Date.UTC(year, mo, day, h, +tm[2], +tm[3]) - off * 60000;
}

const clean = (v) => (/^%[a-zA-Z]$/.test(v) || /^(unknown|\(null\))$/i.test(v) ? '' : v);

function make(action) {
  return function parse(line, ctx) {
    const bar = line.indexOf('|');
    if (bar < 0) return null;
    let datePart = line.slice(0, bar);
    let t = parseDate(datePart);
    if (isNaN(t)) { // pode haver prefixo syslog antes da data
      const h = parseSyslogHeader(datePart + ' x: y', ctx.now);
      const idx = datePart.search(/\S+\s+\S+\s+\d{1,2}\s+\d\d:\d\d:\d\d/);
      t = idx > 0 ? parseDate(datePart.slice(idx)) : NaN;
      if (isNaN(t) && h) t = h.t;
    }
    if (isNaN(t)) return null;
    const val = {};
    for (const seg of line.slice(bar + 1).split('|')) {
      const s = seg.trim(), n = norm(s);
      const defs = [['servico local', 'service'], ['porta local', 'lport'], ['host local', 'lhost'], ['hostname', 'lname'], ['host remoto', 'rhost'], ['porta remota', 'rport'], ['processo local', 'pid']];
      for (const [lab, key] of defs) if (n.startsWith(lab)) { val[key] = clean(s.slice(lab.length).trim()); break; }
    }
    const rhostRaw = (val.rhost || '').replace(/^.*@/, '');
    const ip = isIp(rhostRaw) ? rhostRaw : findIp(rhostRaw) || rhostRaw;
    const lport = parseInt(val.lport, 10) || 0, rport = parseInt(val.rport, 10) || 0;
    const deny = action === 'deny';
    return {
      t, host: val.lname || val.lhost || '', prog: val.service || '', pid: parseInt(val.pid, 10) || 0,
      cat: deny ? 'tcpw_deny' : 'tcpw_allow', sev: deny ? 'low' : 'info',
      ip, user: '', sport: rport, dport: lport, proto: 'tcp',
      msg: `${deny ? 'NEGADO' : 'PERMITIDO'} ${val.service || '?'} ← ${val.rhost || '?'}${rport ? ':' + rport : ''} → ${val.lhost || '?'}${lport ? ':' + lport : ''}`,
      x: { service: val.service || '', lhost: val.lhost || '', lname: val.lname || '', rhost: val.rhost || '', lport: val.lport || '', rport: val.rport || '' },
      raw: trimRaw(line)
    };
  };
}

module.exports = { deny: make('deny'), allow: make('allow'), parseDate };
