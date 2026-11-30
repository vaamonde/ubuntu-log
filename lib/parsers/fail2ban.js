'use strict';
const { findIp, trimRaw } = require('../util');

const RE = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:[,.](\d+))? ([^\s:\[]+)\s*(?:\[(\d+)\])?:\s+(\w+)\s+(?:\[([^\]]+)\]\s+)?(.*)$/;

function parse(line) {
  const m = RE.exec(line);
  if (!m) return null;
  const t = new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], m[7] ? +String(m[7]).slice(0, 3).padEnd(3, '0') : 0).getTime();
  const level = m[10].toUpperCase(), jail = m[11] || '', msg = m[12];
  let cat = 'f2b_other', sev = 'info';
  if (/^Restore Ban\b/.test(msg)) cat = 'f2b_restore';
  else if (/^Ban\b/.test(msg)) { cat = 'f2b_ban'; sev = 'medium'; }
  else if (/^Unban\b/.test(msg)) cat = 'f2b_unban';
  else if (/^Found\b/.test(msg)) { cat = 'f2b_found'; sev = 'low'; }
  else if (/already banned/.test(msg)) { cat = 'f2b_already'; sev = 'low'; }
  if (level === 'WARNING' && sev === 'info') sev = 'low';
  if (level === 'ERROR' || level === 'CRITICAL') sev = 'high';
  const x = { component: m[8], level, jail };
  const v = /Starting Fail2ban v(\S+)/i.exec(msg);
  if (v) { x.component = 'Fail2Ban'; x.version = v[1]; }
  return { t, host: '', prog: jail || m[8], pid: m[9] ? +m[9] : 0, cat, sev, ip: findIp(msg.replace(/ - \d{4}-.*$/, '')), user: '', sport: 0, dport: 0, proto: '', msg: (jail ? `[${jail}] ` : '') + msg, x, raw: trimRaw(line) };
}

module.exports = { parse };
