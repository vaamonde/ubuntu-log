'use strict';
// TCP-Wrappers. Formato esperado (spawn /bin/echo):
// $(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p
const { monthIdx, findIp, isIp, parseSyslogHeader, trimRaw } = require('../util');

const norm = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();

/** Aceita a saída de `date -u` em en_US ("Sun Nov 29 20:22:01 UTC 2026") e pt_BR ("dom 29 nov 2026 20:22:01 UTC"), além de ISO. */
function parseDate(s) {
  s = s.trim();
  let m = /^(\S+)\s+(\S+)\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\S+)\s+(\d{4})$/.exec(s);
  if (m) { const mo = monthIdx(m[2]); if (mo >= 0) return Date.UTC(+m[8], mo, +m[3], +m[4], +m[5], +m[6]); }
  m = /^(\S+)\s+(\d{1,2})\s+(\S+)\s+(\d{4})\s+(\d\d):(\d\d):(\d\d)/.exec(s);
  if (m) { const mo = monthIdx(m[3]); if (mo >= 0) return Date.UTC(+m[4], mo, +m[2], +m[5], +m[6], +m[7]); }
  m = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d/.exec(s);
  if (m) { const t = Date.parse(s.replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/.test(s) ? '' : 'Z')); if (!isNaN(t)) return t; }
  return NaN;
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
