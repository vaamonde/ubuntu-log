'use strict';
const { parseSyslogHeader, splitProg, kv, trimRaw } = require('../util');

/** Reconhece "[UFW BLOCK] IN=eth0 ... SRC=.. DST=.. PROTO=TCP SPT=.. DPT=.." dentro de uma mensagem. */
function matchUfw(msg) {
  const m = /\[UFW ([A-Z ]+?)\]/.exec(msg);
  if (!m) return null;
  const act = m[1].trim();
  const tail = msg.slice(m.index + m[0].length);
  const k = kv(tail);
  const dir = k.IN && k.OUT ? 'forward' : k.OUT ? 'out' : 'in';
  const flags = (tail.match(/\b(SYN|ACK|FIN|RST|PSH|URG)\b/g) || []).filter((v, i, a) => a.indexOf(v) === i).join(',');
  let cat = 'fw_other', sev = 'info';
  if (act.includes('BLOCK')) { cat = 'fw_block'; sev = act.startsWith('LIMIT') ? 'medium' : 'low'; }
  else if (act.includes('ALLOW')) cat = 'fw_allow';
  else if (act.includes('AUDIT')) cat = 'fw_audit';
  return {
    cat, sev,
    ip: dir === 'out' ? (k.DST || '') : (k.SRC || ''),
    sport: +k.SPT || 0, dport: +k.DPT || 0, proto: k.PROTO || '',
    x: { action: act, dir, iface: k.IN || k.OUT || '', src: k.SRC || '', dst: k.DST || '', ttl: k.TTL || '', len: k.LEN || '', flags, mac: k.MAC || '' }
  };
}

function parse(line, ctx) {
  const h = parseSyslogHeader(line, ctx.now);
  if (!h) return null;
  const p = splitProg(h.rest);
  const part = matchUfw(p.msg);
  if (!part) return null;
  return Object.assign({ t: h.t, host: h.host, prog: p.prog, pid: p.pid, msg: `UFW ${part.x.action} ${part.x.dir.toUpperCase()} ${part.proto} ${part.ip}${part.sport ? ':' + part.sport : ''} → ${part.x.dst}${part.dport ? ':' + part.dport : ''}`, user: '', raw: trimRaw(line) }, part);
}

module.exports = { matchUfw, parse };
