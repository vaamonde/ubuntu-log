'use strict';
const { parseSyslogHeader, splitProg, sevByKeywords, detectVersion, trimRaw } = require('../util');
const { matchAuth } = require('./authmatch');
const { matchUfw } = require('./ufw');

function make(withUfw) {
  return function parse(line, ctx) {
    const h = parseSyslogHeader(line, ctx.now);
    if (!h) return null;
    const p = splitProg(h.rest);
    let part = null;
    if (withUfw && p.msg.includes('[UFW ')) part = matchUfw(p.msg);
    if (!part) part = matchAuth(p.prog, p.msg);
    if (!part) {
      const sev = sevByKeywords(p.msg);
      part = { cat: sev === 'info' ? 'other' : 'sys_alert', sev };
      const v = detectVersion(p.prog, p.msg);
      if (v) part.x = v;
    }
    return Object.assign({ t: h.t, host: h.host, prog: p.prog, pid: p.pid, msg: p.msg, ip: '', user: '', sport: 0, dport: 0, proto: '', x: null, raw: trimRaw(line) }, part);
  };
}

module.exports = { auth: make(false), syslog: make(true) };
