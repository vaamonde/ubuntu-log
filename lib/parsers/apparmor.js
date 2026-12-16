'use strict';
// AppArmor: mensagens do kernel (kern.log / syslog / journal) e registros do auditd (type=AVC, APPARMOR_*).
const { kv, parseSyslogHeader, splitProg, sevByKeywords, detectVersion, trimRaw } = require('../util');
const { matchUfw } = require('./ufw');

const SENSITIVE = /^(\/etc\/(shadow|gshadow|sudoers(\.d\/.*)?|ssh\/.*|passwd|security\/.*|pam\.d\/.*|apparmor(\.d)?\/.*|audit\/.*|rsyslog(\.d\/.*)?)|\/root(\/.*)?|\/home\/[^/]+\/\.ssh(\/.*)?|\/var\/run\/docker\.sock|\/run\/docker\.sock|\/proc\/(sysrq-trigger|kcore|[^/]+\/mem)|\/sys\/kernel\/security\/apparmor\/.*|\/boot\/.*)$/;
const TMPDIR = /^\/(tmp|var\/tmp|dev\/shm)\//;
const HOT_OPS = /^(ptrace|capable|capability|mount|umount|pivotroot|pivot_root|change_profile|setattr)$/;
const HOT_CAPS = /^(sys_admin|sys_module|sys_ptrace|sys_rawio|dac_override|dac_read_search|setuid|setgid|net_admin|sys_chroot)$/;

/** Extrai os campos de uma mensagem do AppArmor. Retorna null se não for AppArmor. */
function matchApparmor(msg) {
  if (msg.indexOf('apparmor=') < 0) return null;
  const f = kv(msg.slice(msg.indexOf('apparmor=')));
  const verdict = String(f.apparmor || '').toUpperCase();
  if (!verdict) return null;
  const op = f.operation || '';
  const name = f.name || f.family || '';
  const profile = f.profile || '';
  const comm = f.comm || '';
  const x = { aa: verdict, op, profile, name, comm, class: f.class || '', req: f.requested_mask || f.requested || '', den: f.denied_mask || f.denied || '', pid: f.pid || '', fsuid: f.fsuid || '', ouid: f.ouid || '', info: f.info || '', err: f.error || '', peer: f.peer || '' };
  if (name && name[0] === '/') x.path = name;
  const label = `${verdict} ${op || '?'} profile=${profile || '?'}${name ? ' name=' + name : ''}${comm ? ' comm=' + comm : ''}${x.den ? ' denied=' + x.den : x.req ? ' req=' + x.req : ''}${x.info ? ' info=' + x.info : ''}`;
  let cat, sev;
  if (verdict === 'DENIED') {
    cat = 'aa_denied';
    sev = 'medium';
    if (op === 'userns_create' || /userns/.test(profile + x.info)) { sev = 'low'; x.userns = 1; }
    else if (SENSITIVE.test(name) || HOT_OPS.test(op) || (op === 'exec' && TMPDIR.test(name)) || (x.class === 'cap' && HOT_CAPS.test(name))) { sev = 'high'; x.sensitive = 1; }
    else if (profile.startsWith('snap.') && /^(open|getattr|file_perm)$/.test(op)) sev = 'low';
  } else if (verdict === 'ALLOWED') { cat = 'aa_allowed'; sev = 'low'; x.complain = 1; }
  else if (verdict === 'AUDIT') { cat = 'aa_audit'; sev = 'low'; }
  else if (verdict === 'STATUS') {
    cat = 'aa_status';
    sev = /profile_remove/.test(op) ? 'medium' : 'info';
    if (f.error && f.error !== '0') { cat = 'aa_error'; sev = 'medium'; }
    if (/profile_remove/.test(op)) x.aaRemoved = 1;
  } else if (verdict === 'ERROR') { cat = 'aa_error'; sev = 'medium'; }
  else { cat = 'aa_status'; sev = 'info'; }
  return { cat, sev, user: x.fsuid && x.fsuid !== '0' ? 'uid:' + x.fsuid : x.fsuid === '0' ? 'root' : '', x, msg: label, prog: comm || undefined };
}

/** Mensagens do serviço apparmor.service / apparmor_parser fora do formato kv. */
function matchApparmorService(prog, msg) {
  if (/^(apparmor_parser|apparmor\.service|apparmor)$/.test(prog) || /apparmor\.service|AppArmor parser error|Failed to load AppArmor|Could not open '\/etc\/apparmor/i.test(msg)) {
    if (/error|fail|could not|cannot|unable/i.test(msg)) return { cat: 'aa_error', sev: 'medium', x: { aa: 'ERROR', op: 'service' } };
  }
  return null;
}

/** Parser do kern.log (kernel: UFW, AppArmor, OOM, segfault...) */
function parseKern(line, ctx) {
  const h = parseSyslogHeader(line, ctx.now);
  if (!h) return null;
  const p = splitProg(h.rest);
  let part = null;
  if (p.msg.includes('apparmor=')) part = matchApparmor(p.msg);
  else if (p.msg.includes('[UFW ')) part = matchUfw(p.msg);
  if (!part) part = matchApparmorService(p.prog, p.msg);
  if (!part) {
    const sev = sevByKeywords(p.msg);
    part = { cat: sev === 'info' ? 'other' : 'sys_alert', sev };
    const v = detectVersion(p.prog, p.msg);
    if (v) part.x = v;
  }
  const prog = part.prog || p.prog; delete part.prog;
  return Object.assign({ t: h.t, host: h.host, prog, pid: p.pid, msg: p.msg, ip: '', user: '', sport: 0, dport: 0, proto: '', x: null, raw: trimRaw(line) }, part);
}

module.exports = { matchApparmor, matchApparmorService, parseKern };
