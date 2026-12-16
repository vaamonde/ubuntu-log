'use strict';
const { kv, isIp, trimRaw } = require('../util');
const { matchApparmor } = require('./apparmor');

const HEX = new Set(['cmd', 'proctitle', 'acct', 'name', 'exe', 'comm', 'cwd']);
const RE = /^(?:node=\S+\s+)?type=(\S+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$/;
const SYS64 = { 2: 'open', 41: 'socket', 42: 'connect', 43: 'accept', 49: 'bind', 59: 'execve', 82: 'rename', 87: 'unlink', 90: 'chmod', 92: 'chown', 101: 'ptrace', 105: 'setuid', 165: 'mount', 175: 'init_module', 257: 'openat', 263: 'unlinkat', 313: 'finit_module', 322: 'execveat' };
const WATCH = new Set(['nc', 'ncat', 'netcat', 'nmap', 'tcpdump', 'socat', 'hydra', 'john', 'masscan', 'nikto', 'sqlmap', 'strace', 'gdb']);
const TMP = /^\/(tmp|var\/tmp|dev\/shm)\//;
const HIGH_TYPES = /^(ANOM_|ADD_USER$|DEL_USER$|ADD_GROUP$|DEL_GROUP$|CONFIG_CHANGE$|MAC_POLICY_LOAD$|AVC$|SELINUX_ERR$|DAEMON_ABORT$|DAEMON_END$)/;
const MED_TYPES = /^(USER_MGMT$|CHGRP_ID$|APPARMOR_DENIED$|APPARMOR_ERROR$|USER_CHAUTHTOK$|CRED_REFR$)/;

function parse(line) {
  const m = RE.exec(line);
  if (!m) return null;
  const type = m[1];
  const t = Math.round(parseFloat(m[2]) * 1000);
  const top = kv(m[4], HEX);
  const inner = top.msg !== undefined ? kv(top.msg, HEX) : {};
  const f = Object.assign({}, top, inner);
  delete f.msg;

  if (/^(AVC|APPARMOR_[A-Z_]+)$/.test(type) && m[4].includes('apparmor=')) {
    const aa = matchApparmor(m[4]);
    if (aa) {
      const prog = aa.prog || type.toLowerCase(); delete aa.prog;
      aa.x.type = type;
      return Object.assign({ t, host: '', prog, pid: +f.pid || 0, ip: '', sport: 0, dport: 0, proto: '', raw: trimRaw(line) }, aa);
    }
  }
  const failed = f.res === 'failed' || f.res === 'fail' || f.success === 'no';
  const addr = isIp(f.addr) ? f.addr : isIp(f.hostname) ? f.hostname : '';
  const auid = f.AUID || (f.auid && f.auid !== '4294967295' && f.auid !== 'unset' ? 'uid:' + f.auid : '');
  const user = f.acct || auid || '';
  const exe = f.exe || '';
  const comm = f.comm || '';
  const base = (exe.split('/').pop() || comm).toLowerCase();

  let sev = 'info';
  if (HIGH_TYPES.test(type)) sev = 'high';
  else if (MED_TYPES.test(type) || failed) sev = 'medium';
  const tmp = TMP.test(exe) && (type === 'SYSCALL' || type === 'EXECVE' || type === 'USER_CMD');
  const watch = WATCH.has(base) && (type === 'SYSCALL' || type === 'EXECVE');
  if (tmp) sev = 'high'; else if (watch && sev === 'info') sev = 'medium';

  const parts = [type];
  if (f.op) parts.push('op=' + f.op);
  if (f.acct) parts.push('acct=' + f.acct);
  if (type === 'SYSCALL' && f.syscall) parts.push('syscall=' + (f.arch === 'c000003e' && SYS64[f.syscall] ? SYS64[f.syscall] : f.syscall));
  if (exe) parts.push('exe=' + exe); else if (comm) parts.push('comm=' + comm);
  if (f.cmd) parts.push('cmd=' + f.cmd);
  if (f.proctitle) parts.push('proctitle=' + f.proctitle);
  if (f.key && f.key !== '(null)') parts.push('key=' + f.key);
  if (f.res) parts.push('res=' + f.res); else if (f.success) parts.push('success=' + f.success);
  if (addr) parts.push('addr=' + addr);
  if (f.terminal) parts.push('tty=' + f.terminal);

  const x = { serial: m[3], type, exe, comm, key: f.key || '', pid: f.pid || '', uid: f.uid || '', auid: f.auid || '', ses: f.ses || '', tty: f.terminal || f.tty || '', res: f.res || f.success || '', cmd: f.cmd || f.proctitle || '' };
  if (tmp) x.tmp = 1;
  if (watch) x.watch = 1;
  if (failed) x.failed = 1;
  if (type === 'DAEMON_START' && f.ver) { x.component = 'auditd'; x.version = f.ver; }

  return { t, host: '', prog: base || type.toLowerCase(), pid: +f.pid || 0, cat: 'audit_' + type.toLowerCase(), sev, ip: addr, user, sport: 0, dport: 0, proto: '', msg: parts.join(' '), x, raw: trimRaw(line) };
}

module.exports = { parse };
