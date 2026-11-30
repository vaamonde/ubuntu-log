'use strict';
// Reconhecedor de mensagens de autenticação (sshd, sudo, su, PAM, useradd...), compartilhado por auth.log e syslog.
const { findIp, isIp, kv } = require('../util');

const USERMGMT = new Set(['useradd', 'userdel', 'usermod', 'groupadd', 'groupdel', 'groupmod', 'passwd', 'chpasswd', 'chage', 'gpasswd', 'adduser', 'deluser', 'addgroup', 'delgroup']);
const SENSITIVE_CMD = /(\/bin\/(ba|z|da|k)?sh\b|\bsu\b|\bpasswd\b|visudo|useradd|usermod|adduser|chmod\s+[0-7]*[2-7][0-7]{3}\b|chmod\s+[ug]\+s|\bnc\b|ncat|\bnmap\b|wget|curl\b.*\|\s*(ba)?sh)/;

function matchAuth(prog, msg0) {
  let msg = msg0;
  const pre = /^(error|fatal|warning): /.exec(msg);
  if (pre) msg = msg.slice(pre[0].length);
  let m;

  if (prog.startsWith('sshd')) {
    if ((m = /^(Failed|Accepted) (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)/.exec(msg))) {
      const ok = m[1] === 'Accepted';
      const root = m[4] === 'root';
      return { cat: ok ? (root ? 'ssh_root_login' : 'ssh_accept') : 'ssh_fail', sev: ok ? (root ? 'high' : 'info') : 'low', user: m[4], ip: m[5], sport: +m[6], x: { method: m[2], invalid: !!m[3] } };
    }
    if ((m = /^Invalid user (\S*) from (\S+)(?: port (\d+))?/.exec(msg))) {
      return { cat: 'ssh_invalid_user', sev: 'low', user: m[1], ip: m[2], sport: m[3] ? +m[3] : 0 };
    }
    if ((m = /^maximum authentication attempts exceeded for (invalid user )?(\S+) from (\S+) port (\d+)/.exec(msg))) {
      return { cat: 'ssh_maxauth', sev: 'medium', user: m[2], ip: m[3], sport: +m[4], x: { invalid: !!m[1] } };
    }
    if ((m = /^(?:Connection closed|Connection reset|Disconnected) (?:by|from) (?:(?:(authenticating|invalid) )?user (\S+) )?(\S+) port (\d+)(\s+\[preauth\])?/.exec(msg))) {
      return { cat: m[5] ? 'ssh_preauth_close' : 'ssh_disconnect', sev: 'info', user: m[2] || '', ip: isIp(m[3]) ? m[3] : '', sport: +m[4] };
    }
    if ((m = /^Received disconnect from ([^\s:]+)/.exec(msg))) {
      return { cat: 'ssh_disconnect', sev: 'info', ip: isIp(m[1]) ? m[1] : '' };
    }
    if (/^Timeout before authentication/.test(msg)) {
      return { cat: 'ssh_timeout_preauth', sev: 'low', ip: findIp(msg) };
    }
    if (/^(kex_exchange_identification|banner exchange|Unable to negotiate|Did not receive identification string|Bad protocol version identification|Protocol major versions differ|ssh_dispatch_run_fatal|Connection reset by peer|no matching (key exchange|host key|cipher|MAC))/.test(msg)) {
      return { cat: 'ssh_protocol', sev: 'low', ip: findIp(msg) };
    }
    if ((m = /^pam_unix\(sshd:auth\): authentication failure;(.*)$/.exec(msg)) || /more authentication failures/.test(msg)) {
      const k = kv(msg);
      return { cat: 'pam_fail', sev: 'low', user: k.user || '', ip: isIp(k.rhost) ? k.rhost : '' };
    }
  }

  if ((m = /^pam_unix\(([^:)]+):(auth|session|account)\): (.*)$/.exec(msg))) {
    const svc = m[1], rest = m[3];
    if (/authentication failure/.test(rest)) {
      const k = kv(rest);
      const cat = svc === 'sudo' ? 'sudo_fail' : svc === 'su' || svc === 'su-l' ? 'su_fail' : 'pam_fail';
      return { cat, sev: cat === 'pam_fail' ? 'low' : 'medium', user: k.user || '', ip: isIp(k.rhost) ? k.rhost : '', x: { service: svc } };
    }
    let s;
    if ((s = /session (opened|closed) for user (\S+)/.exec(rest))) {
      return { cat: svc === 'cron' ? 'cron' : s[1] === 'opened' ? 'session_open' : 'session_close', sev: 'info', user: s[2], x: { service: svc } };
    }
  }

  if (prog === 'sudo') {
    if ((m = /^\s*(\S+)\s*: (.*)$/.exec(msg))) {
      const user = m[1], body = m[2];
      if (/NOT in sudoers/.test(body)) return { cat: 'sudo_denied', sev: 'high', user };
      if (/incorrect password attempts/.test(body)) return { cat: 'sudo_fail', sev: 'medium', user };
      if (/command not allowed/.test(body)) return { cat: 'sudo_denied', sev: 'medium', user };
      const c = /COMMAND=(.*)$/.exec(body);
      if (c) {
        const tgt = /USER=(\S+)/.exec(body), pwd = /PWD=([^;]*?)\s*;/.exec(body), tty = /TTY=([^;]*?)\s*;/.exec(body);
        return { cat: 'sudo_cmd', sev: SENSITIVE_CMD.test(c[1]) ? 'medium' : 'info', user, x: { target: tgt ? tgt[1] : '', cmd: c[1], pwd: pwd ? pwd[1] : '', tty: tty ? tty[1] : '' } };
      }
    }
  }

  if (prog === 'su' || prog === 'su-l') {
    if ((m = /^(?:FAILED SU|FAILED su) \(to (\S+)\) (\S+) on (\S+)/.exec(msg)) || (m = /^FAILED su for (\S+) by (\S+)/.exec(msg))) {
      return { cat: 'su_fail', sev: 'medium', user: m[2] || '', x: { target: m[1] } };
    }
    if ((m = /^\(to (\S+)\) (\S+) on (\S+)/.exec(msg))) return { cat: 'su_ok', sev: 'info', user: m[2], x: { target: m[1] } };
    if ((m = /^Successful su for (\S+) by (\S+)/.exec(msg))) return { cat: 'su_ok', sev: 'info', user: m[2], x: { target: m[1] } };
  }

  if (prog === 'systemd-logind' && (m = /^New session (\S+) of user (\S+)\./.exec(msg))) {
    return { cat: 'session_open', sev: 'info', user: m[2] };
  }

  if (USERMGMT.has(prog)) {
    let sev = 'medium', user = '';
    if ((m = /new user: name=([^,\s]+)/.exec(msg))) { user = m[1]; sev = 'high'; }
    else if ((m = /add '([^']+)' to (?:shadow )?group '([^']+)'/.exec(msg))) { user = m[1]; sev = /^(sudo|admin|root|wheel|adm)$/.test(m[2]) ? 'high' : 'medium'; }
    else if ((m = /password changed for (\S+)/.exec(msg)) || (m = /delete user '([^']+)'/.exec(msg))) user = m[1];
    return { cat: 'user_mgmt', sev, user };
  }
  if (/pam_unix\(passwd:chauthtok\): password changed for (\S+)/.test(msg)) {
    return { cat: 'user_mgmt', sev: 'medium', user: /for (\S+)/.exec(msg)[1] };
  }

  if (prog === 'CRON') return { cat: 'cron', sev: 'info' };
  return null;
}

module.exports = { matchAuth };
