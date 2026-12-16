'use strict';
// Eventos da própria infraestrutura de logs: rsyslogd, systemd-journald, logrotate, relógio.
// Ligados à configuração do curso (09-logging): rsyslog NÃO deve escutar na rede, RepeatedMsgReduction desligado.
function matchRsyslog(prog, msg) {
  const p = (prog || '').toLowerCase();
  let m;
  if (p === 'rsyslogd' || /^rsyslog/.test(p)) {
    if ((m = /swVersion="([^"]+)"/.exec(msg))) {
      return { cat: 'rsyslog_start', sev: 'info', x: { component: 'Rsyslog', version: m[1] }, msg: 'rsyslogd ' + (/HUPed/.test(msg) ? 'recarregado (HUP / logrotate)' : 'iniciado') + ' v' + m[1] };
    }
    if (/\b(imudp|imtcp|imptcp|imrelp)\b/i.test(msg) || /\blisten(er|ing)\b.*\b(514|6514|601)\b/i.test(msg)) {
      return { cat: 'log_net_listen', sev: 'high', x: { why: 'rsyslog com módulo de rede' } };
    }
    if (/imuxsock lost \d+ messages|rate-limit/i.test(msg)) return { cat: 'log_loss', sev: 'medium', x: { why: 'rate-limit do rsyslog' } };
    if (/action .* suspended|suspended|error|could not|cannot|failed|invalid|no such file|permission denied|unknown|parse error/i.test(msg)) return { cat: 'rsyslog_error', sev: 'medium' };
    if (/exiting on signal|terminat/i.test(msg)) return { cat: 'rsyslog_stop', sev: 'low' };
  }
  if ((m = /message repeated (\d+) times?/i.exec(msg))) return { cat: 'log_repeat', sev: 'low', x: { n: +m[1], why: 'RepeatedMsgReduction ativo?' } };
  if (p === 'systemd-journald') {
    if (/Suppressed \d+ messages|Missed \d+ kernel messages|Forwarding to syslog missed \d+ messages|rate.?limit/i.test(msg)) return { cat: 'log_loss', sev: 'medium', x: { why: 'perda/supressão no journald' } };
    if (/corrupt|uncleanly shut down|unclean|truncated|Failed to (write|rotate)|No space left/i.test(msg)) return { cat: 'journal_error', sev: 'medium' };
    if (/Vacuuming done|Deleted archived journal/i.test(msg)) return { cat: 'journal_vacuum', sev: 'low' };
  }
  if (p === 'logrotate' || /logrotate\.service/.test(msg)) {
    if (/error|fail|permission denied|insecure|skipping|unable|cannot/i.test(msg)) return { cat: 'logrotate_error', sev: 'medium' };
  }
  if (/Time has been changed|Clock (change|jump)|Time jumped|time (jump|went backwards)|System clock (has been )?(changed|stepped)/i.test(msg) || (p === 'systemd-timesyncd' && /Timed out waiting|Initial synchronization to time server/i.test(msg) && false)) return { cat: 'clock_change', sev: 'medium' };
  if (/(Stopping|Stopped|Failed to start)[^\n]*(System Logging Service|rsyslog\.service|Journal Service|systemd-journald)/i.test(msg) || /rsyslog\.service: (Failed|Main process exited)/i.test(msg)) return { cat: 'log_service_stop', sev: /Failed/i.test(msg) ? 'medium' : 'low' };
  return null;
}
module.exports = { matchRsyslog };
