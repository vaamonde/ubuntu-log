'use strict';
// Gera logs sintéticos (formato Ubuntu) em ./samples para testar o painel. Dados fictícios (IPs de documentação).
const fs = require('fs');
const path = require('path');
const OUT = path.resolve(__dirname, '..', 'samples');
fs.mkdirSync(path.join(OUT, 'audit'), { recursive: true });

const now = Date.now(), H = 3600e3;
let seed = 42; const rnd = () => (seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296;
const pick = (a) => a[Math.floor(rnd() * a.length)];
const pad = (n, l = 2) => String(n).padStart(l, '0');
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const trad = (t) => { const d = new Date(t); return `${MON[d.getMonth()]} ${String(d.getDate()).padStart(2)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const iso = (t) => { const d = new Date(t), off = -d.getTimezoneOffset(), s = off >= 0 ? '+' : '-'; return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(Math.floor(rnd() * 1e6), 6)}${s}${pad(Math.floor(Math.abs(off) / 60))}:${pad(Math.abs(off) % 60)}`; };
const f2bt = (t) => { const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())},${pad(Math.floor(rnd() * 1000), 3)}`; };
const dateU = (t) => { const d = new Date(t); return `${['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][d.getUTCDay()]} ${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC ${d.getUTCFullYear()}`; };

const HOST = 'srv-ubuntu';
const attackers = ['203.0.113.45', '198.51.100.23', '192.0.2.77', '203.0.113.99', '198.51.100.200', '45.155.205.10'];
const users = ['root', 'admin', 'ubuntu', 'test', 'oracle', 'postgres', 'git', 'pi', 'user', 'deploy', 'ftpuser', 'guest'];
const good = ['203.0.113.10', '10.0.0.5'];

const auth = [], syslog = [], ufw = [], deny = [], allow = [], audit = [], f2b = [];
const evs = []; // [t, fn]

// Força bruta ao longo de 3 dias
for (let h = 72; h > 0; h -= 0.25) {
  const t0 = now - h * H;
  const burst = rnd() < 0.35;
  if (!burst) continue;
  const ip = pick(attackers), n = 4 + Math.floor(rnd() * 25);
  for (let i = 0; i < n; i++) {
    const t = t0 + i * 8000 + rnd() * 3000, u = pick(users), port = 30000 + Math.floor(rnd() * 30000), pid = 2000 + Math.floor(rnd() * 5000);
    const inv = u !== 'root' && u !== 'ubuntu';
    if (inv) auth.push([t, `${HOST} sshd[${pid}]: Invalid user ${u} from ${ip} port ${port}`]);
    auth.push([t + 200, `${HOST} sshd[${pid}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=${ip}  ${inv ? '' : 'user=' + u}`]);
    auth.push([t + 800, `${HOST} sshd[${pid}]: Failed password for ${inv ? 'invalid user ' : ''}${u} from ${ip} port ${port} ssh2`]);
    if (i % 3 === 2) auth.push([t + 900, `${HOST} sshd[${pid}]: Connection closed by ${inv ? 'invalid' : 'authenticating'} user ${u} ${ip} port ${port} [preauth]`]);
    if (i === n - 1) auth.push([t + 1500, `${HOST} sshd[${pid}]: error: maximum authentication attempts exceeded for ${inv ? 'invalid user ' : ''}${u} from ${ip} port ${port} ssh2 [preauth]`]);
    if (i % 5 === 0) f2b.push([t + 1200, `fail2ban.filter         [812]: INFO    [sshd] Found ${ip} - ${f2bt(t).slice(0, 19)}`]);
  }
  if (n > 14) {
    f2b.push([t0 + n * 8000 + 2000, `fail2ban.actions        [812]: NOTICE  [sshd] Ban ${ip}`]);
    f2b.push([t0 + n * 8000 + 600000 + 2000, `fail2ban.actions        [812]: NOTICE  [sshd] Unban ${ip}`]);
  }
}
// Login suspeito: sucesso após falhas
{
  const t = now - 5 * H, ip = '45.155.205.10';
  for (let i = 0; i < 6; i++) auth.push([t + i * 4000, `${HOST} sshd[9100]: Failed password for deploy from ${ip} port ${40000 + i} ssh2`]);
  auth.push([t + 30000, `${HOST} sshd[9101]: Accepted password for deploy from ${ip} port 40010 ssh2`]);
  auth.push([t + 30100, `${HOST} sshd[9101]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)`]);
  audit.push([t + 31000, 'USER_LOGIN', `pid=9101 uid=0 auid=1001 ses=12 msg='op=login id=1001 exe="/usr/sbin/sshd" hostname=? addr=${ip} terminal=/dev/pts/0 res=success'`]);
  audit.push([t + 60000, 'SYSCALL', `arch=c000003e syscall=59 success=yes exit=0 a0=7ffd a1=7ffe a2=7fff a3=0 items=2 ppid=9101 pid=9120 auid=1001 uid=1001 gid=1001 euid=1001 tty=pts0 ses=12 comm="payload" exe="/tmp/.x/payload" key="exec"`]);
  audit.push([t + 90000, 'SYSCALL', `arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=9101 pid=9130 auid=1001 uid=1001 gid=1001 euid=1001 tty=pts0 ses=12 comm="nc" exe="/usr/bin/nc.openbsd" key="exec"`]);
}
// Atividade legítima
for (let h = 72; h > 0; h -= 3) {
  const t = now - h * H + rnd() * 1000000, ip = pick(good);
  auth.push([t, `${HOST} sshd[1200]: Accepted publickey for admin from ${ip} port ${50000 + Math.floor(rnd() * 999)} ssh2: ED25519 SHA256:abcdEFGH1234`]);
  auth.push([t + 100, `${HOST} sshd[1200]: pam_unix(sshd:session): session opened for user admin(uid=1000) by (uid=0)`]);
  auth.push([t + 5000, `${HOST} sudo:    admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/apt update`]);
  auth.push([t + 6000, `${HOST} sudo: pam_unix(sudo:session): session opened for user root(uid=0) by admin(uid=1000)`]);
  allow.push([t - 500, `sshd | 22 | 10.0.0.2 | srv-ubuntu | ${ip} | 50000`]);
  audit.push([t + 5000, 'USER_CMD', `pid=3000 uid=1000 auid=1000 ses=4 msg='cwd="/home/admin" cmd=617074207570646174 exe="/usr/bin/sudo" terminal=pts/0 res=success'`]);
}
auth.push([now - 20 * H, `${HOST} sudo:     bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash`]);
auth.push([now - 19 * H, `${HOST} useradd[4100]: new user: name=backup2, UID=1005, GID=1005, home=/home/backup2, shell=/bin/bash, from=/dev/pts/0`]);
auth.push([now - 19 * H + 5000, `${HOST} usermod[4110]: add 'backup2' to group 'sudo'`]);
audit.push([now - 19 * H, 'ADD_USER', `pid=4100 uid=0 auid=1000 ses=4 msg='op=adding user id=1005 exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`]);
auth.push([now - 30 * H, `${HOST} sshd[8800]: Accepted publickey for root from 198.51.100.23 port 51111 ssh2: RSA SHA256:zzzz`]);
for (let i = 0; i < 25; i++) auth.push([now - 40 * H + i * 1500, `${HOST} sshd[${9500 + i}]: Timeout before authentication for connection from 192.0.2.77 to 10.0.0.2, pid = ${9500 + i}`]);
for (let i = 0; i < 12; i++) auth.push([now - 10 * H + i * 3000, `${HOST} sshd[${9700 + i}]: Unable to negotiate with 198.51.100.200 port ${40000 + i}: no matching host key type found. Their offer: ssh-dss [preauth]`]);
audit.push([now - 70 * H, 'DAEMON_START', `op=start ver=3.0.7 format=enriched kernel=5.15.0-91-generic auid=4294967295 pid=700 uid=0 ses=4294967295 res=success`]);
syslog.push([now - 71 * H, `${HOST} kernel: [    0.000000] Linux version 5.15.0-91-generic (buildd@lcy02) (gcc 11.4.0) #101-Ubuntu SMP`]);
syslog.push([now - 3 * H, `${HOST} kernel: [123456.7] Out of memory: Killed process 4242 (java) total-vm:9000000kB`]);
syslog.push([now - 2 * H, `${HOST} kernel: [123999.1] app[5555]: segfault at 0 ip 00007f sp 00007ffd error 4 in libc.so.6`]);
syslog.push([now - 1 * H, `${HOST} systemd[1]: Failed to start Daily apt download activities.`]);
syslog.push([now - 1 * H, `${HOST} CRON[7777]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)`]);
f2b.push([now - 71 * H, `fail2ban.server         [812]: INFO    Starting Fail2ban v1.0.2`]);
f2b.push([now - 8 * H, `fail2ban.filter         [812]: ERROR   Failed to open log file /var/log/missing.log`]);
for (let i = 0; i < 4; i++) { f2b.push([now - (30 - i * 6) * H, `fail2ban.actions        [812]: NOTICE  [sshd] Ban 203.0.113.45`]); }

// UFW + TCP wrappers deny
const portsList = [21, 22, 23, 25, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017, 11211, 2375, 5060, 1723, 53, 389, 1521, 9000, 8000, 7001, 10000];
for (let h = 72; h > 0; h -= 0.5) {
  const n = Math.floor(rnd() * 8);
  for (let i = 0; i < n; i++) {
    const t = now - h * H + rnd() * 1800e3, ip = pick(attackers), dpt = pick(portsList), spt = 30000 + Math.floor(rnd() * 30000);
    const act = dpt === 22 && rnd() < 0.2 ? 'LIMIT BLOCK' : 'BLOCK';
    ufw.push([t, `${HOST} kernel: [${Math.floor(rnd() * 1e6)}.${pad(Math.floor(rnd() * 1e6), 6)}] [UFW ${act}] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC=${ip} DST=10.0.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=${40 + Math.floor(rnd() * 20)} ID=${Math.floor(rnd() * 65000)} DF PROTO=TCP SPT=${spt} DPT=${dpt} WINDOW=64240 RES=0x00 SYN URGP=0`]);
    if (rnd() < 0.25) deny.push([t, `sshd | 22 | 10.0.0.2 | srv-ubuntu | ${ip} | ${spt}`]);
  }
}
for (let i = 0; i < 40; i++) ufw.push([now - 6 * H + i * 20000, `${HOST} kernel: [99999.${pad(i, 6)}] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=192.0.2.200 DST=10.0.0.2 LEN=44 TTL=50 ID=1 PROTO=TCP SPT=4444 DPT=${1000 + i * 7} WINDOW=1024 RES=0x00 SYN URGP=0`]);
ufw.push([now - 4 * H, `${HOST} kernel: [88888.1] [UFW BLOCK] IN=eth0 OUT= SRC=2001:db8::5 DST=2001:db8::2 LEN=60 PROTO=TCP SPT=5555 DPT=22 SYN`]);

const sorted = (a) => a.sort((x, y) => x[0] - y[0]);
const w = (f, lines) => fs.writeFileSync(path.join(OUT, f), lines.join('\n') + '\n');
// auth.log: tradicional; syslog e ufw: ISO (como rsyslog 22.04+)
w('auth.log', sorted(auth).map(([t, l]) => `${trad(t)} ${l}`));
w('syslog', sorted([...syslog, ...auth.filter((_, i) => i % 7 === 0)]).map(([t, l]) => `${iso(t)} ${l}`));
w('ufw.log', sorted(ufw).map(([t, l]) => `${iso(t)} ${l}`));
// TCP wrappers: "$(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p"
const tcpw = ([t, l]) => { const [svc, lport, lhost, lname, rhost, rport] = l.split(' | '); return `${dateU(t)} | Serviço Local ${svc} | Porta Local ${lport} | Host Local ${lhost} | Hostname ${lname} | Host Remoto ${rhost} | Porta Remota ${rport} | Processo Local ${1000 + Math.floor(rnd() * 9000)}`; };
w('deny.log', sorted(deny).map(tcpw));
w('allow-ssh.log', sorted(allow).map(tcpw));
let serial = 100;
w('audit/audit.log', sorted(audit).map(([t, type, rest]) => `type=${type} msg=audit(${(t / 1000).toFixed(3)}:${serial++}): ${rest}`));
w('fail2ban.log', sorted(f2b).map(([t, l]) => `${f2bt(t)} ${l}`));
console.log('Logs de exemplo gerados em', OUT);
