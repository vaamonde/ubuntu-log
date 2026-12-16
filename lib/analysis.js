'use strict';
// Filtros, estatísticas e detecções de segurança sobre os eventos normalizados.

const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function parseFilter(sp) {
  const now = Date.now();
  const f = { sev: null, cat: null, q: '', ip: '', user: '', port: '', from: 0, to: Infinity };
  const range = sp.get('range') || 'all';
  const ms = { '1h': 3600e3, '6h': 6 * 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 }[range];
  if (ms) f.from = now - ms;
  if (range === 'custom') {
    const a = Number(sp.get('from')), b = Number(sp.get('to'));
    if (a) f.from = a; if (b) f.to = b;
  }
  if (sp.get('sev')) f.sev = new Set(sp.get('sev').split(',').filter(Boolean));
  if (sp.get('cat')) f.cat = new Set(sp.get('cat').split(',').filter(Boolean));
  f.q = (sp.get('q') || '').trim().slice(0, 200);
  f.ip = (sp.get('ip') || '').trim().slice(0, 64);
  f.user = (sp.get('user') || '').trim().slice(0, 64).toLowerCase();
  f.port = (sp.get('port') || '').trim().slice(0, 6);
  return f;
}

function tokens(q) {
  const out = [];
  const re = /(-?)(?:(\w+):)?(?:"([^"]*)"|(\S+))/g;
  let m;
  while ((m = re.exec(q))) out.push({ neg: !!m[1], key: m[2] && ['ip', 'user', 'port', 'cat', 'prog', 'src'].includes(m[2]) ? m[2] : '', val: (m[3] !== undefined ? m[3] : m[4]).toLowerCase(), plain: m[2] && !['ip', 'user', 'port', 'cat', 'prog', 'src'].includes(m[2]) ? (m[2] + ':' + (m[3] !== undefined ? m[3] : m[4])).toLowerCase() : null });
  return out;
}

function matchTok(ev, t) {
  let hit;
  if (t.key === 'ip') hit = ev.ip.toLowerCase().includes(t.val);
  else if (t.key === 'user') hit = ev.user.toLowerCase().includes(t.val);
  else if (t.key === 'port') hit = String(ev.dport) === t.val || String(ev.sport) === t.val;
  else if (t.key === 'cat') hit = ev.cat.includes(t.val);
  else if (t.key === 'prog') hit = ev.prog.toLowerCase().includes(t.val);
  else if (t.key === 'src') hit = ev.src === t.val;
  else hit = ev.raw.toLowerCase().includes(t.plain || t.val);
  return t.neg ? !hit : hit;
}

function filterEvents(events, f) {
  const toks = f.q ? tokens(f.q) : null;
  const out = [];
  for (const ev of events) {
    if (ev.t < f.from || ev.t > f.to) continue;
    if (f.sev && !f.sev.has(ev.sev)) continue;
    if (f.cat && !f.cat.has(ev.cat)) continue;
    if (f.ip && !ev.ip.includes(f.ip)) continue;
    if (f.user && !ev.user.toLowerCase().includes(f.user)) continue;
    if (f.port && String(ev.dport) !== f.port && String(ev.sport) !== f.port) continue;
    if (toks && !toks.every((t) => matchTok(ev, t))) continue;
    out.push(ev);
  }
  return out;
}

function top(map, n, mk) {
  return [...map.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, n).map(([k, v]) => mk(k, v));
}

const BUCKETS = [60e3, 300e3, 900e3, 1800e3, 3600e3, 3 * 3600e3, 6 * 3600e3, 12 * 3600e3, 86400e3, 7 * 86400e3];

function stats(events, th, rules) {
  const s = { total: events.length, sev: { info: 0, low: 0, medium: 0, high: 0 }, categories: [], paths: [], ips: [], users: [], ports: [], programs: [], sources: [], uniqueIps: 0, uniqueUsers: 0, first: null, last: null, timeline: null, findings: [] };
  if (!events.length) return s;
  const cats = new Map(), ips = new Map(), users = new Map(), ports = new Map(), progs = new Map(), srcs = new Map(), dirs = new Map();
  const bump = (m, k, ev) => {
    let v = m.get(k);
    if (!v) { v = { count: 0, bad: 0, first: ev.t, last: ev.t, srcs: new Set() }; m.set(k, v); }
    v.count++; if (SEV_RANK[ev.sev] >= 2) v.bad++; v.last = ev.t; v.srcs.add(ev.src);
  };
  for (const ev of events) {
    s.sev[ev.sev] = (s.sev[ev.sev] || 0) + 1;
    bump(cats, ev.cat, ev);
    if (ev.ip) bump(ips, ev.ip, ev);
    if (ev.user) bump(users, ev.user, ev);
    if (ev.dport) bump(ports, (ev.proto ? ev.proto.toLowerCase() + '/' : '') + ev.dport, ev);
    if (ev.prog) bump(progs, ev.prog, ev);
    if (ev.x && ev.x.path) bump(dirs, ev.x.path.replace(/\/[^/]*$/, '') || '/', ev);
    bump(srcs, ev.src, ev);
  }
  const mk = (k, v) => ({ key: k, count: v.count, bad: v.bad, first: v.first, last: v.last, srcs: [...v.srcs] });
  s.categories = top(cats, 20, mk); s.ips = top(ips, 10, mk); s.users = top(users, 10, mk);
  s.paths = top(dirs, 10, mk); s.ports = top(ports, 10, mk); s.programs = top(progs, 10, mk); s.sources = top(srcs, 20, mk);
  s.uniqueIps = ips.size; s.uniqueUsers = users.size;
  s.first = events[0].t; s.last = events[events.length - 1].t;

  const span = Math.max(1, s.last - s.first);
  const bucket = BUCKETS.find((b) => span / b <= 60) || BUCKETS[BUCKETS.length - 1];
  const start = Math.floor(s.first / bucket) * bucket;
  const n = Math.floor((s.last - start) / bucket) + 1;
  const arr = Array.from({ length: n }, (_, i) => ({ t: start + i * bucket, info: 0, low: 0, medium: 0, high: 0 }));
  for (const ev of events) arr[Math.floor((ev.t - start) / bucket)][ev.sev]++;
  s.timeline = { bucket, buckets: arr };

  s.findings = findings(events, th, rules);
  return s;
}

function maxInWindow(ts, win) {
  let best = 0, j = 0;
  for (let i = 0; i < ts.length; i++) { while (ts[i] - ts[j] > win) j++; if (i - j + 1 > best) best = i - j + 1; }
  return best;
}

function findings(events, th, rules) {
  const out = [];
  const R = (rules && rules.rules) || {};
  const add = (id, sev, title, desc, o) => {
    const r = R[id] || {};
    out.push(Object.assign({ id, sev, title, desc, count: 0, ips: [], users: [], first: null, last: null, rec: [], cve: { keywords: r.keywords || [], ids: r.ids || [], note: r.note || '' } }, o));
  };
  const byIp = (pred) => {
    const m = new Map();
    for (const ev of events) if (ev.ip && pred(ev)) { let a = m.get(ev.ip); if (!a) m.set(ev.ip, a = []); a.push(ev); }
    return m;
  };
  const rng = (evs) => ({ first: evs[0].t, last: evs[evs.length - 1].t });
  const ipList = (rows, n = 10) => rows.sort((a, b) => b.count - a.count).slice(0, n);
  const win = th.bruteWindowMin * 60000;

  // Força bruta SSH
  const fails = byIp((e) => e.cat === 'ssh_fail');
  const bf = [];
  let bfTotal = 0, bfMax = 0, bfAll = [];
  for (const [ip, evs] of fails) {
    const m = maxInWindow(evs.map((e) => e.t), win);
    if (m >= th.bruteForce) { bf.push({ ip, count: evs.length, window: m }); bfTotal += evs.length; bfMax = Math.max(bfMax, m); bfAll.push(...evs); }
  }
  if (bf.length) {
    bfAll.sort((a, b) => a.t - b.t);
    add('BRUTE_FORCE', bfMax >= th.bruteForce * 5 ? 'high' : 'medium', 'Força bruta contra o SSH',
      `${bf.length} IP(s) com ${th.bruteForce}+ senhas incorretas em ${th.bruteWindowMin} min (pico: ${bfMax} tentativas na janela).`,
      { count: bfTotal, ips: ipList(bf), ...rng(bfAll), rec: ['Desabilite PasswordAuthentication e use chaves (sshd_config).', 'Garanta a jail sshd do Fail2Ban ativa e/ou "ufw limit 22/tcp".', 'Considere restringir a origem do SSH (ufw allow from <rede> to any port 22) ou trocar a exposição por VPN.'] });
  }

  // Sucesso depois de falhas
  const okEv = events.filter((e) => (e.cat === 'ssh_accept' || e.cat === 'ssh_root_login') && e.ip);
  const sus = new Map();
  for (const a of okEv) {
    const f = fails.get(a.ip);
    if (!f) continue;
    const n = f.filter((e) => e.t < a.t && e.t >= a.t - 3600e3).length;
    if (n >= 3) { const v = sus.get(a.ip) || { count: 0, ev: [] }; v.count = Math.max(v.count, n); v.ev.push(a); sus.set(a.ip, v); }
  }
  if (sus.size) {
    const all = [...sus.values()].flatMap((v) => v.ev).sort((a, b) => a.t - b.t);
    add('SUCCESS_AFTER_FAIL', 'high', 'Login aceito logo após várias falhas',
      `${sus.size} IP(s) autenticaram com sucesso depois de 3+ falhas na hora anterior. Pode ser o próprio usuário errando a senha — ou uma força bruta que deu certo.`,
      { count: all.length, ips: ipList([...sus].map(([ip, v]) => ({ ip, count: v.count }))), users: [...new Set(all.map((e) => e.user))].slice(0, 10), ...rng(all), rec: ['Confirme com o usuário se o acesso foi legítimo.', 'Se não foi: bloqueie o IP, force troca de senha/chaves, revise ~/.ssh/authorized_keys, "last", "lastb" e o auditd.'] });
  }

  // Root via SSH
  const roots = events.filter((e) => e.cat === 'ssh_root_login');
  if (roots.length) add('ROOT_LOGIN', 'high', 'Login SSH direto como root', `${roots.length} login(s) aceitos como root via SSH.`, { count: roots.length, ips: ipList(topCount(roots.map((e) => e.ip))), ...rng(roots), rec: ['Defina PermitRootLogin no (ou prohibit-password) e use sudo.'] });

  // Spraying
  const spray = [];
  const users = new Map();
  for (const e of events) if ((e.cat === 'ssh_fail' || e.cat === 'ssh_invalid_user') && e.ip && e.user) { let s = users.get(e.ip); if (!s) users.set(e.ip, s = new Set()); s.add(e.user); }
  for (const [ip, s] of users) if (s.size >= th.spray) spray.push({ ip, count: s.size });
  if (spray.length) {
    const all = events.filter((e) => (e.cat === 'ssh_fail' || e.cat === 'ssh_invalid_user') && spray.some((x) => x.ip === e.ip));
    add('SPRAY', 'medium', 'Tentativas com muitos usuários diferentes (spraying/enumeração)', `${spray.length} IP(s) testaram ${th.spray}+ nomes de usuário distintos.`, { count: all.length, ips: ipList(spray), users: topCount(all.map((e) => e.user)).slice(0, 8).map((x) => x.ip), ...rng(all), rec: ['Use AllowUsers/AllowGroups no sshd_config.', 'Exija chave pública e MFA para contas privilegiadas.'] });
  }

  // Port scan (UFW / TCP wrappers)
  const ports = new Map();
  for (const e of events) if ((e.cat === 'fw_block' || e.cat === 'tcpw_deny') && e.ip && e.dport) { let s = ports.get(e.ip); if (!s) ports.set(e.ip, s = { set: new Set(), n: 0 }); s.set.add(e.dport); s.n++; }
  const scans = [...ports].filter(([, v]) => v.set.size >= th.portScan).map(([ip, v]) => ({ ip, count: v.n, ports: v.set.size }));
  if (scans.length) {
    const all = events.filter((e) => (e.cat === 'fw_block' || e.cat === 'tcpw_deny') && scans.some((x) => x.ip === e.ip));
    add('PORT_SCAN', scans.some((s) => s.ports >= th.portScan * 3) ? 'high' : 'medium', 'Varredura de portas', `${scans.length} IP(s) bloqueados em ${th.portScan}+ portas diferentes (indício de port scan).`, { count: all.length, ips: ipList(scans), ...rng(all), rec: ['O firewall já bloqueou — verifique se algum IP também aparece com login aceito.', 'Considere "ufw deny from <IP>" para reincidentes, ou listas de bloqueio automáticas.'] });
  }

  // Fail2Ban
  const bans = events.filter((e) => e.cat === 'f2b_ban');
  if (bans.length) {
    const c = topCount(bans.map((e) => e.ip));
    add('F2B_BANS', 'low', 'IPs banidos pelo Fail2Ban', `${bans.length} banimento(s) de ${c.length} IP(s) distintos.`, { count: bans.length, ips: ipList(c.map((x) => ({ ip: x.ip, count: x.count }))), ...rng(bans), rec: ['Revise as jails ativas: sudo fail2ban-client status.'] });
    const rep = c.filter((x) => x.count >= th.banRepeat);
    if (rep.length) add('F2B_REPEAT', 'medium', 'Reincidentes banidos várias vezes', `${rep.length} IP(s) banidos ${th.banRepeat}+ vezes: voltam assim que o ban expira.`, { count: rep.reduce((a, x) => a + x.count, 0), ips: ipList(rep), ...rng(bans), rec: ['Ative a jail "recidive" ou bantime.increment no jail.local.', 'Bloqueie permanentemente no UFW os piores casos.'] });
  }

  // sudo / su
  const denied = events.filter((e) => e.cat === 'sudo_denied');
  if (denied.length) add('SUDO_DENIED', 'high', 'sudo negado (usuário não autorizado)', `${denied.length} tentativa(s) de sudo por usuários sem permissão.`, { count: denied.length, users: [...new Set(denied.map((e) => e.user))].slice(0, 10), ...rng(denied), rec: ['Investigue o usuário: pode ser conta comprometida tentando escalar privilégios.'] });
  const sf = events.filter((e) => e.cat === 'sudo_fail' || e.cat === 'su_fail');
  if (sf.length >= 3) add('SUDO_FAIL', 'medium', 'Falhas repetidas de sudo/su', `${sf.length} falha(s) de senha em sudo/su.`, { count: sf.length, users: [...new Set(sf.map((e) => e.user))].slice(0, 10), ...rng(sf), rec: ['Verifique se o usuário está legítimo e se não há sessão remota comprometida.'] });

  // contas
  const um = events.filter((e) => e.cat === 'user_mgmt' && SEV_RANK[e.sev] >= 2);
  if (um.length) add('USER_MGMT', um.some((e) => e.sev === 'high') ? 'high' : 'medium', 'Criação/alteração de contas e grupos', `${um.length} evento(s) de gerenciamento de usuários (novos usuários, grupos privilegiados, senhas).`, { count: um.length, users: [...new Set(um.map((e) => e.user).filter(Boolean))].slice(0, 10), ...rng(um), rec: ['Confirme que cada alteração foi planejada (change management).', 'Revise /etc/passwd, /etc/sudoers.d e grupos sudo/adm.'] });

  // sondagem de protocolo / timeout pré-auth
  const probes = byIp((e) => e.cat === 'ssh_protocol');
  const pr = [...probes].filter(([, v]) => v.length >= th.protocolProbe).map(([ip, v]) => ({ ip, count: v.length }));
  if (pr.length) add('SSH_PROBES', 'low', 'Sondagem do serviço SSH (negociação/banner)', `${pr.length} IP(s) com ${th.protocolProbe}+ falhas de negociação/identificação — típico de scanners.`, { count: pr.reduce((a, x) => a + x.count, 0), ips: ipList(pr), rec: ['Mantenha o OpenSSH atualizado e algoritmos fracos desabilitados.'] });
  const to = events.filter((e) => e.cat === 'ssh_timeout_preauth');
  if (to.length >= th.preauthTimeouts) add('PREAUTH_TIMEOUT', 'medium', 'Rajada de "Timeout before authentication"', `${to.length} conexões expiraram antes da autenticação. Pode ser apenas scanner/slowloris, mas esse padrão também acompanha tentativas de explorar condições de corrida no sshd.`, { count: to.length, ips: ipList(topCount(to.map((e) => e.ip))), ...rng(to), rec: ['Confirme a versão instalada do openssh-server e se há correção do Ubuntu (apt changelog / Ubuntu CVE Tracker).', 'Revise LoginGraceTime/MaxStartups.'] });

  // auditd
  const aFail = byIp((e) => e.src === 'audit' && e.x && e.x.failed && /^audit_user_(login|auth|acct)$/.test(e.cat));
  if (aFail.size) { const all = [...aFail.values()].flat().sort((a, b) => a.t - b.t); add('AUDIT_AUTH_FAIL', 'medium', 'Falhas de autenticação registradas pelo auditd', `${all.length} falha(s) de login/autenticação em ${aFail.size} IP(s).`, { count: all.length, ips: ipList([...aFail].map(([ip, v]) => ({ ip, count: v.length }))), ...rng(all), rec: ['Correlacione com auth.log e Fail2Ban.'] }); }
  const tmp = events.filter((e) => e.x && e.x.tmp);
  if (tmp.length) add('AUDIT_TMP_EXEC', 'high', 'Execução de programas a partir de /tmp, /var/tmp ou /dev/shm', `${tmp.length} execução(ões). Diretórios temporários são comuns em pós-exploração e escalonamento local.`, { count: tmp.length, users: [...new Set(tmp.map((e) => e.user).filter(Boolean))].slice(0, 10), ...rng(tmp), rec: ['Verifique o binário (hash, origem), o usuário e o horário.', 'Monte /tmp com noexec quando possível.'] });
  const tools = events.filter((e) => e.x && e.x.watch);
  if (tools.length) add('AUDIT_TOOLS', 'medium', 'Uso de ferramentas de rede/diagnóstico sensíveis', `${tools.length} execução(ões) de ferramentas como nc, nmap, tcpdump, strace.`, { count: tools.length, users: [...new Set(tools.map((e) => e.user).filter(Boolean))].slice(0, 10), ...rng(tools), rec: ['Confirme se foi atividade administrativa autorizada.'] });
  const ah = events.filter((e) => e.src === 'audit' && e.sev === 'high' && !(e.x && e.x.tmp));
  if (ah.length) add('AUDIT_HIGH', 'high', 'Eventos críticos do auditd (anomalias, contas, regras)', `${ah.length} evento(s) ANOM_*, AVC, ADD_USER/DEL_USER, CONFIG_CHANGE ou similares. Tipos: ${topCount(ah.map((e) => e.cat.replace('audit_', ''))).slice(0, 5).map((x) => x.ip + ' (' + x.count + ')').join(', ')}.`, { count: ah.length, users: [...new Set(ah.map((e) => e.user).filter(Boolean))].slice(0, 10), ...rng(ah), rec: ['Use: sudo ausearch -i -ts today -m <TIPO>.'] });

  // AIDE (integridade de arquivos)
  const aEv = events.filter((e) => e.cat === 'aide_added' || e.cat === 'aide_removed' || e.cat === 'aide_changed');
  const aHigh = aEv.filter((e) => e.sev === 'high' && !(e.x && e.x.setuid));
  const pathItems = (arr) => topCount(arr.map((e) => e.x.path)).slice(0, 12).map((x) => ({ label: x.ip, count: x.count }));
  if (aHigh.length) add('AIDE_INTEGRITY', 'high', 'AIDE: arquivos críticos adicionados, removidos ou alterados', `${aHigh.length} alteração(ões) em arquivos sensíveis (configuração de acesso, binários, bibliotecas, /boot). Motivos mais comuns: ${topCount(aHigh.map((e) => e.x.why || 'crítico')).slice(0, 3).map((x) => x.ip).join('; ')}.`, { count: aHigh.length, items: pathItems(aHigh), itemKind: 'path', ...rng(aHigh), rec: ['Confirme se houve atualização legítima: grep -E "upgrade|install" /var/log/dpkg.log | tail e dpkg -S <arquivo>.', 'Verifique a integridade dos pacotes: sudo debsums -c (apt install debsums).', 'Se não houve mudança planejada, trate como incidente: isole o servidor, preserve evidências e compare com o banco do AIDE guardado offline.', 'Após validar as mudanças, atualize o banco: sudo aide --update && sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db.'] });
  const aSet = aEv.filter((e) => e.x && e.x.setuid);
  if (aSet.length) add('AIDE_SETUID', 'high', 'AIDE: bit setuid/setgid adicionado', `${aSet.length} arquivo(s) ganharam permissão setuid/setgid — vetor clássico de escalonamento de privilégio.`, { count: aSet.length, items: pathItems(aSet), itemKind: 'path', ...rng(aSet), rec: ['Liste: sudo find / -xdev -perm /6000 -type f -ls.', 'Valide a origem com dpkg -S e o hash com debsums.'] });
  const aRep = events.filter((e) => e.cat === 'aide_report');
  const aErr = events.filter((e) => e.cat === 'aide_error');
  if (aErr.length) add('AIDE_ERROR', 'high', 'AIDE: erro na verificação de integridade', `${aErr.length} erro(s): ${aErr[aErr.length - 1].msg.slice(0, 160)}`, { count: aErr.length, ...rng(aErr), rec: ['Verifique o banco: ls -l /var/lib/aide/ e sudo aide --check.', 'Se não existir, inicialize: sudo aideinit.'] });
  const diffs = aRep.filter((e) => e.x && e.x.diff);
  if (diffs.length && !aHigh.length && !aSet.length) add('AIDE_DIFFS', 'medium', 'AIDE: diferenças entre o banco e o sistema de arquivos', `${diffs.length} relatório(s) com diferenças (último: ${diffs[diffs.length - 1].msg}).`, { count: diffs.length, ...rng(diffs), rec: ['Revise os eventos aide_* na página do AIDE e atualize o banco após validar.'] });
  if (aRep.length) {
    const last = aRep[aRep.length - 1], age = Date.now() - last.t;
    if (age > 48 * 3600e3) add('AIDE_STALE', 'medium', 'AIDE: sem verificação recente', `O último relatório do AIDE é de ${Math.floor(age / 86400e3)} dia(s) atrás. A verificação diária pode ter parado.`, { count: 1, first: last.t, last: last.t, rec: ['Confira o agendamento: systemctl list-timers | grep -i aide e /etc/cron.daily/dailyaidecheck.', 'Rode manualmente: sudo aide --check.'] });
  }

<<<<<<< HEAD
  // AppArmor
  const aaDen = events.filter((e) => e.cat === 'aa_denied');
  const aaPathItems = (arr) => topCount(arr.map((e) => e.x.name || e.x.profile)).slice(0, 12).map((x) => ({ label: x.ip, count: x.count }));
  const profs = (arr) => topCount(arr.map((e) => e.x.profile)).slice(0, 3).map((x) => `${x.ip} (${x.count})`).join(', ');
  const aaHot = aaDen.filter((e) => e.x.sensitive);
  if (aaHot.length) add('AA_DENIED_SENSITIVE', 'high', 'AppArmor: negações em arquivos/operações sensíveis', `${aaHot.length} negação(ões) em itens críticos (shadow, sudoers, chaves SSH, docker.sock, ptrace, capabilities, mount ou execução a partir de /tmp). Perfis: ${profs(aaHot)}.`, { count: aaHot.length, items: aaPathItems(aaHot), itemKind: 'path', users: [...new Set(aaHot.map((e) => e.x.comm).filter(Boolean))].slice(0, 10), ...rng(aaHot), rec: ['Descubra o processo: sudo ausearch -m AVC,USER_AVC -ts today -i e confira o binário (dpkg -S, hash).', 'Se o processo não deveria tocar esse recurso, investigue como incidente (exploração de serviço confinado). Não "libere" no perfil antes de entender.', 'Veja o perfil: sudo aa-status e /etc/apparmor.d/<perfil>.'] });
  const aaRest = aaDen.filter((e) => !e.x.sensitive && !e.x.userns);
  if (aaRest.length) add('AA_DENIED', aaRest.some((e) => e.sev === 'medium') ? 'medium' : 'low', 'AppArmor: ações negadas por perfis', `${aaRest.length} negação(ões) em ${new Set(aaRest.map((e) => e.x.profile)).size} perfil(is). Mais frequentes: ${profs(aaRest)}. Repetição constante costuma ser perfil desatualizado após um upgrade; uma negação nova e isolada em serviço exposto merece atenção.`, { count: aaRest.length, items: aaPathItems(aaRest), itemKind: 'path', users: [...new Set(aaRest.map((e) => e.x.comm).filter(Boolean))].slice(0, 10), ...rng(aaRest), rec: ['Para cada perfil: sudo aa-logprof (revisa as negações e sugere regras) — aceite só o que for legítimo.', 'Confirme se houve atualização recente do pacote (grep upgrade /var/log/dpkg.log) que mudou caminhos.', 'Nunca desative o perfil só para "parar o erro": use complain temporariamente (sudo aa-complain) e volte a enforce.'] });
  const aaNs = aaDen.filter((e) => e.x.userns);
  if (aaNs.length) add('AA_USERNS', 'low', 'AppArmor: criação de user namespace negada', `${aaNs.length} negação(ões) de userns_create (restrição de user namespaces sem perfil, Ubuntu 24.04+). Programas: ${topCount(aaNs.map((e) => e.x.comm)).slice(0, 4).map((x) => x.ip).join(', ')}.`, { count: aaNs.length, users: [...new Set(aaNs.map((e) => e.x.comm).filter(Boolean))].slice(0, 10), ...rng(aaNs), rec: ['Se o aplicativo é legítimo, crie um perfil dedicado com "userns," em vez de desligar kernel.apparmor_restrict_unprivileged_userns.', 'Verifique: sysctl kernel.apparmor_restrict_unprivileged_userns.'] });
  const aaCx = events.filter((e) => e.cat === 'aa_allowed');
  if (aaCx.length) add('AA_COMPLAIN', 'medium', 'AppArmor: perfis em modo complain (não bloqueiam)', `${aaCx.length} evento(s) ALLOWED: o perfil só avisa e não protege. Perfis: ${profs(aaCx)}.`, { count: aaCx.length, items: aaPathItems(aaCx), itemKind: 'path', ...rng(aaCx), rec: ['Liste o modo de cada perfil: sudo aa-status.', 'Depois de ajustar com aa-logprof, volte para enforce: sudo aa-enforce /etc/apparmor.d/<perfil>.'] });
  const aaRm = events.filter((e) => e.x && e.x.aaRemoved);
  if (aaRm.length) add('AA_PROFILE_REMOVED', 'medium', 'AppArmor: perfis removidos', `${aaRm.length} remoção(ões) de perfil. Perfil removido = o programa passa a rodar sem confinamento.`, { count: aaRm.length, items: aaPathItems(aaRm.map((e) => ({ x: { name: e.x.profile } }))), itemKind: 'path', ...rng(aaRm), rec: ['Confirme se foi manutenção planejada (apt remove, aa-disable). Veja o auditd: chave apparmor_changes.', 'Recarregue: sudo systemctl reload apparmor && sudo aa-status.'] });
  const aaErr = events.filter((e) => e.cat === 'aa_error');
  if (aaErr.length) add('AA_ERROR', 'medium', 'AppArmor: erro ao carregar perfis/serviço', `${aaErr.length} erro(s): ${aaErr[aaErr.length - 1].msg.slice(0, 160)}`, { count: aaErr.length, ...rng(aaErr), rec: ['Veja: systemctl status apparmor e sudo apparmor_parser -r /etc/apparmor.d/<perfil>.', 'Uma sintaxe quebrada pode deixar o perfil sem carregar (programa sem proteção).'] });

  // Syslog / infraestrutura de logs (Rsyslog, journald, logrotate)
  const lnet = events.filter((e) => e.cat === 'log_net_listen');
  if (lnet.length) add('LOG_NET_LISTEN', 'high', 'Rsyslog com escuta na rede (imudp/imtcp/imrelp)', `${lnet.length} mensagem(ns) indicam módulo de recepção de rede ativo. O servidor deve gravar logs apenas localmente (portas 514/6514 fechadas).`, { count: lnet.length, ...rng(lnet), rec: ['Comente imudp/imtcp/imrelp em /etc/rsyslog.conf e /etc/rsyslog.d/*.conf; valide com sudo rsyslogd -N1 e reinicie o rsyslog.', 'Confirme: sudo ss -lntup | grep -E ":(514|6514)" deve ficar vazio.', 'Mantenha o rsyslog atualizado: módulos TCP já tiveram estouro de heap (CVE-2022-24903).'] });
  const lloss = events.filter((e) => e.cat === 'log_loss');
  if (lloss.length) add('LOG_LOSS', 'medium', 'Perda ou supressão de mensagens de log', `${lloss.length} ocorrência(s) de rate-limit/mensagens suprimidas (rsyslog ou journald). Um flood de logs pode esconder uma intrusão.`, { count: lloss.length, ...rng(lloss), rec: ['Identifique o programa barulhento (filtro prog: ou cat:log_loss) e corrija a origem.', 'Ajuste RateLimitBurst/RateLimitIntervalSec no journald e SystemLogRateLimit* no rsyslog só se necessário.', 'Veja: journalctl -u systemd-journald e journalctl --disk-usage.'] });
  const lrep = events.filter((e) => e.cat === 'log_repeat');
  if (lrep.length) add('LOG_REPEAT', 'medium', '"message repeated N times" — redução de mensagens repetidas ligada', `${lrep.length} linha(s) de repetição agrupada (${lrep.reduce((a, e) => a + ((e.x && e.x.n) || 0), 0)} eventos escondidos). Isso mascara a contagem real de tentativas (ex.: força bruta).`, { count: lrep.length, ...rng(lrep), rec: ['Deixe $RepeatedMsgReduction off (padrão no Ubuntu) em /etc/rsyslog.conf e reinicie o rsyslog.', 'Reavalie os achados de força bruta: os números podem estar subestimados.'] });
  const lerr = events.filter((e) => e.cat === 'rsyslog_error' || e.cat === 'journal_error' || e.cat === 'logrotate_error');
  if (lerr.length) add('LOG_PIPELINE_ERROR', 'medium', 'Erros no pipeline de logs (rsyslog, journald, logrotate)', `${lerr.length} erro(s): ${topCount(lerr.map((e) => e.cat)).map((x) => x.ip + ' (' + x.count + ')').join(', ')}. Último: ${lerr[lerr.length - 1].msg.slice(0, 140)}`, { count: lerr.length, ...rng(lerr), rec: ['Valide o rsyslog: sudo rsyslogd -N1; status: systemctl status rsyslog systemd-journald.', 'Logrotate: sudo logrotate -d /etc/logrotate.conf (simulação) e confira dono/permissão (create 0640 syslog adm).', 'Journal: sudo journalctl --verify.'] });
  const lclk = events.filter((e) => e.cat === 'clock_change');
  if (lclk.length) add('LOG_CLOCK', 'medium', 'Mudança de relógio do sistema', `${lclk.length} ocorrência(s). Saltos de hora bagunçam a ordem dos logs e podem ser usados para atrapalhar a investigação.`, { count: lclk.length, ...rng(lclk), rec: ['Confira a sincronização: timedatectl status e chronyc tracking/systemd-timesyncd.', 'Verifique se houve alteração manual de data (auditd: execve de date/timedatectl).'] });
  const lstop = events.filter((e) => e.cat === 'log_service_stop' || e.cat === 'rsyslog_stop');
  if (lstop.some((e) => e.sev === 'medium') || lstop.length >= 3) add('LOG_SERVICE_STOP', lstop.some((e) => e.sev === 'medium') ? 'medium' : 'low', 'Serviço de logs parado ou com falha', `${lstop.length} evento(s) de parada/falha do rsyslog/journald. Parar o serviço de log é uma técnica de evasão (apagar rastros).`, { count: lstop.length, ...rng(lstop), rec: ['Confirme manutenção planejada e quem executou (auditd/auth.log: sudo systemctl stop).', 'Verifique lacunas na linha do tempo logo após esses eventos.'] });
  const sysEv = events.filter((e) => e.src === 'syslog');
  if (sysEv.length) {
    const last = sysEv[sysEv.length - 1], age = Date.now() - last.t;
    if (age > 24 * 3600e3) add('LOG_STALE', 'medium', 'Syslog sem registros recentes', `O último registro do syslog é de ${Math.floor(age / 3600e3)} hora(s) atrás. Um servidor ativo grava mensagens o tempo todo: o rsyslog pode estar parado, o arquivo foi apagado/rotacionado ou o painel perdeu acesso.`, { count: 1, first: last.t, last: last.t, rec: ['Verifique: systemctl status rsyslog; ls -l /var/log/syslog; logger -t TESTE-SYSLOG teste.', 'Compare com journalctl -n 20.'] });
  }

=======
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
  // sistema
  const sys = events.filter((e) => e.cat === 'sys_alert' && e.sev === 'high');
  if (sys.length) add('SYS_ALERTS', 'high', 'Alertas de sistema (segfault, OOM, erros de disco)', `${sys.length} ocorrência(s).`, { count: sys.length, ...rng(sys), rec: ['Veja dmesg -T e journalctl -p err -b.'] });

  out.sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || b.count - a.count);
  return out;
}

function topCount(arr) {
  const m = new Map();
  for (const k of arr) if (k) m.set(k, (m.get(k) || 0) + 1);
  return [...m].map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count);
}

module.exports = { parseFilter, filterEvents, stats };
