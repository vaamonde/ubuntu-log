'use strict';
// Verificação de atualizações do sistema (APT/dpkg): somente leitura/simulação, nunca instala nada.
// Comandos usados (sem sudo): apt-get -s upgrade | dist-upgrade | autoremove, apt-mark showhold, dpkg-query,
// apt-get changelog (para extrair CVEs do pacote candidato) e, se existir, pro security-status.
// Para demonstração/teste, APT_FIXTURES=<pasta> lê as saídas de arquivos em vez de executar os comandos.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const store = require('./store');

const FIX = process.env.APT_FIXTURES ? path.resolve(process.env.APT_FIXTURES) : '';
const ENV = Object.assign({}, process.env, { LC_ALL: 'C', LANG: 'C', PAGER: 'cat', DEBIAN_FRONTEND: 'noninteractive' });
<<<<<<< HEAD
const KEY_PACKAGES = ['openssh-server', 'openssh-client', 'sudo', 'openssl', 'libssl3', 'libssl3t64', 'libc6', 'bash', 'apt', 'dpkg', 'systemd', 'policykit-1', 'polkitd', 'fail2ban', 'ufw', 'auditd', 'aide', 'aide-common', 'libwrap0', 'tcpd', 'rsyslog', 'apparmor', 'libapparmor1', 'snapd', 'unattended-upgrades', 'ubuntu-pro-client', 'ubuntu-advantage-tools'];
=======
const KEY_PACKAGES = ['openssh-server', 'openssh-client', 'sudo', 'openssl', 'libssl3', 'libssl3t64', 'libc6', 'bash', 'apt', 'dpkg', 'systemd', 'policykit-1', 'polkitd', 'fail2ban', 'ufw', 'auditd', 'aide', 'aide-common', 'libwrap0', 'tcpd', 'rsyslog', 'unattended-upgrades', 'ubuntu-pro-client', 'ubuntu-advantage-tools'];
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab

const state = { running: false, step: '', startedAt: 0, error: null };
let snapshot = null;

function run(key, cmd, args, timeout = 60000) {
  return new Promise((resolve) => {
    if (FIX) {
      try { return resolve({ ok: true, out: fs.readFileSync(path.join(FIX, key + '.txt'), 'utf8'), err: '' }); } catch (e) { return resolve({ ok: false, out: '', err: 'fixture ausente: ' + key }); }
    }
    execFile(cmd, args, { env: ENV, timeout, maxBuffer: 32 * 1048576 }, (err, stdout, stderr) => {
      resolve({ ok: !err, out: String(stdout || ''), err: err ? (err.code === 'ENOENT' ? `comando não encontrado: ${cmd}` : String(stderr || err.message).slice(0, 400)) : '' });
    });
  });
}
const readOpt = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch (e) { return null; } };
const stat = (f) => { try { return fs.statSync(f); } catch (e) { return null; } };

// ---------- parsers ----------
function parseSim(out) {
  const inst = [], remv = [], kept = [];
  const lines = out.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    let m = /^Inst (\S+)(?: \[([^\]]+)\])? \((\S+) ([^)]*)\)/.exec(l);
    if (m) {
      const origins = m[4].replace(/\s*\[[^\]]*\]\s*$/, '').split(/,\s*/).filter(Boolean);
      const o = origins.join(' ');
      inst.push({ pkg: m[1], from: m[2] || '', to: m[3], origins, security: /-security\b/i.test(o) || /ESM/i.test(o) ? 1 : 0, esm: /ESM/i.test(o) ? 1 : 0, isNew: m[2] ? 0 : 1 });
      continue;
    }
    if ((m = /^Remv (\S+)(?: \[([^\]]+)\])?/.exec(l))) { remv.push({ pkg: m[1], ver: m[2] || '' }); continue; }
    if (/^The following packages have been kept back:/.test(l)) {
      for (let j = i + 1; j < lines.length && /^\s+\S/.test(lines[j]); j++) kept.push(...lines[j].trim().split(/\s+/));
    }
  }
  return { inst, remv, kept };
}

function parseKeyPackages(out) {
  const rows = [];
  for (const l of out.split('\n')) {
    const [pkg, ver, st] = l.split('\t');
    if (pkg && ver && /^ii/.test(st || '')) rows.push({ pkg, version: ver });
  }
  return rows;
}

function cvesFromChangelog(text, installed) {
  // lê as entradas do changelog desde a mais nova até a versão instalada (exclusive)
  const ids = new Set();
  for (const l of text.split('\n')) {
    const h = /^\S+ \(([^)]+)\) \S+; urgency=/.exec(l);
    if (h && installed && h[1] === installed) break;
    for (const m of l.matchAll(/CVE-\d{4}-\d{4,7}/g)) ids.add(m[0]);
  }
  return [...ids];
}

async function pool(items, n, fn) {
  const res = [];
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) { const k = i++; res[k] = await fn(items[k]); } }));
  return res;
}

function osInfo() {
  const t = readOpt(FIX ? path.join(FIX, 'os-release.txt') : '/etc/os-release') || '';
  const o = {};
  for (const l of t.split('\n')) { const m = /^(\w+)=("?)(.*)\2$/.exec(l); if (m) o[m[1]] = m[3]; }
  return { name: o.PRETTY_NAME || os.type(), version: o.VERSION_ID || '', codename: o.VERSION_CODENAME || '', kernel: FIX ? (readOpt(path.join(FIX, 'uname.txt')) || '').trim() : os.release(), host: os.hostname() };
}

function lifecycle(v) {
  // Ubuntu LTS: abril de anos pares. Resposta apenas informativa; confirme em ubuntu.com/about/release-cycle
  const m = /^(\d{2})\.(\d{2})$/.exec(v || '');
  if (!m) return null;
  const y = +m[1], mo = +m[2];
  const lts = y % 2 === 0 && mo === 4;
  if (!lts) return { kind: 'interim', text: `Ubuntu ${v} não é LTS: o suporte dura só ~9 meses. Planeje migrar para uma versão LTS.` };
  if (y <= 20) return { kind: 'eol', text: `Ubuntu ${v} LTS saiu do suporte padrão; correções de segurança só via Ubuntu Pro (ESM).` };
  return null;
}

// ---------- coleta ----------
async function collect() {
  const snap = { t: Date.now(), os: osInfo(), upgradable: [], removals: [], kept: [], held: [], autoremove: 0, keyPackages: [], reboot: { required: false, pkgs: [] }, lists: {}, unattended: {}, pro: '', errors: [], findings: [] };
  const err = (what, r) => { if (!r.ok && r.err) snap.errors.push(`${what}: ${r.err}`); };

  state.step = 'Simulando apt-get upgrade…';
  const up = await run('apt-get-upgrade', 'apt-get', ['-s', '-q', '-o', 'Debug::NoLocking=1', 'upgrade']);
  err('apt-get -s upgrade', up);
  const upg = parseSim(up.out);
  state.step = 'Simulando apt-get dist-upgrade…';
  const dist = await run('apt-get-dist-upgrade', 'apt-get', ['-s', '-q', '-o', 'Debug::NoLocking=1', 'dist-upgrade']);
  err('apt-get -s dist-upgrade', dist);
  const dp = parseSim(dist.out);
  const inUpg = new Set(upg.inst.map((x) => x.pkg));
  const map = new Map();
  for (const x of upg.inst) map.set(x.pkg, Object.assign({ keptBack: 0 }, x));
  for (const x of dp.inst) if (!inUpg.has(x.pkg)) map.set(x.pkg, Object.assign({ keptBack: 1 }, x));
  snap.upgradable = [...map.values()].sort((a, b) => b.security - a.security || a.pkg.localeCompare(b.pkg));
  snap.removals = dp.remv;
  snap.kept = upg.kept;

  state.step = 'Lendo pacotes retidos e autoremove…';
  const hold = await run('apt-mark-showhold', 'apt-mark', ['showhold']);
  snap.held = hold.out.split('\n').map((s) => s.trim()).filter(Boolean);
  const ar = await run('apt-get-autoremove', 'apt-get', ['-s', '-q', '-o', 'Debug::NoLocking=1', 'autoremove']);
  snap.autoremove = parseSim(ar.out).remv.length;

  state.step = 'Lendo versões de pacotes-chave…';
  const kp = await run('dpkg-query', 'dpkg-query', ['-W', '-f', '${Package}\t${Version}\t${db:Status-Abbrev}\n', ...KEY_PACKAGES]);
  snap.keyPackages = parseKeyPackages(kp.out);
  const cnt = await run('dpkg-count', 'dpkg-query', ['-W', '-f', '.\n']);
  snap.installedCount = cnt.out.split('\n').filter(Boolean).length;

  // reboot / listas / unattended
  const rr = FIX ? path.join(FIX, 'reboot-required') : '/var/run/reboot-required';
  snap.reboot.required = !!stat(rr);
  if (snap.reboot.required) snap.reboot.pkgs = (readOpt(rr + '.pkgs') || '').split('\n').map((s) => s.trim()).filter(Boolean);
  const stamp = stat('/var/lib/apt/periodic/update-success-stamp');
  let last = stamp ? stamp.mtimeMs : 0;
  if (!last && !FIX) { try { for (const f of fs.readdirSync('/var/lib/apt/lists')) { const s = stat('/var/lib/apt/lists/' + f); if (s && s.isFile() && s.mtimeMs > last) last = s.mtimeMs; } } catch (e) { /* ignore */ } }
  if (FIX) last = Number((readOpt(path.join(FIX, 'lists-mtime.txt')) || '0').trim()) || last;
  snap.lists = { lastUpdate: last || null, ageDays: last ? Math.floor((Date.now() - last) / 86400e3) : null };
  const au = readOpt(FIX ? path.join(FIX, '20auto-upgrades.txt') : '/etc/apt/apt.conf.d/20auto-upgrades') || '';
  const flag = (k) => { const m = new RegExp(`APT::Periodic::${k}\\s+"(\\d+)"`).exec(au); return m ? +m[1] : 0; };
  snap.unattended = { configured: !!au, updateLists: flag('Update-Package-Lists'), upgrade: flag('Unattended-Upgrade'), lastRun: (stat('/var/log/unattended-upgrades/unattended-upgrades.log') || {}).mtimeMs || null };
  const pro = await run('pro-security-status', 'pro', ['security-status'], 30000);
  snap.pro = pro.ok ? pro.out.split('\n').slice(0, 30).join('\n') : '';

  // CVEs dos pacotes de segurança (changelog do candidato)
  const secs = snap.upgradable.filter((x) => x.security && !x.isNew).slice(0, 25);
  let n = 0;
  await pool(secs, 3, async (x) => {
    state.step = `Lendo changelogs de segurança (${++n}/${secs.length})…`;
    const r = await run('changelog-' + x.pkg, 'apt-get', ['-q', 'changelog', x.pkg], 40000);
    x.cves = r.ok && r.out ? cvesFromChangelog(r.out, x.from).slice(0, 40) : [];
    x.cveSource = r.ok ? 'changelog' : 'indisponível';
  });
  if (secs.length && secs.every((x) => x.cveSource === 'indisponível')) snap.errors.push('Changelogs indisponíveis (sem acesso a changelogs.ubuntu.com): CVEs por pacote não puderam ser extraídas. Use os links do Ubuntu CVE Tracker.');

  snap.findings = findings(snap);
  return snap;
}

function findings(s) {
  const out = [];
  const R = (store.getCveRules().rules) || {};
  const add = (id, sev, title, desc, o) => { const r = R[id] || {}; out.push(Object.assign({ id, sev, title, desc, count: 0, ips: [], users: [], first: null, last: null, rec: [], cve: { keywords: r.keywords || [], ids: r.ids || [], note: r.note || '' }, group: 'apt' }, o)); };
  const sec = s.upgradable.filter((x) => x.security);
  const other = s.upgradable.filter((x) => !x.security);
  const cves = [...new Set(sec.flatMap((x) => x.cves || []))];
  if (sec.length) add('APT_SECURITY', 'high', `${sec.length} pacote(s) com atualização de SEGURANÇA pendente`, `Correções de segurança do Ubuntu disponíveis e não aplicadas${cves.length ? ` — ${cves.length} CVE(s) citadas nos changelogs` : ''}. Principais: ${sec.slice(0, 6).map((x) => x.pkg).join(', ')}.`, { count: sec.length, items: sec.slice(0, 15).map((x) => ({ label: x.pkg, count: (x.cves || []).length })), itemKind: 'pkg', cveIds: cves.slice(0, 30), rec: ['sudo apt update && sudo apt upgrade (ou: sudo unattended-upgrade -d).', 'Reinicie serviços/servidor se solicitado (sudo needrestart, /var/run/reboot-required).', 'Confirme no Ubuntu CVE Tracker o status de cada CVE para a sua versão do Ubuntu.'] });
  if (other.length) add('APT_UPDATES', 'low', `${other.length} pacote(s) com atualização comum pendente`, 'Atualizações de correção/funcionalidade (sem marca de segurança).', { count: other.length, items: other.slice(0, 15).map((x) => ({ label: x.pkg, count: 0 })), itemKind: 'pkg', rec: ['sudo apt update && sudo apt upgrade.'] });
  if (s.reboot.required) add('APT_REBOOT', s.reboot.pkgs.some((p) => /linux|libc6|systemd|openssl|libssl/.test(p)) ? 'medium' : 'low', 'Reinicialização pendente', `O sistema pede reinício${s.reboot.pkgs.length ? ' por: ' + s.reboot.pkgs.slice(0, 6).join(', ') : ''}. Até lá, correções de kernel/bibliotecas não estão ativas.`, { count: s.reboot.pkgs.length || 1, rec: ['Agende uma janela e execute: sudo reboot.', 'Para serviços: sudo needrestart -r l (apt install needrestart).'] });
  if (s.lists.ageDays == null || s.lists.ageDays > 7) add('APT_STALE_LISTS', 'medium', 'Listas de pacotes desatualizadas', s.lists.ageDays == null ? 'Não foi possível determinar a data do último "apt update": o resultado acima pode estar incompleto.' : `Último apt update há ${s.lists.ageDays} dia(s): atualizações recentes podem não aparecer.`, { count: 1, rec: ['sudo apt update (o painel não executa comandos que alteram o sistema).'] });
  if (s.held.length) add('APT_HELD', 'low', `${s.held.length} pacote(s) retido(s) (apt-mark hold)`, 'Pacotes retidos não recebem correções de segurança automaticamente.', { count: s.held.length, items: s.held.map((p) => ({ label: p, count: 0 })), itemKind: 'pkg', rec: ['Reavalie: sudo apt-mark unhold <pacote>.'] });
  if (s.kept.length || s.upgradable.some((x) => x.keptBack)) { const k = [...new Set([...s.kept, ...s.upgradable.filter((x) => x.keptBack).map((x) => x.pkg)])]; add('APT_KEPT_BACK', 'low', `${k.length} pacote(s) retido(s) pelo "apt upgrade"`, 'Precisam de novas dependências ou remoções: aplicáveis só com apt full-upgrade.', { count: k.length, items: k.map((p) => ({ label: p, count: 0 })), itemKind: 'pkg', rec: ['Revise: apt-get -s dist-upgrade e então sudo apt full-upgrade.'] }); }
  if (!s.unattended.upgrade) add('APT_AUTOUPD', 'low', 'Atualizações automáticas de segurança desativadas', 'unattended-upgrades não está configurado para instalar atualizações automaticamente.', { count: 1, rec: ['sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades.', 'Confira: cat /etc/apt/apt.conf.d/20auto-upgrades.'] });
  if (sec.some((x) => x.esm)) add('APT_ESM', 'medium', 'Correções disponíveis apenas via Ubuntu Pro (ESM)', 'Há atualizações de segurança que exigem anexar o servidor ao Ubuntu Pro.', { count: sec.filter((x) => x.esm).length, items: sec.filter((x) => x.esm).slice(0, 15).map((x) => ({ label: x.pkg, count: 0 })), itemKind: 'pkg', rec: ['sudo pro status; sudo pro attach <token> (gratuito para uso pessoal limitado).'] });
  const lc = lifecycle(s.os.version);
  if (lc) add('APT_EOL', lc.kind === 'eol' ? 'high' : 'low', lc.kind === 'eol' ? 'Versão do Ubuntu fora do suporte padrão' : 'Versão do Ubuntu de suporte curto', lc.text, { count: 1, rec: ['Verifique o ciclo de vida: https://ubuntu.com/about/release-cycle.', 'Planeje o upgrade: sudo do-release-upgrade.'] });
  const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return out.sort((a, b) => rank[b.sev] - rank[a.sev]);
}

// ---------- API ----------
function load() {
  if (snapshot) return snapshot;
  try { snapshot = store.readJson('apt-cache.json'); } catch (e) { snapshot = null; }
  return snapshot;
}
function start() {
  if (state.running) return false;
  state.running = true; state.startedAt = Date.now(); state.error = null; state.step = 'Iniciando…';
  collect().then((s) => { snapshot = s; try { store.writeJson('apt-cache.json', s); } catch (e) { /* ignore */ } })
    .catch((e) => { state.error = e.message; })
    .finally(() => { state.running = false; state.step = ''; });
  return true;
}
const get = () => ({ snapshot: load(), job: Object.assign({}, state) });
const findingsCached = () => { const s = load(); return s ? s.findings : []; };
const versions = () => { const s = load(); return s ? s.keyPackages.map((k) => ({ component: k.pkg, version: k.version, first: s.t, last: s.t, source: 'apt' })) : []; };

module.exports = { start, get, findingsCached, versions, parseSim, cvesFromChangelog, collect };
