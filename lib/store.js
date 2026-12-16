'use strict';
// Persistência 100% em arquivos JSON (sem banco de dados).
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const LOG_ROOT = process.env.LOG_ROOT ? path.resolve(process.env.LOG_ROOT) : '/var/log';
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o700 });

const file = (n) => path.join(DATA_DIR, n);
function readJson(name, fallback = null) {
  try { return JSON.parse(fs.readFileSync(file(name), 'utf8')); } catch (e) { if (e.code === 'ENOENT') return fallback; throw e; }
}
function writeJson(name, obj, mode = 0o600) {
  const f = file(name), tmp = f + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode });
  fs.renameSync(tmp, f);
}

const lp = (rel) => path.join(LOG_ROOT, rel);
function defaultConfig() {
  return {
    version: 1,
    allowedRoots: [LOG_ROOT],
    maxMB: 25,
    nvdApiKey: '',
    thresholds: { bruteForce: 8, bruteWindowMin: 10, spray: 5, portScan: 15, banRepeat: 3, protocolProbe: 10, preauthTimeouts: 20 },
    logs: [
      { id: 'ufw', name: 'UFW (Firewall)', parser: 'ufw', path: lp('ufw.log'), enabled: true, rotated: 1 },
      { id: 'auth', name: 'OpenSSH — auth.log', parser: 'auth', path: lp('auth.log'), enabled: true, rotated: 1 },
      { id: 'syslog', name: 'Syslog (Rsyslog)', parser: 'syslog', path: lp('syslog'), enabled: true, rotated: 0 },
      { id: 'tcpw-deny', name: 'TCP-Wrappers — Deny', parser: 'tcpw_deny', path: lp('deny.log'), enabled: true, rotated: 1 },
      { id: 'tcpw-allow', name: 'TCP-Wrappers — Allow (SSH)', parser: 'tcpw_allow', path: lp('allow-ssh.log'), enabled: true, rotated: 1 },
      { id: 'audit', name: 'Auditd', parser: 'audit', path: lp('audit/audit.log'), enabled: true, rotated: 1 },
      { id: 'fail2ban', name: 'Fail2Ban', parser: 'fail2ban', path: lp('fail2ban.log'), enabled: true, rotated: 1 },
<<<<<<< HEAD
      { id: 'apparmor', name: 'AppArmor (kern.log)', parser: 'apparmor', path: lp('kern.log'), enabled: true, rotated: 1 },
=======
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
      { id: 'aide', name: 'AIDE — Integridade', parser: 'aide', path: lp('aide/aide.log'), enabled: true, rotated: 1 }
    ]
  };
}

let cfg = null, cfgVersion = 0;
function getConfig() {
  if (cfg) return cfg;
  const def = defaultConfig();
  let c = readJson('config.json');
  if (!c) { c = def; writeJson('config.json', c); }
  c.thresholds = Object.assign({}, def.thresholds, c.thresholds || {});
  c.allowedRoots = Array.isArray(c.allowedRoots) && c.allowedRoots.length ? c.allowedRoots : def.allowedRoots;
  c.maxMB = c.maxMB || def.maxMB;
  c.logs = Array.isArray(c.logs) ? c.logs : def.logs;
  // migração: fontes novas (versões posteriores) entram automaticamente em configurações já existentes
  let changed = false;
<<<<<<< HEAD
  for (const d of def.logs) if (['aide', 'apparmor'].includes(d.id) && !c.logs.some((l) => l.id === d.id)) { c.logs.push(d); changed = true; }
  const sl = c.logs.find((l) => l.id === 'syslog');
  if (sl && sl.name === 'OpenSSH — syslog') { sl.name = 'Syslog (Rsyslog)'; changed = true; }
=======
  for (const d of def.logs) if (['aide'].includes(d.id) && !c.logs.some((l) => l.id === d.id)) { c.logs.push(d); changed = true; }
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
  if (changed) writeJson('config.json', c);
  cfg = c;
  return cfg;
}
const intIn = (v, lo, hi, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };

/** Valida/normaliza o que vem da UI. allowedRoots só se altera editando o JSON manualmente. */
function saveConfig(input, parserIds) {
  const cur = getConfig();
  const out = { version: 1, allowedRoots: cur.allowedRoots, maxMB: intIn(input.maxMB, 1, 500, cur.maxMB), nvdApiKey: cur.nvdApiKey, thresholds: {}, logs: [] };
  if (typeof input.nvdApiKey === 'string' && input.nvdApiKey !== '__keep__') out.nvdApiKey = input.nvdApiKey.trim().slice(0, 100);
  const t = input.thresholds || {};
  for (const k of Object.keys(cur.thresholds)) out.thresholds[k] = intIn(t[k], 1, 100000, cur.thresholds[k]);
  const seen = new Set();
  for (const l of Array.isArray(input.logs) ? input.logs : []) {
    const id = String(l.id || '').toLowerCase();
    if (!/^[a-z0-9_-]{1,32}$/.test(id) || seen.has(id)) throw Object.assign(new Error('ID inválido ou duplicado: ' + id), { status: 400 });
    if (!parserIds.includes(l.parser)) throw Object.assign(new Error('Parser inválido para ' + id), { status: 400 });
    if (typeof l.path !== 'string' || !l.path.startsWith('/') || l.path.length > 400 || l.path.includes('\0')) throw Object.assign(new Error('Caminho inválido para ' + id + ' (use caminho absoluto)'), { status: 400 });
    seen.add(id);
    out.logs.push({ id, name: String(l.name || id).slice(0, 60), parser: l.parser, path: l.path, enabled: !!l.enabled, rotated: intIn(l.rotated, 0, 9, 0) });
  }
  writeJson('config.json', out);
  cfg = out; cfgVersion++;
  return out;
}
const configVersion = () => cfgVersion;

let rulesCache = null;
function getCveRules() {
  if (rulesCache) return rulesCache;
  const def = JSON.parse(fs.readFileSync(path.join(ROOT, 'defaults', 'cve-rules.json'), 'utf8'));
  let r = readJson('cve-rules.json');
  if (!r) { r = def; writeJson('cve-rules.json', r, 0o644); }
  else { // acrescenta regras/componentes novos sem sobrescrever edições do usuário
    let ch = false;
    for (const [k, v] of Object.entries(def.rules)) if (!(k in r.rules)) { r.rules[k] = v; ch = true; }
    for (const c of def.components) if (!r.components.some((x) => x.name === c.name)) { r.components.push(c); ch = true; }
    if (ch) writeJson('cve-rules.json', r, 0o644);
  }
  rulesCache = r;
  return r;
}

module.exports = { ROOT, DATA_DIR, LOG_ROOT, UPLOAD_DIR, readJson, writeJson, getConfig, saveConfig, configVersion, getCveRules };
