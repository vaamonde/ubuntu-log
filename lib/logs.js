'use strict';
// Leitura, cache e validação dos arquivos de log.
const fs = require('fs');
const os = require('os');
const path = require('path');
const store = require('./store');
const { registry } = require('./parsers');
const { readTail, readGz } = require('./util');

const cache = new Map();
const MAX_EVENTS = 400000;

function checkPath(p, cfg) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.includes('\0')) return { ok: false, error: 'Informe um caminho absoluto (começando com /).' };
  let real;
  try { real = fs.realpathSync(p); } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') {
      try { real = path.join(fs.realpathSync(path.dirname(p)), path.basename(p)); } catch (e2) { real = path.resolve(p); }
    } else real = path.resolve(p);
  }
  const roots = [...cfg.allowedRoots, store.UPLOAD_DIR, store.LOG_ROOT].map((r) => path.resolve(r));
  if (!roots.some((r) => real === r || real.startsWith(r + path.sep))) {
    return { ok: false, error: `Caminho fora das pastas permitidas (${roots.join(', ')}). Para liberar outra pasta, edite "allowedRoots" em data/config.json e reinicie.` };
  }
  return { ok: true, real };
}

function candidates(entry) {
  const out = [entry.path];
  for (let i = 1; i <= (entry.rotated || 0); i++) out.push(entry.path + '.' + i, entry.path + '.' + i + '.gz');
  return out;
}
function sigOf(entry, cfg) {
  return JSON.stringify([entry.parser, cfg.maxMB, candidates(entry).map((f) => { try { const s = fs.statSync(f); return [f, s.size, s.mtimeMs]; } catch (e) { return [f, e.code]; } })]);
}

function load(entry, cfg) {
  const sig = sigOf(entry, cfg);
  const hit = cache.get(entry.id);
  if (hit && hit.sig === sig) return hit;

  const meta = { path: entry.path, ok: false, error: null, size: 0, mtimeMs: 0, lines: 0, parsed: 0, skipped: 0, truncated: false, files: [], versions: [], unparsed: [] };
  let events = [];
  const pdef = registry[entry.parser] || registry.generic;
  const parser = pdef.parse;
  const ctx = { now: new Date() };
  const vers = new Map();

  const addVersion = (ev) => {
    if (ev.x && ev.x.version) {
      const k = ev.x.component + '|' + ev.x.version;
      const v = vers.get(k) || { component: ev.x.component, version: ev.x.version, first: ev.t, last: ev.t, source: entry.id };
      v.first = Math.min(v.first, ev.t); v.last = Math.max(v.last, ev.t); vers.set(k, v);
    }
  };
  const ingest = (text, info) => {
    if (pdef.parseText) { // parsers de relatório multilinha (ex.: AIDE)
      const r = pdef.parseText(text, { now: ctx.now, mtime: info && info.mtimeMs, truncated: info && info.truncated });
      for (const ev of r.events) { events.push(ev); addVersion(ev); }
      meta.lines += r.lines; meta.parsed += r.recognized; meta.skipped += r.lines - r.recognized;
      for (const u of r.unparsed) if (meta.unparsed.length < 5) meta.unparsed.push(u);
      return;
    }
    let pos = 0;
    while (pos < text.length) {
      let nl = text.indexOf('\n', pos);
      if (nl < 0) nl = text.length;
      const line = text.slice(pos, nl).replace(/\r$/, '');
      pos = nl + 1;
      if (!line.trim()) continue;
      meta.lines++;
      let ev = null;
      try { ev = parser(line, ctx); } catch (e) { ev = null; }
      if (ev && Number.isFinite(ev.t)) {
        events.push(ev); meta.parsed++;
        addVersion(ev);
      } else {
        meta.skipped++;
        if (meta.unparsed.length < 5) meta.unparsed.push(line.slice(0, 300));
      }
    }
  };

  const pc = checkPath(entry.path, cfg);
  if (!pc.ok) meta.error = { code: 'EPATH', message: pc.error };
  else {
    let budget = cfg.maxMB * 1048576;
    try {
      const r = readTail(entry.path, budget);
      meta.ok = true; meta.size = r.size; meta.mtimeMs = r.mtimeMs; meta.truncated = r.truncated;
      meta.files.push(path.basename(entry.path));
      budget -= r.bytes; ingest(r.text, r);
    } catch (e) { meta.error = { code: e.code || 'EERR', message: e.message }; }
    if (meta.ok) {
      for (let i = 1; i <= (entry.rotated || 0) && budget > 1024; i++) {
        for (const f of [entry.path + '.' + i, entry.path + '.' + i + '.gz']) {
          try {
            const r = f.endsWith('.gz') ? readGz(f, budget) : readTail(f, budget);
            budget -= r.bytes; meta.files.push(path.basename(f)); ingest(r.text, r); break;
          } catch (e) { /* inexistente/sem permissão: ignora */ }
        }
      }
    }
  }
  events.sort((a, b) => a.t - b.t);
  if (events.length > MAX_EVENTS) { events = events.slice(-MAX_EVENTS); meta.truncated = true; }
  for (const e of events) e.src = entry.id;
  meta.versions = [...vers.values()];
  const res = { sig, events, meta };
  cache.set(entry.id, res);
  return res;
}

let allCache = null;
// categorias que podem aparecer em mais de um arquivo (auth.log/syslog/kern.log/audit.log) e precisam de remoção de duplicatas
const DUP_CAT = /^(other|sys_alert|ssh_|sudo_cmd|pam_fail|session_open|session_close|user_mgmt|fw_|aa_|rsyslog_|log_|journal_|logrotate_|clock_change)/;
function dupKey(ev) {
  if (ev.cat.startsWith('aa_') && ev.x) return 'aa|' + Math.floor(ev.t / 1000) + '|' + ev.x.aa + '|' + ev.x.profile + '|' + ev.x.op + '|' + ev.x.name + '|' + ev.x.comm + '|' + ev.x.pid;
  return ev.t + '|' + ev.prog + '|' + ev.msg;
}
function dedupe(lists) {
  const seen = new Map(), out = [];
  for (const evs of lists) {
    for (const ev of evs) {
      if (DUP_CAT.test(ev.cat)) {
        const k = dupKey(ev), first = seen.get(k);
        if (first !== undefined && first !== ev.src) continue; // mesma ocorrência em outro arquivo
        if (first === undefined) seen.set(k, ev.src);
      }
      out.push(ev);
    }
  }
  out.sort((a, b) => a.t - b.t);
  return out;
}

/** Eventos consolidados de todas as fontes habilitadas (ou de uma só), com remoção de duplicatas entre fontes. */
function events(source, cfg) {
  const enabled = cfg.logs.filter((l) => l.enabled);
  if (source !== 'all') {
    const e = cfg.logs.find((l) => l.id === source);
    if (!e) return null;
    const own = load(e, cfg).events;
    if (e.parser !== 'apparmor') return own;
    // AppArmor: com o auditd ativo as negações vão para o audit.log; junta tudo o que for AppArmor das demais fontes
    const extra = enabled.filter((l) => l.id !== e.id).map((l) => load(l, cfg).events.filter((ev) => ev.cat.startsWith('aa_')));
    return dedupe([own, ...extra]);
  }
  const loaded = enabled.map((l) => load(l, cfg));
  const key = loaded.map((l) => l.sig).join('#') + store.configVersion();
  if (allCache && allCache.key === key) return allCache.events;
  const out = dedupe(loaded.map((l) => l.events));
  allCache = { key, events: out };
  return out;
}

function status(cfg) {
  return cfg.logs.map((l) => {
    if (!l.enabled) return { id: l.id, name: l.name, parser: l.parser, path: l.path, enabled: false };
    const r = load(l, cfg);
    const ev = r.events;
    return { id: l.id, name: l.name, parser: l.parser, path: l.path, enabled: true, ok: r.meta.ok, error: r.meta.error, size: r.meta.size, mtimeMs: r.meta.mtimeMs, lines: r.meta.lines, parsed: r.meta.parsed, skipped: r.meta.skipped, truncated: r.meta.truncated, files: r.meta.files, first: ev.length ? ev[0].t : null, last: ev.length ? ev[ev.length - 1].t : null };
  });
}

function versions(cfg) {
  const out = [];
  for (const l of cfg.logs.filter((x) => x.enabled)) out.push(...load(l, cfg).meta.versions);
  return out;
}

// ---------- validação ----------
function nameOf(f, id) {
  try { for (const l of fs.readFileSync(f, 'utf8').split('\n')) { const a = l.split(':'); if (+a[2] === id) return a[0]; } } catch (e) { /* ignore */ }
  return String(id);
}

function validate(p, parserId, cfg) {
  const parser = registry[parserId] || registry.generic;
  const me = os.userInfo();
  const groups = (process.getgroups ? process.getgroups() : []).map((g) => nameOf('/etc/group', g));
  const res = { path: p, exists: false, readable: false, dirTraversable: null, runAs: { user: me.username, uid: me.uid, groups }, hints: [], sample: null };
  const hint = (level, text, cmd) => res.hints.push({ level, text, cmd });

  const pc = checkPath(p, cfg);
  if (!pc.ok) { hint('error', pc.error); return res; }
  const dir = path.dirname(p);
  try { fs.accessSync(dir, fs.constants.X_OK); res.dirTraversable = true; } catch (e) { res.dirTraversable = false; }

  let st = null;
  try {
    st = fs.statSync(p);
    res.exists = true;
    res.size = st.size; res.mtimeMs = st.mtimeMs;
    res.mode = '0' + (st.mode & 0o777).toString(8);
    res.owner = nameOf('/etc/passwd', st.uid); res.group = nameOf('/etc/group', st.gid);
    if (!st.isFile()) { hint('error', 'O caminho existe mas não é um arquivo regular.'); return res; }
  } catch (e) {
    if (e.code === 'ENOENT') {
      hint('error', 'Arquivo não encontrado.');
      for (const s of parser.setup || []) hint('info', s);
      return res;
    }
    if (e.code === 'EACCES') res.exists = null; // não dá para saber
  }

  try {
    const r = readTail(p, 256 * 1024);
    res.readable = true;
    let lines, evs = [], bad = [], recognized = null;
    const ctx = { now: new Date() };
    if (parser.parseText) {
      const rr = parser.parseText(r.text, { now: ctx.now, mtime: r.mtimeMs, truncated: r.truncated });
      lines = new Array(rr.lines).fill(''); evs = rr.events; bad = rr.unparsed; recognized = rr.recognized;
      const reps = rr.events.filter((e) => e.cat === 'aide_report');
      if (reps.length) hint('info', `${reps.length} relatório(s) AIDE no trecho lido; o mais recente: ${new Date(reps[reps.length - 1].t).toLocaleString('pt-BR')} — ${reps[reps.length - 1].msg}`);
    } else {
      lines = r.text.split('\n').filter((l) => l.trim()).slice(-300);
      for (const l of lines) { let ev = null; try { ev = parser.parse(l, ctx); } catch (e) { /* ignore */ } if (ev && Number.isFinite(ev.t)) evs.push(ev); else bad.push(l.slice(0, 300)); }
    }
    const okN = recognized != null ? recognized : evs.length;
    res.sample = { lines: lines.length, parsed: okN, pct: lines.length ? Math.round((okN / lines.length) * 100) : 0, events: evs.slice(-3).map(({ t, cat, sev, ip, user, msg }) => ({ t, cat, sev, ip, user, msg })), unparsed: bad.slice(0, 3) };
    if (!lines.length) hint('warn', 'Arquivo vazio (o serviço ainda não gravou nada, ou o log foi rotacionado).');
    else if (res.sample.pct < 60) hint('warn', `Somente ${res.sample.pct}% das últimas linhas foram reconhecidas. Confirme se o parser selecionado corresponde ao formato deste arquivo.`);
    else hint('ok', `Formato reconhecido (${res.sample.pct}% das últimas ${lines.length} linhas).`);
  } catch (e) {
    if (e.code === 'EACCES' || e.code === 'EPERM') {
      const u = me.username;
      hint('error', `Sem permissão de leitura para o usuário "${u}" que executa o painel.` + (st ? ` Arquivo: ${res.mode} ${res.owner}:${res.group}.` : ''));
      if (res.dirTraversable === false) {
        hint('info', 'A pasta que contém o arquivo também não é acessível (precisa de permissão x). Exemplo para o auditd:', `sudo setfacl -m u:${u}:rx ${dir}`);
      }
      hint('info', 'Opção A — conceder leitura apenas a este arquivo via ACL:', `sudo setfacl -m u:${u}:r ${p}`);
      if (/\/var\/log\/(?!audit)/.test(p)) hint('info', 'Opção B — arquivos em /var/log costumam ser root:adm 0640; basta incluir o usuário no grupo adm (requer novo login/reinício do serviço):', `sudo usermod -aG adm ${u}`);
      if (/audit/.test(p)) hint('info', 'Para o auditd, alternativa permanente: defina log_group = adm em /etc/audit/auditd.conf, rode "sudo chmod g+rx /var/log/audit" e reinicie o auditd.');
      hint('warn', 'Após a rotação (logrotate) um arquivo novo é criado e ACLs podem se perder. Use ACL padrão na pasta (setfacl -d -m u:' + u + ':r <pasta>) ou ajuste "create 0640 root adm" no logrotate.');
      hint('warn', 'Evite executar o painel como root. Se precisar, restrinja o acesso (HOST=127.0.0.1 + túnel SSH).');
    } else hint('error', e.message);
  }
  return res;
}

module.exports = { load, events, status, versions, validate, checkPath };
