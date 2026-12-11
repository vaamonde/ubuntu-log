'use strict';
/*
 * Ubuntu Log Auditor — servidor HTTP sem dependências externas.
 *   HOST (padrão 127.0.0.1)  PORT (padrão 8080)  DATA_DIR  LOG_ROOT
 *   TLS_KEY / TLS_CERT (opcional, habilita HTTPS)   COOKIE_SECURE=1 (atrás de proxy HTTPS)
 */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');

const store = require('./lib/store');
const auth = require('./lib/auth');
const logs = require('./lib/logs');
const analysis = require('./lib/analysis');
const cve = require('./lib/cve');
const apt = require('./lib/apt');
const PKG = require('./package.json');
const { registry, meta: parsersMeta } = require('./lib/parsers');

const HOST = process.env.HOST || '0.0.0.0';
const PORT = parseInt(process.env.PORT || '10000', 10);
const PUB = path.join(__dirname, 'public');
const LOOPBACK = ['localhost', '127.0.0.1', '[::1]', '::1'];
const EXTRA_HOSTS = (process.env.ALLOWED_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const isLoopbackBind = ['127.0.0.1', '::1', 'localhost'].includes(HOST);
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json' };

function secHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
}
function json(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(b);
}
const fail = (res, code, msg) => json(res, code, { error: msg });
function cookies(req) {
  const o = {};
  for (const p of (req.headers.cookie || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }
  return o;
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('Corpo da requisição muito grande'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req) {
  const b = await readBody(req, 1 << 20);
  try { return b.length ? JSON.parse(b.toString('utf8')) : {}; } catch (e) { throw Object.assign(new Error('JSON inválido'), { status: 400 }); }
}

function hostOk(req) {
  if (!isLoopbackBind && !EXTRA_HOSTS.length) return true; // exposto de propósito: sem checagem
  const h = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
  return LOOPBACK.includes(h) || EXTRA_HOSTS.includes(h);
}

function serveStatic(req, res, p, user) {
  if (p === '/') { res.writeHead(302, { Location: user ? '/index.html' : '/login.html' }); return res.end(); }
  if (p === '/index.html' && !user) { res.writeHead(302, { Location: '/login.html' }); return res.end(); }
  const f = path.normalize(path.join(PUB, p));
  if (!f.startsWith(PUB + path.sep)) return fail(res, 403, 'Acesso negado');
  fs.readFile(f, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Não encontrado'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(data);
  });
}

function uploadTo(req, res, id) {
  const dest = path.join(store.UPLOAD_DIR, id + '.log');
  const LIMIT = 300 * 1048576;
  if (Number(req.headers['content-length']) > LIMIT) return fail(res, 413, 'Arquivo maior que 300 MB');
  const tmp = dest + '.part';
  const out = fs.createWriteStream(tmp, { mode: 0o600 });
  let size = 0, aborted = false;
  req.on('data', (c) => { size += c.length; if (size > LIMIT && !aborted) { aborted = true; out.destroy(); req.destroy(); fs.unlink(tmp, () => {}); } });
  req.pipe(out);
  out.on('finish', () => { if (aborted) return; fs.renameSync(tmp, dest); json(res, 200, { path: dest, size }); });
  out.on('error', (e) => { if (!res.headersSent) fail(res, 500, e.message); });
}

async function api(req, res, u, p) {
  const cfg = store.getConfig();
  const m = req.method;
  const sp = u.searchParams;

  if (m !== 'GET' && req.headers['x-requested-with'] !== 'ula') return fail(res, 403, 'Cabeçalho X-Requested-With ausente');

  if (p === '/api/about') return json(res, 200, { name: 'Ubuntu Log Auditor', version: PKG.version, author: 'Robson Vaamonde', project: 'Bora para Prática', purpose: 'Uso didático/acadêmico' });

  if (p === '/api/login' && m === 'POST') {
    const b = await readJson(req);
    const r = auth.login(b.username, b.password, req.socket.remoteAddress);
    if (r.error) return fail(res, r.status, r.error);
    const secure = process.env.COOKIE_SECURE === '1' || process.env.TLS_KEY ? '; Secure' : '';
    res.setHeader('Set-Cookie', `sid=${r.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}`);
    return json(res, 200, { ok: true, mustChange: !!r.user.mustChange });
  }

  const token = cookies(req).sid;
  const user = auth.session(token);
  if (!user) return fail(res, 401, 'Não autenticado');

  if (p === '/api/logout' && m === 'POST') { auth.logout(token); res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); return json(res, 200, { ok: true }); }
  if (p === '/api/me') return json(res, 200, user);
  if (p === '/api/password' && m === 'POST') {
    const b = await readJson(req);
    const r = auth.changePassword(user.username, b.current, b.next);
    return r.error ? fail(res, r.status, r.error) : json(res, 200, r);
  }
  if (p === '/api/parsers') return json(res, 200, parsersMeta());

  if (p === '/api/config' && m === 'GET') {
    const c = Object.assign({}, cfg, { nvdApiKey: '', nvdApiKeySet: !!cfg.nvdApiKey });
    return json(res, 200, c);
  }
  if (p === '/api/config' && m === 'PUT') {
    const b = await readJson(req);
    const c = store.saveConfig(b, Object.keys(registry));
    return json(res, 200, Object.assign({}, c, { nvdApiKey: '', nvdApiKeySet: !!c.nvdApiKey }));
  }
  if (p === '/api/validate' && m === 'POST') {
    const b = await readJson(req);
    return json(res, 200, logs.validate(String(b.path || ''), String(b.parser || 'generic'), cfg));
  }
  if (p === '/api/upload' && m === 'POST') {
    const id = sp.get('id') || '';
    if (!/^[a-z0-9_-]{1,32}$/.test(id)) return fail(res, 400, 'ID inválido');
    return uploadTo(req, res, id);
  }
  if (p === '/api/status') return json(res, 200, logs.status(cfg));
  if (p === '/api/versions') return json(res, 200, [...apt.versions(), ...logs.versions(cfg)]);
  if (p === '/api/apt' && m === 'GET') {
    const g = apt.get();
    if (!g.snapshot && !g.job.running && sp.get('auto') === '1') apt.start();
    return json(res, 200, apt.get());
  }
  if (p === '/api/apt/refresh' && m === 'POST') { apt.start(); return json(res, 202, apt.get()); }

  if (p === '/api/stats' || p === '/api/events') {
    const source = sp.get('source') || 'all';
    const all = logs.events(source, cfg);
    if (!all) return fail(res, 404, 'Fonte desconhecida');
    const f = analysis.parseFilter(sp);
    const ev = analysis.filterEvents(all, f);
    if (p === '/api/stats') {
      const st = analysis.stats(ev, cfg.thresholds, store.getCveRules());
      if (source === 'all') st.aptFindings = apt.findingsCached();
      return json(res, 200, st);
    }
    const limit = Math.min(500, Math.max(1, parseInt(sp.get('limit') || '100', 10)));
    const offset = Math.max(0, parseInt(sp.get('offset') || '0', 10));
    const asc = sp.get('order') === 'asc';
    const n = ev.length;
    const rows = [];
    for (let i = 0; i < limit; i++) { const idx = asc ? offset + i : n - 1 - offset - i; if (idx < 0 || idx >= n) break; rows.push(ev[idx]); }
    return json(res, 200, { total: n, offset, limit, rows });
  }

  if (p === '/api/cve/rules') return json(res, 200, store.getCveRules());
  if (p === '/api/cve/search' || p === '/api/cve/id') {
    try {
      let r;
      if (p === '/api/cve/id') {
        const id = String(sp.get('id') || '').toUpperCase();
        if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) return fail(res, 400, 'ID de CVE inválido');
        r = await cve.byId(id, cfg.nvdApiKey);
      } else {
        const q = String(sp.get('q') || '').trim().slice(0, 100);
        if (q.length < 2) return fail(res, 400, 'Informe ao menos 2 caracteres');
        r = /^CVE-\d{4}-\d{4,7}$/i.test(q) ? await cve.byId(q.toUpperCase(), cfg.nvdApiKey) : await cve.byKeyword(q, cfg.nvdApiKey);
      }
      return json(res, 200, r);
    } catch (e) { return fail(res, 502, e.message); }
  }
  return fail(res, 404, 'Rota inexistente');
}

async function handle(req, res) {
  secHeaders(res);
  try {
    if (!hostOk(req)) return fail(res, 403, 'Host não permitido (defina ALLOWED_HOSTS)');
    const u = new URL(req.url, 'http://x');
    const p = decodeURIComponent(u.pathname);
    if (p.startsWith('/api/')) return await api(req, res, u, p);
    return serveStatic(req, res, p, auth.session(cookies(req).sid));
  } catch (e) {
    if (!res.headersSent) fail(res, e.status || 500, e.status ? e.message : 'Erro interno');
    if (!e.status) console.error(e);
  }
}

auth.users(); store.getConfig(); store.getCveRules();
const server = process.env.TLS_KEY && process.env.TLS_CERT
  ? https.createServer({ key: fs.readFileSync(process.env.TLS_KEY), cert: fs.readFileSync(process.env.TLS_CERT) }, handle)
  : http.createServer(handle);
server.listen(PORT, HOST, () => {
  const proto = process.env.TLS_KEY ? 'https' : 'http';
  console.log(`Ubuntu Log Auditor em ${proto}://${HOST}:${PORT}  (dados: ${store.DATA_DIR})`);
  console.log(`Usuário padrão: admin / admin — troque a senha em Configurações > Conta.`);
  if (!isLoopbackBind) console.warn('ATENÇÃO: servidor exposto fora do localhost. Use HTTPS/proxy reverso e troque a senha padrão.');
  try { if (process.getuid && process.getuid() === 0) console.warn('ATENÇÃO: executando como root. Prefira um usuário dedicado no grupo adm.'); } catch (e) { /* ignore */ }
});
