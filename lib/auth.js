'use strict';
const crypto = require('crypto');
const store = require('./store');

const TTL = 8 * 3600 * 1000;
const sessions = new Map();
const fails = new Map();

const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');

function users() {
  let u = store.readJson('users.json');
  if (!u) {
    const salt = crypto.randomBytes(16).toString('hex');
    u = { users: [{ username: 'admin', salt, hash: hash('admin', salt), mustChange: true }] };
    store.writeJson('users.json', u);
  }
  return u;
}

function blocked(ip) {
  const f = fails.get(ip);
  if (!f) return false;
  if (Date.now() - f.t > 15 * 60 * 1000) { fails.delete(ip); return false; }
  return f.n >= 5;
}

function login(username, password, ip) {
  if (blocked(ip)) return { error: 'Muitas tentativas. Aguarde 15 minutos.', status: 429 };
  const u = users().users.find((x) => x.username === String(username));
  let ok = false;
  if (u && typeof password === 'string') {
    const a = Buffer.from(hash(password, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
    ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  } else hash('x', 'dummy'); // custo semelhante para usuário inexistente
  if (!ok) {
    const f = fails.get(ip) || { n: 0, t: Date.now() };
    f.n++; fails.set(ip, f);
    return { error: 'Usuário ou senha inválidos.', status: 401 };
  }
  fails.delete(ip);
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { username: u.username, exp: Date.now() + TTL });
  return { token, user: u };
}

function session(token) {
  const s = token && sessions.get(token);
  if (!s) return null;
  if (s.exp < Date.now()) { sessions.delete(token); return null; }
  const u = users().users.find((x) => x.username === s.username);
  return u ? { username: u.username, mustChange: !!u.mustChange } : null;
}

function logout(token) { sessions.delete(token); }

function changePassword(username, current, next) {
  const all = users();
  const u = all.users.find((x) => x.username === username);
  if (!u) return { error: 'Usuário não encontrado', status: 404 };
  if (hash(String(current), u.salt) !== u.hash) return { error: 'Senha atual incorreta.', status: 400 };
  if (typeof next !== 'string' || next.length < 8) return { error: 'A nova senha deve ter ao menos 8 caracteres.', status: 400 };
  if (next === 'admin') return { error: 'Escolha uma senha diferente da padrão.', status: 400 };
  u.salt = crypto.randomBytes(16).toString('hex');
  u.hash = hash(next, u.salt);
  u.mustChange = false;
  store.writeJson('users.json', all);
  return { ok: true };
}

setInterval(() => { const n = Date.now(); for (const [k, v] of sessions) if (v.exp < n) sessions.delete(k); }, 600000).unref();

module.exports = { login, session, logout, changePassword, users };
