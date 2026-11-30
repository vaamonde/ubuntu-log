'use strict';
// Consulta online (NVD 2.0 + lista KEV da CISA) com cache em JSON. Funciona offline: apenas retorna erro e a UI mostra links externos.
const store = require('./store');

const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const TTL = { search: 6 * 3600e3, id: 24 * 3600e3, kev: 24 * 3600e3 };

let cache = null;
function load() { if (!cache) { try { cache = store.readJson('cve-cache.json', {}); } catch (e) { cache = {}; } } return cache; }
function save() {
  const c = load(), keys = Object.keys(c);
  if (keys.length > 300) keys.sort((a, b) => c[a].t - c[b].t).slice(0, keys.length - 300).forEach((k) => delete c[k]);
  try { store.writeJson('cve-cache.json', c, 0o600); } catch (e) { /* ignore */ }
}

async function getJson(url, headers) {
  if (typeof fetch !== 'function') throw new Error('Node.js 18+ é necessário para consulta online.');
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 25000);
  try {
    const r = await fetch(url, { headers: Object.assign({ 'User-Agent': 'ubuntu-log-auditor/1.0', Accept: 'application/json' }, headers), signal: ctl.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status} em ${new URL(url).host}` + (r.status === 403 || r.status === 429 ? ' (limite de requisições — use uma API key do NVD em Configurações)' : ''));
    return await r.json();
  } catch (e) {
    throw new Error(e.name === 'AbortError' ? 'Tempo esgotado ao consultar ' + new URL(url).host : (e.cause && e.cause.code ? e.cause.code + ' — ' : '') + e.message);
  } finally { clearTimeout(timer); }
}

async function kevSet() {
  const c = load();
  if (c.__kev && Date.now() - c.__kev.t < TTL.kev) return new Set(c.__kev.data);
  try {
    const j = await getJson(KEV);
    const ids = (j.vulnerabilities || []).map((v) => v.cveID);
    c.__kev = { t: Date.now(), data: ids }; save();
    return new Set(ids);
  } catch (e) { return c.__kev ? new Set(c.__kev.data) : new Set(); }
}

function norm(item, kev) {
  const c = item.cve;
  const m = c.metrics || {};
  const pick = (m.cvssMetricV31 || m.cvssMetricV40 || m.cvssMetricV30 || [])[0] || (m.cvssMetricV2 || [])[0];
  const d = pick && pick.cvssData;
  const desc = (c.descriptions || []).find((x) => x.lang === 'en') || (c.descriptions || [])[0] || {};
  return {
    id: c.id, published: c.published, modified: c.lastModified, status: c.vulnStatus,
    score: d ? d.baseScore : null, severity: d ? (d.baseSeverity || (pick && pick.baseSeverity) || '') : '', vector: d ? d.vectorString : '',
    desc: desc.value || '', kev: kev.has(c.id), refs: (c.references || []).slice(0, 4).map((r) => r.url)
  };
}

async function query(params, ttl, apiKey) {
  const url = NVD + '?' + new URLSearchParams(params).toString();
  const c = load();
  if (c[url] && Date.now() - c[url].t < ttl) return Object.assign({ cached: true }, c[url].data);
  const [j, kev] = await Promise.all([getJson(url, apiKey ? { apiKey } : {}), kevSet()]);
  const data = { total: j.totalResults || 0, items: (j.vulnerabilities || []).map((v) => norm(v, kev)).sort((a, b) => String(b.published).localeCompare(String(a.published))) };
  c[url] = { t: Date.now(), data }; save();
  return data;
}

const byKeyword = (q, key) => query({ keywordSearch: q, resultsPerPage: '40' }, TTL.search, key);
const byId = (id, key) => query({ cveId: id }, TTL.id, key);

module.exports = { byKeyword, byId };
