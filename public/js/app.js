(() => {
  'use strict';
  // ---------- utilitários ----------
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  // Todo conteúdo vindo de logs passa por esc(): logs são entrada não confiável (injeção/XSS via nome de usuário, etc.)
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtN = (n) => Number(n).toLocaleString('pt-BR');
  const fmtT = (t) => new Date(t).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'medium' });
  const fmtBytes = (b) => (b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : b < 1073741824 ? (b / 1048576).toFixed(1) + ' MB' : (b / 1073741824).toFixed(2) + ' GB');
  const SEV = { info: 'Info', low: 'Baixa', medium: 'Média', high: 'Alta', critical: 'Crítica' };
  const SEVS = ['info', 'low', 'medium', 'high'];
  const sevBadge = (s) => `<span class="badge s-${esc(s)}">${esc(SEV[s] || s)}</span>`;
  const CAT = {
    ssh_fail: 'SSH · senha incorreta', ssh_invalid_user: 'SSH · usuário inválido', ssh_accept: 'SSH · login aceito', ssh_root_login: 'SSH · login como root',
    ssh_maxauth: 'SSH · máx. tentativas', ssh_preauth_close: 'SSH · fechada pré-auth', ssh_disconnect: 'SSH · desconexão', ssh_timeout_preauth: 'SSH · timeout pré-auth',
    ssh_protocol: 'SSH · negociação/banner', pam_fail: 'PAM · falha', sudo_cmd: 'sudo · comando', sudo_fail: 'sudo/su · falha de senha', sudo_denied: 'sudo · negado',
    su_ok: 'su · sucesso', su_fail: 'su · falha', session_open: 'Sessão aberta', session_close: 'Sessão encerrada', user_mgmt: 'Contas/grupos', cron: 'Cron',
    fw_block: 'Firewall · bloqueio', fw_allow: 'Firewall · permitido', fw_audit: 'Firewall · auditoria', fw_other: 'Firewall · outro',
    tcpw_deny: 'TCP-Wrappers · negado', tcpw_allow: 'TCP-Wrappers · permitido',
    f2b_ban: 'Fail2Ban · ban', f2b_unban: 'Fail2Ban · unban', f2b_found: 'Fail2Ban · falha detectada', f2b_restore: 'Fail2Ban · ban restaurado', f2b_already: 'Fail2Ban · já banido', f2b_other: 'Fail2Ban · outro',
    sys_alert: 'Sistema · alerta', other: 'Outros',
<<<<<<< HEAD
    aide_report: 'AIDE · relatório', aide_added: 'AIDE · adicionado', aide_removed: 'AIDE · removido', aide_changed: 'AIDE · alterado', aide_error: 'AIDE · erro',
    aa_denied: 'AppArmor · negado', aa_allowed: 'AppArmor · complain (permitido)', aa_audit: 'AppArmor · auditoria', aa_status: 'AppArmor · perfil/estado', aa_error: 'AppArmor · erro',
    rsyslog_start: 'Rsyslog · início/HUP', rsyslog_stop: 'Rsyslog · parada', rsyslog_error: 'Rsyslog · erro', log_net_listen: 'Rsyslog · escuta na rede', log_loss: 'Logs · perda/supressão', log_repeat: 'Logs · mensagem repetida', journal_error: 'Journald · erro', journal_vacuum: 'Journald · limpeza', logrotate_error: 'Logrotate · erro', clock_change: 'Relógio alterado', log_service_stop: 'Serviço de log parado'
=======
    aide_report: 'AIDE · relatório', aide_added: 'AIDE · adicionado', aide_removed: 'AIDE · removido', aide_changed: 'AIDE · alterado', aide_error: 'AIDE · erro'
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
  };
  const catLabel = (c) => CAT[c] || (c.startsWith('audit_') ? 'Audit · ' + c.slice(6).toUpperCase() : c);

  async function api(path, opts = {}) {
    const o = { credentials: 'same-origin', headers: { 'X-Requested-With': 'ula' } };
    if (opts.json !== undefined) { o.method = opts.method || 'POST'; o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.json); }
    else if (opts.method) o.method = opts.method;
    if (opts.body) { o.body = opts.body; o.headers['Content-Type'] = 'application/octet-stream'; }
    const r = await fetch(path, o);
    if (r.status === 401) { location.href = '/login.html'; throw new Error('Sessão expirada'); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status);
    return d;
  }
  function toast(msg, isErr) {
    const t = document.createElement('div');
    t.className = 'toast' + (isErr ? ' err' : ''); t.setAttribute('role', 'status'); t.textContent = msg;
    document.body.appendChild(t); setTimeout(() => t.remove(), 4500);
  }
  const ext = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`;
  const isPrivate = (ip) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);

  // ---------- estado ----------
  const S = { about: null, apt: null, me: null, cfg: null, parsers: {}, status: [], filters: {}, catOpts: {}, page: {}, timer: null, rows: [], view: null };
  const defFilter = () => ({ range: '7d', sev: [], cat: '', q: '', ip: '', user: '', port: '', from: '', to: '' });
  const getF = (k) => (S.filters[k] = S.filters[k] || defFilter());
  const logName = (id) => { const l = S.cfg.logs.find((x) => x.id === id); return l ? l.name : id; };

<<<<<<< HEAD
  const PKGKW = { 'openssh-server': 'openssh', 'openssh-client': 'openssh', libssl3t64: 'openssl', libssl3: 'openssl', 'policykit-1': 'polkit', polkitd: 'polkit', auditd: 'auditd', libwrap0: 'tcp_wrappers', tcpd: 'tcp_wrappers', 'aide-common': 'aide', apparmor: 'apparmor', libapparmor1: 'apparmor', rsyslog: 'rsyslog', systemd: 'systemd', snapd: 'snapd', libc6: 'glibc', 'ubuntu-pro-client': 'ubuntu pro', 'ubuntu-advantage-tools': 'ubuntu pro' };
=======
  const PKGKW = { 'openssh-server': 'openssh', 'openssh-client': 'openssh', libssl3t64: 'openssl', libssl3: 'openssl', 'policykit-1': 'polkit', polkitd: 'polkit', auditd: 'auditd', libwrap0: 'tcp_wrappers', tcpd: 'tcp_wrappers', 'aide-common': 'aide', libc6: 'glibc', 'ubuntu-pro-client': 'ubuntu pro', 'ubuntu-advantage-tools': 'ubuntu pro' };
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
  const cveQuery = (name, version) => `${PKGKW[name] || name} ${String(version || '').replace(/^\d+:/, '').split(/[-+~]/)[0]}`.trim();

  // ---------- gráficos (SVG sem bibliotecas) ----------
  function timelineSvg(tl) {
    if (!tl || !tl.buckets.length) return '<div class="empty">Sem dados no período.</div>';
    const W = 900, H = 210, L = 44, R = 8, T = 10, B = 26, n = tl.buckets.length;
    const tot = (b) => b.info + b.low + b.medium + b.high;
    const max = Math.max(1, ...tl.buckets.map(tot));
    const bw = (W - L - R) / n, y = (v) => T + (H - T - B) * (1 - v / max);
    let g = '';
    for (const f of [0, 0.5, 1]) { const v = Math.round(max * f); g += `<line class="grid-l" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${fmtN(v)}</text>`; }
    tl.buckets.forEach((b, i) => {
      let acc = 0; const x = L + i * bw;
      const tip = `${fmtT(b.t)} — total ${b.info + b.low + b.medium + b.high} (alta ${b.high}, média ${b.medium}, baixa ${b.low}, info ${b.info})`;
      let rects = '';
      for (const s of SEVS) {
        if (!b[s]) continue;
        const y1 = y(acc + b[s]), y0 = y(acc);
        rects += `<rect class="r-${s}" x="${(x + 0.5).toFixed(1)}" y="${y1.toFixed(1)}" width="${Math.max(1, bw - 1.5).toFixed(1)}" height="${Math.max(0, y0 - y1 - (acc ? 1.5 : 0)).toFixed(1)}"/>`;
        acc += b[s];
      }
      g += `<g class="bar"><title>${esc(tip)}</title>${rects}<rect class="hit" x="${x.toFixed(1)}" y="${T}" width="${bw.toFixed(1)}" height="${H - T - B}"/></g>`;
    });
    const ticks = Math.min(4, n);
    for (let k = 0; k < ticks; k++) {
      const i = ticks === 1 ? 0 : Math.round((k * (n - 1)) / (ticks - 1));
      const t = tl.buckets[i].t, d = new Date(t);
      const lab = tl.bucket >= 86400e3 ? d.toLocaleDateString('pt-BR') : d.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
      g += `<text x="${(L + (i + 0.5) * bw).toFixed(1)}" y="${H - 8}" text-anchor="${k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle'}">${esc(lab)}</text>`;
    }
    const bl = tl.bucket >= 86400e3 ? Math.round(tl.bucket / 86400e3) + ' d' : tl.bucket >= 3600e3 ? Math.round(tl.bucket / 3600e3) + ' h' : Math.round(tl.bucket / 60e3) + ' min';
    return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Eventos ao longo do tempo, barras de ${bl}">${g}</svg>
      <div class="legend">${SEVS.slice().reverse().map((s) => `<span><i class="bg-${s}"></i>${SEV[s]}</span>`).join('')}<span class="muted">cada barra = ${bl}</span></div>`;
  }
  function barList(rows, opt = {}) {
    if (!rows || !rows.length) return '<div class="empty">Sem dados.</div>';
    const max = Math.max(...rows.map((r) => r.count));
    return `<div class="blist">${rows.map((r) => {
      const w = Math.max(2, (r.count / max) * 100), bad = opt.bad && r.bad ? (r.bad / r.count) * w : 0;
      const lab = opt.label ? opt.label(r.key) : r.key;
      const inner = `<span class="lab" title="${esc(lab)}">${esc(lab)}</span><span class="track" style="width:100%"><span class="seg bad" style="width:${bad.toFixed(1)}%"></span><span class="seg${opt.sevColor ? ' bg-' + esc(r.key) : ''}" style="width:${(w - bad).toFixed(1)}%"></span></span><span class="n">${fmtN(r.count)}</span>`;
      const val = opt.value ? opt.value(r.key) : r.key;
      return opt.f ? `<button class="row" data-f="${esc(opt.f)}" data-v="${esc(val)}" title="Filtrar por ${esc(val)}">${inner}</button>` : `<div class="row">${inner}</div>`;
    }).join('')}</div>${opt.bad ? '<div class="legend"><span><i style="background:var(--high)"></i>parte com severidade média/alta</span></div>' : ''}`;
  }

  // ---------- componentes ----------
  const extLinks = (q) => {
    const e = encodeURIComponent(q);
    return [['CVE.org', `https://www.cve.org/CVERecord/SearchResults?query=${e}`], ['NVD', `https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${e}&search_type=all`], ['MITRE', `https://cve.mitre.org/cgi-bin/cvekey.cgi?keyword=${e}`], ['Ubuntu CVE Tracker', `https://ubuntu.com/security/cves?q=${e}`], ['Exploit-DB', `https://www.exploit-db.com/search?q=${e}`]];
  };
  const idLinks = (id) => [['CVE.org', `https://www.cve.org/CVERecord?id=${id}`], ['NVD', `https://nvd.nist.gov/vuln/detail/${id}`], ['Ubuntu', `https://ubuntu.com/security/${id}`]];

  function findingCard(f) {
    const chips = (f.ips || []).map((x) => `<button class="chip" data-f="ip" data-v="${esc(x.ip)}" title="Filtrar por este valor">${esc(x.ip)}<b>${fmtN(x.count)}</b></button>`).join('');
    const users = (f.users || []).map((u) => `<button class="chip" data-f="user" data-v="${esc(u)}">${esc(u)}</button>`).join('');
    const items = (f.items || []).map((x) => (f.itemKind === 'pkg' ? `<a class="chip" href="#/apt?q=${encodeURIComponent(x.label)}">${esc(x.label)}${x.count ? '<b>' + fmtN(x.count) + ' CVE</b>' : ''}</a>` : `<button class="chip" data-f="q" data-v="${esc(/\s/.test(x.label) ? '"' + x.label + '"' : x.label)}" title="Filtrar eventos por este caminho">${esc(x.label)}<b>${fmtN(x.count)}</b></button>`)).join('');
    const cveChips = (f.cveIds || []).map((id) => `<a class="chip" href="#/cve?q=${encodeURIComponent(id)}">${esc(id)}</a>`).join('');
    const kw = (f.cve.keywords || []).map((k) => `<a href="#/cve?q=${encodeURIComponent(k)}">buscar “${esc(k)}”</a>`).join(' · ');
    const ids = (f.cve.ids || []).map((id) => `<a href="#/cve?q=${encodeURIComponent(id)}">${esc(id)}</a> (${idLinks(id).map(([n, u]) => ext(u, n)).join(', ')})`).join('<br>');
    const cveBox = kw || ids || f.cve.note ? `<div class="cvebox"><b>Pistas de CVE/vulnerabilidade</b> (indicativas, não comprovam exposição)${kw ? '<div>' + kw + '</div>' : ''}${ids ? '<div>' + ids + '</div>' : ''}${f.cve.note ? '<div class="muted">' + esc(f.cve.note) + '</div>' : ''}</div>` : '';
    return `<article class="finding f-${esc(f.sev)}"><header>${sevBadge(f.sev)}<h4>${esc(f.title)}</h4><span class="muted small">${fmtN(f.count)} evento(s)${f.first ? ' · ' + esc(fmtT(f.first)) + ' → ' + esc(fmtT(f.last)) : ''}</span></header>
      <p>${esc(f.desc)}</p>${chips ? `<div class="chips" aria-label="IPs">${chips}</div>` : ''}${users ? `<div class="chips" aria-label="Usuários">${users}</div>` : ''}${items ? `<div class="chips" aria-label="Itens">${items}</div>` : ''}${cveChips ? `<div class="chips" aria-label="CVEs citadas nos changelogs"><span class="muted small">CVEs citadas:</span>${cveChips}</div>` : ''}
      ${f.rec && f.rec.length ? `<details><summary>O que fazer</summary><ul>${f.rec.map((r) => `<li>${esc(r)}</li>`).join('')}</ul></details>` : ''}${cveBox}</article>`;
  }

  function showModal(html) {
    const root = $('#modal-root');
    root.innerHTML = `<div class="modal-bg" data-act="close-modal"><div class="modal" role="dialog" aria-modal="true">${html}</div></div>`;
    const close = () => { root.innerHTML = ''; document.removeEventListener('keydown', esck); };
    const esck = (e) => { if (e.key === 'Escape') close(); };
    document.addEventListener('keydown', esck);
    root.firstChild.addEventListener('click', (e) => { if (e.target === root.firstChild || e.target.closest('[data-act=close-modal-btn]')) close(); });
    const b = $('button', root); if (b) b.focus();
  }
  function eventModal(ev) {
    const ipLinks = ev.ip && !isPrivate(ev.ip) && /^[0-9a-fA-F:.]+$/.test(ev.ip)
      ? `<p class="small">Consultar IP: ${ext('https://www.abuseipdb.com/check/' + ev.ip, 'AbuseIPDB')} · ${ext('https://www.virustotal.com/gui/ip-address/' + ev.ip, 'VirusTotal')} · ${ext('https://www.shodan.io/host/' + ev.ip, 'Shodan')} · ${ext('https://ipinfo.io/' + ev.ip, 'ipinfo')}</p>` : '';
    const x = ev.x ? Object.entries(ev.x).filter(([, v]) => v !== '' && v != null && v !== 0).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('') : '';
    showModal(`<div class="view-head"><h2>Detalhes do evento</h2><button data-act="close-modal-btn">Fechar</button></div>
      <p>${sevBadge(ev.sev)} <b>${esc(catLabel(ev.cat))}</b> <span class="muted">· ${esc(logName(ev.src))}</span></p>
      <dl class="kv"><dt>Data/hora</dt><dd>${esc(fmtT(ev.t))}</dd><dt>Host</dt><dd>${esc(ev.host)}</dd><dt>Programa</dt><dd>${esc(ev.prog)}${ev.pid ? '[' + esc(ev.pid) + ']' : ''}</dd>
      <dt>IP</dt><dd>${esc(ev.ip)}</dd><dt>Usuário</dt><dd>${esc(ev.user)}</dd><dt>Portas</dt><dd>${ev.sport ? 'origem ' + esc(ev.sport) : ''} ${ev.dport ? 'destino ' + esc(ev.dport) : ''} ${esc(ev.proto)}</dd>${x}</dl>
      ${ipLinks}<div class="row">${ev.ip ? `<button data-f="ip" data-v="${esc(ev.ip)}" data-act="close-modal-btn">Filtrar por este IP</button>` : ''}${ev.user ? `<button data-f="user" data-v="${esc(ev.user)}" data-act="close-modal-btn">Filtrar por este usuário</button>` : ''}</div>
      <h3>Linha original</h3><pre>${esc(ev.raw)}</pre>`);
  }

  // ---------- navegação ----------
  function route() { const h = location.hash.replace(/^#\/?/, '') || 'dashboard'; const [path, query] = h.split('?'); return { parts: path.split('/'), query: new URLSearchParams(query || '') }; }
  function renderSide(active) {
    const logs = S.cfg.logs;
    const a = (href, label, key, dot) => `<a href="${href}" class="${active === key ? 'active' : ''}">${dot || ''}${esc(label)}</a>`;
    const dotFor = (l) => { const s = S.status.find((x) => x.id === l.id); if (!l.enabled) return '<span class="dot off" title="Desativado"></span>'; if (!s || !s.ok) return '<span class="dot err" title="Erro de leitura"></span>'; return '<span class="dot ok" title="Lido com sucesso"></span>'; };
    $('#side').innerHTML = `<div class="brand">Ubuntu Log Auditor<small>segurança · auditoria · CVE${S.about ? ' · v' + esc(S.about.version) : ''}</small></div>
      <nav class="nav">${a('#/dashboard', 'Dashboard consolidado', 'dashboard')}${a('#/findings', 'Achados de segurança', 'findings')}${a('#/apt', 'Atualizações (APT)', 'apt')}${a('#/cve', 'CVE / Vulnerabilidades', 'cve')}
      <div class="nav-h">Logs</div>${logs.map((l) => a('#/log/' + encodeURIComponent(l.id), l.name, 'log/' + l.id, dotFor(l))).join('')}
      <div class="nav-h">Sistema</div>${a('#/settings', 'Configurações', 'settings')}</nav>
      <div class="side-foot"><span>${esc(S.me.username)}${S.about ? `<br><span class="muted small">Bora para Prática</span>` : ''}</span><button data-act="logout">Sair</button></div>`;
  }
  async function refreshStatus() { try { S.status = await api('/api/status'); } catch (e) { /* ignora */ } }

  async function router() {
    clearInterval(S.timer); S.timer = null;
    const { parts, query } = route();
    const main = $('#main');
    let key = parts[0];
    if (parts[0] === 'log') key = 'log/' + decodeURIComponent(parts[1] || '');
    renderSide(key);
    S.view = key;
    try {
      if (parts[0] === 'dashboard') await viewData('all');
      else if (parts[0] === 'log') await viewData(decodeURIComponent(parts[1] || ''));
      else if (parts[0] === 'findings') await viewFindings();
      else if (parts[0] === 'apt') await viewApt(query.get('q') || '');
      else if (parts[0] === 'cve') await viewCve(query.get('q') || '');
      else if (parts[0] === 'settings') await viewSettings();
      else main.innerHTML = '<p>Página não encontrada.</p>';
    } catch (e) { main.innerHTML = `<div class="banner err">${esc(e.message)}</div>`; }
    window.scrollTo(0, 0); main.focus({ preventScroll: true });
  }
  const pwBanner = () => (S.me.mustChange ? '<div class="banner warn" role="alert"><b>Senha padrão em uso.</b> Troque a senha de <code>admin</code> em <a href="#/settings">Configurações → Conta</a>.</div>' : '');

  const SEVRANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const mergeFindings = (a, b) => [...a, ...b].sort((x, y) => SEVRANK[y.sev] - SEVRANK[x.sev] || y.count - x.count);

  // ---------- view: dados (dashboard e logs) ----------
  const isAll = (k) => k === 'all';
  function qs(key, extra) {
    const f = getF(key), p = new URLSearchParams();
    p.set('source', key); p.set('range', f.range);
    if (f.range === 'custom') { if (f.from) p.set('from', new Date(f.from).getTime()); if (f.to) p.set('to', new Date(f.to).getTime()); }
    if (f.sev.length && f.sev.length < 4) p.set('sev', f.sev.join(','));
    if (f.cat) p.set('cat', f.cat);
    for (const k of ['q', 'ip', 'user', 'port']) if (f[k]) p.set(k, f[k]);
    for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
    return p.toString();
  }

  async function viewData(key) {
    const main = $('#main');
    await refreshStatus();
    renderSide(isAll(key) ? 'dashboard' : 'log/' + key);
    const entry = isAll(key) ? null : S.cfg.logs.find((l) => l.id === key);
    if (!isAll(key) && !entry) { main.innerHTML = '<div class="banner err">Fonte de log não encontrada.</div>'; return; }
    const pinfo = entry ? S.parsers[entry.parser] : null;
    const f = getF(key);
    S.page[key] = S.page[key] || 0;
    const title = isAll(key) ? 'Dashboard consolidado' : entry.name;
    const about = isAll(key)
      ? `<p>Visão única de todas as fontes ativas: UFW, OpenSSH (auth.log e syslog), TCP-Wrappers (deny/allow), Auditd e Fail2Ban. Eventos idênticos presentes em mais de um arquivo (ex.: sshd no auth.log e no syslog) são contados uma vez. Os filtros valem para os gráficos, achados e tabela. Clique em qualquer IP, usuário, porta ou categoria para filtrar.</p>`
      : `<p>${esc(pinfo.about)}</p><div class="grid g2"><div><h3>O que observar</h3><ul>${pinfo.watch.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div><div><h3>Configuração/permissões</h3><ul>${pinfo.setup.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div></div><p class="small muted">Arquivo: <code>${esc(entry.path)}</code> (rotacionados lidos: ${esc(entry.rotated)}) · ${entry.enabled ? 'ativo' : 'desativado'}</p>`;
    const st = S.status.find((s) => s.id === key);
    const banner = !isAll(key) && st && st.enabled && !st.ok ? `<div class="banner err" role="alert"><b>Não foi possível ler o arquivo.</b> ${esc(st.error ? st.error.message : '')} <br>Abra <a href="#/settings">Configurações</a> e use <b>Validar</b> para ver as permissões necessárias.</div>`
      : !isAll(key) && st && !st.enabled ? '<div class="banner warn">Esta fonte está desativada em Configurações.</div>'
      : !isAll(key) && st && st.truncated ? '<div class="banner info small">Arquivo maior que o limite configurado: somente o trecho mais recente foi lido (ajuste em Configurações).</div>' : '';
    const sevChips = SEVS.slice().reverse().map((s) => `<label><input type="checkbox" data-sev="${s}" ${f.sev.length === 0 || f.sev.includes(s) ? 'checked' : ''}> ${SEV[s]}</label>`).join('');
    main.innerHTML = `${pwBanner()}
      <div class="view-head"><div><h1>${esc(title)}</h1><div class="muted small">Dashboard e leitura de dados · horários no fuso do navegador</div></div>
        <div class="actions"><label class="chk"><input type="checkbox" id="auto"> Atualizar a cada 30 s</label><button data-act="reload">Atualizar</button></div></div>
      <details class="card"${isAll(key) ? '' : ' open'}><summary>Sobre ${isAll(key) ? 'este painel' : 'este log'}</summary>${about}</details>
      ${banner}
      <form class="filters" id="filters" autocomplete="off">
        <label>Período<select name="range">${[['1h', 'Última hora'], ['6h', 'Últimas 6 h'], ['24h', 'Últimas 24 h'], ['7d', 'Últimos 7 dias'], ['30d', 'Últimos 30 dias'], ['all', 'Tudo'], ['custom', 'Personalizado…']].map(([v, l]) => `<option value="${v}" ${f.range === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
        <label class="custom" ${f.range === 'custom' ? '' : 'hidden'}>De<input type="datetime-local" name="from" value="${esc(f.from)}"></label>
        <label class="custom" ${f.range === 'custom' ? '' : 'hidden'}>Até<input type="datetime-local" name="to" value="${esc(f.to)}"></label>
        <label>Categoria<select name="cat" id="catsel"><option value="">Todas</option></select></label>
        <label class="grow">Busca livre<input name="q" value="${esc(f.q)}" placeholder='ex.: root  -cron  "Failed password"  user:admin  port:22'></label>
        <label>IP<input name="ip" value="${esc(f.ip)}" placeholder="ex.: 203.0.113.5"></label>
        <label>Usuário<input name="user" value="${esc(f.user)}"></label>
        <label>Porta<input name="port" value="${esc(f.port)}" size="5" inputmode="numeric"></label>
        <div><div class="small muted">Severidade</div><div class="sevchips">${sevChips}</div></div>
        <button type="button" data-act="clear-filters">Limpar</button>
      </form>
      <div id="dv-body"><p class="muted">Lendo e analisando logs…</p></div>`;
    $('#filters').addEventListener('input', (e) => onFilterInput(key, e));
    $('#filters').addEventListener('submit', (e) => e.preventDefault());
    $('#auto').addEventListener('change', (e) => { clearInterval(S.timer); if (e.target.checked) S.timer = setInterval(() => loadBody(key), 30000); });
    await loadBody(key);
  }

  let debounce = null;
  function onFilterInput(key, e) {
    const f = getF(key), t = e.target;
    if (t.dataset.sev) f.sev = $$('[data-sev]').filter((c) => c.checked).map((c) => c.dataset.sev);
    else if (t.name) f[t.name] = t.value;
    if (t.name === 'range') $$('.custom').forEach((l) => (l.hidden = f.range !== 'custom'));
    S.page[key] = 0;
    clearTimeout(debounce); debounce = setTimeout(() => loadBody(key), t.tagName === 'INPUT' && t.type === 'text' ? 400 : 50);
  }

  async function loadBody(key) {
    const body = $('#dv-body'); if (!body) return;
    const page = S.page[key] || 0, PS = 100;
    let stats, evs;
    try { [stats, evs] = await Promise.all([api('/api/stats?' + qs(key)), api('/api/events?' + qs(key, { limit: PS, offset: page * PS }))]); }
    catch (e) { body.innerHTML = `<div class="banner err">${esc(e.message)}</div>`; return; }
    const f = getF(key);
    // opções de categoria (acumula para não "esconder" as demais quando filtrando)
    const set = (S.catOpts[key] = S.catOpts[key] || new Set());
    stats.categories.forEach((c) => set.add(c.key)); if (f.cat) set.add(f.cat);
    const sel = $('#catsel'); if (sel) sel.innerHTML = '<option value="">Todas</option>' + [...set].sort().map((c) => `<option value="${esc(c)}" ${f.cat === c ? 'selected' : ''}>${esc(catLabel(c))}</option>`).join('');

    if (!stats.total) {
      body.innerHTML = `<div class="card empty">Nenhum evento para os filtros/período atuais. Tente o período <b>Tudo</b> ou limpe os filtros.</div>`; return;
    }
    const kpi = (v, l) => `<div class="card kpi"><div class="v">${v}</div><div class="l">${l}</div></div>`;
    const sources = isAll(key) ? `<div class="card"><h2>Fontes</h2><div class="grid g4">${S.cfg.logs.filter((l) => l.enabled).map((l) => { const c = stats.sources.find((s) => s.key === l.id), st = S.status.find((s) => s.id === l.id); return `<a class="card src-card" href="#/log/${encodeURIComponent(l.id)}"><b>${esc(l.name)}</b><span class="v" style="font-size:20px">${fmtN(c ? c.count : 0)}</span><span class="small ${st && st.ok ? 'muted' : 's-high'}">${st && st.ok ? 'eventos no filtro' : '⚠ ' + esc(st && st.error ? st.error.code : 'sem leitura')}${c && c.bad ? ' · ' + fmtN(c.bad) + ' média/alta' : ''}</span></a>`; }).join('')}</div></div>` : '';
    if (isAll(key) && stats.aptFindings && stats.aptFindings.length) stats.findings = mergeFindings(stats.aptFindings, stats.findings);
    const findingsHtml = stats.findings.length ? `<div class="card"><h2>Achados de segurança (${stats.findings.length})</h2><p class="small muted">Detecções automáticas sobre os eventos filtrados. Limiares ajustáveis em Configurações.</p>${stats.findings.slice(0, isAll(key) ? 6 : 50).map(findingCard).join('')}${isAll(key) && stats.findings.length > 6 ? '<p><a href="#/findings">Ver todos os achados →</a></p>' : ''}</div>` : '<div class="card"><h2>Achados de segurança</h2><p class="muted">Nenhum achado automático para este filtro.</p></div>';
    const sevRows = SEVS.slice().reverse().map((s) => ({ key: s, count: stats.sev[s] || 0 })).filter((r) => r.count);
    const total = evs.total, from = total ? page * PS + 1 : 0, to = Math.min(total, (page + 1) * PS);
    S.rows = evs.rows;
    const showSrc = isAll(key);
    body.innerHTML = `${sources}
      <div class="kpis">${kpi(fmtN(stats.total), 'eventos')}${kpi(`<span class="s-high">${fmtN(stats.sev.high || 0)}</span>`, 'severidade alta')}${kpi(`<span class="s-medium">${fmtN(stats.sev.medium || 0)}</span>`, 'severidade média')}${kpi(fmtN(stats.sev.low || 0), 'baixa')}${kpi(fmtN(stats.uniqueIps), 'IPs únicos')}${kpi(fmtN(stats.uniqueUsers), 'usuários únicos')}</div>
      <div class="muted small" style="margin:-6px 0 12px">Período dos dados: ${esc(fmtT(stats.first))} → ${esc(fmtT(stats.last))}</div>
      <div class="grid g2"><div class="card"><h2>Eventos ao longo do tempo</h2>${timelineSvg(stats.timeline)}</div><div class="card"><h2>Por severidade</h2>${barList(sevRows, { label: (k) => SEV[k], sevColor: true })}<p class="small muted">Info = rotina · Baixa = falha isolada · Média = ação a revisar · Alta = indício forte.</p></div></div>
      <div class="grid g4"><div class="card"><h2>Top IPs</h2>${barList(stats.ips, { f: 'ip', bad: true })}</div><div class="card"><h2>Top usuários</h2>${barList(stats.users, { f: 'user', bad: true })}</div><div class="card"><h2>Top portas</h2>${barList(stats.ports, { f: 'port', value: (k) => k.split('/').pop() })}</div><div class="card"><h2>Categorias</h2>${barList(stats.categories.slice(0, 10), { f: 'cat', label: catLabel })}</div></div>
      ${stats.paths && stats.paths.length ? `<div class="card"><h2>Diretórios mais afetados</h2>${barList(stats.paths, { f: 'q', bad: true })}</div>` : ''}
      ${findingsHtml}
      <div class="card"><h2>Eventos (mais recentes primeiro)</h2><div class="tablewrap"><table><thead><tr><th>Data/hora</th>${showSrc ? '<th>Fonte</th>' : ''}<th>Sev.</th><th>Categoria</th><th>IP</th><th>Usuário</th><th>Porta</th><th>Mensagem</th></tr></thead><tbody>
        ${evs.rows.map((e, i) => `<tr class="ev" data-i="${i}" tabindex="0"><td class="nowrap">${esc(fmtT(e.t))}</td>${showSrc ? `<td>${esc(logName(e.src))}</td>` : ''}<td>${sevBadge(e.sev)}</td><td>${esc(catLabel(e.cat))}</td><td class="mono">${esc(e.ip)}</td><td>${esc(e.user)}</td><td>${esc(e.dport || e.sport || '')}</td><td class="msg">${esc(e.msg)}</td></tr>`).join('')}</tbody></table></div>
        <div class="pager"><span class="muted small">${fmtN(from)}–${fmtN(to)} de ${fmtN(total)}</span><button data-act="prev" ${page === 0 ? 'disabled' : ''}>← Anterior</button><button data-act="next" ${to >= total ? 'disabled' : ''}>Próxima →</button></div></div>`;
  }

  // ---------- view: achados ----------
  async function viewFindings() {
    const main = $('#main');
    const f = getF('findings'); f.range = f.range === 'all' && !S.filters.findings_init ? '7d' : f.range; S.filters.findings_init = 1;
    main.innerHTML = `${pwBanner()}<div class="view-head"><div><h1>Achados de segurança</h1><div class="muted small">Detecções automáticas sobre todas as fontes ativas</div></div></div>
      <form class="filters" id="ff"><label>Período<select name="range">${[['24h', 'Últimas 24 h'], ['7d', 'Últimos 7 dias'], ['30d', 'Últimos 30 dias'], ['all', 'Tudo']].map(([v, l]) => `<option value="${v}" ${f.range === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label></form>
      <div class="banner info small">Os achados são <b>indícios</b> para investigação (limiares em Configurações). As “pistas de CVE” relacionam o padrão a componentes/vulnerabilidades conhecidos; os logs <b>não provam</b> que o sistema está vulnerável — confirme versões instaladas e correções do Ubuntu na página CVE.</div><div id="fbody"><p class="muted">Analisando…</p></div>`;
    const load = async () => {
      const s = await api('/api/stats?source=all&range=' + encodeURIComponent(getF('findings').range));
      const all = mergeFindings(s.aptFindings || [], s.findings);
      $('#fbody').innerHTML = all.length ? all.map(findingCard).join('') : '<div class="card empty">Nenhum achado no período.</div>';
    };
    $('#ff').addEventListener('input', (e) => { getF('findings').range = e.target.value; load(); });
    await load();
  }


  // ---------- view: APT ----------
  let aptQ = '', aptSecOnly = false;
  async function viewApt(q0) {
    aptQ = q0 || '';
    $('#main').innerHTML = `${pwBanner()}<p class="muted">Consultando o estado do APT…</p>`;
    S.apt = await api('/api/apt?auto=1');
    aptRender(); aptPoll();
  }
  function aptPoll() {
    clearInterval(S.timer);
    if (!S.apt || !S.apt.job.running) return;
    S.timer = setInterval(async () => {
      try { S.apt = await api('/api/apt'); } catch (e) { return; }
      if (!$('#apt-root')) { clearInterval(S.timer); return; }
      if (!S.apt.job.running) { clearInterval(S.timer); aptRender(); } else { const st = $('#apt-step'); if (st) st.textContent = S.apt.job.step; }
    }, 2000);
  }
  const AGE = (t) => { const m = Math.floor((Date.now() - t) / 60000); return m < 1 ? 'agora' : m < 60 ? m + ' min' : m < 2880 ? Math.floor(m / 60) + ' h' : Math.floor(m / 1440) + ' dias'; };
  function aptRender() {
    const { snapshot: sn, job } = S.apt, main = $('#main');
    const cmds = [['sudo apt update', 'Atualiza as listas de pacotes (necessário antes de tudo).'], ['apt list --upgradable', 'Lista o que pode ser atualizado.'], ['apt-get -s upgrade', 'Simula a atualização (é o que este painel usa; não altera nada).'], ['sudo apt upgrade', 'Instala as atualizações sem remover pacotes.'], ['sudo apt full-upgrade', 'Instala atualizações permitindo novas dependências/remoções (kernel, pacotes retidos).'], ['sudo unattended-upgrade -d', 'Aplica agora as atualizações de segurança automáticas.'], ['apt changelog openssh-server', 'Mostra as CVEs corrigidas no pacote candidato.'], ['apt policy openssh-server', 'Mostra versão instalada, candidata e repositórios.'], ['apt-mark showhold', 'Lista pacotes retidos.'], ['sudo apt autoremove --purge', 'Remove dependências órfãs e kernels antigos.'], ['pro security-status', 'Resumo de segurança do Ubuntu Pro/ESM.'], ['sudo needrestart -r l', 'Lista serviços que precisam reiniciar após atualizar bibliotecas.']];
    const head = `${pwBanner()}<div id="apt-root" class="view-head"><div><h1>Atualizações do sistema (APT)</h1><div class="muted small">Simulação somente leitura (apt-get -s): nada é instalado. Pacotes de segurança, CVEs do changelog, reinício pendente e idade das listas.</div></div>
      <div class="actions">${job.running ? `<span class="muted" id="apt-step" aria-live="polite">${esc(job.step || 'Coletando…')}</span>` : ''}<button class="primary" data-act="apt-refresh" ${job.running ? 'disabled' : ''}>${job.running ? 'Analisando…' : 'Atualizar análise'}</button></div></div>`;
    const cmdHtml = `<details class="card"><summary>Comandos APT úteis (copie e execute no servidor)</summary><div style="margin-top:8px">${cmds.map(([c, d]) => `<div class="codebox"><code>${esc(c)}</code><button type="button" data-copy="${esc(c)}">Copiar</button></div><div class="small muted" style="margin:-2px 0 6px 4px">${esc(d)}</div>`).join('')}</div></details>`;
    if (!sn) { main.innerHTML = head + (job.error ? `<div class="banner err">${esc(job.error)}</div>` : '<div class="card"><p class="muted">Coletando dados do APT pela primeira vez…</p></div>') + cmdHtml; return; }
    const sec = sn.upgradable.filter((x) => x.security), cves = new Set(sec.flatMap((x) => x.cves || []));
    const kpi = (v, l, c) => `<div class="card kpi"><div class="v ${c || ''}">${v}</div><div class="l">${l}</div></div>`;
    const stale = sn.lists.ageDays == null || sn.lists.ageDays > 7;
    let rows = sn.upgradable.filter((x) => (!aptSecOnly || x.security) && (!aptQ || (x.pkg + ' ' + (x.cves || []).join(' ')).toLowerCase().includes(aptQ.toLowerCase())));
    const tag = (x) => (x.esm ? '<span class="badge s-high">ESM</span>' : x.security ? '<span class="badge s-high">Segurança</span>' : x.keptBack ? '<span class="badge s-medium">Retido (full-upgrade)</span>' : x.isNew ? '<span class="badge s-low">Novo</span>' : '<span class="badge s-info">Comum</span>');
    const table = `<div class="card"><h2>Pacotes com atualização pendente (${fmtN(sn.upgradable.length)})</h2>
      <div class="filters" style="border:0;padding:0;margin-bottom:8px"><label class="grow">Buscar pacote ou CVE<input id="apt-q" value="${esc(aptQ)}" placeholder="openssh, CVE-2025-…"></label><label class="chk"><input type="checkbox" id="apt-sec" ${aptSecOnly ? 'checked' : ''}> Somente segurança</label></div>
      <div class="tablewrap"><table><thead><tr><th>Pacote</th><th>Instalada</th><th>Candidata</th><th>Tipo</th><th>Origem</th><th>CVEs (changelog)</th></tr></thead><tbody>${rows.map((x) => `<tr><td><b>${esc(x.pkg)}</b></td><td class="mono small">${esc(x.from || '—')}</td><td class="mono small">${esc(x.to)}</td><td>${tag(x)}</td><td class="small">${esc(x.origins.join(', '))}</td><td>${(x.cves || []).length ? x.cves.map((c) => `<a class="chip" href="#/cve?q=${encodeURIComponent(c)}">${esc(c)}</a>`).join(' ') : `<span class="muted small">${x.security ? (x.isNew ? 'pacote novo' : esc(x.cveSource || 'n/d')) : '—'}</span>`}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">Nenhum pacote para o filtro.</td></tr>'}</tbody></table></div>
      ${sn.removals.length ? `<p class="small muted">O full-upgrade removeria: ${sn.removals.map((r) => esc(r.pkg)).join(', ')}.</p>` : ''}</div>`;
    const keys = `<div class="card"><h2>Versões instaladas de componentes de segurança</h2><p class="small muted">Use “Buscar CVEs” e confirme no Ubuntu CVE Tracker: o Ubuntu aplica correções (backports) sem mudar o número upstream.</p><div class="tablewrap"><table><thead><tr><th>Pacote</th><th>Versão (dpkg)</th><th></th></tr></thead><tbody>${sn.keyPackages.map((k) => `<tr><td>${esc(k.pkg)}</td><td class="mono">${esc(k.version)}</td><td><button data-q="${esc(cveQuery(k.pkg, k.version))}">Buscar CVEs</button> ${ext('https://ubuntu.com/security/cves?package=' + encodeURIComponent(k.pkg), 'Ubuntu CVE Tracker')}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">Nenhum pacote-chave encontrado.</td></tr>'}</tbody></table></div></div>`;
    const sys = `<div class="card"><h2>Sistema</h2><dl class="kv"><dt>Sistema</dt><dd>${esc(sn.os.name)} (${esc(sn.os.codename)})</dd><dt>Kernel em uso</dt><dd class="mono">${esc(sn.os.kernel)}</dd><dt>Pacotes instalados</dt><dd>${fmtN(sn.installedCount || 0)}</dd><dt>Último apt update</dt><dd>${sn.lists.lastUpdate ? esc(fmtT(sn.lists.lastUpdate)) + ' (' + AGE(sn.lists.lastUpdate) + ')' : 'desconhecido'}</dd><dt>Atualização automática</dt><dd>${sn.unattended.upgrade ? 'ativa (unattended-upgrades)' : 'desativada'}${sn.unattended.lastRun ? ' · última execução ' + esc(fmtT(sn.unattended.lastRun)) : ''}</dd><dt>Reinício pendente</dt><dd>${sn.reboot.required ? 'SIM' + (sn.reboot.pkgs.length ? ' — ' + esc(sn.reboot.pkgs.join(', ')) : '') : 'não'}</dd></dl>${sn.pro ? `<details><summary>pro security-status</summary><pre class="small">${esc(sn.pro)}</pre></details>` : ''}</div>`;
    main.innerHTML = head
      + (job.error ? `<div class="banner err">${esc(job.error)}</div>` : '')
      + (sn.errors.length ? `<div class="banner warn"><b>Avisos da coleta:</b><ul>${sn.errors.map((e) => `<li>${esc(e)}</li>`).join('')}</ul></div>` : '')
      + `<div class="muted small" style="margin-bottom:10px">Coleta realizada há ${AGE(sn.t)} (${esc(fmtT(sn.t))}) em ${esc(sn.os.host)}. Para atualizar a análise clique em “Atualizar análise”.</div>
      <div class="kpis">${kpi(fmtN(sn.upgradable.length), 'atualizáveis')}${kpi(fmtN(sec.length), 'de segurança', sec.length ? 's-high' : '')}${kpi(fmtN(cves.size), 'CVEs nos changelogs')}${kpi(fmtN(sn.held.length + sn.kept.length), 'retidos')}${kpi(fmtN(sn.autoremove), 'autoremove')}${kpi(sn.reboot.required ? 'Sim' : 'Não', 'reinício pendente', sn.reboot.required ? 's-medium' : '')}${kpi(sn.lists.ageDays == null ? '?' : sn.lists.ageDays + ' d', 'idade das listas', stale ? 's-medium' : '')}</div>
      <div class="card"><h2>Achados de segurança — atualizações (${sn.findings.length})</h2>${sn.findings.length ? sn.findings.map(findingCard).join('') : '<p class="muted">Sistema em dia: nenhuma pendência encontrada.</p>'}</div>`
      + table + keys + sys + cmdHtml;
    const q = $('#apt-q'); if (q) q.addEventListener('input', (e) => { aptQ = e.target.value; clearTimeout(debounce); debounce = setTimeout(() => { const pos = e.target.selectionStart; aptRender(); const n = $('#apt-q'); n.focus(); n.setSelectionRange(pos, pos); }, 300); });
    const sc = $('#apt-sec'); if (sc) sc.addEventListener('change', (e) => { aptSecOnly = e.target.checked; aptRender(); });
  }

  // ---------- view: CVE ----------
  async function viewCve(q0) {
    const main = $('#main');
    const [rules, vers] = await Promise.all([api('/api/cve/rules'), api('/api/versions')]);
    const comps = rules.components.map((c) => `<div class="card"><h3>${esc(c.name)}</h3><p class="small muted">Verificar versão: <code>${esc(c.check)}</code></p>
      ${c.known.length ? `<ul class="small">${c.known.map((k) => `<li><a href="#/cve?q=${encodeURIComponent(k.id)}">${esc(k.id)}</a> — ${esc(k.title)}</li>`).join('')}</ul>` : '<p class="small muted">Sem CVEs de referência cadastradas; use a busca.</p>'}
      <button data-q="${esc(c.keyword)}">Buscar “${esc(c.keyword)}” online</button></div>`).join('');
    const verRows = vers.length ? `<table><thead><tr><th>Componente / pacote</th><th>Versão</th><th>Fonte</th><th></th></tr></thead><tbody>${vers.map((v) => `<tr><td>${esc(v.component)}</td><td class="mono">${esc(v.version)}</td><td>${v.source === 'apt' ? 'APT/dpkg (instalado)' : esc(logName(v.source))}</td><td><button data-q="${esc(cveQuery(v.component, v.version))}">Buscar CVEs</button></td></tr>`).join('')}</tbody></table>` : '<p class="muted small">Nenhuma versão detectada nos logs (normal: logs raramente trazem versões). Use os comandos acima e informe na busca, ex.: <code>openssh 9.6</code>.</p>';
    main.innerHTML = `${pwBanner()}<div class="view-head"><div><h1>CVE / Vulnerabilidades</h1><div class="muted small">Consulta online (NVD + CISA KEV) e atalhos para CVE.org, Ubuntu CVE Tracker e outros</div></div></div>
      <div class="banner info small">${esc(rules.note)}</div>
      <form class="filters" id="cvef"><label class="grow">Palavra-chave ou ID (ex.: <i>openssh 9.6</i>, <i>sudo</i>, <i>CVE-2024-6387</i>)<input name="q" value="${esc(q0)}" minlength="2" required></label><button class="primary" type="submit">Buscar</button></form>
      <div id="cve-res"></div>
      <div class="card"><h2>Versões instaladas (dpkg) e vistas nos logs</h2>${verRows}</div>
      <h2 style="margin:18px 0 8px">Componentes monitorados</h2><div class="grid g3">${comps}</div>
      <div class="card"><h2>Sistemas externos</h2><ul><li>${ext('https://www.cve.org/', 'CVE.org')} — registro oficial de CVEs (CVE Program)</li><li>${ext('https://nvd.nist.gov/', 'NVD (NIST)')} — pontuação CVSS, produtos afetados</li><li>${ext('https://ubuntu.com/security/cves', 'Ubuntu CVE Tracker')} — status por release do Ubuntu (considera backports; é a fonte mais precisa para o seu servidor)</li><li>${ext('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'CISA KEV')} — vulnerabilidades exploradas ativamente</li><li>${ext('https://www.exploit-db.com/', 'Exploit-DB')} — provas de conceito públicas</li></ul>
      <p class="small muted">No servidor: <code>pro security-status</code> (Ubuntu Pro), <code>apt list --upgradable</code> e <code>apt changelog &lt;pacote&gt;</code> mostram se a correção já foi aplicada.</p></div>`;
    $('#cvef').addEventListener('submit', (e) => { e.preventDefault(); cveSearch($('#cvef [name=q]').value.trim()); });
    if (q0) cveSearch(q0);
  }
  async function cveSearch(q) {
    const box = $('#cve-res'); if (!box || q.length < 2) return;
    $('#cvef [name=q]').value = q;
    box.innerHTML = '<p class="muted">Consultando NVD…</p>';
    const links = `<p class="small">Buscar manualmente: ${extLinks(q).map(([n, u]) => ext(u, n)).join(' · ')}</p>`;
    try {
      const r = await api('/api/cve/search?q=' + encodeURIComponent(q));
      box.innerHTML = `<div class="card"><h2>Resultados para “${esc(q)}” — ${fmtN(r.total)} no NVD${r.items.length < r.total ? ' (mostrando ' + r.items.length + ' mais recentes)' : ''}${r.cached ? ' · cache' : ''}</h2>${links}
        ${r.items.length ? `<div class="tablewrap"><table><thead><tr><th>CVE</th><th>CVSS</th><th>Publicado</th><th>Descrição</th><th>Links</th></tr></thead><tbody>${r.items.map((c) => `<tr><td class="nowrap"><b>${esc(c.id)}</b>${c.kev ? '<br><span class="badge s-high" title="Listada no catálogo CISA de vulnerabilidades exploradas">KEV · explorada</span>' : ''}</td><td>${c.score != null ? `<span class="badge s-${/CRITICAL|HIGH/i.test(c.severity) ? 'high' : /MEDIUM/i.test(c.severity) ? 'medium' : 'low'}">${esc(c.score)} ${esc(c.severity)}</span>` : '<span class="muted">n/d</span>'}</td><td class="nowrap">${esc((c.published || '').slice(0, 10))}</td><td class="small">${esc(c.desc.length > 320 ? c.desc.slice(0, 320) + '…' : c.desc)}</td><td class="small nowrap">${idLinks(c.id).map(([n, u]) => ext(u, n)).join('<br>')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">Nenhum resultado.</p>'}</div>`;
    } catch (e) {
      box.innerHTML = `<div class="banner warn"><b>Consulta online indisponível:</b> ${esc(e.message)}<br>O servidor precisa de acesso à internet (HTTPS) para consultar o NVD. Use os links abaixo no seu navegador.</div><div class="card">${links}</div>`;
    }
  }

  // ---------- view: configurações ----------
  const logCfgHtml = (l, i) => `<div class="card log-cfg" data-i="${i}"><div class="row"><label>Nome<input data-k="name" value="${esc(l.name)}"></label><label>ID<input data-k="id" value="${esc(l.id)}" readonly size="12"></label>
    <label>Tipo de log (parser)<select data-k="parser">${Object.entries(S.parsers).map(([id, p]) => `<option value="${esc(id)}" ${l.parser === id ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select></label><label class="chk"><input type="checkbox" data-k="enabled" ${l.enabled ? 'checked' : ''}> Ativo</label></div>
    <div class="row"><label class="grow">Caminho do arquivo<input data-k="path" class="mono" value="${esc(l.path)}" spellcheck="false"></label><label>Rotacionados (.1, .2.gz…)<input type="number" min="0" max="9" data-k="rotated" value="${esc(l.rotated)}" style="width:90px"></label></div>
    <div class="row"><button type="button" data-act="validate">Validar arquivo</button><label class="btn" style="flex-direction:row;color:inherit;font-size:14px">Enviar arquivo…<input type="file" data-act="upload" hidden></label><button type="button" data-act="default-path">Caminho padrão</button><button type="button" class="danger" data-act="remove">Remover fonte</button></div><div class="result" aria-live="polite"></div></div>`;

  async function viewSettings() {
    const main = $('#main');
    const c = S.cfg, t = c.thresholds;
    const tf = [['bruteForce', 'Força bruta: falhas na janela'], ['bruteWindowMin', 'Janela (min)'], ['spray', 'Spraying: usuários distintos'], ['portScan', 'Port scan: portas distintas'], ['banRepeat', 'Reincidência: bans por IP'], ['protocolProbe', 'Sondagem SSH: eventos por IP'], ['preauthTimeouts', 'Timeouts pré-auth (total)']];
    main.innerHTML = `${pwBanner()}<div class="view-head"><div><h1>Configurações</h1><div class="muted small">Tudo é gravado em arquivos JSON na pasta <code>data/</code> (sem banco de dados)</div></div><div class="actions"><button class="primary" data-act="save-cfg">Salvar configuração</button></div></div>
      <h2 style="margin:6px 0 8px">Fontes de log</h2><p class="small muted">Pastas permitidas para leitura: ${c.allowedRoots.map((r) => `<code>${esc(r)}</code>`).join(', ')} (e <code>data/uploads</code>). Para liberar outra pasta, edite <code>allowedRoots</code> em <code>data/config.json</code>.</p>
      <div id="logs-cfg">${c.logs.map(logCfgHtml).join('')}</div><button type="button" data-act="add-log">+ Adicionar fonte</button>
      <h2 style="margin:22px 0 8px">Leitura e detecção</h2>
      <div class="card"><div class="row"><label>Máx. de dados lidos por log (MB)<input type="number" id="maxMB" min="1" max="500" value="${esc(c.maxMB)}"></label>${tf.map(([k, l]) => `<label>${esc(l)}<input type="number" min="1" data-th="${k}" value="${esc(t[k])}" style="width:130px"></label>`).join('')}</div><p class="small muted">Somente o final do arquivo (mais recente) é lido até o limite; arquivos rotacionados entram enquanto couber no limite.</p></div>
      <h2 style="margin:22px 0 8px">Consulta de CVE</h2>
      <div class="card"><div class="row"><label class="grow">Chave de API do NVD (opcional — aumenta o limite de consultas)<input type="password" id="nvdkey" autocomplete="off" placeholder="${c.nvdApiKeySet ? '•••••••• (já definida — deixe em branco para manter)' : 'não definida'}"></label></div><p class="small muted">Gratuita em nvd.nist.gov/developers. Fica em <code>data/config.json</code> (permissão 600).</p></div>
      <h2 style="margin:22px 0 8px">Conta</h2>
      <form class="card" id="pwf"><div class="row"><label>Senha atual<input type="password" name="current" autocomplete="current-password" required></label><label>Nova senha (mín. 8)<input type="password" name="next" autocomplete="new-password" minlength="8" required></label><label>Confirmar<input type="password" name="again" autocomplete="new-password" required></label><button class="primary" type="submit">Alterar senha</button></div></form>`;
    $('#pwf').addEventListener('submit', async (e) => {
      e.preventDefault(); const d = Object.fromEntries(new FormData(e.target));
      if (d.next !== d.again) return toast('As senhas não conferem.', true);
      try { await api('/api/password', { json: { current: d.current, next: d.next } }); S.me.mustChange = false; toast('Senha alterada.'); e.target.reset(); $$('.banner.warn[role=alert]').forEach((b) => b.remove()); } catch (ex) { toast(ex.message, true); }
    });
  }
  function collectCfg() {
    const logs = $$('.log-cfg').map((card) => {
      const g = (k) => $(`[data-k=${k}]`, card);
      return { id: g('id').value, name: g('name').value, parser: g('parser').value, path: g('path').value.trim(), enabled: g('enabled').checked, rotated: +g('rotated').value || 0 };
    });
    const thresholds = {}; $$('[data-th]').forEach((i) => (thresholds[i.dataset.th] = +i.value));
    const key = $('#nvdkey').value.trim();
    return { logs, thresholds, maxMB: +$('#maxMB').value, nvdApiKey: key || '__keep__' };
  }
  function renderValidation(r) {
    const ic = { ok: '✔', error: '✖', warn: '⚠', info: 'ℹ' };
    const hints = r.hints.map((h) => `<li>${ic[h.level] || ''} <span class="${h.level === 'error' ? 's-high' : h.level === 'warn' ? 's-medium' : h.level === 'ok' ? '' : 'muted'}">${esc(h.text)}</span>${h.cmd ? `<div class="codebox"><code>${esc(h.cmd)}</code><button type="button" data-copy="${esc(h.cmd)}">Copiar</button></div>` : ''}</li>`).join('');
    const fact = r.exists || r.readable ? `<dl class="kv"><dt>Existe</dt><dd>${r.exists === null ? 'indeterminado (sem acesso à pasta)' : r.exists ? 'sim' : 'não'}</dd><dt>Legível</dt><dd>${r.readable ? 'sim' : 'não'}</dd>${r.size != null ? `<dt>Tamanho</dt><dd>${fmtBytes(r.size)}</dd><dt>Modificado</dt><dd>${esc(fmtT(r.mtimeMs))}</dd><dt>Dono/modo</dt><dd>${esc(r.owner)}:${esc(r.group)} ${esc(r.mode)}</dd>` : ''}<dt>Painel roda como</dt><dd>${esc(r.runAs.user)} (uid ${esc(r.runAs.uid)}) · grupos: ${esc(r.runAs.groups.join(', ') || '—')}</dd></dl>` : `<dl class="kv"><dt>Painel roda como</dt><dd>${esc(r.runAs.user)} (grupos: ${esc(r.runAs.groups.join(', ') || '—')})</dd></dl>`;
    const smp = r.sample && (r.sample.events.length || r.sample.unparsed.length) ? `<details ${r.sample.pct < 60 ? 'open' : ''}><summary>Amostra lida (${r.sample.parsed}/${r.sample.lines} linhas)</summary>${r.sample.events.length ? `<ul>${r.sample.events.map((e) => `<li class="small">${esc(fmtT(e.t))} · ${esc(catLabel(e.cat))} · ${esc(e.msg)}</li>`).join('')}</ul>` : ''}${r.sample.unparsed.length ? '<p class="small">Linhas NÃO reconhecidas (compare com o formato esperado):</p><pre class="small">' + esc(r.sample.unparsed.join('\n')) + '</pre>' : ''}</details>` : '';
    return fact + `<ul>${hints}</ul>` + smp;
  }

  // ---------- eventos globais ----------
  document.addEventListener('click', async (e) => {
    const t = e.target;
    const fb = t.closest('[data-f]');
    if (fb) { applyFilter(fb.dataset.f, fb.dataset.v); return; }
    const row = t.closest('tr.ev'); if (row) { eventModal(S.rows[+row.dataset.i]); return; }
    const q = t.closest('[data-q]'); if (q) { if ($('#cve-res')) cveSearch(q.dataset.q); else location.hash = '#/cve?q=' + encodeURIComponent(q.dataset.q); return; }
    const cp = t.closest('[data-copy]'); if (cp) { try { await navigator.clipboard.writeText(cp.dataset.copy); toast('Copiado.'); } catch (x) { toast('Selecione e copie manualmente.', true); } return; }
    const a = t.closest('[data-act]'); if (!a) return;
    const act = a.dataset.act, key = S.view === 'dashboard' ? 'all' : (S.view || '').replace(/^log\//, '');
    if (act === 'logout') { await api('/api/logout', { json: {} }).catch(() => {}); location.href = '/login.html'; }
    else if (act === 'reload') loadBody(key);
    else if (act === 'apt-refresh') { try { S.apt = await api('/api/apt/refresh', { json: {} }); aptRender(); aptPoll(); } catch (ex) { toast(ex.message, true); } }
    else if (act === 'clear-filters') { S.filters[key] = defFilter(); S.page[key] = 0; viewData(key); }
    else if (act === 'prev') { S.page[key]--; loadBody(key); }
    else if (act === 'next') { S.page[key]++; loadBody(key); }
    else if (act === 'save-cfg') {
      try { const c = await api('/api/config', { method: 'PUT', json: collectCfg() }); S.cfg = c; await refreshStatus(); renderSide('settings'); toast('Configuração salva.'); viewSettings(); } catch (ex) { toast(ex.message, true); }
    } else if (act === 'add-log') {
      const n = $$('.log-cfg').length, id = 'custom-' + (Date.now() % 100000);
      $('#logs-cfg').insertAdjacentHTML('beforeend', logCfgHtml({ id, name: 'Novo log ' + (n + 1), parser: 'generic', path: '/var/log/', enabled: true, rotated: 0 }, n));
    } else if (act === 'remove') { if (confirm('Remover esta fonte da configuração?')) a.closest('.log-cfg').remove(); }
    else if (act === 'default-path') { const card = a.closest('.log-cfg'), p = S.parsers[$('[data-k=parser]', card).value]; if (p && p.defaultPath) $('[data-k=path]', card).value = p.defaultPath; }
    else if (act === 'validate') {
      const card = a.closest('.log-cfg'), box = $('.result', card); box.innerHTML = '<span class="muted">Validando…</span>';
      try { box.innerHTML = renderValidation(await api('/api/validate', { json: { path: $('[data-k=path]', card).value.trim(), parser: $('[data-k=parser]', card).value } })); } catch (ex) { box.innerHTML = `<span class="s-high">${esc(ex.message)}</span>`; }
    }
  });
  document.addEventListener('change', async (e) => {
    const t = e.target;
    if (t.dataset && t.dataset.act === 'upload' && t.files[0]) {
      const card = t.closest('.log-cfg'), id = $('[data-k=id]', card).value, box = $('.result', card);
      box.innerHTML = '<span class="muted">Enviando…</span>';
      try {
        const r = await api('/api/upload?id=' + encodeURIComponent(id), { method: 'POST', body: t.files[0] });
        $('[data-k=path]', card).value = r.path; box.innerHTML = `<span>✔ Arquivo enviado (${fmtBytes(r.size)}). O caminho foi atualizado — clique em <b>Salvar configuração</b> e depois em Validar.</span>`;
      } catch (ex) { box.innerHTML = `<span class="s-high">${esc(ex.message)}</span>`; }
      t.value = '';
    }
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches && e.target.matches('tr.ev')) eventModal(S.rows[+e.target.dataset.i]); });
  window.addEventListener('hashchange', router);

  function applyFilter(field, value) {
    const root = $('#modal-root'); if (root) root.innerHTML = '';
    const isData = S.view === 'dashboard' || (S.view || '').startsWith('log/');
    const key = isData ? (S.view === 'dashboard' ? 'all' : S.view.slice(4)) : 'all';
    const f = getF(key);
    if (field === 'cat') f.cat = value; else f[field] = value;
    S.page[key] = 0;
    if (isData) viewData(key); else { location.hash = '#/dashboard'; }
  }

  // ---------- início ----------
  (async function init() {
    try {
      const [me, cfg, parsers, about] = await Promise.all([api('/api/me'), api('/api/config'), api('/api/parsers'), api('/api/about')]);
      S.about = about; S.me = me; S.cfg = cfg; S.parsers = Object.fromEntries(parsers.map((p) => [p.id, p]));
      await router();
    } catch (e) { $('#main').innerHTML = `<div class="banner err">${esc(e.message)}</div>`; }
  })();
})();
