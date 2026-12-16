(() => {
  'use strict';
  fetch('/api/about').then((r) => r.json()).then((a) => { document.getElementById('ver').textContent = a.name + ' — versão ' + a.version; }).catch(() => {});
  const f = document.getElementById('f'), err = document.getElementById('err');
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.textContent = '';
    const btn = f.querySelector('button'); btn.disabled = true;
    try {
      const r = await fetch('/api/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'ula' },
        body: JSON.stringify({ username: document.getElementById('u').value, password: document.getElementById('p').value })
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'Falha no login');
      location.href = '/index.html';
    } catch (ex) { err.textContent = ex.message; btn.disabled = false; }
  });
})();
