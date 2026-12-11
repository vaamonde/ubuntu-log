'use strict';
// Parser do relatório do AIDE (/var/log/aide/aide.log). Diferente dos outros logs, o relatório é multilinha:
// o arquivo pode conter vários relatórios, cada um iniciado por "Start timestamp:".
// Suporta os formatos 0.16 ("added: /x") e 0.17/0.18 ("f+++++++++++++++++: /x").
const { trimRaw } = require('../util');

const TMP = /^\/(tmp|var\/tmp|dev\/shm)(\/|$)/;
const CRIT_FILE = /^\/etc\/(passwd|shadow|group|gshadow|sudoers|ld\.so\.preload|ld\.so\.conf|hosts\.(allow|deny)|crontab|fstab|rc\.local|environment|profile|bash\.bashrc|login\.defs|resolv\.conf)(-|$)/;
const CRIT_DIR = /^\/etc\/(sudoers\.d|ssh|pam\.d|cron\.[a-z]+|security|audit|apparmor\.d|systemd\/system|init\.d|profile\.d|ld\.so\.conf\.d|fail2ban|ufw|aide|apt\/sources\.list\.d|apt\/trusted\.gpg\.d)(\/|$)/;
const KEYS = /(^|\/)(authorized_keys2?|id_rsa|id_ed25519|id_ecdsa|\.bashrc|\.profile|\.bash_profile|\.bash_login)$/;
const BIN_DIR = /^\/(boot|bin|sbin|lib|lib32|lib64|usr\/bin|usr\/sbin|usr\/lib|usr\/lib32|usr\/lib64|usr\/libexec|usr\/local\/bin|usr\/local\/sbin|opt)(\/|$)/;
const ETC = /^\/etc(\/|$)/;
const NOISY = /^\/(var\/(log|cache|lib\/(apt|dpkg|aide|systemd|snapd|PackageKit|ubuntu-advantage))|run|proc|sys)(\/|$)/;
const HASHES = /^(MD5|SHA1|SHA256|SHA512|SHA3[-_ ]?\d*|RMD160|TIGER|CRC32B?|HAVAL|WHIRLPOOL|GOST|STRIBOG\d*|MD4|BLAKE2B?\S*|Checksum)/i;

const LABEL = { size: 'tamanho', perm: 'permissões', uid: 'dono (uid)', gid: 'grupo (gid)', linkname: 'destino do link', inode: 'inode', linkcount: 'nº de links', mtime: 'mtime', ctime: 'ctime', atime: 'atime', acl: 'ACL', selinux: 'SELinux', xattrs: 'xattrs', caps: 'capabilities', e2fsattrs: 'atributos ext', bcount: 'blocos', ftype: 'tipo' };
const isSet = (p) => /^.{3}[sS]|^.{6}[sS]/.test(p || '');

function classify(kind, type, path, det) {
  // det: {names:[...], hashChanged, permNew, permOld}
  const content = det ? det.hashChanged : false;
  let sev = 'low', why = '';
  const dirOnly = type === 'd';
  if (CRIT_FILE.test(path) || CRIT_DIR.test(path) || KEYS.test(path)) { sev = 'high'; why = 'arquivo crítico de configuração/acesso'; }
  else if (BIN_DIR.test(path)) {
    if (kind !== 'changed') { sev = dirOnly ? 'low' : 'high'; why = 'binário/biblioteca ' + (kind === 'added' ? 'novo' : 'removido'); }
    else if (content) { sev = 'high'; why = 'conteúdo de binário/biblioteca alterado'; }
    else sev = 'low';
  } else if (TMP.test(path) && kind === 'added' && !dirOnly) { sev = 'high'; why = 'arquivo novo em diretório temporário'; }
  else if (ETC.test(path)) { sev = dirOnly && kind === 'changed' ? 'low' : 'medium'; why = 'configuração em /etc'; }
  else if (NOISY.test(path)) sev = 'info';
  else if (content && !dirOnly) { sev = 'medium'; why = 'conteúdo alterado'; }
  if (det && det.setuid) { sev = 'high'; why = 'bit setuid/setgid adicionado'; }
  return { sev, why };
}

function parseDetails(lines) {
  // lines: linhas da seção "Detailed information about changes"
  const out = new Map();
  let cur = null;
  for (const l of lines) {
    let m = /^(File|Directory|Link|Symlink|Device|Character device|Block device|FIFO|Socket|Door|Port|Unknown file type|Non-existent file): (.+)$/.exec(l);
    if (m) { cur = { names: [], hashChanged: false, setuid: false, attrs: {} }; out.set(m[2].trim(), cur); continue; }
    if (!cur) continue;
    m = /^\s+([A-Za-z0-9_ ./-]+?)\s*:\s*(.*?)\s*\|\s*(.*?)\s*$/.exec(l);
    if (!m) continue;
    const name = m[1].trim(), key = name.toLowerCase().replace(/[^a-z0-9]/g, '');
    cur.attrs[name] = [m[2], m[3]];
    if (HASHES.test(name)) { cur.hashChanged = true; if (!cur.names.includes('conteúdo (hash)')) cur.names.push('conteúdo (hash)'); }
    else cur.names.push(LABEL[key] || name);
    if (key === 'perm' && isSet(m[3]) && !isSet(m[2])) cur.setuid = true;
  }
  return out;
}

function parseText(text, ctx) {
  const lines = text.split('\n').map((l) => l.replace(/\r$/, ''));
  const events = [];
  const unparsed = [];
  let total = 0, recognized = 0;
  const fallbackT = ctx && ctx.mtime ? ctx.mtime : Date.now();

  // 1) segmenta em relatórios
  const reports = [];
  let cur = null;
  for (const l of lines) {
    if (!l.trim()) continue;
    total++;
    if (/^Start timestamp:/.test(l)) { cur = { start: l, lines: [] }; reports.push(cur); continue; }
    if (!cur) { cur = { start: null, lines: [], pre: true }; reports.push(cur); }
    cur.lines.push(l);
  }

  for (const [idx, rep] of reports.entries()) {
    if (rep.start) recognized++;
    let t = fallbackT, version = '', estimated = false;
    if (rep.start) {
      const m = /Start timestamp:\s*(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\s*([+-]\d\d):?(\d\d))?(?:\s*\(AIDE ([\d.]+[^)]*)\))?/.exec(rep.start);
      if (m) {
        const tz = m[3] ? `${m[3]}:${m[4]}` : '';
        const p = tz ? Date.parse(`${m[1]}T${m[2]}${tz}`) : new Date(`${m[1]}T${m[2]}`).getTime();
        if (!isNaN(p)) t = p;
        if (m[5]) version = m[5].split(/\s/)[0];
      } else estimated = true;
    } else {
      estimated = true;
      if (ctx && ctx.truncated && idx === 0) { rep.lines.forEach(() => recognized++); continue; } // começo cortado pelo limite de leitura
    }

    const sum = {};
    let section = '', status = '', runtime = '', det = [];
    const entries = [];
    const errors = [];
    for (const l of rep.lines) {
      let m;
      if ((m = /^AIDE (\d+\.\d+(?:\.\d+)?)\S* found/.exec(l))) { version = version || m[1]; status = /NO differences/.test(l) ? 'ok' : 'diff'; recognized++; continue; }
      if (/^AIDE (?:\S+ )?found (NO )?differences/.test(l) || /^AIDE found/.test(l)) { status = /NO differences/.test(l) ? 'ok' : 'diff'; recognized++; continue; }
      if (/^Looks okay/i.test(l)) { recognized++; continue; }
      if ((m = /^End timestamp:.*?run time:\s*([^)]+)\)/.exec(l))) { runtime = m[1].trim(); recognized++; section = 'end'; continue; }
      if (/^End timestamp:/.test(l)) { recognized++; section = 'end'; continue; }
      if (/^-{10,}$/.test(l) || /^={10,}$/.test(l)) { recognized++; continue; }
      if (/^Summary:?\s*$/.test(l)) { section = 'summary'; recognized++; continue; }
      if ((m = /^\s*(Total number of (?:files|entries)|Added (?:files|entries)|Removed (?:files|entries)|Changed (?:files|entries))\s*:\s*(\d+)\s*$/.exec(l))) {
        const k = m[1].toLowerCase(); sum[k.startsWith('total') ? 'total' : k.startsWith('added') ? 'added' : k.startsWith('removed') ? 'removed' : 'changed'] = +m[2]; recognized++; continue;
      }
      if ((m = /^(Added|Removed|Changed) (?:files|entries):\s*$/.exec(l))) { section = m[1].toLowerCase(); recognized++; continue; }
      if (/^Detailed information about changes/.test(l)) { section = 'details'; recognized++; continue; }
      if (/^The attributes of the \(uncompressed\) database/.test(l)) { section = 'db'; recognized++; continue; }
      if (section === 'db' || section === 'end') { recognized++; continue; }
      if (section === 'details') { det.push(l); recognized++; continue; }
      // entradas
      if ((m = /^([fdlcbpsDLCBPS!])([ .+\-><:=!a-zA-Z0-9]{3,24}?)\s*:\s+(\/.*)$/.exec(l)) && ['added', 'removed', 'changed'].includes(section)) {
        entries.push({ kind: section, type: m[1].toLowerCase(), flags: m[1] + m[2], path: m[3].trim() }); recognized++; continue;
      }
      if ((m = /^(added|removed|changed):\s+(\/.*)$/.exec(l))) { entries.push({ kind: m[1], type: '', flags: '', path: m[2].trim() }); recognized++; continue; }
      if (/(couldn't open|cannot open|can't open|no such file|database .*(corrupt|missing|not found|invalid)|^(aide|AIDE)?:?\s*(error|fatal)|permission denied|unable to|failed to)/i.test(l) && !/^\s*\//.test(l)) {
        errors.push(l.trim()); recognized++; continue;
      }
      if (['summary', 'added', 'removed', 'changed'].includes(section) && l.trim()) { if (unparsed.length < 5) unparsed.push(l.slice(0, 300)); continue; }
      if (unparsed.length < 5) unparsed.push(l.slice(0, 300));
    }

    const details = parseDetails(det);
    const CAP = 3000;
    let worst = 'info';
    const rank = { info: 0, low: 1, medium: 2, high: 3 };
    entries.slice(0, CAP).forEach((e, i) => {
      const d = details.get(e.path) || null;
      const { sev, why } = classify(e.kind, e.type, e.path, d);
      if (rank[sev] > rank[worst]) worst = sev;
      const changes = d ? d.names.join(', ') : '';
      const label = { added: 'ADICIONADO', removed: 'REMOVIDO', changed: 'ALTERADO' }[e.kind];
      events.push({
        t, host: '', prog: 'aide', pid: 0, cat: 'aide_' + e.kind, sev, ip: '', user: '', sport: 0, dport: 0, proto: '',
        msg: `${label} ${e.path}${changes ? ' — ' + changes : ''}${d && d.setuid ? ' — SETUID/SETGID ADICIONADO' : ''}`,
        x: { path: e.path, flags: e.flags, changes, why, setuid: d && d.setuid ? 1 : 0, hash: d && d.hashChanged ? 1 : 0, old: d && d.attrs ? Object.fromEntries(Object.entries(d.attrs).slice(0, 8).map(([k, v]) => [k, v[0] + ' → ' + v[1]])) : undefined },
        raw: trimRaw(`${e.flags ? e.flags + ': ' : e.kind + ': '}${e.path}${changes ? '   [' + changes + ']' : ''}`)
      });
    });
    for (const er of errors) events.push({ t, host: '', prog: 'aide', pid: 0, cat: 'aide_error', sev: 'high', ip: '', user: '', sport: 0, dport: 0, proto: '', msg: 'ERRO AIDE: ' + er, x: null, raw: trimRaw(er) });

    const nA = sum.added != null ? sum.added : entries.filter((e) => e.kind === 'added').length;
    const nR = sum.removed != null ? sum.removed : entries.filter((e) => e.kind === 'removed').length;
    const nC = sum.changed != null ? sum.changed : entries.filter((e) => e.kind === 'changed').length;
    const diff = status === 'diff' || nA + nR + nC > 0;
    if (rep.start || entries.length || errors.length || status) {
      const sev = errors.length ? 'high' : !diff ? 'info' : rank[worst] >= 3 ? 'high' : 'medium';
      events.push({
        t, host: '', prog: 'aide', pid: 0, cat: 'aide_report', sev, ip: '', user: '', sport: 0, dport: 0, proto: '',
        msg: errors.length ? `Relatório AIDE com ERRO (${errors[0].slice(0, 80)})` : diff ? `Relatório AIDE: ${nA} adicionados, ${nR} removidos, ${nC} alterados${sum.total ? ' de ' + sum.total + ' entradas' : ''}${runtime ? ' (duração ' + runtime + ')' : ''}` : `Relatório AIDE: nenhuma diferença${sum.total ? ' em ' + sum.total + ' entradas' : ''}${runtime ? ' (duração ' + runtime + ')' : ''}`,
        x: Object.assign({ component: 'AIDE', version, added: nA, removed: nR, changed: nC, total: sum.total || 0, runtime, diff: diff ? 1 : 0, estimated: estimated ? 1 : 0, truncatedEntries: entries.length > CAP ? entries.length - CAP : 0 }),
        raw: trimRaw(rep.start || 'AIDE report (sem Start timestamp)')
      });
      if (!version) delete events[events.length - 1].x.version;
    }
  }
  return { events, lines: total, recognized: Math.min(recognized, total), unparsed };
}

module.exports = { parseText, classify };
