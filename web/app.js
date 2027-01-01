'use strict';
(function () {
  // ------------------------------------------------------------------ basics
  const D = window.VULNDASH || null;
  const HIST = Array.isArray(window.VULNDASH_HISTORY) ? window.VULNDASH_HISTORY : [];
  const $ = (s, el) => (el || document).querySelector(s);
  const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => (n == null ? '' : Number(n).toLocaleString('en-US'));
  const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);
  const today = new Date().toISOString().slice(0, 10);
  const day = 86400000;
  let SERVER = false;
  let ADMIN = false;   // may change things: the account that runs Bworld Secure, or a member of the administrators group
  const SNAP = window.VULNDASH_SNAPSHOT || null;   // set only in a read-only copy on a file share
  let WHO = null;

  const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
  const SEVW = { Critical: 4, High: 2, Medium: 1, Low: 0.5, Unknown: 0.5 };
  const STATUS = {
    current: { label: 'Up to date', color: 'var(--good)', order: 0 },
    behind1: { label: '1 month behind', color: 'var(--warning)', order: 1, dark: true },
    behind2: { label: '2+ months behind', color: 'var(--serious)', order: 2 },
    unsupported: { label: 'Unsupported version', color: 'var(--critical)', order: 3 },
    assessed: { label: 'Version checked (Apple)', color: 'var(--s1)', order: 4 },
    unknown: { label: 'Patch level not reported', color: 'var(--none)', order: 5, dark: true },
    none: { label: 'Not assessed', color: 'var(--none)', order: 6, dark: true },
  };
  const SRC_NAMES = { sccm: 'SCCM', intune: 'Intune', defender: 'Defender', local: 'This computer' };
  const KIND_NAMES = { os: 'Operating system', app: 'Installed software', kb: 'Missing update (SCCM)', dfd: 'Defender finding' };

  // Fix-time targets in days per severity. The last run sends them; Settings can change them.
  const SLA = Object.assign({ Critical: 15, High: 30, Medium: 60, Low: 90 }, (D && D.meta && D.meta.sla) || {});
  const addDays = (s, n) => new Date(Date.parse(s + 'T00:00:00Z') + n * day).toISOString().slice(0, 10);
  const slaDays = (sev) => +(SLA[sev] || SLA.Low || 90);
  function applyAges() {
    if (!M) return;
    const t0 = Date.parse(today + 'T00:00:00Z');
    for (const v of M.vulns) {
      v.due = null; v.od = false; v.open = null;
      if (!v.fs) continue;
      v.open = Math.max(0, Math.round((t0 - Date.parse(v.fs + 'T00:00:00Z')) / day));
      let due = addDays(v.fs, slaDays(v.sev));
      if (v.kev && v.kev.d && v.kev.d < due) due = v.kev.d;
      v.due = due; v.od = due < today;
    }
  }
  // Accepted risks: a CVE or a device left out of counts, lists and the report until an end date.
  let ACC = [];
  function applyAccepted(list) {
    ACC = (Array.isArray(list) ? list : list ? [list] : []).filter((a) => a && a.key);
    const cves = new Set(), devs = new Set();
    for (const a of ACC) { if (String(a.until) < today) continue; if (a.kind === 'cve') cves.add(String(a.key).toUpperCase()); else devs.add(String(a.key).toLowerCase()); }
    if (M) { for (const v of M.vulns) v.acc = cves.has(v.id.toUpperCase()); for (const d of M.devices) d.acc = devs.has(d.nl); }
    AGG = null; DSTATS = null;
  }
  const accActive = () => ACC.filter((a) => String(a.until) >= today);
  const accFor = (kind, key) => accActive().find((a) => a.kind === kind && String(a.key).toLowerCase() === String(key).toLowerCase());
  const skipAcc = (v) => !state.f.accepted && v.acc;
  // Fixes you follow on Fix first: the device count of one action, kept at each run.
  let FOLLOW = [];
  const listOf = (x) => (Array.isArray(x) ? x : x ? [x] : []);
  function applyFollow(list) { FOLLOW = listOf(list).filter((f) => f && f.key).map((f) => Object.assign({}, f, { pts: listOf(f.pts) })); }

  const state = {
    f: { src: 'all', plat: 'all', stale: false, possible: false, accepted: false },
    v: { q: '', prod: '', sev: new Set(['Critical', 'High', 'Medium', 'Low', 'Unknown']), kev: false, exploited: false, found: 'all', due: false, since: '', soon: 0 },
    p: { q: '', sev: new Set(['Critical', 'High', 'Medium', 'Low', 'Unknown']), kev: false },
    dq: '', dgrp: null, dset: null, gk: 'type', gq: '', chg: 7,
    sort: { vulns: ['risk', -1], devices: ['risk', -1], products: ['devices', -1], cvedev: ['n', 1], coverage: ['n', 1], groups: ['kev', -1], possible: ['risk', -1] },
    limit: { vulns: 200, devices: 200, products: 200, cvedev: 200, coverage: 200, groups: 200, plan: 25, possible: 200, eol: 25 },
    cveFilters: {},
    coverageList: 'notDefender',
    planSort: 'kev', soon: 14, msMonth: '', eolSpan: 12,
    help: { intune: true, apps: true, users: false, rings: false, defender: false, cloud: 'Global', auth: 'Certificate', maker: 'self', loaded: false, have: null },
    code: { q: '', only: true, open: null, limit: 200, where: 'all', lib: '', libRes: null, libErr: '', libGen: '' },
    al: { sev: 'all', kind: 'all', days: 30, q: '', acked: false, limit: 100 },
    live: { err: '', filter: 'all', q: '', open: {}, limit: 300 },
    checks: { names: '', view: '', err: '', msg: '', again: false, filter: 'all', q: '', open: {}, det: {}, limit: 300, edit: null, editErr: '' },
    api: { tool: 'claude', newKey: '', keyName: '', keyMask: true, keyAreas: ['vuln', 'alerts', 'code'], err: '', mask: '', maskRes: '' },
  };

  // ------------------------------------------------------------------ model
  let M = null;
  function buildModel() {
    const ids = Object.keys(D.vulns);
    const vIdx = new Map();
    const vulns = ids.map((id, i) => {
      vIdx.set(id, i);
      const v = D.vulns[id];
      const w = (SEVW[v.sev] || 0.5) + (v.kev ? 10 : 0) + (v.x && !v.kev ? 6 : 0) + 5 * (v.epss || 0);
      const list = (x) => (Array.isArray(x) ? x : x == null || x === '' ? [] : [x]);
      return Object.assign({ id, i, w, kevDue: v.kev && v.kev.d && v.kev.d < today }, v, { kb: list(v.kb), src: list(v.src) });
    });
    const groups = D.groups.map((g, i) => ({
      i, k: g.k, l: g.l, v: g.v, prod: g.prod || g.l, prodL: String(g.prod || g.l || '').toLowerCase(), fix: g.fix, st: g.st, mb: g.mb, mbx: !!g.mbx, kb: g.kb || null, rs: g.rs, pub: g.pub || '', cpe: g.cpe || '',
      ci: Int32Array.from((g.c || []).map((c) => vIdx.get(c)).filter((x) => x != null)),
      pi: Int32Array.from((g.p || []).map((c) => vIdx.get(c)).filter((x) => x != null)),
      devs: [],
    }));
    const now = Date.now();
    const staleMs = (D.meta.staleDays || 30) * day;
    const colls = D.meta.collections || [];
    const devices = D.devices.map((d, i) => {
      const og = d.og != null ? groups[d.og] : null;
      const ls = d.ls ? Date.parse(d.ls) : NaN;
      const age = isNaN(ls) ? null : (now - ls) / day;
      const srcs = d.src || [];
      return {
        i, n: d.n || '(no name)', src: srcs, os: d.os || '', b: d.b || '', pl: d.pl || 'Other', srv: !!d.srv, u: d.u || '', ls: d.ls, age,
        stale: age != null && age * day > staleMs, sn: d.sn, m: d.m || '', cmp: d.cmp, mg: d.mg, site: d.site || '', dept: d.dept || '',
        own: d.own || '', ttl: d.ttl || '', ofc: d.ofc || '', mgr: d.mgr || '', ou: d.ou || '', rg: d.rg || '', rgs: d.rgs || '',
        coll: (d.coll || []).map((c) => colls[c]).filter(Boolean), g: d.g || [], gs: d.gs || null, ub: d.ub || null, og, e: d.e || [],
        mb: og && og.k === 'os' && og.mb != null ? +og.mb : null, mbx: !!(og && og.mbx),
        status: og ? og.st || 'unknown' : 'none', osLabel: og ? og.l : (d.os || d.pl || 'Unknown'), dh: d.dh, dx: d.dx,
        nl: (d.n || '').toLowerCase(), ul: ((d.u || '') + ' ' + (d.own || '')).toLowerCase(),
      };
    });
    for (const d of devices) for (const gid of d.g) if (groups[gid]) groups[gid].devs.push(d.i);
    const cveGroups = vulns.map(() => []);
    const cvePoss = vulns.map(() => []);
    for (const g of groups) {
      for (const c of g.ci) cveGroups[c].push(g.i);
      for (const c of g.pi) cvePoss[c].push(g.i);
    }
    state.dset = null;
    // End of support: one item per product version with a date, and the devices that have it.
    const eol = (((D.meta.eol || {}).items) || []).map((it, i) => ({ i, k: it.k === 'os' ? 'os' : 'app', l: String(it.l || ''), e: String(it.e || ''), x: String(it.x || ''), a: String(it.a || ''),
      lk: /^https:\/\/[^\s"'<>]+$/.test(it.lk || '') ? it.lk : '', nt: it.nt || '', devs: [] }));
    for (const d of devices) for (const ei of d.e) if (eol[ei]) eol[ei].devs.push(d.i);
    M = { vulns, vIdx, groups, devices, cveGroups, cvePoss, eol, nD: devices.length, nV: vulns.length, hasOwn: devices.some((d) => d.own) };
    applyAges();
    applyAccepted(ACC.length ? ACC : D.meta.accepted);
    if (!FOLLOW.length) applyFollow(D.meta.follow);
  }

  // ------------------------------------------------------------------ filters
  function deviceMask() {
    const f = state.f;
    const mask = new Uint8Array(M.nD);
    for (const d of M.devices) {
      if (!f.stale && d.stale) continue;
      if (!f.accepted && d.acc) continue;
      const s = d.src;
      const hasD = s.includes('defender');
      const managed = s.includes('sccm') || s.includes('intune') || s.includes('local');
      if (f.src === 'sccm' && !s.includes('sccm')) continue;
      if (f.src === 'intune' && !s.includes('intune')) continue;
      if (f.src === 'defender' && !hasD) continue;
      if (f.src === 'defonly' && (managed || !hasD)) continue;
      if (f.src === 'nodef' && (!managed || hasD)) continue;
      const p = d.pl;
      if (f.plat === 'wc' && !(p === 'Windows' && !d.srv)) continue;
      if (f.plat === 'ws' && !(p === 'Windows' && d.srv)) continue;
      if (f.plat === 'mac' && p !== 'macOS') continue;
      if (f.plat === 'ios' && p !== 'iOS' && p !== 'iPadOS') continue;
      if (f.plat === 'android' && p !== 'Android') continue;
      if (f.plat === 'other' && ['Windows', 'macOS', 'iOS', 'iPadOS', 'Android'].includes(p)) continue;
      mask[d.i] = 1;
    }
    return mask;
  }

  // Per vulnerability: devices affected, split by who found it. Exact (no double counting).
  let AGG = null;
  function aggregate() {
    const mask = deviceMask();
    const pf = state.v.prod.trim().toLowerCase();
    const stamp = new Int32Array(M.nD).fill(-1);
    const flags = new Uint8Array(M.nD);
    const count = new Int32Array(M.nV), vd = new Int32Array(M.nV), df = new Int32Array(M.nV), both = new Int32Array(M.nV);
    const gOk = (g) => !pf || g.prodL.includes(pf);
    for (let v = 0; v < M.nV; v++) {
      if (skipAcc(M.vulns[v])) continue;
      let n = 0, a = 0, b = 0, c = 0;
      const lists = state.f.possible ? [M.cveGroups[v], M.cvePoss[v]] : [M.cveGroups[v]];
      for (const list of lists) {
        for (const gi of list) {
          const g = M.groups[gi];
          if (!gOk(g)) continue;
          const bit = g.k === 'dfd' ? 2 : 1;
          for (const d of g.devs) {
            if (!mask[d]) continue;
            if (stamp[d] !== v) { stamp[d] = v; flags[d] = 0; n++; }
            flags[d] |= bit;
          }
        }
      }
      if (n) {
        // second pass only to split by finder
        for (const list of lists) for (const gi of list) { const g = M.groups[gi]; if (!gOk(g)) continue; for (const d of g.devs) { if (mask[d] && stamp[d] === v && flags[d] !== 255) { const f = flags[d]; if (f === 1) a++; else if (f === 2) b++; else c++; flags[d] = 255; } } }
      }
      count[v] = n; vd[v] = a; df[v] = b; both[v] = c;
    }
    let maskN = 0; for (let i = 0; i < M.nD; i++) maskN += mask[i];
    AGG = { mask, maskN, count, vd, df, both };
    return AGG;
  }

  function vulnPasses(v) {
    const f = state.v;
    if (!AGG.count[v.i]) return false;
    if (!f.sev.has(v.sev)) return false;
    if (f.kev && !v.kev) return false;
    if (f.exploited && !v.x) return false;
    if (f.due && !v.od) return false;
    if (f.soon && !(v.due && !v.od && v.due <= addDays(today, f.soon))) return false;
    if (f.since && !(v.fs && v.fs >= f.since && v.fs > ((D.meta.age || {}).start || ''))) return false;
    if (f.found === 'vd' && !AGG.vd[v.i]) return false;
    if (f.found === 'df' && !AGG.df[v.i]) return false;
    if (f.found === 'both' && !AGG.both[v.i]) return false;
    if (f.q) {
      const q = f.q.toLowerCase();
      if (!v.id.toLowerCase().includes(q) && !String(v.t || '').toLowerCase().includes(q) && !String(v.prod || '').toLowerCase().includes(q)) return false;
    }
    return true;
  }

  // Devices affected by one CVE, with who found it on each device.
  function devicesForCve(vi, withPoss) {
    const mask = AGG.mask;
    const pf = withPoss ? '' : state.v.prod.trim().toLowerCase();
    const res = new Map();
    const lists = state.f.possible || withPoss ? [M.cveGroups[vi], M.cvePoss[vi]] : [M.cveGroups[vi]];
    for (const list of lists) for (const gi of list) {
      const g = M.groups[gi];
      if (pf && !g.prodL.includes(pf)) continue;
      const bit = g.k === 'dfd' ? 2 : 1;
      for (const d of g.devs) {
        if (!mask[d]) continue;
        const e = res.get(d) || { f: 0, gs: [] };
        e.f |= bit; e.gs.push(gi);
        res.set(d, e);
      }
    }
    return res;
  }

  // Per device: distinct CVEs, known exploited, critical and risk.
  let DSTATS = null;
  function deviceStats() {
    const stamp = new Int32Array(M.nV).fill(-1);
    const out = new Array(M.nD);
    for (const d of M.devices) {
      if (!AGG.mask[d.i]) continue;
      let n = 0, kev = 0, crit = 0, risk = 0, x = 0;
      for (const gi of d.g) {
        const g = M.groups[gi];
        const lists = state.f.possible ? [g.ci, g.pi] : [g.ci];
        for (const list of lists) for (const c of list) {
          if (stamp[c] === d.i) continue;
          stamp[c] = d.i;
          const v = M.vulns[c];
          if (skipAcc(v)) continue;
          n++; risk += v.w;
          if (v.kev) kev++;
          if (v.x) x++;
          if (v.sev === 'Critical') crit++;
        }
      }
      out[d.i] = { n, kev, crit, risk: Math.round(risk), x };
    }
    DSTATS = out;
    return out;
  }

  // ------------------------------------------------------------------ small renderers
  const sevHtml = (s) => `<span class="sev ${esc(s)}"><i></i>${esc(s)}</span>`;
  // Months behind: the monthly Windows updates a device misses. "or more" when it is behind every month the tool knows.
  const behindShort = (d) => (d.mb == null ? '' : d.mb + (d.mbx ? '+' : ''));
  const behindText = (d) => (d.mb == null ? '' : d.mb === 0 ? 'No monthly update is missing' : `${d.mb}${d.mbx ? ' or more' : ''} monthly ${d.mb === 1 && !d.mbx ? 'update is' : 'updates are'} missing`);
  const statusHtml = (st) => { const s = STATUS[st] || STATUS.none; return `<span class="st"><i style="background:${s.color}"></i>${esc(s.label)}</span>`; };
  const srcHtml = (src) => `<span class="srcs">${src.map((s) => `<span>${esc(SRC_NAMES[s] || s)}</span>`).join('')}</span>`;
  function exploitHtml(v) {
    let h = '';
    if (v.kev) h += `<span class="badge kev" title="On the CISA known exploited list since ${esc(v.kev.a)}. CISA due date ${esc(v.kev.d)}."><span class="dot"></span>Known exploited${v.kevDue ? ' · overdue' : ''}</span> `;
    else if (v.x) h += `<span class="badge exp" title="Microsoft or Defender reports exploitation"><span class="dot"></span>Exploited</span> `;
    if (v.kev && v.kev.r) h += '<span class="badge" title="CISA: known use in ransomware campaigns">Ransomware</span>';
    return h;
  }
  const epssHtml = (v) => (v.epss != null ? `<span title="Chance of exploitation in the next 30 days (EPSS). Percentile ${Math.round((v.pct || 0) * 100)}.">${(v.epss * 100).toFixed(v.epss < 0.1 ? 1 : 0)}%</span>` : '<span class="muted">-</span>');
  function seenText(d) {
    if (d.age == null) return 'Unknown';
    if (d.age < 1) return 'Today';
    const n = Math.floor(d.age);
    return n === 1 ? '1 day ago' : `${n} days ago`;
  }
  function seenBucket(d) {
    if (d.age == null) return 'Unknown';
    if (d.age < 1) return 'Today';
    if (d.age <= 7) return '1 to 7 days';
    if (d.age <= 30) return '8 to 30 days';
    return 'Over 30 days';
  }
  function srcLabel(d) {
    const s = d.src;
    const base = s.includes('sccm') ? 'SCCM' : s.includes('intune') ? 'Intune' : '';
    if (!base && s.includes('local')) return 'This computer';
    if (!base) return 'Defender only';
    return s.includes('defender') ? `${base} + Defender` : `${base}, not in Defender`;
  }

  // ------------------------------------------------------------------ why a device is listed
  // The inventory record behind one match on one device: the name and version as the inventory gives them,
  // which inventory reported it, and what the name was matched to.
  const EV_SRC = [[1, 'SCCM'], [2, 'Intune'], [4, 'This computer']];
  const EV_SRC_NAME = { sccm: 'SCCM', intune: 'Intune', local: 'This computer' };
  function evOf(d, g) {
    let from, to;
    if (g.k === 'dfd') { from = 'Defender'; to = "Defender's own finding"; }
    else if (g.k === 'kb') { from = d.src.includes('sccm') ? 'SCCM update compliance' : 'This computer'; to = 'Microsoft security updates'; }
    else {
      const bits = g.k === 'app' && d.gs ? d.gs[d.g.indexOf(g.i)] : 0;
      const names = bits ? EV_SRC.filter(([b]) => bits & b).map(([, n]) => n) : d.src.map((s) => EV_SRC_NAME[s]).filter(Boolean);
      from = names.join(' and ') || 'Defender';
      to = g.k === 'os' ? (/windows/i.test(g.l) ? 'Microsoft security updates' : 'NVD operating system data') : (g.cpe ? `NVD product ${g.cpe}` : 'NVD product data');
    }
    const name = g.k === 'kb' ? `${g.l}${g.v ? ` for ${g.v}` : ''}` : g.l;
    const ver = g.k === 'os' ? (d.b || g.v || '') : g.k === 'kb' ? 'Update not installed' : (g.v || 'No version reported');
    return { kind: KIND_NAMES[g.k], name, ver, pub: g.pub || '', to, from };
  }
  const evShort = (d, g) => { const e = evOf(d, g); return g.k === 'kb' ? `${e.name} missing` : `${e.name} ${e.ver}`.trim(); };
  function evTable(d, gs) {
    return `<div class="table-wrap"><table class="data"><thead><tr><th>Found as</th><th>Version on the device</th><th>Publisher</th><th>Reported by</th><th>Matched to</th></tr></thead><tbody>
      ${gs.map((g) => { const e = evOf(d, g); return `<tr><td>${esc(e.name)}</td><td class="mono">${esc(e.ver)}</td><td>${esc(e.pub) || '-'}</td><td>${esc(e.from)}</td><td>${esc(e.to)}</td></tr>`; }).join('')}
      </tbody></table></div>`;
  }

  function csvDownload(name, header, rows) {
    // Device and app names come from endpoints. A leading = + - @ would run as a formula in Excel, so prefix a quote mark.
    const q = (x) => { let s = String(x == null ? '' : x); if (typeof x === 'string' && /^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const text = [header.map(q).join(',')].concat(rows.map((r) => r.map(q).join(','))).join('\r\n');
    const blob = new Blob(['﻿' + text], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  function sortRows(rows, key, dir, getters) {
    const g = getters[key];
    if (!g) return rows;
    return rows.sort((a, b) => {
      const x = g(a), y = g(b);
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (typeof x === 'string' ? x.localeCompare(y) : x - y) * dir;
    });
  }
  function thead(table, cols) {
    const [k, dir] = state.sort[table];
    return '<thead><tr>' + cols.map((c) => `<th data-sort="${c.k}" class="${c.num ? 'num' : ''}" ${c.k === k ? `aria-sort="${dir > 0 ? 'ascending' : 'descending'}"` : ''} ${c.title ? `title="${esc(c.title)}"` : ''}>${esc(c.h)}</th>`).join('') + '</tr></thead>';
  }
  function wireSort(root, table, rerender) {
    $$('th[data-sort]', root).forEach((th) => th.addEventListener('click', () => {
      const k = th.dataset.sort;
      const cur = state.sort[table];
      state.sort[table] = cur[0] === k ? [k, -cur[1]] : [k, ['n', 'id', 'name', 'prod'].includes(k) ? 1 : -1];
      rerender();
    }));
  }
  // Column chooser. Each column: { k, h, td(row), off: hidden by default }. The first column always shows.
  // Choices are saved in this browser.
  const COLKEY = 'bworldsecure-columns';
  let colPrefs = {};
  try { colPrefs = JSON.parse(localStorage.getItem(COLKEY) || '{}') || {}; } catch (e) { colPrefs = {}; }
  const COLDEFS = {};
  function visibleCols(table, cols) {
    const p = colPrefs[table] || {};
    return cols.filter((c, i) => i === 0 || (p[c.k] != null ? p[c.k] : !c.off));
  }
  function colsBtn(table) { return `<button class="ghost" type="button" data-cols="${table}" aria-haspopup="dialog">Columns</button>`; }
  function tableHtml(table, cols, rows, rowAttr, emptyText, sortable) {
    COLDEFS[table] = cols;
    const vis = visibleCols(table, cols);
    const head = sortable === false ? '<thead><tr>' + vis.map((c) => `<th class="${c.num ? 'num' : ''}">${esc(c.h)}</th>`).join('') + '</tr></thead>' : thead(table, vis);
    const body = rows.map((r) => `<tr tabindex="0" ${rowAttr(r)}>${vis.map((c) => c.td(r)).join('')}</tr>`).join('');
    return `<div class="table-wrap"><table class="data">${head}<tbody>${body || `<tr><td colspan="${vis.length}" class="empty">${esc(emptyText)}</td></tr>`}</tbody></table></div>`;
  }
  // Device columns shared by every device table. `order` lists the columns shown by default;
  // the rest are offered in the Columns menu, hidden until chosen.
  function devCols(dv, extras, order) {
    const t = (cls, f) => (r) => `<td${cls ? ` class="${cls}"` : ''}>${f(dv(r))}</td>`;
    const lib = {
      n: { h: 'Device', td: t('nowrap', (d) => `<b>${esc(d.n)}</b>`) },
      src: { h: 'Source', td: t('nowrap', (d) => esc(srcLabel(d))) },
      pl: { h: 'Platform', td: t('', (d) => esc(d.pl)) },
      type: { h: 'Type', td: t('nowrap', (d) => esc(typeOf(d))) },
      os: { h: 'OS', td: t('', (d) => esc(d.osLabel)) },
      b: { h: 'Build or version', td: t('mono nowrap', (d) => esc(d.b)) },
      patch: { h: 'OS patch status', title: 'The operating system only. For Windows: the build against the latest monthly update. It does not cover other software.', td: t('', (d) => statusHtml(d.status)) },
      mb: { h: 'Months behind', num: true, title: 'Monthly Windows updates the device misses', td: t('num', (d) => esc(behindShort(d)) || '-') },
      m: { h: 'Model', td: t('', (d) => esc(d.m)) },
      sn: { h: 'Serial', td: t('mono', (d) => esc(d.sn)) },
      seen: { h: 'Last seen', td: t('nowrap', (d) => esc(seenText(d))) },
      u: { h: 'Primary user', td: t('', (d) => esc(d.u)) },
      site: { h: 'Site', td: t('', (d) => esc(d.site)) },
      dept: { h: 'Department', td: t('', (d) => esc(d.dept)) },
      own: { h: 'Owner', td: t('', (d) => esc(d.own)) },
      ttl: { h: 'Job title', td: t('', (d) => esc(d.ttl)) },
      ofc: { h: 'Office', td: t('', (d) => esc(d.ofc)) },
      mgr: { h: 'Manager', td: t('', (d) => esc(d.mgr)) },
      ou: { h: 'OU', td: t('', (d) => esc(d.ou)) },
      coll: { h: 'SCCM collections', td: t('', (d) => esc(d.coll.join(', '))) },
      cmp: { h: 'Intune compliance', td: t('', (d) => esc(d.cmp)) },
      rg: { h: 'Update ring', td: t('', (d) => `${esc(d.rg)}${d.rgs === 'error' ? ' <span class="kevtag">error</span>' : ''}`) },
      dx: { h: 'Defender exposure', td: t('', (d) => esc(d.dx)) },
    };
    for (const e of extras) lib[e.k] = e;
    if (M.hasOwn && order.includes('u') && !order.includes('own')) { order = order.slice(); order.splice(order.indexOf('u') + 1, 0, 'own'); }
    const keys = order.concat(Object.keys(lib).filter((k) => !order.includes(k)));
    return keys.map((k) => Object.assign({}, lib[k], { k, off: !order.includes(k) }));
  }
  function devGets(dv) {
    return {
      n: (r) => dv(r).nl, src: (r) => srcLabel(dv(r)), pl: (r) => dv(r).pl, type: (r) => typeOf(dv(r)), os: (r) => dv(r).osLabel, b: (r) => dv(r).b,
      patch: (r) => (STATUS[dv(r).status] || STATUS.none).order, mb: (r) => (dv(r).mb == null ? -1 : dv(r).mb + (dv(r).mbx ? 0.5 : 0)), m: (r) => dv(r).m || '', sn: (r) => dv(r).sn || '',
      seen: (r) => (dv(r).age == null ? 1e9 : dv(r).age), u: (r) => dv(r).u, site: (r) => dv(r).site, dept: (r) => dv(r).dept,
      own: (r) => dv(r).own, ttl: (r) => dv(r).ttl, ofc: (r) => dv(r).ofc, mgr: (r) => dv(r).mgr, ou: (r) => dv(r).ou,
      coll: (r) => dv(r).coll.join(', '), cmp: (r) => dv(r).cmp || '', rg: (r) => dv(r).rg, dx: (r) => dv(r).dx || '',
    };
  }
  let colPop = null;
  function closeColPop() { if (colPop) { colPop.remove(); colPop = null; } }
  function saveCols() { try { localStorage.setItem(COLKEY, JSON.stringify(colPrefs)); } catch (e) { /* private mode: keep for this visit */ } }
  function openColPop(btn) {
    const table = btn.dataset.cols;
    if (colPop && colPop.dataset.t === table) { closeColPop(); return; }
    closeColPop();
    const cols = COLDEFS[table] || [];
    const vis = new Set(visibleCols(table, cols).map((c) => c.k));
    const pop = document.createElement('div');
    pop.className = 'colpop'; pop.dataset.t = table; pop.setAttribute('role', 'dialog'); pop.setAttribute('aria-label', 'Choose columns');
    pop.innerHTML = '<div class="colpop-head">Show columns</div>' +
      cols.map((c, i) => `<label><input type="checkbox" data-ck="${esc(c.k)}" ${vis.has(c.k) ? 'checked' : ''} ${i === 0 ? 'disabled' : ''}> ${esc(c.h)}</label>`).join('') +
      '<div class="colpop-actions"><button class="ghost" type="button" data-cr="all">Show all</button><button class="ghost" type="button" data-cr="reset">Default</button></div>';
    document.body.appendChild(pop);
    const r = btn.getBoundingClientRect();
    pop.style.top = (r.bottom + window.scrollY + 6) + 'px';
    pop.style.left = Math.max(8, Math.min(r.right + window.scrollX - pop.offsetWidth, document.documentElement.clientWidth - pop.offsetWidth - 8)) + 'px';
    colPop = pop;
    pop.addEventListener('change', (e) => {
      const k = e.target.dataset.ck; if (!k) return;
      if (!colPrefs[table]) colPrefs[table] = {};
      colPrefs[table][k] = e.target.checked; saveCols(); rerenderView();
    });
    pop.addEventListener('click', (e) => {
      const a = e.target.dataset.cr; if (!a) return;
      if (a === 'all') { colPrefs[table] = {}; for (const c of cols) colPrefs[table][c.k] = true; } else delete colPrefs[table];
      saveCols(); closeColPop(); rerenderView();
    });
    const first = pop.querySelector('input:not([disabled])'); if (first) first.focus();
  }
  document.addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('[data-cols]');
    if (b) { openColPop(b); return; }
    if (colPop && !colPop.contains(e.target)) closeColPop();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeColPop(); });
  // Re-render the current view in place, keeping the scroll position.
  function rerenderView() { const y = window.scrollY; render(); window.scrollTo(0, y); }

  function moreHtml(table, shown, total) {
    if (total <= shown) return `<div class="more">${fmt(total)} rows</div>`;
    return `<div class="more">Showing ${fmt(shown)} of ${fmt(total)} <button class="ghost" data-more="${table}" type="button">Show ${fmt(Math.min(500, total - shown))} more</button></div>`;
  }
  function wireMore(root, rerender) {
    $$('[data-more]', root).forEach((b) => b.addEventListener('click', () => { state.limit[b.dataset.more] += 500; rerender(); }));
  }
  function rowActivate(root, sel, fn) {
    $$(sel, root).forEach((tr) => {
      tr.addEventListener('click', (e) => { if (e.target.closest('a,button')) return; fn(tr); });
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') fn(tr); });
    });
  }

  const tip = $('#tip');
  // A click re-renders the view, so the bar under the pointer is gone: drop its tooltip.
  document.addEventListener('click', () => { tip.hidden = true; }, true);
  function wireTips(root) {
    $$('[data-tip]', root).forEach((el) => {
      el.addEventListener('mousemove', (e) => { tip.textContent = el.dataset.tip; tip.hidden = false; tip.style.left = Math.min(e.clientX + 14, innerWidth - 330) + 'px'; tip.style.top = (e.clientY + 14) + 'px'; });
      el.addEventListener('mouseleave', () => { tip.hidden = true; });
    });
  }

  function segBar(parts, total, label) {
    const shown = parts.filter((p) => p.n > 0);
    const seg = shown.map((p) => {
      const share = total ? (p.n / total) * 100 : 0;
      return `<div class="${p.dark ? 'dark-text' : ''}" style="flex:${p.n} 1 0;background:${p.color}" data-tip="${esc(p.label)}: ${fmt(p.n)} (${pct(p.n, total)}%)" aria-label="${esc(p.label)} ${fmt(p.n)}"><span class="seg-label">${pct(p.n, total)}%</span></div>`;
    }).join('');
    const legend = parts.map((p) => `<span><i style="background:${p.color}"></i>${esc(p.label)} <b>${fmt(p.n)}</b></span>`).join('');
    return `<div class="seg" role="img" aria-label="${esc(label)}">${seg}</div><div class="legend">${legend}</div>`;
  }
  function fitSegLabels(root) {
    $$('.seg > div', root).forEach((el) => { const s = $('.seg-label', el); if (s && s.offsetWidth + 12 > el.clientWidth) s.remove(); });
  }

  function barList(entries, total, measure, active, limit) {
    const max = Math.max(1, ...entries.map((e) => e[1]));
    const rows = entries.slice(0, limit).map(([val, n]) => {
      const on = active === val;
      return `<div class="row-label${on ? ' on' : ''}" data-m="${esc(measure)}" data-v="${esc(val)}" title="${esc(val)}" tabindex="0">${on ? '&#10003; ' : ''}${esc(val)}</div>` +
        `<div class="track" data-m="${esc(measure)}" data-v="${esc(val)}" data-tip="${esc(val)}: ${fmt(n)} devices (${pct(n, total)}%)"><div class="bar" style="width:${(n / max) * 100}%"></div><span class="val">${fmt(n)}</span></div>`;
    }).join('');
    return `<div class="bars">${rows}</div>`;
  }

  function sparkline(values) {
    if (values.length < 2) return '';
    const w = 160, h = 28, max = Math.max(...values, 1), min = Math.min(...values, 0);
    const pts = values.map((v, i) => `${(i / (values.length - 1)) * (w - 4) + 2},${h - 3 - ((v - min) / (max - min || 1)) * (h - 6)}`).join(' ');
    const last = pts.split(' ').pop().split(',');
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="var(--axis)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/><circle cx="${last[0]}" cy="${last[1]}" r="3" fill="var(--s1)"/></svg>`;
  }

  // ------------------------------------------------------------------ chrome: tabs, filters, banner
  // The third value is the menu group of the tab. Tabs of one group stand together.
  const TAB_GROUPS = [['find', 'Find'], ['fix', 'Fix'], ['inv', 'Inventory'], ['ask', 'Ask devices'], ['setup', 'Setup']];
  let TABS = [['vulns', 'Vulnerabilities', 'find'], ['possible', 'Possible', 'find'], ['alerts', 'Alerts', 'find'], ['code', 'Code', 'find'], ['plan', 'Fix first', 'fix'], ['report', 'Report', 'fix'], ['devices', 'Devices', 'inv'], ['products', 'Products', 'inv'], ['groups', 'Groups', 'inv'], ['coverage', 'Coverage', 'inv'], ['live', 'Live check', 'ask'], ['checks', 'Custom checks', 'ask'], ['settings', 'Settings', 'setup'], ['api', 'API', 'setup'], ['help', 'Help', 'setup']].filter((t) => !(SNAP && (t[0] === 'settings' || t[0] === 'help' || t[0] === 'alerts' || t[0] === 'code' || t[0] === 'api' || t[0] === 'live' || t[0] === 'checks')));
  function route() {
    const h = location.hash.replace(/^#\/?/, '');
    const [tab, arg] = h.split('/');
    return { tab: TABS.some((t) => t[0] === tab) || tab === 'cve' ? tab : 'vulns', arg: arg ? decodeURIComponent(arg) : '' };
  }
  // A CVE with no confirmed match on any device, only possible ones.
  const cvePossOnly = (id) => { if (!M) return false; const vi = M.vIdx.get(id); return vi != null && !M.cveGroups[vi].length && M.cvePoss[vi].length > 0; };
  function renderTabs() {
    const r = route();
    const cur = r.tab === 'cve' ? (cvePossOnly(r.arg) ? 'possible' : 'vulns') : r.tab;
    const btn = ([k, l]) => `<button type="button" role="tab" aria-selected="${k === cur}" data-tab="${k}">${l}${k === 'alerts' && alertsOpen() ? ` <span class="tabcount" title="Critical and high alerts not marked as handled">${fmt(alertsOpen())}</span>` : ''}</button>`;
    $('#tabs').innerHTML = TAB_GROUPS.map(([g, name]) => {
      const mine = TABS.filter((t) => t[2] === g);
      return mine.length ? `<div class="tabgroup${mine.some((t) => t[0] === cur) ? ' here' : ''}" role="group" aria-label="${name}"><span class="tabgroup-name" aria-hidden="true">${name}</span><div class="tabgroup-tabs">${mine.map(btn).join('')}</div></div>` : '';
    }).join('');
    $$('#tabs button').forEach((b) => b.addEventListener('click', () => { location.hash = '#/' + b.dataset.tab; }));
  }

  function renderFilters() {
    const r = route();
    const el = $('#filters');
    if (!D || r.tab === 'settings' || r.tab === 'alerts' || r.tab === 'code' || r.tab === 'api' || r.tab === 'live' || r.tab === 'checks' || r.tab === 'help') { el.hidden = true; el.innerHTML = ''; return; }
    el.hidden = false;
    const f = state.f;
    const opt = (v, l, cur) => `<option value="${v}" ${v === cur ? 'selected' : ''}>${l}</option>`;
    el.innerHTML = `
      <label>Devices from <select id="fSrc">${opt('all', 'All sources', f.src)}${opt('sccm', 'SCCM', f.src)}${opt('intune', 'Intune', f.src)}${opt('defender', 'Defender', f.src)}${opt('nodef', 'Managed, not in Defender', f.src)}${opt('defonly', 'Defender only', f.src)}</select></label>
      <label>Platform <select id="fPlat">${opt('all', 'All', f.plat)}${opt('wc', 'Windows clients', f.plat)}${opt('ws', 'Windows servers', f.plat)}${opt('mac', 'macOS', f.plat)}${opt('ios', 'iOS and iPadOS', f.plat)}${opt('android', 'Android', f.plat)}${opt('other', 'Other', f.plat)}</select></label>
      <label title="Devices not seen for more than ${D.meta.staleDays} days are hidden unless this is ticked"><input type="checkbox" id="fStale" ${f.stale ? 'checked' : ''}> Include devices not seen in ${D.meta.staleDays} days</label>
      <label title="Adds the CVEs of the Possible tab to every count and list. They name your software, but no version could be compared."><input type="checkbox" id="fPoss" ${f.possible ? 'checked' : ''}> Include possible matches</label>
      ${accActive().length ? `<label title="CVEs and devices someone accepted as a risk until an end date. They are left out unless this is ticked."><input type="checkbox" id="fAcc" ${f.accepted ? 'checked' : ''}> Include accepted risks (${fmt(accActive().length)})</label>` : ''}`;
    const on = (id, fn) => { const el = $(id); if (el) el.addEventListener('change', (e) => { fn(e.target); AGG = null; DSTATS = null; render(); }); };
    on('#fSrc', (t) => { f.src = t.value; });
    on('#fPlat', (t) => { f.plat = t.value; });
    on('#fStale', (t) => { f.stale = t.checked; });
    on('#fPoss', (t) => { f.possible = t.checked; });
    on('#fAcc', (t) => { f.accepted = t.checked; });
  }

  function renderBanner() {
    const el = $('#banner');
    if (!D) { el.innerHTML = ''; return; }
    const parts = [];
    if (D.meta.demo) parts.push('<div class="banner info"><b>Demo data.</b> The vulnerability feeds are real. The devices are made up. Turn off demo data in Settings once SCCM, Intune or Defender are set up.</div>');
    const bad = (D.meta.sources || []).filter((s) => !s.ok);
    for (const s of bad) parts.push(`<div class="banner err"><b>${esc(s.name)} was not read in the last run.</b> ${esc(s.error)}</div>`);
    const warns = (D.meta.sources || []).flatMap((s) => (s.warnings || []).map((w) => `${s.name}: ${w}`));
    const fe = D.meta.feeds;
    if (fe.kev.error) warns.push(`CISA list: ${fe.kev.error} (last good copy used)`);
    for (const e of fe.msrc.errors || []) warns.push(`Microsoft: ${e}`);
    for (const e of fe.nvd.errors || []) warns.push(`NVD: ${e}`);
    for (const e of (fe.cveorg || {}).errors || []) warns.push(`CVE.org: ${e}`);
    if (fe.epss.error) warns.push(`EPSS: ${fe.epss.error}`);
    if (warns.length) parts.push(`<div class="banner warn"><div><b>Some data was incomplete in the last run.</b><ul class="steps">${warns.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div></div>`);
    const checks = [].concat(D.meta.checks || []);
    if (checks.length) parts.push(`<div class="banner warn"><div><b>Check these before you trust the numbers.</b><ul class="steps">${checks.map((c) => `<li>${esc(c)}</li>`).join('')}</ul></div></div>`);
    const ageH = (Date.now() - Date.parse(D.meta.generated)) / 3600000;
    if (ageH > 36) parts.push(`<div class="banner warn"><b>This data is ${Math.floor(ageH / 24)} days old.</b> Start a new run in Settings, or turn on the daily run.</div>`);
    el.innerHTML = parts.join('');
  }

  // ------------------------------------------------------------------ view: vulnerabilities
  function summaryHtml() {
    const mask = AGG.mask;
    let windows = 0; const st = {};
    for (const d of M.devices) {
      if (!mask[d.i] || d.pl !== 'Windows') continue;
      windows++; st[d.status] = (st[d.status] || 0) + 1;
    }
    const ds = DSTATS || deviceStats();
    let withKev = 0, withAny = 0;
    for (const d of M.devices) { if (!mask[d.i]) continue; const s = ds[d.i]; if (s.kev) withKev++; if (s.n) withAny++; }
    let kevCves = 0, critCves = 0, overdue = 0, pastDue = 0;
    for (const v of M.vulns) { if (!AGG.count[v.i]) continue; if (v.kev) kevCves++; if (v.sev === 'Critical') critCves++; if (v.kevDue) overdue++; if (v.od) pastDue++; }
    // Devices with a known exploited CVE, per product.
    const kp = new Map();
    for (const g of M.groups) {
      const lists = state.f.possible ? [g.ci, g.pi] : [g.ci];
      if (!lists.some((l) => l.some((c) => M.vulns[c].kev && !skipAcc(M.vulns[c])))) continue;
      const e = kp.get(g.prodL) || { name: g.prod, devs: new Set() };
      for (const d of g.devs) if (mask[d]) e.devs.add(d);
      kp.set(g.prodL, e);
    }
    const kevProducts = Array.from(kp.values()).map((e) => [e.name, e.devs.size]).filter((e) => e[1]).sort((a, b) => b[1] - a[1]);
    const hist = HIST.filter((h) => !!h.demo === !!D.meta.demo);
    const parts = ['current', 'behind1', 'behind2', 'unsupported', 'unknown'].map((k) => ({ n: st[k] || 0, label: STATUS[k].label, color: STATUS[k].color, dark: STATUS[k].dark }));
    const tile = (label, value, sub, cls, action) => `<div class="tile${action ? ' link' : ''}" ${action ? `data-action="${action}" tabindex="0" role="button"` : ''}><div class="label">${label}</div><div class="value">${value}</div>${sub ? `<div class="delta ${cls || ''}">${sub}</div>` : ''}</div>`;
    const prev = hist.length > 1 ? hist[hist.length - 2] : null;
    const delta = (cur, old, upIsBad) => {
      if (old == null) return '';
      const d = cur - old;
      if (!d) return 'No change since the last run';
      return `<span class="delta ${(d > 0) === upIsBad ? 'bad' : 'good'}">${d > 0 ? '+' : ''}${fmt(d)} since the last run</span>`;
    };
    return `
    <div class="hero-row">
      <div class="card hero">
        <div class="label">Devices with a known exploited vulnerability</div>
        <div class="value">${fmt(withKev)}</div>
        <div class="of">of ${fmt(AGG.maskN)} devices in view (${pct(withKev, AGG.maskN)}%)</div>
        ${prev ? `<div>${delta(D.meta.summary.kevDevices, prev.kevDevices, true)}</div>` : ''}
        ${sparkline(hist.map((h) => h.kevDevices))}
        ${kevProducts.length ? `<div class="hero-sub">Top products behind it</div>${barList(kevProducts, AGG.maskN, 'kevprod', null, 4)}` : ''}
      </div>
      <div class="card">
        <div class="tiles">
          ${tile('Devices with any vulnerability', fmt(withAny), `${pct(withAny, AGG.maskN)}% of devices in view`)}
          ${tile('Known exploited CVEs present', fmt(kevCves), 'Click to list them', '', 'kev')}
          ${tile('Past the CISA due date', fmt(overdue), overdue ? 'Known exploited, due date passed' : 'None overdue', overdue ? 'bad' : 'good', 'kev')}
          ${tile('Past your fix-time target', fmt(pastDue), pastDue ? 'Click to list them' : 'None past due', pastDue ? 'bad' : 'good', 'due')}
          ${tile('Critical CVEs present', fmt(critCves), 'Click to list them', '', 'crit')}
          ${tile('Windows devices up to date', `${pct(st.current || 0, windows)}%`, `${fmt(st.current || 0)} of ${fmt(windows)}`)}
        </div>
        <div class="section"><h3>Windows patch status</h3>${segBar(parts, windows, 'Windows patch status')}</div>
      </div>
    </div>`;
  }

  function renderVulns(view) {
    if (!AGG) aggregate();
    if (!DSTATS) deviceStats();
    const f = state.v;
    const rows = M.vulns.filter(vulnPasses);
    const get = {
      id: (v) => v.id, t: (v) => v.t || '', sev: (v) => 5 - SEV_ORDER.indexOf(v.sev), cvss: (v) => v.cvss, epss: (v) => v.epss,
      kev: (v) => (v.kev ? 2 : v.x ? 1 : 0) * 10 + (v.kevDue ? 1 : 0), devices: (v) => AGG.count[v.i], risk: (v) => AGG.count[v.i] * v.w,
      found: (v) => AGG.df[v.i] - AGG.vd[v.i], pub: (v) => v.pub || '',
      prodc: (v) => (v.prod || '').toLowerCase(), kevd: (v) => (v.kev ? v.kev.d : '9999'), kbs: (v) => (v.kb || []).length,
      fs: (v) => v.fs || '9999', open: (v) => (v.open == null ? -1 : v.open), due: (v) => v.due || '9999',
    };
    const [sk, sd] = state.sort.vulns;
    sortRows(rows, sk, sd, get);
    const prodNames = Array.from(new Set(M.groups.filter((g) => g.devs.length && g.ci.length).map((g) => g.prod))).sort((a, b) => a.localeCompare(b));
    const shown = rows.slice(0, state.limit.vulns);
    const nPoss = possModel().length;
    const foundCell = (v) => {
      const fb = [];
      if (AGG.both[v.i]) fb.push(`Both ${fmt(AGG.both[v.i])}`);
      if (AGG.vd[v.i]) fb.push(`Bworld Secure ${fmt(AGG.vd[v.i])}`);
      if (AGG.df[v.i]) fb.push(`Defender ${fmt(AGG.df[v.i])}`);
      return `<td class="nowrap muted">${fb.join(' · ')}</td>`;
    };
    const prodCol = visibleCols('vulns', [{ k: 'id' }, { k: 'prodc', off: true }]).length > 1;
    const cols = [
      { k: 'id', h: 'CVE', td: (v) => `<td class="mono nowrap">${esc(v.id)}</td>` },
      { k: 't', h: 'Vulnerability', td: (v) => `<td class="title">${esc(v.t || '(no title in the feeds)')}${v.prod && !prodCol ? `<div class="muted">${esc(v.prod)}</div>` : ''}</td>` },
      { k: 'prodc', h: 'Product', off: true, td: (v) => `<td>${esc(v.prod)}</td>` },
      { k: 'sev', h: 'Severity', td: (v) => `<td>${sevHtml(v.sev)}</td>` },
      { k: 'cvss', h: 'CVSS', num: true, td: (v) => `<td class="num">${v.cvss != null ? v.cvss.toFixed(1) : '-'}</td>` },
      { k: 'epss', h: 'EPSS', num: true, title: 'Chance of exploitation in the next 30 days', td: (v) => `<td class="num">${epssHtml(v)}</td>` },
      { k: 'kev', h: 'Exploitation', td: (v) => `<td>${exploitHtml(v)}</td>` },
      { k: 'kevd', h: 'CISA due date', off: true, td: (v) => `<td class="nowrap">${v.kev ? esc(v.kev.d) : ''}</td>` },
      { k: 'devices', h: 'Devices', num: true, title: 'Click a count to see the devices and breakdowns', td: (v) => `<td class="num"><a href="#/cve/${encodeURIComponent(v.id)}">${fmt(AGG.count[v.i])}</a></td>` },
      { k: 'found', h: 'Found by', title: 'Bworld Secure matching, Defender, or both', td: foundCell },
      { k: 'risk', h: 'Priority', num: true, title: 'Devices x weight. Weight: known exploited +10, exploited +6, severity (Critical 4, High 2, Medium 1, Low 0.5), EPSS x 5', td: (v) => `<td class="num">${fmt(Math.round(AGG.count[v.i] * v.w))}</td>` },
      { k: 'kbs', h: 'Microsoft KBs', off: true, td: (v) => `<td>${(v.kb || []).map((k) => 'KB' + esc(k)).join(', ')}</td>` },
      { k: 'pub', h: 'Published', td: (v) => `<td class="nowrap">${esc((v.pub || '').slice(0, 10))}</td>` },
      { k: 'fs', h: 'Open since', off: true, title: 'The first run that found it on a device', td: (v) => `<td class="nowrap">${esc(v.fs || '')}</td>` },
      { k: 'open', h: 'Days open', num: true, title: 'Days since a run first found it on a device', td: (v) => `<td class="num">${v.open == null ? '' : fmt(v.open)}</td>` },
      { k: 'due', h: 'Due', title: 'Open since plus your fix-time target for its severity, or the CISA due date if that is sooner', td: (v) => `<td class="nowrap${v.od ? ' late' : ''}">${esc(v.due || '')}${v.od ? ' · past due' : ''}</td>` },
    ];
    const sevBox = SEV_ORDER.map((s) => `<label><input type="checkbox" data-sev="${s}" ${f.sev.has(s) ? 'checked' : ''}> ${s}</label>`).join('');
    view.innerHTML = summaryHtml() + `<div class="two-col">${changesHtml()}${typeStripHtml()}</div>` + `
      <div class="card" id="vulnList">
        <div class="card-head"><h2>Vulnerabilities on your devices</h2><span class="sub">${fmt(rows.length)} shown. Click a device count for the affected devices.${nPoss ? ` <a href="#/possible" id="vPossLink">${fmt(nPoss)} possible ${nPoss === 1 ? 'match' : 'matches'}</a> not counted here.` : ''}</span><span class="spacer"></span>
          ${colsBtn('vulns')} <button class="ghost" id="vExport" type="button">Export CSV</button></div>
        <div class="filters inner">
          <label>Search <input type="search" id="vQ" value="${esc(f.q)}" placeholder="CVE, title or product"></label>
          <label>Product <input type="search" id="vProd" list="prodList" value="${esc(f.prod)}" placeholder="All products"></label>
          <datalist id="prodList">${prodNames.map((p) => `<option value="${esc(p)}">`).join('')}</datalist>
          <span class="sevset">${sevBox}</span>
          <label><input type="checkbox" id="vKev" ${f.kev ? 'checked' : ''}> Known exploited only</label>
          <label><input type="checkbox" id="vX" ${f.exploited ? 'checked' : ''}> Any exploitation</label>
          <label><input type="checkbox" id="vDue" ${f.due ? 'checked' : ''}> Past due only</label>
          ${f.soon ? `<label><input type="checkbox" id="vSoon" checked> Due in the next ${f.soon} days</label>` : ''}
          ${f.since ? `<label><input type="checkbox" id="vSince" checked> New since ${esc(f.since)}</label>` : ''}
          <label>Found by <select id="vFound">${[['all', 'Anyone'], ['vd', 'Bworld Secure only'], ['df', 'Defender only'], ['both', 'Both']].map(([k, l]) => `<option value="${k}" ${f.found === k ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
        </div>
        ${tableHtml('vulns', cols, shown, (v) => `data-cve="${esc(v.id)}"`, 'No vulnerabilities match these filters.')}
        ${moreHtml('vulns', shown.length, rows.length)}
      </div>`;
    fitSegLabels(view); wireTips(view);
    const rr = () => renderVulns(view);
    wireSort(view, 'vulns', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-cve]', (tr) => { location.hash = '#/cve/' + encodeURIComponent(tr.dataset.cve); });
    let qt;
    $('#vQ', view).addEventListener('input', (e) => { clearTimeout(qt); qt = setTimeout(() => { f.q = e.target.value.trim(); keepFocus('#vQ', rr); }, 250); });
    $('#vProd', view).addEventListener('change', (e) => { f.prod = e.target.value.trim(); AGG = null; DSTATS = null; rr(); });
    $$('[data-sev]', view).forEach((c) => c.addEventListener('change', () => { if (c.checked) f.sev.add(c.dataset.sev); else f.sev.delete(c.dataset.sev); rr(); }));
    $('#vKev', view).addEventListener('change', (e) => { f.kev = e.target.checked; rr(); });
    $('#vX', view).addEventListener('change', (e) => { f.exploited = e.target.checked; rr(); });
    $('#vDue', view).addEventListener('change', (e) => { f.due = e.target.checked; if (f.due) f.soon = 0; rr(); });
    if ($('#vSince', view)) $('#vSince', view).addEventListener('change', () => { f.since = ''; rr(); });
    if ($('#vSoon', view)) $('#vSoon', view).addEventListener('change', () => { f.soon = 0; rr(); });
    $('#chgDays', view).addEventListener('change', (e) => { state.chg = +e.target.value; if (f.since) f.since = isoDaysAgo(state.chg); rr(); });
    $$('[data-chg]', view).forEach((t) => {
      const go = () => { if (t.dataset.chg === 'new') { f.since = isoDaysAgo(state.chg); f.due = false; } else { f.due = true; f.since = ''; } rr(); $('#vulnList', view).scrollIntoView(); };
      t.addEventListener('click', go); t.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    });
    $$('#typeCard tr[data-plat]', view).forEach((tr) => {
      const go = () => { state.f.plat = tr.dataset.plat; AGG = null; DSTATS = null; render(); };
      tr.addEventListener('click', go); tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    });
    $('#vFound', view).addEventListener('change', (e) => { f.found = e.target.value; rr(); });
    $$('[data-action]', view).forEach((t) => {
      const go = () => { const a = t.dataset.action; if (a === 'kev') { f.kev = true; } else if (a === 'due') { f.due = true; } else { f.sev = new Set(['Critical']); } rr(); $('.card-head h2', view).scrollIntoView(); };
      t.addEventListener('click', go); t.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    });
    $$('[data-m="kevprod"]', view).forEach((t) => {
      const go = () => { f.prod = t.dataset.v; f.kev = true; AGG = null; DSTATS = null; rr(); $('.card-head h2', view).scrollIntoView(); };
      t.addEventListener('click', go); t.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    });
    $('#vExport', view).addEventListener('click', () => csvDownload(`vulnerabilities-${today}.csv`,
      ['CVE', 'Title', 'Product', 'Severity', 'CVSS', 'EPSS', 'Known exploited', 'CISA due', 'Exploited', 'Devices', 'Found by both', 'Bworld Secure only', 'Defender only', 'Priority', 'KBs', 'Published', 'Open since', 'Days open', 'Due', 'Past due'],
      rows.map((v) => [v.id, v.t, v.prod, v.sev, v.cvss, v.epss, v.kev ? 'Yes' : 'No', v.kev ? v.kev.d : '', v.x ? 'Yes' : 'No', AGG.count[v.i], AGG.both[v.i], AGG.vd[v.i], AGG.df[v.i], Math.round(AGG.count[v.i] * v.w), (v.kb || []).map((k) => 'KB' + k).join(' '), (v.pub || '').slice(0, 10), v.fs || '', v.open == null ? '' : v.open, v.due || '', v.od ? 'Yes' : 'No'])));
  }

  function keepFocus(sel, fn) {
    const el = $(sel); const pos = el ? el.selectionStart : null;
    fn();
    const n = $(sel); if (n) { n.focus(); if (pos != null) n.setSelectionRange(pos, pos); }
  }

  // ------------------------------------------------------------------ view: one CVE with breakdowns
  const MEASURES = [
    { k: 'src', label: 'Source', val: (d) => [srcLabel(d)] },
    { k: 'os', label: 'OS and build', val: (d) => [d.osLabel] },
    { k: 'patch', label: 'OS patch status', val: (d) => [(STATUS[d.status] || STATUS.none).label], order: Object.values(STATUS).map((s) => s.label) },
    { k: 'model', label: 'Model', val: (d) => [d.m || 'Unknown'] },
    { k: 'seen', label: 'Last seen', val: (d) => [seenBucket(d)], order: ['Today', '1 to 7 days', '8 to 30 days', 'Over 30 days', 'Unknown'] },
    { k: 'user', label: 'Primary user', val: (d) => [d.u || 'None'] },
    { k: 'site', label: 'Site', val: (d) => [d.site || 'Unknown'] },
    { k: 'dept', label: 'Department', val: (d) => [d.dept || 'Unknown'] },
    { k: 'coll', label: 'SCCM collection', val: (d) => (d.coll.length ? d.coll : [d.src.includes('sccm') ? 'No custom collection' : 'Not in SCCM']) },
    { k: 'found', label: 'Found by', val: null, order: ['Both', 'Bworld Secure only', 'Defender only'] },
  ];
  const FOUND = { 1: 'Bworld Secure only', 2: 'Defender only', 3: 'Both' };

  // ------------------------------------------------------------------ fix guides
  // "Get the fix": where to download the exact fix and how to install it. Links only, nothing is installed from here.
  const extLink = (url, text) => /^https?:\/\//i.test(String(url || '')) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : '';
  const cmd = (s) => `<code class="cmd">${esc(s)}</code>`;
  // Official download pages and silent-install commands for common third-party apps.
  const APP_GUIDES = [
    { re: /microsoft 365|office 365|365 apps/i, name: 'Microsoft 365 Apps', url: 'https://learn.microsoft.com/officeupdates/update-history-microsoft365-apps-by-date', linkText: 'Microsoft 365 Apps update history (latest builds per channel)',
      steps: (ver) => [
        `Microsoft 365 Apps updates itself from Microsoft. There is no file to download. The update history page lists the current build for each channel.`,
        `To update one device now, in an administrator command prompt run ${cmd('"C:\\Program Files\\Common Files\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe" /update user')}`,
        'Check: in any Office app, <b>File &gt; Account &gt; About</b> shows the new build.',
      ],
      ways: [
        'By itself: with default settings each device gets the new build from Microsoft within days. Nothing to deploy.',
        '<b>SCCM:</b> turn on Microsoft 365 Apps updates in the software update point. Then deploy the "Microsoft 365 Apps Update" for your channel from <b>All Software Updates</b>.',
        '<b>Intune:</b> set the update channel and an update deadline with a settings catalog policy for Microsoft Office.',
        'Group Policy: set <b>Update Deadline</b> and <b>Update Channel</b> in the Office administrative templates.',
      ] },
    { re: /chrome(?!.*remote)/i, name: 'Google Chrome', url: 'https://chromeenterprise.google/download/', file: 'the Chrome Enterprise MSI (64-bit)', cmd: 'msiexec /i googlechromestandaloneenterprise64.msi /qn /norestart' },
    { re: /firefox/i, name: 'Mozilla Firefox', url: 'https://www.mozilla.org/firefox/enterprise/', file: 'the Firefox MSI (ESR if you run ESR)', cmd: 'msiexec /i "Firefox Setup <version>.msi" /qn' },
    { re: /microsoft edge|^edge$/i, name: 'Microsoft Edge', url: 'https://www.microsoft.com/edge/business/download', file: 'the Edge for Business MSI (x64)', cmd: 'msiexec /i MicrosoftEdgeEnterpriseX64.msi /qn /norestart' },
    { re: /7-?zip/i, name: '7-Zip', url: 'https://www.7-zip.org/download.html', file: 'the 64-bit x64 .msi', cmd: 'msiexec /i 7z<version>-x64.msi /qn' },
    { re: /notepad\+\+/i, name: 'Notepad++', url: 'https://notepad-plus-plus.org/downloads/', file: 'the 64-bit installer', cmd: 'npp.<version>.Installer.x64.exe /S' },
    { re: /winrar/i, name: 'WinRAR', url: 'https://www.win-rar.com/download.html', file: 'the 64-bit installer', cmd: 'winrar-x64-<version>.exe /S' },
    { re: /vlc/i, name: 'VLC media player', url: 'https://www.videolan.org/vlc/download-windows.html', file: 'the 64-bit .msi', cmd: 'msiexec /i vlc-<version>-win64.msi /qn' },
    { re: /acrobat reader|adobe reader|reader dc/i, name: 'Adobe Acrobat Reader', url: 'https://get.adobe.com/reader/enterprise/', file: 'the enterprise installer for your language', cmd: 'AcroRdrDCx64<version>_en_US.exe /sAll /rs /msi EULA_ACCEPT=YES' },
    { re: /zoom/i, name: 'Zoom Workplace', url: 'https://zoom.us/download?os=win', file: 'the IT admin MSI (64-bit)', cmd: 'msiexec /i ZoomInstallerFull.msi /qn /norestart' },
    { re: /putty/i, name: 'PuTTY', url: 'https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html', file: 'the 64-bit x86 .msi', cmd: 'msiexec /i putty-64bit-<version>-installer.msi /qn' },
    { re: /winscp/i, name: 'WinSCP', url: 'https://winscp.net/eng/download.php', file: 'the installation package', cmd: 'WinSCP-<version>-Setup.exe /VERYSILENT /ALLUSERS /NORESTART' },
    { re: /^git\b|git for windows/i, name: 'Git for Windows', url: 'https://git-scm.com/download/win', file: 'the 64-bit standalone installer', cmd: 'Git-<version>-64-bit.exe /VERYSILENT /NORESTART' },
    { re: /wireshark/i, name: 'Wireshark', url: 'https://www.wireshark.org/download.html', file: 'the Windows x64 installer', cmd: 'Wireshark-<version>-x64.exe /S' },
    { re: /keepass/i, name: 'KeePass', url: 'https://keepass.info/download.html', file: 'the installer', cmd: 'KeePass-<version>-Setup.exe /VERYSILENT' },
    { re: /filezilla/i, name: 'FileZilla Client', url: 'https://filezilla-project.org/download.php?type=client', file: 'the 64-bit Windows installer', cmd: 'FileZilla_<version>_win64-setup.exe /S' },
    { re: /node\.?js/i, name: 'Node.js', url: 'https://nodejs.org/en/download', file: 'the Windows x64 .msi (LTS)', cmd: 'msiexec /i node-v<version>-x64.msi /qn' },
    { re: /python/i, name: 'Python', url: 'https://www.python.org/downloads/windows/', file: 'the Windows installer (64-bit)', cmd: 'python-<version>-amd64.exe /quiet InstallAllUsers=1 PrependPath=1' },
    { re: /java|jre|jdk/i, name: 'Java', url: 'https://www.oracle.com/java/technologies/downloads/', file: 'the Windows x64 installer', cmd: 'jre-<version>-windows-x64.exe /s', note: 'Oracle Java needs a paid licence for business use. Check this before you deploy it.' },
  ];
  const appGuide = (prod) => APP_GUIDES.find((a) => a.re.test(String(prod || '')));

  // Products that the vendor retired. No newer version exists, so the fix is to remove them.
  // Keep id and re the same as $script:VdRetired in lib\Common.ps1. A unit test compares the two.
  const TEAMS_SWEEP = "Get-ChildItem C:\\Users -Directory -Force | ForEach-Object { $t = Join-Path $_.FullName 'AppData\\Local\\Microsoft\\Teams'; if (Test-Path (Join-Path $t 'Update.exe')) { Remove-Item $t -Recurse -Force } }";
  const RETIRED = [
    { id: 'teams-classic', re: /teams classic|classic teams|teams \(classic\)|teams machine-wide installer/i, why: 'Microsoft retired classic Teams. It stopped working on 2025-07-01. The new Microsoft Teams replaces it.',
      links: [['https://learn.microsoft.com/microsoftteams/teams-classic-client-uninstall', 'Microsoft: uninstall classic Teams'], ['https://learn.microsoft.com/microsoftteams/scripts/powershell-script-deployment-cleanup', 'Microsoft: cleanup script for one user'], ['https://learn.microsoft.com/microsoftteams/teams-classic-client-end-of-availability', 'Microsoft: end of classic Teams']],
      steps: () => [
        'Classic Teams stopped working on 2025-07-01. There is no newer version to install. Remove it. The new Microsoft Teams stays.',
        `Look where it is. A device can hold classic Teams in two places: <b>Teams Machine-Wide Installer</b> in <b>Installed apps</b>, and one copy for each user profile in ${cmd('C:\\Users\\<name>\\AppData\\Local\\Microsoft\\Teams')}. A copy in the profile of a person who no longer signs in is the usual leftover. The new Teams removes classic Teams only when that person signs in. The check set <b>Classic Teams leftovers</b> on the <b>Custom checks</b> tab finds both on a list of devices.`,
        `Remove <b>Teams Machine-Wide Installer</b> first. If it stays, it puts classic Teams back for each new user. Run ${cmd('MsiExec.exe -x {731F6BAA-A986-45A4-8936-7C3AAAAA760B} /quiet')} for the 64-bit installer, or ${cmd('MsiExec.exe -x {39AF0813-FA7B-4860-ADBE-93B9B214B914} /quiet')} for the 32-bit installer.`,
        `Remove the copy in each user profile. Run this in PowerShell as the SYSTEM account: ${cmd(TEAMS_SWEEP)} It deletes the classic Teams folder of every profile that has one. It does not touch the new Teams. Microsoft says that a deletion by hand can leave small files behind.`,
        'For a person who still signs in, the cleanup script from Microsoft does the same in the session of that person. The link is above.',
        'Test on one device first. Check: run <b>Classic Teams leftovers</b> again and both checks say Pass. The next run no longer lists the device. Defender reads its devices on its own schedule, so its list can change later than yours.',
      ],
      ways: [
        '<b>SCCM:</b> run both commands with <b>Run Script</b>, or with a package that runs as SYSTEM. Use <b>Copy names</b> above to make the collection.',
        '<b>Intune:</b> add the PowerShell command as a platform script in <b>Devices &gt; Scripts and remediations</b>, and run it in the system context. Add the uninstall command of Teams Machine-Wide Installer to the same script.',
        'Any other tool: run both commands as SYSTEM on each device.',
      ] },
    { id: 'flash', re: /flash player/i, why: 'Adobe ended Flash Player on 2020-12-31. Nothing replaces it.',
      links: [['https://www.adobe.com/products/flashplayer/end-of-life.html', 'Adobe: Flash Player end of life']],
      extra: () => [`Adobe has a tool that removes it. Run ${cmd('uninstall_flash_player.exe -uninstall')}. The Adobe page has the download.`, 'The Flash Player that came with Windows is removed by the Windows update KB4577586.'] },
    { id: 'shockwave', re: /shockwave player/i, why: 'Adobe ended Shockwave Player on 2019-04-09. Nothing replaces it.' },
    { id: 'silverlight', re: /silverlight/i, why: 'Microsoft ended Silverlight on 2021-10-12. Nothing replaces it.' },
    { id: 'quicktime', re: /quicktime/i, why: 'Apple ended QuickTime for Windows in 2016. Nothing replaces it.' },
    { id: 'skype', re: /^(?!.*business).*\bskype\b/i, why: 'Microsoft retired Skype on 2025-05-05. Microsoft Teams replaces it.' },
  ];
  const retiredOf = (prod) => RETIRED.find((r) => r.re.test(String(prod || '')));
  const retiredGroup = (g) => (g && g.k !== 'os' ? retiredOf(g.prod) : null);
  const fixText = (g) => { const r = retiredGroup(g); return r ? `Remove it. ${r.why}` : g.fix || 'Update the affected software'; };
  const retiredSteps = (r) => [
    `${esc(r.why)} There is no newer version to install. Remove it.`,
    ...(r.extra ? r.extra() : []),
    'Remove it on one device first, in <b>Settings &gt; Apps &gt; Installed apps</b>. Make sure that nothing you use still needs it.',
    'Check: the app is gone from <b>Installed apps</b>, and the next run no longer lists the device.',
  ];
  const RETIRED_WAYS = [
    '<b>SCCM:</b> deploy the application with the purpose <b>Uninstall</b>, or a package that runs the uninstall command.',
    '<b>Intune:</b> assign the app with the intent <b>Uninstall</b>, or run the uninstall command with a platform script.',
    'Any other tool: run the uninstall command of the vendor on each device.',
  ];

  function kbFileList(kb) {
    const files = ((D.meta || {}).kbFiles || {})[kb];
    if (!files || !files.length) return '';
    return `<div class="sub">Files from your SCCM update catalog. Pick the line for your Windows version and processor (x64 or ARM64):</div><ul class="files">${files.map((t) =>
      `<li><span class="muted">${esc(t.t)}</span><br>${(t.f || []).map((f) => extLink(f[1], f[0])).filter(Boolean).join('<br>')}</li>`).join('')}</ul>`;
  }

  function fixGuide(g, cveId) {
    const nvd = cveId ? extLink(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`, `NVD page for ${cveId}`) : '';
    let links = [], steps = [], ways = [];
    const isWin = g.k === 'os' ? /windows/i.test(g.l) : /^windows/i.test(String(g.prod || ''));
    const ret = retiredGroup(g);
    if (ret) {
      for (const l of ret.links || []) links.push(extLink(l[0], l[1]));
      if (nvd) links.push(nvd);
      if (g.k === 'dfd') links.push(extLink('https://security.microsoft.com/security-recommendations', 'Defender security recommendations'));
      return guideHtml(links, ret.steps ? ret.steps() : retiredSteps(ret), '', ret.ways || RETIRED_WAYS, true);
    }
    if ((g.k === 'os' || g.k === 'kb') && g.kb) {
      const kb = g.kb;
      links.push(extLink(`https://www.catalog.update.microsoft.com/Search.aspx?q=KB${kb}`, `Microsoft Update Catalog: KB${kb}`));
      links.push(extLink(`https://support.microsoft.com/help/${kb}`, `KB${kb} article and release notes`));
      const files = kbFileList(kb);
      if (isWin) {
        steps = [
          `Download KB${kb}. ${files ? 'Use a file link below, or open' : 'Open'} the Update Catalog link and select <b>Download</b> on the row for ${esc(g.k === 'os' ? g.l : g.prod)} and your processor (x64 or ARM64).`,
          `If the catalog lists more than one .msu file for that row, save all of them in one folder, for example ${cmd('C:\\Patches')}.`,
          `Test on one device first. In an administrator command prompt, run ${cmd(`DISM /Online /Add-Package /PackagePath:C:\\Patches\\<file name>.msu`)}`,
          g.rs === false ? 'No restart is needed.' : 'Restart the device.',
          `Check: run ${cmd('winver')} and confirm the build is the one in the fix line above, or later.`,
        ];
        ways = [
          `<b>SCCM:</b> in <b>Software Library &gt; Software Updates &gt; All Software Updates</b>, search for <b>${kb}</b>. Add it to a software update group and deploy it to your collection.`,
          `<b>Intune:</b> an update ring installs it by itself after the ring's wait. To install it sooner, create an expedited quality update policy in <b>Devices &gt; Windows updates &gt; Quality updates</b>.`,
          `<b>WSUS:</b> search for <b>KB${kb}</b> in <b>Updates</b> and approve it for your computer group.`,
          'Windows Update or Windows Autopatch: nothing to deploy. Each device installs it at its next scan. To start now, select <b>Settings &gt; Windows Update &gt; Check for updates</b>.',
          'Any other tool: copy the .msu file to the devices and run the DISM command from the steps above.',
        ];
      } else {
        steps = [
          `Download KB${kb} from the Update Catalog link${files ? ' or a file link below' : ''}. Pick the row for ${esc(g.prod)} and your processor.`,
          `Install it the way the KB article says. Common silent commands: .msu ${cmd('wusa.exe <file>.msu /quiet /norestart')}, .msp ${cmd('msiexec /p <file>.msp /qn /norestart')}, .exe ${cmd('<file>.exe /quiet /norestart')}.`,
          'Test on one device first, then restart it if the KB article says a restart is needed.',
        ];
        ways = [
          `<b>SCCM:</b> in <b>Software Library &gt; Software Updates &gt; All Software Updates</b>, search for <b>${kb}</b>. Add it to a software update group and deploy it to your collection.`,
          `<b>WSUS:</b> search for <b>KB${kb}</b> in <b>Updates</b> and approve it for your computer group.`,
          'Microsoft Update: devices that have <b>Receive updates for other Microsoft products</b> turned on install it by themselves.',
          'Intune: add the downloaded file as a Windows app (Win32) with the silent command from the steps above, and assign it to a group.',
          'Any other tool: copy the file to the devices and run the silent command from the steps above.',
        ];
      }
      return guideHtml(links, steps, files + ((D.meta || {}).kbFilesError ? `<div class="sub">Direct file links could not be read from SCCM: ${esc(D.meta.kbFilesError)}</div>` : ''), ways);
    }
    if (g.k === 'os' && isWin) {
      links.push(extLink('https://learn.microsoft.com/windows/release-health/', 'Windows release health: supported versions'));
      steps = [g.st === 'unsupported' ? 'This Windows version no longer gets security updates. Upgrade it to a supported version.' : 'Install the latest monthly cumulative update for this Windows version.'];
      ways = g.st === 'unsupported'
        ? ['<b>SCCM:</b> deploy a feature update, or an in-place upgrade task sequence.', '<b>Intune:</b> create a feature update policy in <b>Devices &gt; Windows updates &gt; Feature updates</b>.', '<b>WSUS:</b> approve the feature update for your computer group.', 'By hand: run Setup from the Windows installation media and keep files and apps.']
        : ['<b>SCCM:</b> deploy this month\'s cumulative update in a software update group.', '<b>Intune:</b> an update ring installs it by itself after the ring\'s wait.', '<b>WSUS:</b> approve this month\'s cumulative update for your computer group.', 'Windows Update: select <b>Settings &gt; Windows Update &gt; Check for updates</b>.'];
      return guideHtml(links, steps, '', ways);
    }
    if (g.k === 'os') {
      links.push(extLink('https://support.apple.com/100100', 'Apple security releases'));
      steps = [`Update ${esc(g.l)} in <b>Settings &gt; General &gt; Software Update</b>, or push an update policy from your device management tool, for example Intune.`];
      return guideHtml(links, steps, '');
    }
    if (g.k === 'dfd' && /^windows/i.test(String(g.prod || ''))) {
      links.push(extLink('https://security.microsoft.com/security-recommendations', 'Defender security recommendations'));
      steps = ['Install the latest monthly cumulative update for this Windows version. The device panel lists the exact KB when SCCM or Intune reports the build.'];
      ways = ['<b>SCCM:</b> deploy this month\'s cumulative update in a software update group.', '<b>Intune:</b> an update ring installs it by itself after the ring\'s wait.', '<b>WSUS:</b> approve this month\'s cumulative update for your computer group.', 'Windows Update: select <b>Settings &gt; Windows Update &gt; Check for updates</b>.'];
      return guideHtml(links, steps, '', ways);
    }
    const a = appGuide(g.prod);
    const ver = (String(g.fix || '').match(/to ([\w.\-]+) or later/) || [])[1];
    if (a && a.steps) {
      links.push(extLink(a.url, a.linkText || `${a.name} page`));
      steps = a.steps(ver);
      ways = a.ways || [];
    } else if (a) {
      links.push(extLink(a.url, `Official ${a.name} download page`));
      steps = [
        `Download ${esc(a.file)}${ver ? `, version <b>${esc(ver)}</b> or later` : ', latest version'}.`,
        `Test on one device. In an administrator command prompt, run ${cmd(a.cmd)}${a.cmd.includes('<version>') ? ' (put the real file name in place of the &lt;version&gt; part)' : ''}.`,
        `Check: <b>Settings &gt; Apps &gt; Installed apps</b> shows ${esc(a.name)} ${ver ? esc(ver) + ' or later' : 'at the new version'}.`,
      ];
      if (a.note) steps.push(esc(a.note));
      ways = [
        '<b>SCCM:</b> create an application with this file and command, and deploy it to your collection.',
        '<b>Intune:</b> add the file as a Windows app (Win32) with the same command, and assign it to a group.',
        'Any other tool (for example PDQ Deploy or a script): run the same command on each device.',
      ];
    } else {
      steps = [
        `Get ${ver ? `version <b>${esc(ver)}</b> or later` : 'the latest version'} of ${esc(g.prod)} from the vendor's website.${nvd ? ' The NVD page lists the vendor advisory and download links.' : ''}`,
        'Test on one device first.',
      ];
      ways = [
        '<b>SCCM:</b> create an application with the vendor\'s installer and its silent command, and deploy it to your collection.',
        '<b>Intune:</b> add the installer as a Windows app (Win32) with the same command, and assign it to a group.',
        'Any other tool: run the vendor\'s silent install command on each device.',
      ];
      if (nvd) links.push(nvd);
    }
    if (g.k === 'dfd') links.push(extLink('https://security.microsoft.com/security-recommendations', 'Defender security recommendations'));
    return guideHtml(links, steps, '', ways);
  }

  function guideHtml(links, steps, extra, ways, remove) {
    links = links.filter(Boolean);
    const many = ways && ways.length ? `<div class="ways"><b>${remove ? 'Remove it from many devices.</b> Use the tool that manages them:' : 'Install it on many devices.</b> Use the tool that patches them:'}<ul>${ways.map((s) => `<li>${s}</li>`).join('')}</ul></div>` : '';
    return `<details class="howto"><summary>Get the fix</summary>
      ${links.length ? `<div class="links">${links.join(' · ')}</div>` : ''}${extra || ''}
      <ol class="steps">${steps.map((s) => `<li>${s}</li>`).join('')}</ol>${many}</details>`;
  }

  // "Copy computer names": the names in the list, one per line, ready to import into an SCCM collection.
  async function copyNames(names, msgEl) {
    const list = [...new Set(names.filter(Boolean).map(String))].sort((a, b) => a.localeCompare(b));
    const text = list.join('\r\n');
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (e) {
      const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); try { ok = document.execCommand('copy'); } catch (e2) { ok = false; } ta.remove();
    }
    if (msgEl) msgEl.textContent = ok ? `Copied ${fmt(list.length)} computer ${list.length === 1 ? 'name' : 'names'}.` : 'Could not copy. Use Export CSV instead.';
  }
  // "Detection script": a PowerShell file that checks named computers for one CVE. It only reads.
  function detectRules(v) {
    const osKb = (D.meta || {}).osKb || {};
    const of = v.of && Object.keys(v.of).length ? v.of : null;
    const ok = {};
    if (of) for (const fk of Object.keys(of)) if (osKb[fk]) ok[fk] = osKb[fk];
    const ar = (v.ar || []).filter((a) => a && (a.n || []).length).map((a) => ({ k: a.k, n: a.n, r: a.r || [] }));
    const df = (v.df || []).filter((d) => d && d.p).map((d) => ({ p: d.p, v: d.v || [] }));
    const on = v.on && Object.keys(v.on).length ? v.on : null;
    if (on) for (const fk of Object.keys(on)) if (osKb[fk]) ok[fk] = osKb[fk];
    const kb = of || on ? [] : (v.kb || []).map(String);
    if (!of && !on && !ar.length && !df.length && !kb.length) return null;
    return { of, on, ok, ar, df, kb, pr: v.prod || 'the affected product' };
  }
  const detectName = (v) => `Detect-${String(v.id).replace(/[^A-Za-z0-9-]/g, '_')}.ps1`;
  function detectDownload(v, rules) {
    const clean = (s) => String(s == null ? '' : s).replace(/<#|#>/g, '').replace(/\s+/g, ' ').trim();
    const made = D.meta && D.meta.generated ? new Date(D.meta.generated).toLocaleString() : 'an unknown date';
    const id = String(v.id).replace(/[^A-Za-z0-9-]/g, '_');
    const text = window.BWS_DETECT.replace(/__RULES__/g, () => JSON.stringify(rules)).replace(/__CVE__/g, () => id)
      .replace(/__TITLE__/g, () => clean(v.t) || id).replace(/__MADE__/g, () => made).replace(/\r?\n/g, '\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + text], { type: 'text/plain' })); a.download = detectName(v);
    document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  // The same rules as VBScript statements, for the .vbs version of the script.
  const vbsStr = (s) => '"' + String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/"/g, '""') + '"';
  function detectVbsRules(r) {
    const L = [`Pr = ${vbsStr(r.pr)}`];
    const five = (x) => [0, 1, 2, 3, 4].map((i) => vbsStr((x || [])[i])).join(', ');
    if (r.of || r.on) L.push('HasOs = True');
    for (const [fk, u] of Object.entries(r.of || {})) { const n = parseInt(u, 10); if (isFinite(n)) L.push(`AddOf ${vbsStr(fk)}, ${n}`); }
    for (const [fk, rs] of Object.entries(r.on || {})) for (const x of [].concat(rs || [])) if (Array.isArray(x)) L.push(`AddOn ${vbsStr(fk)}, ${five(x)}`);
    for (const [fk, kb] of Object.entries(r.ok || {})) L.push(`AddOk ${vbsStr(fk)}, ${vbsStr(kb)}`);
    for (const a of r.ar || []) {
      L.push('ArNew');
      for (const n of a.n || []) L.push(`ArName ${vbsStr(n)}`);
      for (const x of a.r || []) if (Array.isArray(x)) L.push(`ArRange ${five(x)}`);
    }
    for (const d of r.df || []) {
      L.push(`DfNew ${vbsStr(d.p)}`);
      for (const x of d.v || []) L.push(`DfVer ${vbsStr(x)}`);
    }
    for (const kb of r.kb || []) L.push(`AddKb ${vbsStr(kb)}`);
    return L.join('\n');
  }
  function saveFile(name, blob) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function detectDownloadVbs(v, rules) {
    const clean = (s) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/\s+/g, ' ').trim();
    const made = D.meta && D.meta.generated ? new Date(D.meta.generated).toLocaleString() : 'an unknown date';
    const id = String(v.id).replace(/[^A-Za-z0-9-]/g, '_');
    const text = window.BWS_DETECT_VBS.replace(/__RULES__/g, () => detectVbsRules(rules)).replace(/__CVE__/g, () => id)
      .replace(/__TITLE__/g, () => clean(v.t) || id).replace(/__MADE__/g, () => clean(made)).replace(/\r?\n/g, '\r\n');
    // Windows Script Host reads Unicode files only as UTF-16 with a byte order mark.
    const buf = new Uint16Array(text.length + 1);
    buf[0] = 0xFEFF;
    for (let i = 0; i < text.length; i++) buf[i + 1] = text.charCodeAt(i);
    saveFile(detectName(v).replace(/\.ps1$/, '.vbs'), new Blob([new Uint8Array(buf.buffer)], { type: 'text/plain' }));
  }
  // Result files of the VBScript version: one .txt per computer. The page reads them in the browser and groups them by fix.
  let RESULTS = null;
  const RES_ORDER = ['Vulnerable', 'Check', 'No connection', 'Not vulnerable', 'Not affected'];
  function resultDecode(bytes) {
    if (bytes.length >= 2 && bytes[0] === 0xFF && bytes[1] === 0xFE) return new TextDecoder('utf-16le').decode(bytes.subarray(2));
    if (bytes.length >= 2 && bytes[0] === 0xFE && bytes[1] === 0xFF) return new TextDecoder('utf-16be').decode(bytes.subarray(2));
    return new TextDecoder('utf-8').decode(bytes);
  }
  function resultParse(text) {
    const r = {}; let last = '';
    for (const raw of String(text).split(/\r?\n/)) {
      const m = /^(Computer|CVE|Status|Windows|Details):\s*(.*)$/.exec(raw);
      if (m) { last = m[1]; r[last] = m[2].trim(); } else if (last === 'Details' && raw.trim()) r.Details += ' | ' + raw.trim();
    }
    return r.Computer && r.Status ? { c: r.Computer, cve: r.CVE || '', s: r.Status, w: r.Windows || '', d: r.Details || '' } : null;
  }
  function resultFix(status, details) {
    if (status === 'Vulnerable') {
      const out = [];
      for (const part of String(details).split(' | ')) {
        let s = ''; const p = part.indexOf('Install ');
        if (p >= 0) s = part.slice(p);
        else if (part.endsWith('Update it.')) { let q = part.indexOf(' is in the affected range'); if (q < 0) q = part.indexOf(': Defender reports'); if (q > 0) s = `Update ${part.slice(0, q)}.`; }
        if (s && !out.includes(s)) out.push(s);
      }
      return out.join(' ') || 'See Details.';
    }
    if (status === 'Check') return 'Check by hand. Details says why.';
    if (status === 'No connection') return 'Not checked. Fix the connection, then run the script again.';
    return 'Nothing to do.';
  }
  async function resultsRead(v, files) {
    const id = String(v.id).replace(/[^A-Za-z0-9-]/g, '_');
    const seen = new Map(); let skipped = 0, other = 0;
    for (const f of files) {
      if (f.size > 262144) { skipped++; continue; }
      let r = null;
      try { r = resultParse(resultDecode(new Uint8Array(await f.arrayBuffer()))); } catch (e) { r = null; }
      if (!r) { skipped++; continue; }
      if (r.cve && r.cve !== id) { other++; continue; }
      seen.set(r.c.toLowerCase(), r);
    }
    RESULTS = { id: v.id, rows: Array.from(seen.values()), skipped, other };
  }
  function resultsHtml(v) {
    if (!RESULTS || RESULTS.id !== v.id) return '';
    const R = RESULTS, notes = [];
    if (R.other) notes.push(`${fmt(R.other)} ${R.other === 1 ? 'file is' : 'files are'} for another CVE and left out.`);
    if (R.skipped) notes.push(`${fmt(R.skipped)} ${R.skipped === 1 ? 'file is' : 'files are'} not result files and left out.`);
    if (!R.rows.length) return `<div class="muted">No result files for ${esc(v.id)} in the selection. ${esc(notes.join(' '))}</div>`;
    const groups = new Map();
    for (const r of R.rows) {
      // Vulnerable computers group by the fix. Check and No connection group by the reason, because the next step differs.
      const what = r.s === 'Vulnerable' ? resultFix(r.s, r.d) : (r.s === 'Check' || r.s === 'No connection') ? (r.d || resultFix(r.s, r.d)) : 'Nothing to do.';
      const k = r.s + '\n' + what;
      if (!groups.has(k)) groups.set(k, { s: r.s, what, names: [] });
      groups.get(k).names.push(r.c);
    }
    const rank = (s) => { const i = RES_ORDER.indexOf(s); return i < 0 ? RES_ORDER.length : i; };
    const list = Array.from(groups.values()).sort((a, b) => rank(a.s) - rank(b.s) || b.names.length - a.names.length);
    const count = (s) => R.rows.filter((r) => r.s === s).length;
    const chips = RES_ORDER.filter((s) => count(s)).map((s) => `<span class="chip">${esc(s)}: <b>${fmt(count(s))}</b></span>`).join(' ');
    const body = list.map((g) => {
      COPYLISTS.push(g.names.slice().sort());
      return `<tr><td>${esc(g.s)}</td><td class="title">${esc(g.what).replace(/ \| /g, '<br>')}</td><td class="num">${fmt(g.names.length)}</td><td><button class="ghost small" type="button" data-copylist="${COPYLISTS.length - 1}">Copy names</button> <span class="copymsg muted"></span></td></tr>`;
    }).join('');
    return `<div class="res-sum">${fmt(R.rows.length)} computers. ${chips}</div>
      ${notes.length ? `<div class="muted">${esc(notes.join(' '))}</div>` : ''}
      <table class="data plan" id="cResTable"><thead><tr><th>Status</th><th>What to do</th><th class="num">Computers</th><th></th></tr></thead><tbody>${body}</tbody></table>
      <div class="actions"><button class="ghost" id="cResCsv" type="button">Download as one file</button></div>`;
  }
  function resultsWire(v, view) {
    const load = $('#cResLoad', view), inp = $('#cResFiles', view), out = $('#cResOut', view);
    if (!load || !inp || !out) return;
    const csv = () => {
      const b = $('#cResCsv', out);
      if (b) b.addEventListener('click', () => {
        const rank = (s) => { const i = RES_ORDER.indexOf(s); return i < 0 ? RES_ORDER.length : i; };
        const rows = RESULTS.rows.slice().sort((a, b2) => rank(a.s) - rank(b2.s) || a.c.localeCompare(b2.c));
        csvDownload(`${String(v.id).replace(/[^A-Za-z0-9-]/g, '_')}-results-${new Date().toISOString().slice(0, 10)}.csv`,
          ['Computer', 'CVE', 'Status', 'Fix', 'Windows', 'Details'], rows.map((r) => [r.c, r.cve, r.s, resultFix(r.s, r.d), r.w, r.d]));
      });
    };
    csv();
    load.addEventListener('click', () => inp.click());
    inp.addEventListener('change', async () => {
      if (!inp.files.length) return;
      await resultsRead(v, Array.from(inp.files));
      inp.value = '';
      out.innerHTML = resultsHtml(v);
      csv();
    });
  }
  function detectHtml(v) {
    const rules = window.BWS_DETECT ? detectRules(v) : null;
    if (!rules) return '<h3 class="detect-h">Check a computer</h3><div class="muted">No detection script for this CVE. The script checks Windows computers, and this CVE has no Windows, app or update rule.</div>';
    const f = detectName(v);
    const what = [rules.of || rules.on ? 'the Windows patch level' : '', rules.ar.length ? 'installed app versions' : '', rules.df.length ? 'versions Defender flagged' : '', rules.kb.length ? 'installed updates' : ''].filter(Boolean);
    return `<h3 class="detect-h">Check a computer</h3>
      <div class="help">A PowerShell script that checks ${esc(what.join(', '))} on the computers you name. It only reads. It uses WinRM, or WMI if WinRM is off. Run it as an administrator of those computers.</div>
      <div class="actions"><button class="ghost" id="cDetect" type="button">Download detection script</button></div>
      <ol class="steps"><li>Unblock the download: ${cmd(`Unblock-File .\\${f}`)}</li><li>Check one computer: ${cmd(`.\\${f} PC001`)}</li><li>Check a list: ${cmd(`Get-Content computers.txt | .\\${f} | Format-Table`)}</li></ol>
      ${window.BWS_DETECT_VBS ? `<div class="help">Where PowerShell is blocked, use the VBScript version. It runs the same checks through WMI and gives the same answers.</div>
      <div class="actions"><button class="ghost" id="cDetectVbs" type="button">Download VBScript version</button></div>
      <ol class="steps"><li>Check this computer: double-click the file, or run ${cmd(`cscript //nologo ${f.replace(/\.ps1$/, '.vbs')}`)}</li><li>Check another computer: ${cmd(`${f.replace(/\.ps1$/, '.vbs')} PC001`)}. It saves the result as ${cmd('PC001.txt')} next to the script and opens no window. Add ${cmd('/out:C:\\Results')} for another folder.</li><li>Check a list: ${cmd(`cscript //nologo ${f.replace(/\.ps1$/, '.vbs')} /list:computers.txt > results.csv`)}</li><li>All result files in one file: ${cmd(`${f.replace(/\.ps1$/, '.vbs')} /merge`)}. It saves ${cmd('All-results.csv')} next to them, with a Fix column.</li></ol>
      <h3 class="detect-h">Read the results</h3>
      <div class="help">Select all the .txt result files. The page lists the computers by what fixes them. The files stay on this computer.</div>
      <div class="actions"><button class="ghost" id="cResLoad" type="button">Read result files</button><input id="cResFiles" type="file" multiple accept=".txt" hidden></div>
      <div id="cResOut">${resultsHtml(v)}</div>` : ''}`;
  }

  // SCCM deployment status of one KB: where it is deployed and why devices still miss it. Read-only.
  // Intune status of the devices that need one Windows fix: update ring and last check-in.
  // SCCM devices are left out; their status comes from SCCM deployments.
  let COPYLISTS = [];
  const ringText = (r) => {
    const bits = [];
    if (r.paused) bits.push('paused');
    if (r.defer != null) bits.push(r.defer ? `waits ${r.defer} ${r.defer === 1 ? 'day' : 'days'} after release` : 'no wait after release');
    if (r.deadline != null) bits.push(`deadline ${r.deadline} ${r.deadline === 1 ? 'day' : 'days'}`);
    return bits.join(', ');
  };
  // A device counts as not patched from the Windows build it reports. Which tool installs the update plays no part.
  // The SCCM line and the Intune line each report what that system knows. A device in both shows in both.
  const inIntune = (d) => !!d && d.pl === 'Windows' && d.src.includes('intune');
  function whereHtml(devs) {
    devs = (devs || []).filter(Boolean);
    if (!devs.length) return '';
    let s = 0, i = 0, both = 0, other = 0;
    for (const d of devs) { const a = d.src.includes('sccm'), b = d.src.includes('intune'); if (a && b) both++; else if (a) s++; else if (b) i++; else other++; }
    const parts = [s ? `${fmt(s)} only in SCCM` : '', i ? `${fmt(i)} only in Intune` : '', both ? `${fmt(both)} in both` : '', other ? `${fmt(other)} only in Defender` : ''].filter(Boolean);
    return `<div class="deploy"><b>Not patched yet:</b> ${fmt(devs.length)} ${devs.length === 1 ? 'device' : 'devices'}, from the Windows build each one reports. ${parts.join(', ')}.</div>`;
  }
  function intuneHtml(devIdx) {
    const list = [];
    for (const i of devIdx) { const d = M.devices[i]; if (inIntune(d)) list.push(d); }
    if (!list.length) return '';
    const late = list.filter((d) => d.age != null && d.age >= 14);
    const mid = list.filter((d) => d.age != null && d.age >= 4 && d.age < 14).length;
    const recent = list.length - late.length - mid;
    const reg = (names) => { COPYLISTS.push(names); return COPYLISTS.length - 1; };
    const btn = (ds, l) => (ds.length ? `<button class="ghost small" type="button" data-copylist="${reg(ds.map((d) => d.n))}">${l} (${fmt(ds.length)})</button>` : '');
    const rings = D.meta.rings || [];
    let ringLine = '', noRing = [], bad = [];
    if (rings.length) {
      const by = new Map();
      for (const d of list) {
        if (!d.rg) { noRing.push(d); continue }
        if (d.rgs === 'error') bad.push(d);
        for (const rn of d.rg.split(', ')) by.set(rn, (by.get(rn) || 0) + 1);
      }
      const parts = Array.from(by.entries()).sort((a, b) => b[1] - a[1]).map(([rn, n]) => { const r = rings.find((x) => x.n === rn); const t = r ? ringText(r) : ''; return `${esc(rn)} ${fmt(n)}${t ? ` <span class="muted">(${esc(t)})</span>` : ''}`; });
      ringLine = `<div>Update rings: ${parts.join(', ') || 'none'}${noRing.length ? `. <b>${fmt(noRing.length)} in no update ring.</b>` : '.'}${bad.length ? ` ${fmt(bad.length)} report a ring error or conflict.` : ''}</div>`;
    }
    const btns = btn(noRing, 'Copy no ring') + btn(bad, 'Copy ring error') + btn(late, 'Copy not checking in');
    return `<div class="deploy"><b>In Intune:</b> ${fmt(list.length)} of them.${rings.length ? '' : ' Intune installs it on the devices that are in an update ring.'}
      <div>Last check-in: ${fmt(recent)} in the last 3 days, ${fmt(mid)} in 4 to 13 days${late.length ? `, <b>${fmt(late.length)} not for 14 days or more</b>` : ''}.</div>
      ${ringLine}${btns ? `<div class="actions">${btns}<span class="muted copymsg" aria-live="polite"></span></div>` : ''}</div>`;
  }
  // What can stop an update on a device: a waiting restart, a full disk, an update scan that fails or does not run.
  const LOW_DISK_GB = 10, SCAN_OLD_DAYS = 14;
  const WU_ERR = {
    '0x80070070': 'not enough disk space', '0x80070002': 'a file is missing, often a damaged update cache', '0x80070005': 'access denied',
    '0x8007000E': 'out of memory', '0x80070643': 'the installer failed', '0x800705B4': 'timed out', '0x80070BC9': 'a restart is needed first',
    '0x800F0922': 'cannot finish the install, often a full system partition', '0x800F081F': 'source files not found', '0x800F0831': 'an earlier update is missing',
    '0x80073712': 'the Windows component store is damaged', '0x80240017': 'the update does not apply to this device', '0x80246007': 'the update was not downloaded',
    '0x8024401C': 'the update server timed out', '0x8024402C': 'cannot reach the update server (proxy or DNS)', '0x80244022': 'the update server is busy',
    '0x80072EE2': 'the connection timed out', '0x87D00667': 'no maintenance window is open', '0x87D00668': 'still needed after the install, often a restart',
    '0x87D0070C': 'the install ran out of time',
  };
  const errText = (c) => { const k = '0x' + String(c || '').replace(/^0x/i, '').toUpperCase(); return WU_ERR[k] ? `${k} (${WU_ERR[k]})` : k; };
  function blockersOf(d) {
    const u = d.ub, out = [];
    if (!u) return out;
    if (+u.rb > 0) {
      const w = []; if (u.rb & 4) w.push('Windows Update'); if (u.rb & 1) w.push('Configuration Manager'); if (u.rb & 2) w.push('a file rename'); if (u.rb & 8) w.push('a Windows feature');
      out.push({ k: 'restart', t: `A restart is waiting${w.length ? `, asked by ${w.join(' and ')}` : ''}.`, todo: 'Restart the device.' });
    }
    if (u.fd != null && +u.fd < LOW_DISK_GB) out.push({ k: 'disk', t: `Low disk space: ${fmt(u.fd)} GB free on C:${u.sz ? ` of ${fmt(u.sz)} GB` : ''}.`, todo: 'Free up space. A monthly update can need several GB.' });
    if (u.se) out.push({ k: 'scanerr', t: `The update scan fails: ${errText(u.se)}.`, todo: 'The device cannot ask for updates, so it gets none.' });
    if (u.sc) {
      const n = Math.round((Date.parse(String(D.meta.generated).slice(0, 10)) - Date.parse(u.sc)) / day);
      if (n >= SCAN_OLD_DAYS) out.push({ k: 'scan', t: `No update scan for ${fmt(n)} days. The last one was on ${u.sc}.`, todo: 'Check the SCCM client and the Windows Update service.' });
    }
    return out;
  }
  function blockersHtml(d) {
    const u = d.ub; if (!u) return '';
    const bl = blockersOf(d);
    const facts = [u.fd != null ? `C: has ${fmt(u.fd)} GB free${u.sz ? ` of ${fmt(u.sz)} GB` : ''}` : '', u.sc ? `last update scan on ${u.sc}` : ''].filter(Boolean).join(' · ');
    return `<div class="blk${bl.length ? ' on' : ''}"><b>What can stop an update here</b>${bl.length
      ? `<ul>${bl.map((b) => `<li>${esc(b.t)} <span class="muted">${esc(b.todo)}</span></li>`).join('')}</ul>`
      : '<div>Nothing found in this run: no restart is waiting, the disk has room and the update scan works.</div>'}${facts ? `<div class="muted">${esc(facts)}</div>` : ''}</div>`;
  }

  function deployHtml(kb, devName) {
    if (!kb || !D.meta) return '';
    if (!D.meta.deploy || !Object.keys(D.meta.deploy).length) return D.meta.deployError ? `<div class="deploy muted">SCCM deployment status was not read: ${esc(D.meta.deployError)}</div>` : '';
    const e = D.meta.deploy[kb]; if (!e) return '';
    const dep = [].concat(e.d || []).filter((x) => Array.isArray(x));
    const b = e.b || {};
    const name = (x) => `${esc(x[0])}${x[1] ? ` <span class="muted">(${esc(x[1])})</span>` : ''}`;
    const head = dep.length
      ? `<b>In SCCM:</b> deployed by ${dep.slice(0, 3).map(name).join(', ')}${dep.length > 3 ? `, and ${dep.length - 3} more` : ''}.`
      : '<b>In SCCM:</b> no deployment includes this update.';
    let me = '';
    if (devName) {
      const low = String(devName).toLowerCase(); const has = (l) => [].concat(l || []).some((n) => String(n).toLowerCase() === low);
      const fe = [].concat(e.fe || []).filter((x) => Array.isArray(x)).find((x) => String(x[0]).toLowerCase() === low);
      me = has(e.supd) ? ' <b>This device has a newer update that replaces this one.</b>' : has(e.fail) ? ` <b>On this device the install failed${fe ? `: ${esc(errText(fe[1]))}` : ''}.</b>` : has(e.rst) ? ' <b>This device is waiting for a restart.</b>' : '';
    }
    const cnt = (n, l) => (n ? `${fmt(n)} ${l}` : '');
    const parts = [cnt(b.failed, 'failed'), cnt(b.restart, 'waiting for a restart'), cnt(b.progress, 'installing or waiting'), cnt(b.none, 'no install state yet')].filter(Boolean);
    const btn = (list, n, l) => (n ? `<button class="ghost small" type="button" data-copykb="${esc(kb)}" data-list="${list}">${l} (${fmt(n)})</button>` : '');
    const btns = btn('fail', [].concat(e.fail || []).length, 'Copy failed') + btn('rst', [].concat(e.rst || []).length, 'Copy restart needed') + btn('supd', [].concat(e.supd || []).length, 'Copy newer update installed');
    const codes = Object.entries(e.ec || {}).sort((x, y) => y[1] - x[1]).slice(0, 3);
    const errLine = codes.length ? `<div class="sup"><b>Install errors:</b> ${codes.map(([c, n]) => `${esc(errText(c))} on ${fmt(n)} ${+n === 1 ? 'device' : 'devices'}`).join('; ')}.</div>` : '';
    const sup = [].concat(e.sup || []);
    const supLine = sup.length ? `<div class="sup"><b>Replaced:</b> ${sup.map((k) => 'KB' + esc(k)).join(', ')} ${sup.length === 1 ? 'replaces' : 'replace'} this update.${e.sn ? ` ${fmt(e.sn)} ${e.sn === 1 ? 'device has' : 'devices have'} the newer update, and SCCM still lists this one as required.` : ''} Deploy the newer update, and take this one out of its deployment.</div>` : '';
    return `<div class="deploy">${head}${me}${e.n ? `<div>${fmt(e.n)} devices in SCCM still need KB${esc(kb)}${parts.length ? `: ${parts.join(', ')}` : ''}.</div>` : ''}${errLine}${supLine}
      ${btns ? `<div class="actions">${btns}<span class="muted copymsg" aria-live="polite"></span></div>` : ''}</div>`;
  }
  // A new end date for an accepted risk, without removing it first. The change goes in the log.
  function accDateHtml(a) {
    return `<details class="accx"><summary>Change the end date</summary>
      <div class="form"><label>New end date</label><input type="date" name="accNew" value="${esc(a.until)}" min="${addDays(today, 1)}" max="${addDays(today, 366)}" aria-label="New end date for ${esc(a.key)}"></div>
      <div class="actions"><button class="ghost small" type="button" data-accuntil="${esc(a.id)}">Save the new date</button></div></details>`;
  }
  const accChanged = (a) => (a.changed ? `End date changed on ${esc(a.changed)}${a.changedBy ? ` by ${esc(a.changedBy)}` : ''}.` : '');
  function accHtml(kind, key) {
    const a = accFor(kind, key);
    const noun = kind === 'cve' ? 'CVE' : 'device';
    if (a) {
      return `<div class="acc on"><b>Accepted risk</b> until ${esc(a.until)}${a.by ? `, by ${esc(a.by)}` : ''}: ${esc(a.reason)}
        ${ADMIN ? `<button class="ghost small" type="button" data-accrm="${esc(a.id)}">Remove</button>` : ''}
        ${a.changed ? `<div class="muted">${accChanged(a)}</div>` : ''}${ADMIN ? accDateHtml(a) : ''}
        <div class="muted">${kind === 'cve' ? 'This CVE is' : 'This device is'} left out of counts, lists and the report. Tick <b>Include accepted risks</b> at the top to see it.</div><span class="muted accmsg" aria-live="polite"></span></div>`;
    }
    if (!ADMIN) return '';
    return `<details class="acc"><summary>Accept the risk for this ${noun}</summary>
      <div class="help">For a ${noun} you cannot fix yet, for example a business exception. It is left out of counts, lists and the report until the end date. Then it comes back.</div>
      <div class="form"><label>Reason</label><input type="text" name="accReason" maxlength="500" placeholder="For example: vendor fix due in March, change CHG0012345">
        <label>Until</label><input type="date" name="accUntil" value="${addDays(today, 90)}" min="${addDays(today, 1)}" max="${addDays(today, 366)}"></div>
      <div class="actions"><button class="primary" type="button" data-accadd="${kind}" data-acckey="${esc(key)}">Accept until this date</button><span class="muted accmsg" aria-live="polite"></span></div></details>`;
  }
  async function loadServerState() {
    if (!SERVER) return;
    try { const a = await api('api/accepted'); if (a && a.ok) applyAccepted(a.items); } catch (e) { /* keep the list from the last run */ }
    try { const fl = await api('api/follow' + (D.meta.demo ? '?demo=1' : '')); if (fl && fl.ok) applyFollow(fl.items); } catch (e) { /* keep the list from the last run */ }
    try {
      const c = await api('api/settings');
      const r = c && c.config && c.config.Report;
      if (r) { for (const [k, n] of [['Critical', 'SlaCritical'], ['High', 'SlaHigh'], ['Medium', 'SlaMedium'], ['Low', 'SlaLow']]) if (+r[n] > 0) SLA[k] = +r[n]; SLA.Unknown = SLA.Low; applyAges(); }
    } catch (e) { /* keep the targets from the last run */ }
    await loadEvents();
  }
  // One click handler for the buttons inside fix boxes and accepted-risk boxes.
  document.addEventListener('click', async (e) => {
    const lv = e.target.closest('[data-livelist]');
    if (lv) { liveStart(COPYLISTS[+lv.dataset.livelist] || [], lv.dataset.livetitle || 'Fix first'); return; }
    const cl = e.target.closest('[data-copylist]');
    if (cl) { copyNames(COPYLISTS[+cl.dataset.copylist] || [], $('.copymsg', cl.parentElement)); return; }
    const cp = e.target.closest('[data-copykb]');
    if (cp) {
      const ent = (D.meta.deploy || {})[cp.dataset.copykb] || {};
      copyNames([].concat(cp.dataset.list === 'fail' ? ent.fail || [] : cp.dataset.list === 'supd' ? ent.supd || [] : ent.rst || []), $('.copymsg', cp.parentElement));
      return;
    }
    const add = e.target.closest('[data-accadd]'), rm = e.target.closest('[data-accrm]'), ext = e.target.closest('[data-accuntil]');
    const b = add || rm || ext; if (!b) return;
    const box = b.closest('.acc') || b.closest('.card');
    const msg = box ? $('.accmsg', box) : null;
    const say = (t) => { if (msg) msg.textContent = t; else alert(t); };
    if (rm && !confirm('Remove this accepted risk? It counts again from now on.')) return;
    const body = add ? { action: 'add', kind: add.dataset.accadd, key: add.dataset.acckey, reason: $('[name=accReason]', box).value, until: $('[name=accUntil]', box).value } : ext ? { action: 'until', id: ext.dataset.accuntil, until: $('[name=accNew]', ext.closest('.accx')).value } : { action: 'remove', id: rm.dataset.accrm };
    b.disabled = true; say('Saving...');
    const r = await api('api/accepted', body);
    b.disabled = false;
    if (!r.ok) { say(r.error || 'Not saved.'); return; }
    applyAccepted(r.items);
    if (route().tab === 'settings') { renderAccCard(); return; }
    const dr = $('#drawer'); const reopen = !dr.hidden && dr.dataset.dev;
    rerenderView();
    if (reopen && M.devices[+reopen]) openDevice(+reopen);
  });

  // Live check: ask the devices of a list directly, to see whether the inventory is right.
  const liveBtn = (id) => (ADMIN ? `<button class="ghost" id="${id}" type="button" title="Asks each device in this list directly, from this server, and compares the answer with the inventory. It only reads.">Check live</button>` : '');
  async function liveStart(names, title, againHung) {
    const list = Array.from(new Set(names || []));
    if (!list.length) return;
    if (!confirm(`Check ${fmt(list.length)} ${list.length === 1 ? 'device' : 'devices'} live?\n\nBworld Secure asks each device directly from this server. It only reads: the Windows build, the installed updates and the installed programs.`)) return;
    const r = await api('api/livescan', { action: 'start', names: list, title: title || '', again: !!againHung });
    state.live.err = r && r.ok ? '' : (r && r.error) || 'The live check did not start.';
    state.live.open = {}; state.live.filter = 'all'; state.live.q = '';
    if (location.hash === '#/live') render(); else location.hash = '#/live';
  }
  const copyBtn = (id) => `<button class="ghost" id="${id}" type="button" title="Copies the device names in this list, one per line. Filter by Source first to copy only SCCM devices.">Copy computer names</button><span class="muted copymsg" id="${id}Msg" aria-live="polite"></span>`;

  function renderCve(view, id) {
    if (!AGG) aggregate();
    const vi = M.vIdx.get(id);
    if (vi == null) { view.innerHTML = `<div class="card empty">${esc(id)} is not on any device in the current data. <a href="#/vulns">Back to the list</a></div>`; return; }
    const v = M.vulns[vi];
    if (state.cveFor !== id) { state.cveFor = id; state.cveFilters = {}; state.limit.cvedev = 200; }
    const possOnly = cvePossOnly(id);
    const hits = devicesForCve(vi, possOnly);
    // Devices with a possible match that this page does not list yet.
    let possMore = 0;
    if (!possOnly && !state.f.possible && M.cvePoss[vi].length) {
      const s = new Set();
      for (const gi of M.cvePoss[vi]) for (const d of M.groups[gi].devs) if (AGG.mask[d] && !hits.has(d)) s.add(d);
      possMore = s.size;
    }
    const possNoVer = M.cvePoss[vi].some((gi) => !M.groups[gi].v);
    const all = Array.from(hits.entries()).map(([di, e]) => ({ d: M.devices[di], f: e.f, gs: e.gs }));
    const valOf = (m, r) => (m.k === 'found' ? [FOUND[r.f]] : m.val(r.d));
    const filt = state.cveFilters;
    const pass = (r, skip) => Object.keys(filt).every((k) => k === skip || valOf(MEASURES.find((m) => m.k === k), r).includes(filt[k]));
    const rows = all.filter((r) => pass(r));

    // Fixes: one line per distinct fix, with device counts.
    COPYLISTS = [];
    const fixes = new Map();
    for (const r of rows) for (const gi of r.gs) {
      const g = M.groups[gi];
      const key = `${g.k}|${g.fix}|${g.k === 'os' ? g.l : g.prod}`;
      const e = fixes.get(key) || { g, n: new Set() };
      e.n.add(r.d.i); fixes.set(key, e);
    }
    const fixHtml = Array.from(fixes.values()).sort((a, b) => b.n.size - a.n.size).slice(0, 8).map((e) =>
      `<div class="fixbox"><div class="what">${esc(fixText(e.g))}</div><div class="why">${esc(KIND_NAMES[e.g.k])}: ${esc(e.g.k === 'os' ? e.g.l : e.g.prod)} · ${fmt(e.n.size)} devices</div>${e.g.k === 'os' && /windows/i.test(e.g.l) ? whereHtml(Array.from(e.n).map((i) => M.devices[i])) : ''}${(e.g.k === 'os' || e.g.k === 'kb') && e.g.kb ? deployHtml(e.g.kb, null) : ''}${e.g.k === 'os' ? intuneHtml(e.n) : ''}${fixGuide(e.g, v.id)}</div>`).join('');

    const cards = MEASURES.map((m) => {
      const counts = new Map();
      const base = all.filter((r) => pass(r, m.k));
      for (const r of base) for (const val of valOf(m, r)) counts.set(val, (counts.get(val) || 0) + 1);
      let entries = Array.from(counts.entries());
      if (m.order) entries.sort((a, b) => m.order.indexOf(a[0]) - m.order.indexOf(b[0]));
      else entries.sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
      const open = state.openMeasure === m.k;
      const limit = open ? 60 : 8;
      return `<div class="card"><div class="card-head"><h2>${esc(m.label)}</h2><span class="sub">${fmt(entries.length)} values</span>${filt[m.k] ? `<span class="spacer"></span><button class="ghost" data-clear="${m.k}" type="button">Clear</button>` : ''}</div>
        ${entries.length ? barList(entries, base.length, m.k, filt[m.k], limit) : '<div class="muted">No values</div>'}
        ${entries.length > 8 ? `<div class="axis-note"><button class="ghost" data-open="${m.k}" type="button">${open ? 'Show top 8' : `Show all ${fmt(entries.length)}`}</button></div>` : ''}</div>`;
    }).join('');

    const get = { n: (r) => r.d.nl, src: (r) => srcLabel(r.d), os: (r) => r.d.osLabel, b: (r) => r.d.b, patch: (r) => (STATUS[r.d.status] || STATUS.none).order,
      m: (r) => r.d.m, seen: (r) => (r.d.age == null ? 1e9 : r.d.age), u: (r) => r.d.u, site: (r) => r.d.site, dept: (r) => r.d.dept, found: (r) => r.f };
    const evText = (r) => [...new Set(r.gs.map((gi) => evShort(r.d, M.groups[gi])))].join('; ');
    Object.assign(get, devGets((r) => r.d), { found: (r) => r.f, ev: evText });
    const [sk, sd] = state.sort.cvedev; sortRows(rows, sk, sd, get);
    const shown = rows.slice(0, state.limit.cvedev);
    // Devices with a current operating system that are listed for other software.
    const osOk = rows.filter((r) => r.d.status === 'current' && !r.gs.some((gi) => M.groups[gi].k === 'os')).length;
    const cols = devCols((r) => r.d, [{ k: 'ev', h: 'Found as', title: 'The software and version that put the device on this list', td: (r) => `<td>${esc(evText(r))}</td>` }, { k: 'found', h: 'Found by', td: (r) => `<td class="nowrap">${esc(FOUND[r.f])}</td>` }],
      ['n', 'src', 'os', 'b', 'ev', 'patch', 'm', 'seen', 'u', 'site', 'dept', 'found']);
    const chips = Object.keys(filt).map((k) => `<button class="ghost" data-clear="${k}" type="button">${esc(MEASURES.find((m) => m.k === k).label)}: ${esc(filt[k])} &#10005;</button>`).join(' ');
    const links = [`<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.id)}" target="_blank" rel="noopener noreferrer">NVD</a>`];
    const viaCveOrg = (v.src || []).includes('cveorg');
    if (viaCveOrg) links.push(`<a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(v.id)}" target="_blank" rel="noopener noreferrer">CVE.org</a>`);
    if ((v.src || []).includes('msrc')) links.push(`<a href="https://msrc.microsoft.com/update-guide/vulnerability/${encodeURIComponent(v.id)}" target="_blank" rel="noopener noreferrer">Microsoft</a>`);
    if (v.kev) links.push(`<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.id)}" target="_blank" rel="noopener noreferrer">CISA</a>`);

    view.innerHTML = `
      <div class="card">
        <div class="drawer-head"><div>${possOnly ? '<a href="#/possible">&larr; Possible matches</a>' : '<a href="#/vulns">&larr; All vulnerabilities</a>'}<h2 class="mono" style="margin-top:6px">${esc(v.id)}</h2><div>${esc(v.t)}</div></div></div>
        ${possOnly ? `<div class="banner info" id="cvePossOnly" style="margin:12px 0 14px"><div><b>Possible match, not confirmed.</b> ${possNoVer ? 'The inventory gives no version for this software.' : 'The CVE record gives no version to compare.'} Compare the version on the devices below with the vendor advisory.</div></div>` : ''}
        <div class="cve-top">
          <div><dl class="kv">
            <dt>Severity</dt><dd>${sevHtml(v.sev)} ${v.cvss != null ? `· CVSS ${v.cvss.toFixed(1)}` : ''}</dd>
            <dt>Exploitation</dt><dd>${exploitHtml(v) || 'No exploitation reported'}${v.dx ? ` <span class="muted">Defender: ${esc(v.dx)}</span>` : ''}</dd>
            <dt>EPSS</dt><dd>${epssHtml(v)}</dd>
            ${v.kev ? `<dt>CISA dates</dt><dd>Added ${esc(v.kev.a)} · due ${esc(v.kev.d)}${v.kevDue ? ' <b>(overdue)</b>' : ''}</dd><dt>CISA action</dt><dd>${esc(v.kev.act)}</dd>` : ''}
            ${v.prod ? `<dt>Products</dt><dd>${esc(v.prod)}</dd>` : ''}
            ${(v.kb || []).length ? `<dt>Microsoft KBs</dt><dd>${v.kb.map((k) => 'KB' + esc(k)).join(', ')}</dd>` : ''}
            <dt>Published</dt><dd>${esc((v.pub || '').slice(0, 10))}</dd>
            ${viaCveOrg ? '<dt>Matched with</dt><dd>CVE.org product data. NVD has no product data for this CVE yet.</dd>' : ''}
            ${v.fs ? `<dt>Open since</dt><dd>${esc(v.fs)} (${fmt(v.open)} ${v.open === 1 ? 'day' : 'days'})</dd><dt>Due</dt><dd>${esc(v.due)}${v.od ? ' <b>(past due)</b>' : ''} <span class="muted">${v.kev && v.kev.d === v.due ? 'CISA due date' : `${slaDays(v.sev)}-day target for ${esc(v.sev)}`}</span></dd>` : ''}
            ${v.desc ? `<dt>Description</dt><dd>${esc(v.desc)}</dd>` : ''}
            <dt>More</dt><dd>${links.join(' · ')}</dd>
          </dl>${accHtml('cve', v.id)}</div>
          <div><h3>${possOnly ? 'If your version is affected' : 'How to fix'}</h3>${fixHtml || '<div class="muted">No fix data</div>'}${ADMIN ? '<div id="aiBox"></div>' : ''}${detectHtml(v)}</div>
        </div>
      </div>
      ${possMore ? `<div class="banner info" id="cvePossMore" style="margin:16px 0 0"><div><b>${fmt(possMore)} more ${possMore === 1 ? 'device has' : 'devices have'} a possible match.</b> ${possMore === 1 ? 'It has' : 'They have'} software that this CVE names, but no version could be compared. <button class="ghost small" id="cPossShow" type="button">Show ${possMore === 1 ? 'it' : 'them'}</button></div></div>` : ''}
      <div class="card-head" style="margin:18px 0 8px"><h2>${fmt(rows.length)} ${possOnly ? 'devices to check' : 'affected devices'}</h2>${chips ? `<span class="sub">Filtered by:</span> ${chips}` : '<span class="sub">Click a bar to filter the devices below.</span>'}</div>
      <div class="grid cols-3">${cards}</div>
      <div class="card" style="margin-top:16px">
        <div class="card-head"><h2>Devices</h2><span class="sub">${fmt(rows.length)} devices</span><span class="spacer"></span>${colsBtn('cvedev')} ${copyBtn('cCopy')} ${liveBtn('cLive')} ${checksBtn('cChecks')} <button class="ghost" id="cExport" type="button">Export CSV</button> <button class="ghost" id="cEvid" type="button" title="A document with this CVE, its dates, the accepted risk and the record behind each device">Evidence (HTML)</button></div>
        ${osOk ? `<div class="banner info" id="cveOsNote" style="margin:0 0 12px"><div><b>${fmt(osOk)} of these ${osOk === 1 ? 'devices shows' : 'devices show'} Up to date.</b> OS patch status covers the operating system only. ${osOk === 1 ? 'The device is' : 'The devices are'} listed for the software in the <b>Found as</b> column, which needs its own update.</div></div>` : ''}
        ${tableHtml('cvedev', cols, shown, (r) => `data-dev="${r.d.i}"`, 'No devices match.')}
        ${moreHtml('cvedev', shown.length, rows.length)}
      </div>`;
    wireTips(view);
    const rr = () => renderCve(view, id);
    wireSort(view, 'cvedev', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-dev]', (tr) => openDevice(+tr.dataset.dev));
    const pick = (el) => { const m = el.dataset.m, val = el.dataset.v; if (filt[m] === val) delete filt[m]; else filt[m] = val; rr(); };
    $$('.bars [data-m]', view).forEach((el) => { el.addEventListener('click', () => pick(el)); el.addEventListener('keydown', (e) => { if (e.key === 'Enter') pick(el); }); });
    $$('[data-clear]', view).forEach((b) => b.addEventListener('click', () => { delete filt[b.dataset.clear]; rr(); }));
    $$('[data-open]', view).forEach((b) => b.addEventListener('click', () => { state.openMeasure = state.openMeasure === b.dataset.open ? null : b.dataset.open; rr(); }));
    if ($('#cLive', view)) $('#cLive', view).addEventListener('click', () => liveStart(rows.map((r) => r.d.n), `${id}`));
    if ($('#cChecks', view)) $('#cChecks', view).addEventListener('click', () => checksOpen(rows.map((r) => r.d.n)));
    if ($('#cPossShow', view)) $('#cPossShow', view).addEventListener('click', () => { state.f.possible = true; AGG = null; DSTATS = null; render(); });
    $('#cCopy', view).addEventListener('click', () => copyNames(rows.map((r) => r.d.n), $('#cCopyMsg', view)));
    if ($('#cDetect', view)) $('#cDetect', view).addEventListener('click', () => detectDownload(v, detectRules(v)));
    if ($('#cDetectVbs', view)) $('#cDetectVbs', view).addEventListener('click', () => detectDownloadVbs(v, detectRules(v)));
    resultsWire(v, view);
    aiWire({ key: v.id, ask: { cve: v.id }, name: v.id, title: v.t || '', file: v.id, n: AGG.count[v.i] || 0 }, $('#aiBox', view));
    $('#cExport', view).addEventListener('click', () => csvDownload(`${v.id}-devices-${today}.csv`,
      ['Device', 'Source', 'OS', 'Build or version', 'OS patch status', 'Model', 'Last seen', 'Primary user', 'Site', 'Department', 'SCCM collections', 'Found by', 'Serial', 'Owner', 'Job title', 'Office', 'Manager', 'OU', 'Found as', 'Reported by', 'Matched to'],
      rows.map((r) => { const es = r.gs.map((gi) => evOf(r.d, M.groups[gi])); const uniq = (f) => [...new Set(es.map(f))].join('; ');
        return [r.d.n, srcLabel(r.d), r.d.osLabel, r.d.b, (STATUS[r.d.status] || STATUS.none).label, r.d.m, r.d.ls, r.d.u, r.d.site, r.d.dept, r.d.coll.join('; '), FOUND[r.f], r.d.sn, r.d.own, r.d.ttl, r.d.ofc, r.d.mgr, r.d.ou, evText(r), uniq((e) => e.from), uniq((e) => e.to)]; })));
    $('#cEvid', view).addEventListener('click', async () => {
      let log = [];
      if (SERVER) { try { const j = await api(`api/evidence?cve=${encodeURIComponent(v.id)}`); if (j && j.ok) log = arr(j.log); } catch (e) { /* the document is made without the change list */ } }
      saveFile(`${v.id}-evidence-${today}.html`, new Blob([evidenceCveHtml(v, rows, log, await reportCfg())], { type: 'text/html' }));
    });
  }

  // ------------------------------------------------------------------ AI help: the plan and the runbook
  // First the run finds what is wrong. Then a plan is written for one thing to repair: a Fix first action, or one CVE.
  // The plan is for the managers who approve the change. The runbook is for the technicians who do it.
  // The numbers come from the run. The AI model writes the words.
  const AIS = new Map();
  const aiStamp = (x) => `Written by ${esc(x.model || 'the AI model')} on ${esc(String(x.at || '').slice(0, 10))}.`;
  const AI_RESTART = { yes: 'Needed', no: 'Not needed', unknown: 'Check the vendor advisory' };
  const aiCount = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many}`;
  // What the run found, in one line. From the numbers that the server kept with the plan.
  function aiScope(b) {
    if (!b) return '';
    const parts = [];
    if (b.devices) parts.push(b.servers && b.servers < b.devices ? `${aiCount(b.devices, 'device', 'devices')}: ${aiCount(b.servers, 'server', 'servers')} and ${aiCount(b.devices - b.servers, 'workstation', 'workstations')}`
      : `${aiCount(b.devices, b.servers ? 'server' : 'device', b.servers ? 'servers' : 'devices')}`);
    if (b.possible) parts.push(`${aiCount(b.possible, 'possible match', 'possible matches')} to check`);
    if (b.cves) parts.push(`${aiCount(b.cves, 'vulnerability', 'vulnerabilities')}${b.kev ? `, ${fmt(b.kev)} known exploited` : ''}`);
    if ((b.sources || []).length) parts.push(`Listed by ${b.sources.join(', ')}`);
    return parts.join('. ') + (b.run ? `. Run of ${String(b.run).slice(0, 10)}.` : '.');
  }
  const AI_PLAN_LINES = [['why', 'Why'], ['impact', 'What people will notice'], ['watch', 'What can go wrong'], ['rollback', 'How it is undone'], ['workaround', 'Until it is done'], ['success', 'It worked when']];
  function aiPlanHtml(p) {
    const scope = aiScope(p.basis);
    const line = (k, label) => (p[k] ? `<div class="ai-line"><b>${label}:</b> ${esc(p[k])}</div>` : '');
    return `<div class="fixbox ai ai-plan"><div class="what">Plan, for approval</div><div>${esc(p.summary)}</div>
      ${scope ? `<div class="ai-line"><b>What the run found:</b> ${esc(scope)}</div>` : ''}
      ${line('why', 'Why')}
      <div class="ai-line"><b>What will be done:</b></div><ol class="steps">${(p.steps || []).map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
      ${line('impact', 'What people will notice')}
      <div class="ai-line"><b>Restart:</b> ${esc(AI_RESTART[p.restart] || AI_RESTART.unknown)}</div>
      ${AI_PLAN_LINES.slice(2).map(([k, l]) => line(k, l)).join('')}
      <div class="sub">${aiStamp(p)} Check it against the vendor advisory before you act.</div></div>`;
  }
  const aiDoneLine = (T) => `Bworld Secure lists no device for ${T.name} after the next run. Now: ${fmt(T.n)} ${T.n === 1 ? 'device' : 'devices'}.`;
  function aiRunbookHtml(rb, T) {
    return `<div class="fixbox ai ai-runbook"><div class="what">Runbook, for the technicians</div>${rb.goal ? `<div>${esc(rb.goal)}</div>` : ''}
      ${(rb.phases || []).map((ph, i) => `<h4 class="ai-ph">${i + 1}. ${esc(ph.name)}</h4><ol class="steps">${(ph.steps || []).map((s) =>
        `<li>${esc(s.do)}${s.cmd ? `<div>${cmd(s.cmd)}</div>` : ''}<div class="ai-res"><b>Result:</b> ${esc(s.result)}</div></li>`).join('')}</ol>`).join('')}
      <h4 class="ai-ph">Done when</h4><ul class="ai-done">${(rb.done || []).map((d) => `<li>${esc(d)}</li>`).join('')}<li>${esc(aiDoneLine(T))}</li></ul>
      <div class="sub">${aiStamp(rb)} Check each command before you run it.</div></div>`;
  }
  // The plan as plain text, for a change request.
  function aiPlanLines(p) {
    const L = [p.summary, ''], scope = aiScope(p.basis);
    if (scope) L.push(`What the run found: ${scope}`);
    if (p.why) L.push(`Why: ${p.why}`);
    L.push('', 'What will be done:');
    (p.steps || []).forEach((s, i) => L.push(`${i + 1}. ${s}`));
    L.push('');
    if (p.impact) L.push(`What people will notice: ${p.impact}`);
    L.push(`Restart: ${AI_RESTART[p.restart] || AI_RESTART.unknown}`);
    for (const [k, l] of AI_PLAN_LINES.slice(2)) if (p[k]) L.push(`${l}: ${p[k]}`);
    return L;
  }
  function aiPlanText(T, st) {
    const p = st.plan;
    return [`# Plan: ${T.name}`, T.title || '', ''].concat(aiPlanLines(p), ['', `Written by ${p.model || 'an AI model'} on ${String(p.at || '').slice(0, 10)}. Check it against the vendor advisory before you act.`]).join('\r\n');
  }
  // The runbook as plain text, to paste into a change request or to save as a file.
  function aiRunbookText(T, st) {
    const p = st.plan, rb = st.runbook, L = [`# Runbook for ${T.name}`, T.title || '', ''];
    if (rb.goal) L.push(`Goal: ${rb.goal}`, '');
    if (p) { L.push('## Plan'); for (const x of aiPlanLines(p)) L.push(x); L.push(''); }
    (rb.phases || []).forEach((ph, i) => {
      L.push(`## ${i + 1}. ${ph.name}`);
      (ph.steps || []).forEach((s, k) => { L.push(`${k + 1}. ${s.do}`); if (s.cmd) L.push(`   Command: ${s.cmd}`); L.push(`   Result: ${s.result}`); });
      L.push('');
    });
    L.push('## Done when');
    for (const d of rb.done || []) L.push(`- ${d}`);
    L.push(`- ${aiDoneLine(T)}`, '', `Written by ${rb.model || 'an AI model'} on ${String(rb.at || '').slice(0, 10)}. Check each command before you run it.`);
    return L.join('\r\n');
  }
  const AI_STALE = { changed: 'The last run found something else than this plan was written for. Write the plan again.', gone: 'The last run lists no device for this any more.' };
  function aiBoxHtml(T, st) {
    if (!st) return '';
    const head = '<h3 class="detect-h">Plan and runbook</h3>';
    if (!st.enabled && !st.plan) return `${head}<div class="help">An AI model can write a plan for approval from what the run found, and then a runbook for the technicians. <a href="#/settings">Switch on AI help in Settings</a>.</div>`;
    const busy = st.busy ? `<div class="ai-busy" role="status">The AI model is writing the ${esc(st.busy)}. A local model can take a few minutes.</div>` : '';
    const err = st.error && !st.busy ? `<div class="ai-err" role="alert">${esc(st.error)}</div>` : '';
    const stale = st.plan && st.stale && !st.busy ? `<div class="ai-err" role="status">${esc(AI_STALE[st.stale] || '')}</div>` : '';
    const can = st.enabled && !st.busy && st.stale !== 'gone';
    const btn = (kind, label) => `<button class="ghost" type="button" data-ai="${kind}">${label}</button>`;
    let acts = '';
    if (can && !st.plan) acts = `${btn('plan', 'Write a plan')} <span class="sub">Sends what the run found to ${esc(st.model || 'the AI model')}: the product, the versions and the device counts. No device names.</span>`;
    else if (can && st.stale) acts = btn('plan', 'Write the plan again');
    else if (can && !st.runbook) acts = `${btn('runbook', 'Write the runbook')} ${btn('plan', 'Write the plan again')}`;
    else if (can) acts = `${btn('runbook', 'Write the runbook again')} ${btn('plan', 'Write the plan again')}`;
    const out = (st.plan ? '<button class="ghost" type="button" data-aiout="copyplan">Copy the plan</button> <button class="ghost" type="button" data-aiout="saveplan">Download the plan</button> <button class="ghost" type="button" data-aiout="slides">Download the slides</button> ' : '')
      + (st.runbook ? '<button class="ghost" type="button" data-aiout="copy">Copy the runbook</button> <button class="ghost" type="button" data-aiout="save">Download the runbook</button> ' : '')
      + (st.plan ? '<span class="muted copymsg ai-msg" aria-live="polite"></span>' : '');
    return `${head}${st.plan ? aiPlanHtml(st.plan) : ''}${st.runbook ? aiRunbookHtml(st.runbook, T) : ''}${stale}${busy}${err}
      ${out ? `<div class="actions">${out}</div>` : ''}${acts ? `<div class="actions">${acts}</div>` : ''}`;
  }
  // T: what the plan is for. { key, ask: {cve} or {fix}, name, title, file, n }
  function aiWire(T, box) {
    if (!box) return;
    let timer = 0;
    const here = () => document.body.contains(box);
    const q = Object.keys(T.ask).map((k) => `${k}=${encodeURIComponent(T.ask[k])}`).join('&');
    const paint = () => {
      const st = AIS.get(T.key);
      box.innerHTML = aiBoxHtml(T, st);
      $$('[data-ai]', box).forEach((b) => b.addEventListener('click', () => {
        const kind = b.dataset.ai;
        if (kind === 'plan' && st && st.runbook && !window.confirm('A new plan removes the runbook, because the runbook was written for the old plan. Write a new plan?')) return;
        load(Object.assign({ kind }, T.ask));
      }));
      $$('[data-aiout]', box).forEach((b) => b.addEventListener('click', async () => {
        const what = b.dataset.aiout, plan = what.endsWith('plan');
        if (what === 'slides') {
          try { saveFile(`${T.file}-plan.pptx`, await aiDeckBlob(T, st, await reportCfg())); } catch (e) { $('.ai-msg', box).textContent = 'Could not make the slides.'; }
          return;
        }
        const text = plan ? aiPlanText(T, st) : aiRunbookText(T, st);
        if (what.startsWith('save')) { saveFile(`${T.file}-${plan ? 'plan' : 'runbook'}.html`, new Blob([aiDocHtml(T, st, plan ? 'plan' : 'runbook', await reportCfg())], { type: 'text/html' })); return; }
        let ok = false; try { await navigator.clipboard.writeText(text); ok = true; } catch (e) { ok = false; }
        $('.ai-msg', box).textContent = ok ? 'Copied.' : 'Could not copy. Use Download.';
      }));
    };
    const load = async (post) => {
      clearTimeout(timer);
      const r = await api(post ? '/api/ai' : `/api/ai?${q}`, post);
      if (!here()) return;
      const cur = AIS.get(T.key);
      if (r && r.ok) AIS.set(T.key, r);
      else if (cur) AIS.set(T.key, Object.assign({}, cur, { error: (r && r.error) || 'The page got no answer.', busy: '' }));
      else AIS.set(T.key, { enabled: true, error: (r && r.error) || 'The page got no answer.', busy: '' });
      paint();
      if (AIS.get(T.key).busy) timer = setTimeout(() => { if (here()) load(); }, 2500);
    };
    if (AIS.get(T.key)) paint();
    load();
  }

  // The text of a GitHub issue, from a cleaned run log: the head, the status lines, and the warnings and errors.
  // Kept short, because it travels in a web address.
  function issueBody(text) {
    const lines = String(text || '').split(/\r?\n/);
    const cut = lines.indexOf('Log:');
    // The slowest steps first, so that a long list of short steps cannot push them out of the text.
    const headLines = cut > 0 ? lines.slice(0, cut) : [];
    const isStep = (l) => /^\s*\d+ s {2}/.test(l);
    const steps = headLines.filter((l) => isStep(l) && !/ s {2}Total$/.test(l)).sort((a, b) => parseInt(b, 10) - parseInt(a, 10));
    const total = headLines.filter((l) => / s {2}Total$/.test(l));
    const head = headLines.filter((l) => !isStep(l)).join('\n').trim().replace(/Time per step[^\n]*/, 'Slowest steps:') + '\n'
      + steps.slice(0, 12).concat(steps.length > 12 ? ['         (' + (steps.length - 12) + ' shorter steps are in the run log)'] : [], total).join('\n');
    const stAll = lines.filter((l) => /\] Status: /.test(l)).map((l) => l.replace(/^.*?\] Status: /, ''));
    const possRows = stAll.filter((l) => /^possible {2,}/.test(l));
    const status = stAll.filter((l) => !/^possible {2,}/.test(l)).concat(possRows.slice(0, 8), possRows.length > 8 ? ['(' + (possRows.length - 8) + ' more products are in the run log)'] : []).join('\n');
    const errs = lines.filter((l) => /\[(ERROR|WARN)\]/.test(l)).slice(0, 12).join('\n');
    const block = (t) => '```\n' + t + '\n```\n';
    let b = '**My question**\n\n(write it here)\n\n**Status**\n\n' + block(status || 'No status lines. This run is from a version before 1.23.1. Select Run now, then try again.');
    if (errs) b += '\n**Warnings and errors**\n\n' + block(errs);
    b += '\n**Last run**\n\n' + block(head);
    return b.length > 4200 ? b.slice(0, 4200) + '\n```\n(shortened)\n' : b;
  }

  // ------------------------------------------------------------------ view: possible matches
  // A CVE names software that is on a device, but no version could be compared. A device with a confirmed
  // match for the same CVE is left out. The list does not depend on the "Include possible matches" box.
  function possModel() {
    if (!AGG) aggregate();
    const mask = AGG.mask;
    const sure = new Int32Array(M.nD).fill(-1), seen = new Int32Array(M.nD).fill(-1);
    const rows = [];
    for (const v of M.vulns) {
      const pg = M.cvePoss[v.i];
      if (!pg.length || skipAcc(v)) continue;
      for (const gi of M.cveGroups[v.i]) for (const d of M.groups[gi].devs) sure[d] = v.i;
      const devs = [], sw = [];
      let noVer = false;
      for (const gi of pg) {
        const g = M.groups[gi];
        let n = 0;
        for (const d of g.devs) {
          if (!mask[d] || sure[d] === v.i) continue;
          n++;
          if (seen[d] !== v.i) { seen[d] = v.i; devs.push(d); }
        }
        if (!n) continue;
        if (!g.v) noVer = true;
        sw.push({ g, n });
      }
      if (!devs.length) continue;
      sw.sort((a, b) => b.n - a.n);
      rows.push({ v, devs, sw, noVer, prods: Array.from(new Set(sw.map((s) => s.g.prod))), vers: Array.from(new Set(sw.map((s) => s.g.v).filter(Boolean))) });
    }
    return rows;
  }
  const possWhy = (r) => (r.noVer ? 'No version in the inventory' : 'No version in the CVE record');
  const possFrom = (v) => ((v.src || []).includes('cveorg') ? 'CVE.org' : (v.src || []).includes('nvd') ? 'NVD' : '');
  function renderPossible(view) {
    const f = state.p;
    const all = possModel();
    const q = f.q.toLowerCase();
    const rows = all.filter((r) => f.sev.has(r.v.sev) && (!f.kev || r.v.kev)
      && (!q || r.v.id.toLowerCase().includes(q) || String(r.v.t || '').toLowerCase().includes(q) || r.sw.some((s) => s.g.prodL.includes(q) || String(s.g.l || '').toLowerCase().includes(q))));
    const get = {
      id: (r) => r.v.id, t: (r) => r.v.t || '', sw: (r) => (r.prods[0] || '').toLowerCase(), sev: (r) => 5 - SEV_ORDER.indexOf(r.v.sev), cvss: (r) => r.v.cvss, epss: (r) => r.v.epss,
      kev: (r) => (r.v.kev ? 2 : r.v.x ? 1 : 0), devices: (r) => r.devs.length, why: (r) => possWhy(r), from: (r) => possFrom(r.v), pub: (r) => r.v.pub || '', risk: (r) => r.devs.length * r.v.w,
    };
    const [sk, sd] = state.sort.possible;
    sortRows(rows, sk, sd, get);
    const shown = rows.slice(0, state.limit.possible);
    const swCell = (r) => {
      const names = r.prods.slice(0, 2).map(esc).join(', ') + (r.prods.length > 2 ? ` and ${fmt(r.prods.length - 2)} more` : '');
      const vers = r.vers.length === 1 ? `Version ${esc(r.vers[0])}` : r.vers.length ? `${fmt(r.vers.length)} versions` : 'Version not known';
      return `<td><b>${names}</b><div class="muted">${vers}</div></td>`;
    };
    const cols = [
      { k: 'id', h: 'CVE', td: (r) => `<td class="mono nowrap">${esc(r.v.id)}</td>` },
      { k: 'sw', h: 'Software on your devices', td: swCell },
      { k: 't', h: 'Vulnerability', td: (r) => `<td class="title">${esc(r.v.t || '(no title in the feeds)')}</td>` },
      { k: 'sev', h: 'Severity', td: (r) => `<td>${sevHtml(r.v.sev)}</td>` },
      { k: 'cvss', h: 'CVSS', num: true, td: (r) => `<td class="num">${r.v.cvss != null ? r.v.cvss.toFixed(1) : '-'}</td>` },
      { k: 'epss', h: 'EPSS', num: true, off: true, title: 'Chance of exploitation in the next 30 days', td: (r) => `<td class="num">${epssHtml(r.v)}</td>` },
      { k: 'kev', h: 'Exploitation', td: (r) => `<td>${exploitHtml(r.v)}</td>` },
      { k: 'devices', h: 'Devices to check', num: true, td: (r) => `<td class="num"><a href="#/cve/${encodeURIComponent(r.v.id)}">${fmt(r.devs.length)}</a></td>` },
      { k: 'why', h: 'Why it is not confirmed', td: (r) => `<td>${esc(possWhy(r))}</td>` },
      { k: 'from', h: 'Data from', off: true, td: (r) => `<td class="nowrap">${esc(possFrom(r.v))}</td>` },
      { k: 'risk', h: 'Priority', num: true, title: 'Devices x weight. Weight: known exploited +10, exploited +6, severity (Critical 4, High 2, Medium 1, Low 0.5), EPSS x 5', td: (r) => `<td class="num">${fmt(Math.round(r.devs.length * r.v.w))}</td>` },
      { k: 'pub', h: 'Published', td: (r) => `<td class="nowrap">${esc((r.v.pub || '').slice(0, 10))}</td>` },
    ];
    const nDev = new Set(); for (const r of all) for (const d of r.devs) nDev.add(d);
    const sevBox = SEV_ORDER.map((s) => `<label><input type="checkbox" data-psev="${s}" ${f.sev.has(s) ? 'checked' : ''}> ${s}</label>`).join('');
    view.innerHTML = `
      <div class="card" id="possCard">
        <div class="card-head"><h2>Possible matches</h2><span class="sub" id="possCount">${fmt(all.length)} ${all.length === 1 ? 'CVE' : 'CVEs'} on ${fmt(nDev.size)} ${nDev.size === 1 ? 'device' : 'devices'}. Not counted as vulnerable.</span><span class="spacer"></span>
          ${colsBtn('possible')} <button class="ghost" id="possExport" type="button">Export CSV</button></div>
        <div class="help">Each CVE here names software that is on your devices. No version could be compared, so Bworld Secure cannot tell if your version is affected. Check each one by hand.</div>
        <ol class="steps" id="possSteps">
          <li>Select a CVE. Open the vendor advisory from its links.</li>
          <li>Compare the version on your devices with the fixed version in the advisory.</li>
          <li>Affected: update the software on the listed devices.</li>
          <li>Not affected: select <b>Accept the risk for this CVE</b> on the CVE page and write why. The CVE leaves this list until the end date.</li>
        </ol>
        <div class="filters inner">
          <label>Search <input type="search" id="possQ" value="${esc(f.q)}" placeholder="CVE, title or software"></label>
          <span class="sevset">${sevBox}</span>
          <label><input type="checkbox" id="possKev" ${f.kev ? 'checked' : ''}> Known exploited only</label>
        </div>
        ${tableHtml('possible', cols, shown, (r) => `data-cve="${esc(r.v.id)}"`, all.length ? 'No possible matches fit these filters.' : 'No possible matches. Every CVE that names your software gave a version to compare.')}
        ${moreHtml('possible', shown.length, rows.length)}
      </div>`;
    wireTips(view);
    const rr = () => renderPossible(view);
    wireSort(view, 'possible', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-cve]', (tr) => { location.hash = '#/cve/' + encodeURIComponent(tr.dataset.cve); });
    let qt;
    $('#possQ', view).addEventListener('input', (e) => { clearTimeout(qt); qt = setTimeout(() => { f.q = e.target.value.trim(); keepFocus('#possQ', rr); }, 250); });
    $$('[data-psev]', view).forEach((c) => c.addEventListener('change', () => { if (c.checked) f.sev.add(c.dataset.psev); else f.sev.delete(c.dataset.psev); rr(); }));
    $('#possKev', view).addEventListener('change', (e) => { f.kev = e.target.checked; rr(); });
    $('#possExport', view).addEventListener('click', () => csvDownload(`possible-matches-${today}.csv`,
      ['CVE', 'Software', 'Installed versions', 'Title', 'Severity', 'CVSS', 'EPSS', 'Known exploited', 'Exploited', 'Devices to check', 'Why it is not confirmed', 'Data from', 'Published'],
      rows.map((r) => [r.v.id, r.prods.join('; '), r.vers.join('; '), r.v.t, r.v.sev, r.v.cvss, r.v.epss, r.v.kev ? 'Yes' : 'No', r.v.x ? 'Yes' : 'No', r.devs.length, possWhy(r), possFrom(r.v), (r.v.pub || '').slice(0, 10)])));
  }

  // ------------------------------------------------------------------ view: devices
  function renderDevices(view) {
    if (!AGG) aggregate();
    if (!DSTATS) deviceStats();
    const q = state.dq.toLowerCase();
    const grp = state.dgrp;
    const dset = state.dset;
    const rows = M.devices.filter((d) => AGG.mask[d.i] && (!dset || dset.ids.has(d.i)) && (!grp || groupVal(d, grp.k) === grp.v) && (!q || d.nl.includes(q) || d.ul.includes(q) || d.osLabel.toLowerCase().includes(q) || d.site.toLowerCase().includes(q) || d.dept.toLowerCase().includes(q) || d.ofc.toLowerCase().includes(q)));
    const S = DSTATS;
    const get = Object.assign(devGets((d) => d), {
      cves: (d) => S[d.i].n, kev: (d) => S[d.i].kev * 1e6 + S[d.i].risk, crit: (d) => S[d.i].crit, risk: (d) => S[d.i].risk });
    const [sk, sd] = state.sort.devices; sortRows(rows, sk, sd, get);
    const shown = rows.slice(0, state.limit.devices);
    const cols = devCols((d) => d, [
      { k: 'cves', h: 'CVEs', num: true, td: (d) => `<td class="num">${fmt(S[d.i].n)}</td>` },
      { k: 'kev', h: 'Known exploited', num: true, td: (d) => `<td class="num">${S[d.i].kev ? `<b>${fmt(S[d.i].kev)}</b>` : '0'}</td>` },
      { k: 'crit', h: 'Critical', num: true, td: (d) => `<td class="num">${fmt(S[d.i].crit)}</td>` },
      { k: 'risk', h: 'Priority', num: true, title: 'Sum of the weights of its CVEs', td: (d) => `<td class="num">${fmt(S[d.i].risk)}</td>` },
    ], ['n', 'src', 'os', 'b', 'patch', 'cves', 'kev', 'crit', 'risk', 'seen', 'u', 'site', 'dept']);
    view.innerHTML = `<div class="card"><div class="card-head"><h2>Devices</h2><span class="sub">${fmt(rows.length)} devices. Click a device for its vulnerabilities and fixes.</span><span class="spacer"></span>
      <label class="muted">Search <input type="search" id="dQ" value="${esc(state.dq)}" placeholder="Name, user, owner, OS, site, department"></label> ${colsBtn('devices')} ${copyBtn('dCopy')} ${liveBtn('dLive')} ${checksBtn('dChecks')} <button class="ghost" id="dExport" type="button">Export CSV</button></div>
      ${grp ? `<div class="chipbar"><span class="chip">${esc(groupKeyLabel(grp.k))}: <b>${esc(groupName(grp.v))}</b></span> <button class="ghost small" id="dGrpClear" type="button">Show all devices</button></div>` : ''}
      ${dset ? `<div class="chipbar"><span class="chip">${esc(dset.from || 'Fix first')}: <b>${esc(dset.label)}</b></span> <button class="ghost small" id="dSetClear" type="button">Show all devices</button></div>` : ''}
      ${tableHtml('devices', cols, shown, (d) => `data-dev="${d.i}"`, 'No devices match.')}${moreHtml('devices', shown.length, rows.length)}</div>`;
    const rr = () => renderDevices(view);
    wireSort(view, 'devices', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-dev]', (tr) => openDevice(+tr.dataset.dev));
    if (grp) $('#dGrpClear', view).addEventListener('click', () => { state.dgrp = null; rr(); });
    if (dset) $('#dSetClear', view).addEventListener('click', () => { state.dset = null; rr(); });
    let qt; $('#dQ', view).addEventListener('input', (e) => { clearTimeout(qt); qt = setTimeout(() => { state.dq = e.target.value.trim(); keepFocus('#dQ', rr); }, 250); });
    if ($('#dLive', view)) $('#dLive', view).addEventListener('click', () => liveStart(rows.map((d) => d.n), 'Devices list'));
    if ($('#dChecks', view)) $('#dChecks', view).addEventListener('click', () => checksOpen(rows.map((d) => d.n)));
    $('#dCopy', view).addEventListener('click', () => copyNames(rows.map((d) => d.n), $('#dCopyMsg', view)));
    $('#dExport', view).addEventListener('click', () => csvDownload(`devices-${today}.csv`,
      ['Device', 'Source', 'OS', 'Build or version', 'OS patch status', 'CVEs', 'Known exploited', 'Critical', 'Priority', 'Last seen', 'Primary user', 'Site', 'Department', 'Model', 'Serial', 'SCCM collections', 'Owner', 'Job title', 'Office', 'Manager', 'OU', 'Months behind', 'End of support'],
      rows.map((d) => { const s = S[d.i]; return [d.n, srcLabel(d), d.osLabel, d.b, (STATUS[d.status] || STATUS.none).label, s.n, s.kev, s.crit, s.risk, d.ls, d.u, d.site, d.dept, d.m, d.sn, d.coll.join('; '), d.own, d.ttl, d.ofc, d.mgr, d.ou, behindShort(d), d.e.map((i) => M.eol[i]).filter(Boolean).map((it) => `${it.l} ${it.e === 'ended' ? 'ended' : it.e}`).join('; ')]; })));
  }

  function openDevice(di) {
    const d = M.devices[di];
    const cves = new Map();
    // One fix per product: a Defender finding for the same product joins the Bworld Secure fix.
    const byProd = new Map();
    for (const gi of d.g) {
      const g = M.groups[gi];
      const lists = state.f.possible ? [g.ci, g.pi] : [g.ci];
      const fx = byProd.get(g.prodL) || { gs: [], set: new Set(), f: 0 };
      let n = 0;
      for (const list of lists) for (const c of list) {
        if (skipAcc(M.vulns[c])) continue;
        const e = cves.get(c) || { f: 0 };
        e.f |= g.k === 'dfd' ? 2 : 1; cves.set(c, e); fx.set.add(c); n++;
      }
      if (!n) continue;
      fx.gs.push(g); fx.f |= g.k === 'dfd' ? 2 : 1; byProd.set(g.prodL, fx);
    }
    const fixes = Array.from(byProd.values()).map((fx) => {
      const own = fx.gs.filter((g) => g.k !== 'dfd');
      const main = own.length ? own : fx.gs;
      const whats = [...new Set(main.map((g) => fixText(g)))];
      const g0 = main[0];
      let kev = 0; for (const c of fx.set) if (M.vulns[c].kev) kev++;
      const seen = new Set(); const guides = main.filter((g) => { const k = `${g.k}|${g.kb || g.fix}`; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 3);
      const cve0 = fx.set.size ? M.vulns[fx.set.values().next().value].id : '';
      return { whats, g: g0, n: fx.set.size, kev, f: fx.f, guides, cve0, gs: fx.gs };
    });
    fixes.sort((a, b) => b.kev - a.kev || b.n - a.n);
    const list = Array.from(cves.entries()).map(([c, e]) => ({ v: M.vulns[c], f: e.f })).sort((a, b) => b.v.w - a.v.w);
    const dr = $('#drawer');
    dr.innerHTML = `<div class="drawer-head"><div><h2>${esc(d.n)}</h2><div class="muted">${esc(srcLabel(d))}</div></div><button class="ghost close" type="button">Close</button></div>
      <dl class="kv">
        <dt>OS</dt><dd>${esc(d.osLabel)} <span class="mono">${esc(d.b)}</span></dd><dt>OS patch status</dt><dd>${statusHtml(d.status)}${d.mb ? ` <span class="muted">${esc(behindText(d))}</span>` : ''}</dd>
        ${eolDeviceHtml(d)}
        <dt>Model</dt><dd>${esc(d.m) || '-'}</dd><dt>Serial</dt><dd>${esc(d.sn) || '-'}</dd><dt>Primary user</dt><dd>${esc(d.u) || '-'}</dd>
        ${d.own ? `<dt>Owner</dt><dd>${esc(d.own)}${d.ttl ? `<span class="muted">, ${esc(d.ttl)}</span>` : ''}</dd>` : ''}
        <dt>Site</dt><dd>${esc(d.site) || '-'}</dd><dt>Department</dt><dd>${esc(d.dept) || '-'}</dd>
        ${d.ofc ? `<dt>Office</dt><dd>${esc(d.ofc)}</dd>` : ''}${d.mgr ? `<dt>Manager</dt><dd>${esc(d.mgr)}</dd>` : ''}${d.ou ? `<dt>OU</dt><dd>${esc(d.ou)}</dd>` : ''}
        <dt>SCCM collections</dt><dd>${esc(d.coll.join(', ')) || '-'}</dd><dt>Last seen</dt><dd>${esc(seenText(d))}</dd>
        ${d.rg ? `<dt>Update ring</dt><dd>${esc(d.rg)}${d.rgs === 'error' ? ' <b>(the ring reports an error or conflict)</b>' : ''}</dd>` : (D.meta.rings || []).length && d.pl === 'Windows' && d.src.includes('intune') && !d.src.includes('sccm') ? '<dt>Update ring</dt><dd><b>In no update ring</b></dd>' : ''}
        ${d.cmp ? `<dt>Intune compliance</dt><dd>${esc(d.cmp)}</dd>` : ''}${d.dx ? `<dt>Defender exposure</dt><dd>${esc(d.dx)}</dd>` : ''}
      </dl>
      ${blockersHtml(d)}
      ${accHtml('device', d.n)}
      <h3 class="section">What to fix (${fixes.length})</h3>
      ${fixes.map((x) => `<div class="fixbox">${x.whats.map((w) => `<div class="what">${esc(w)}</div>`).join('')}<div class="why">${esc(KIND_NAMES[x.g.k])}: ${esc(x.g.k === 'os' ? x.g.l : x.g.prod)} ${esc(x.g.k === 'os' ? '' : x.g.v || '')} · ${fmt(x.n)} ${x.n === 1 ? 'CVE' : 'CVEs'}${x.kev ? `, ${fmt(x.kev)} known exploited` : ''} · found by ${({ 1: 'Bworld Secure', 2: 'Defender', 3: 'Bworld Secure and Defender' })[x.f]}</div>${x.guides.map((g) => ((g.k === 'os' || g.k === 'kb') && g.kb ? deployHtml(g.kb, d.n) : '') + fixGuide(g, x.cve0)).join('')}<details class="evd"><summary>Why this device is listed</summary>${evTable(d, x.gs)}<div class="muted">The device was last seen ${esc(seenText(d))}. This is the run of ${esc(new Date(D.meta.generated).toLocaleString())}.</div></details></div>`).join('') || '<div class="muted">Nothing to fix.</div>'}
      <h3 class="section">Vulnerabilities (${fmt(list.length)}, highest weight first)</h3>
      <div class="table-wrap"><table class="data"><thead><tr><th>CVE</th><th>Vulnerability</th><th>Severity</th><th>Exploitation</th><th>Found by</th></tr></thead><tbody>
      ${list.slice(0, 300).map((x) => `<tr data-cve="${esc(x.v.id)}" tabindex="0"><td class="mono nowrap">${esc(x.v.id)}</td><td>${esc(x.v.t)}</td><td>${sevHtml(x.v.sev)}</td><td>${exploitHtml(x.v)}</td><td class="nowrap">${FOUND[x.f]}</td></tr>`).join('')}
      </tbody></table></div>${list.length > 300 ? `<div class="more">Showing the top 300 of ${fmt(list.length)}. Export the device list for the full set.</div>` : ''}`;
    dr.dataset.dev = String(di);
    dr.hidden = false; $('#scrim').hidden = false;
    $('.close', dr).focus();
    $('.close', dr).addEventListener('click', closeDrawer);
    rowActivate(dr, 'tr[data-cve]', (tr) => { closeDrawer(); location.hash = '#/cve/' + encodeURIComponent(tr.dataset.cve); });
  }
  function closeDrawer() { $('#drawer').hidden = true; $('#scrim').hidden = true; }
  $('#scrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  // ------------------------------------------------------------------ view: products
  // ------------------------------------------------------------------ fix first
  // The work list. The same ranked actions as the report, with the devices and the fix steps for each,
  // and the devices that no deployment can reach right now. Everything here comes from data already read.
  let PLANSETS = [];
  function showDevices(label, ids, from) { state.dset = { label, ids: new Set(ids), from: from || '' }; state.dgrp = null; state.dq = ''; location.hash = '#/devices'; }
  // End of support: when it ends, and how far away that is.
  function timeLeft(days) {
    const n = Math.abs(days);
    const t = n < 60 ? `${fmt(n)} ${n === 1 ? 'day' : 'days'}` : n < 730 ? `${fmt(Math.round(n / 30.44))} months` : `${(n / 365.25).toFixed(1)} years`;
    return days === 0 ? 'Today' : days < 0 ? `${t} ago` : `In ${t}`;
  }
  const eolPast = (it) => it.e === 'ended' || it.e < today;
  const eolNote = (it) => [
    it.a ? `The inventory does not give the edition, so this is the Home and Pro date. Enterprise and Education: ${it.a}.` : '',
    it.nt === 'sp' ? 'The date of the latest service pack. An older service pack ended sooner.' : '',
    it.x && it.x >= today ? `The vendor sells extended updates until ${it.x}.` : '',
  ].filter(Boolean).join(' ');
  function eolDeviceHtml(d) {
    const its = d.e.map((i) => M.eol[i]).filter(Boolean).sort((x, y) => (x.e < y.e ? -1 : x.e > y.e ? 1 : 0));
    if (!its.length) return '';
    return `<dt>End of support</dt><dd class="eol-dev">${its.map((it) => `<div>${eolPast(it) ? '<span class="kevtag">Ended</span> ' : ''}${esc(it.l)}: ${it.e === 'ended' ? 'support has ended' : `${esc(it.e)} <span class="muted">(${esc(timeLeft(daysUntil(it.e)).toLowerCase())})</span>`}</div>`).join('')}</dd>`;
  }
  // Fix first actions for a part of the vulnerabilities, grouped as on Fix first.
  function actionsWhere(pred) {
    const mask = AGG.mask; const A = new Map();
    M.groups.forEach((g) => {
      const base = state.f.possible ? Array.from(g.ci).concat(Array.from(g.pi)) : Array.from(g.ci);
      const cs = base.filter((c) => (state.f.accepted || !M.vulns[c].acc) && pred(M.vulns[c]));
      if (!cs.length) return;
      const devs = g.devs.filter((x) => mask[x]); if (!devs.length) return;
      const key = actionKey(g);
      let e = A.get(key);
      if (!e) { e = { key, kind: key.split('|')[0], prod: g.prod, devs: new Set(), cves: new Set(), kbs: new Set() }; A.set(key, e); }
      for (const x of devs) e.devs.add(x);
      for (const c of cs) e.cves.add(c);
      if (g.kb) e.kbs.add(String(g.kb));
    });
    return Array.from(A.values()).map((e) => {
      let kev = 0, crit = 0, first = '9999'; for (const c of e.cves) { const v = M.vulns[c]; if (v.kev) kev++; if (v.sev === 'Critical') crit++; if (v.due && v.due < first) first = v.due; }
      return Object.assign(e, { label: actionLabel(e), nDev: e.devs.size, nCve: e.cves.size, kev, crit, first });
    });
  }
  const unionSize = (list, k) => { const s = new Set(); for (const a of list) for (const x of a[k]) s.add(x); return s.size; };
  const daysUntil = (d) => Math.round((Date.parse(d + 'T00:00:00Z') - Date.parse(today + 'T00:00:00Z')) / day);
  const monthName = (m) => new Date(m + '-01T00:00:00Z').toLocaleDateString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' });

  function renderPlan(view) {
    if (!AGG) aggregate();
    const R = reportModel(Object.assign({}, RPT_DEFAULTS));
    // Order: known exploited first (as the report), or the update that closes the most.
    const ps = state.planSort;
    const actions = ps === 'cves' ? R.actions.slice().sort((x, y) => y.nCve - x.nCve || y.nDev - x.nDev)
      : ps === 'devices' ? R.actions.slice().sort((x, y) => y.nDev - x.nDev || y.nCve - x.nCve) : R.actions;
    const ds = DSTATS || deviceStats();
    const mask = AGG.mask;
    COPYLISTS = []; PLANSETS = [];
    const canFollow = ADMIN && SERVER;
    const reg = (label, ids) => { PLANSETS.push({ label, ids }); COPYLISTS.push(ids.map((i) => M.devices[i].n)); return PLANSETS.length - 1; };
    const btns = (label, ids) => { if (!ids.length) return ''; const k = reg(label, ids); return `<button class="ghost small" type="button" data-planset="${k}">Show devices</button> <button class="ghost small" type="button" data-copylist="${k}">Copy names</button>${ADMIN ? ` <button class="ghost small" type="button" data-livelist="${k}" data-livetitle="${esc(label)}">Check live</button>` : ''}`; };

    // The step at which each device loses its last known exploited CVE.
    const rank = new Map(); actions.forEach((a, i) => rank.set(a.key, i));
    const clearedAt = new Int32Array(actions.length + 1);
    for (const d of M.devices) {
      if (!mask[d.i] || !ds[d.i].kev) continue;
      let s = -1;
      for (const gi of d.g) { if (!R.gKev[gi]) continue; const r = rank.get(actionKey(M.groups[gi])); if (r != null && r > s) s = r; }
      if (s >= 0) clearedAt[s]++;
    }
    // The groups behind each action, to show the fix steps of the biggest one.
    const reps = new Map();
    for (const g of M.groups) {
      if (!g.ci.length && !g.pi.length) continue;
      let n = 0; for (const x of g.devs) if (mask[x]) n++;
      if (!n) continue;
      const key = actionKey(g); const cur = reps.get(key);
      const score = (g.kb ? 1e9 : 0) + n;
      if (!cur || score > cur.score) reps.set(key, { g, score });
    }
    let left = R.withKev;
    const shown = actions.slice(0, state.limit.plan);
    const rows = shown.map((a, i) => {
      left -= clearedAt[i];
      const ids = Array.from(a.devs);
      const rep = (reps.get(a.key) || {}).g;
      const cves = Array.from(a.cves).map((c) => M.vulns[c]).sort((x, y) => y.w - x.w);
      const cveLinks = cves.slice(0, 5).map((v) => `<a href="#/cve/${encodeURIComponent(v.id)}">${esc(v.id)}</a>${v.kev ? ' (known exploited)' : ''}`).join(', ');
      const winOs = rep && rep.k === 'os' && /windows/i.test(rep.l);
      const body = `<div class="plan-body">
        ${a.fixes.size ? `<div>${Array.from(a.fixes).slice(0, 3).map(esc).join('<br>')}</div>` : ''}
        <div class="actions">${btns(a.label, ids)}${canFollow ? (FOLLOW.some((f) => f.key === a.key) ? ' <span class="muted">You follow this fix.</span>' : ` <button class="ghost small" type="button" data-follow="${i}">Follow this fix</button>`) : ''}<span class="muted copymsg" aria-live="polite"></span></div>
        ${winOs ? whereHtml(ids.map((x) => M.devices[x])) : ''}
        ${rep && (rep.k === 'os' || rep.k === 'kb') && rep.kb && !retiredGroup(rep) ? deployHtml(rep.kb, null) : ''}
        ${rep ? fixGuide(rep, cves.length ? cves[0].id : '') : ''}
        ${ADMIN ? `<div class="ai-fix" data-aifix="${i}"></div>` : ''}
        ${cveLinks ? `<div class="sub">Vulnerabilities it fixes: ${cveLinks}${cves.length > 5 ? `, and ${fmt(cves.length - 5)} more` : ''}</div>` : ''}
      </div>`;
      return `<tr data-plan="${i}"><td class="num">${i + 1}</td><td><details class="plan-item"><summary>${esc(a.label)}</summary>${body}</details></td>
        <td class="num">${fmt(a.nDev)}</td><td class="num">${fmt(a.nCve)}</td><td class="num">${a.nKevDev ? `<b>${fmt(a.nKevDev)}</b>` : '0'}</td><td class="num">${fmt(a.kev)}</td><td class="num">${fmt(a.crit)}</td><td class="num">${fmt(left)}</td></tr>`;
    }).join('');

    // Devices that a deployment does not reach.
    const byName = new Map(); for (const d of M.devices) if (mask[d.i]) byName.set(d.nl, d.i);
    const fail = new Set(), rst = new Set(), supd = new Set();
    for (const e of Object.values(D.meta.deploy || {})) {
      // A failed install of an update that a newer, installed update replaces is not a device without the fix.
      const newer = new Set([].concat(e.supd || []).map((n) => String(n).toLowerCase()));
      for (const n of newer) { const x = byName.get(n); if (x != null) supd.add(x); }
      for (const n of [].concat(e.fail || [])) { if (newer.has(String(n).toLowerCase())) continue; const x = byName.get(String(n).toLowerCase()); if (x != null) fail.add(x); }
      for (const n of [].concat(e.rst || [])) { const x = byName.get(String(n).toLowerCase()); if (x != null) rst.add(x); }
    }
    // What the client itself reports. A device that needs no fix is left out of the disk and scan lines.
    const lowDisk = [], scanErr = [], scanOld = [];
    for (const d of M.devices) {
      if (!mask[d.i] || !d.ub) continue;
      for (const b of blockersOf(d)) {
        if (b.k === 'restart') rst.add(d.i);
        else if (!ds[d.i] || !ds[d.i].n) continue;
        else if (b.k === 'disk') lowDisk.push(d.i); else if (b.k === 'scanerr') scanErr.push(d.i); else if (b.k === 'scan') scanOld.push(d.i);
      }
    }
    for (const x of fail) rst.delete(x);
    const pick = (fn) => M.devices.filter((d) => mask[d.i] && fn(d)).map((d) => d.i);
    const hasRings = (D.meta.rings || []).length > 0;
    const blocks = [
      ['Windows version out of support', pick((d) => d.pl === 'Windows' && d.status === 'unsupported'), 'No security update exists for these. Upgrade Windows to a supported version.'],
      ['Update install failed', Array.from(fail), 'SCCM reports a failed install. Check the device, then let it retry.'],
      ['Waiting for a restart', Array.from(rst), 'An update is installed but not active, or Windows waits for a restart before it installs more. Restart the device.'],
      [`Low disk space (under ${LOW_DISK_GB} GB free)`, lowDisk, 'A monthly update can fail on a full disk. Free up space on C:.'],
      ['The update scan fails', scanErr, 'The device cannot ask for updates, so it gets none. Open a device for the error.'],
      [`No update scan for ${SCAN_OLD_DAYS} days or more`, scanOld, 'The device has not asked for updates. Check the SCCM client and the Windows Update service.'],
      ['An old update still shows as required', Array.from(supd), 'A newer update that replaces it is installed, so the device has the fix. Take the old update out of its deployment in SCCM. Until then SCCM shows the device as not compliant.'],
      ['No contact for 14 days or more', pick((d) => d.age != null && d.age >= 14), 'A device that is off, or off the network, gets no update. Find it or retire it.'],
      hasRings ? ['Only in Intune, in no update ring', pick((d) => inIntune(d) && !d.src.includes('sccm') && !d.rg), 'No Intune update ring reaches these. If nothing else patches them, add them to a group that has a ring.'] : null,
      hasRings ? ['Update ring error or conflict', pick((d) => d.rgs === 'error'), 'Intune reports that the ring did not apply. Check the ring assignment for the device.'] : null,
    ].filter((b) => b && b[1].length);
    const blockRows = blocks.map(([what, ids, todo]) => `<tr><td><b>${esc(what)}</b><div class="sub">${esc(todo)}</div></td><td class="num">${fmt(ids.length)}</td>
      <td class="num">${fmt(ids.filter((x) => ds[x] && ds[x].kev).length)}</td><td class="nowrap">${btns(what, ids)} <span class="muted copymsg" aria-live="polite"></span></td></tr>`).join('');

    // Fixes you follow: the count at each run, from the day you started.
    const fRows = FOLLOW.map((f) => {
      const pts = f.pts, last = pts[pts.length - 1];
      const start = +f.start || 0, now = last ? +last.n : start, gone = start - now;
      const share = start ? Math.max(0, Math.min(100, Math.round((gone / start) * 100))) : 0;
      const days = Math.max(0, daysUntil(last ? String(last.d) : today) - daysUntil(String(f.since)));
      const a = R.actions.find((x) => x.key === f.key);
      return `<tr data-followrow="${esc(f.key)}"><td><b>${esc(f.label)}</b><div class="sub">Followed since ${esc(f.since)}${f.by ? ` by ${esc(f.by)}` : ''}</div></td>
        <td class="num">${fmt(start)}</td>
        <td class="num">${now === 0 ? `<span class="badge done">Done${f.done ? ` on ${esc(f.done)}` : ''}</span>` : `<b>${fmt(now)}</b>`}</td>
        <td><div class="prog" role="img" aria-label="${share}% of the devices are fixed"><div style="width:${share}%"></div></div>
          <div class="sub">${gone > 0 ? `${fmt(gone)} fixed (${share}%) in ${fmt(days)} ${days === 1 ? 'day' : 'days'}` : gone < 0 ? `${fmt(-gone)} more than at the start` : 'No change yet'}</div></td>
        <td>${sparkline(pts.map((p) => +p.n))}</td>
        <td class="nowrap">${a ? btns(f.label, Array.from(a.devs)) : ''}${canFollow ? ` <button class="ghost small" type="button" data-unfollow="${esc(f.key)}">Stop following</button>` : ''} <span class="muted copymsg" aria-live="polite"></span></td></tr>`;
    }).join('');
    const followCard = fRows ? `<div class="card" id="followCard"><div class="card-head"><h2>Fixes you follow</h2><span class="sub">The devices that still need each fix, counted at every run. These counts do not use the device filters above.</span></div>
      <div class="table-wrap"><table class="data plan"><thead><tr><th>Fix</th><th class="num">Devices at the start</th><th class="num">Devices now</th><th>Progress</th><th>Each run</th><th></th></tr></thead><tbody>${fRows}</tbody></table></div><span class="muted followmsg" aria-live="polite"></span></div>` : '';

    // Due soon: the fixes whose vulnerabilities reach their due date in the next days.
    const soonN = state.soon, soonEnd = addDays(today, soonN);
    const soon = actionsWhere((v) => v.due && !v.od && v.due <= soonEnd).sort((x, y) => (x.first < y.first ? -1 : x.first > y.first ? 1 : y.nDev - x.nDev));
    const soonCves = unionSize(soon, 'cves');
    const soonRows = soon.slice(0, 15).map((a) => { const dl = daysUntil(a.first); return `<tr><td><b>${esc(a.label)}</b></td><td class="nowrap">${esc(a.first)}</td><td class="num">${dl <= 0 ? 'Today' : fmt(dl)}</td>
      <td class="num">${fmt(a.nCve)}</td><td class="num">${fmt(a.kev)}</td><td class="num">${fmt(a.nDev)}</td><td class="nowrap">${btns(a.label, Array.from(a.devs))} <span class="muted copymsg" aria-live="polite"></span></td></tr>`; }).join('');
    const soonCard = `<div class="card" id="soonCard"><div class="card-head"><h2>Due soon</h2><span class="sub">${soon.length
      ? `${fmt(soonCves)} ${soonCves === 1 ? 'vulnerability reaches its' : 'vulnerabilities reach their'} due date in the next ${soonN} days. ${fmt(soon.length)} ${soon.length === 1 ? 'fix closes' : 'fixes close'} them.`
      : `No vulnerability reaches its due date in the next ${soonN} days.`}</span><span class="spacer"></span>
      ${soon.length ? '<button class="ghost" id="soonList" type="button">List the vulnerabilities</button> ' : ''}<label for="soonDays" class="sub">Show</label> <select id="soonDays">${[7, 14, 30].map((n) => `<option value="${n}" ${soonN === n ? 'selected' : ''}>The next ${n} days</option>`).join('')}</select></div>
      ${soon.length ? `<div class="table-wrap"><table class="data plan"><thead><tr><th>Fix</th><th>First due date</th><th class="num">Days left</th><th class="num">Vulnerabilities due</th><th class="num">Known exploited</th><th class="num">Devices</th><th></th></tr></thead><tbody>${soonRows}</tbody></table></div>
      ${soon.length > 15 ? `<div class="sub">And ${fmt(soon.length - 15)} more. Select <b>List the vulnerabilities</b> for all of them.</div>` : ''}` : ''}</div>`;

    // New from Microsoft: the vulnerabilities of one monthly release that are on your devices.
    const isMs = (v) => v.src.includes('msrc') && v.pub;
    const msMonths = Array.from(new Set(M.vulns.filter(isMs).map((v) => String(v.pub).slice(0, 7)))).sort().reverse().slice(0, 6);
    let msCard = '';
    MSROWS = [];
    if (msMonths.length) {
      const mm = msMonths.includes(state.msMonth) ? state.msMonth : msMonths[0];
      const inMonth = (v) => isMs(v) && String(v.pub).slice(0, 7) === mm;
      const ms = actionsWhere(inMonth).sort((x, y) => (y.kev > 0) - (x.kev > 0) || y.nDev - x.nDev || y.nCve - x.nCve);
      const dayCount = new Map(); const seen = new Set(); let msKev = 0, msCrit = 0;
      for (const a of ms) for (const c of a.cves) { if (seen.has(c)) continue; seen.add(c); const v = M.vulns[c]; if (v.kev) msKev++; if (v.sev === 'Critical') msCrit++; const d = String(v.pub).slice(0, 10); dayCount.set(d, (dayCount.get(d) || 0) + 1); }
      const relDay = Array.from(dayCount.entries()).sort((x, y) => y[1] - x[1])[0];
      const msDevs = unionSize(ms, 'devs');
      const kbText = (a) => Array.from(a.kbs).slice(0, 2).map((k) => 'KB' + k).join(', ') + (a.kbs.size > 2 ? `, and ${a.kbs.size - 2} more` : '');
      MSROWS = ms.map((a) => [a.label, a.nDev, a.nCve, a.kev, a.crit, Array.from(a.kbs).map((k) => 'KB' + k).join(' ')]);
      const msRows = ms.slice(0, 20).map((a) => `<tr><td><b>${esc(a.label)}</b>${a.kbs.size ? `<div class="sub">${esc(kbText(a))}</div>` : ''}</td><td class="num">${fmt(a.nDev)}</td><td class="num">${fmt(a.nCve)}</td>
        <td class="num">${a.kev ? `<b>${fmt(a.kev)}</b>` : '0'}</td><td class="num">${fmt(a.crit)}</td><td class="nowrap">${btns(a.label, Array.from(a.devs))} <span class="muted copymsg" aria-live="polite"></span></td></tr>`).join('');
      msCard = `<div class="card" id="msCard"><div class="card-head"><h2>New from Microsoft</h2><span class="sub">${ms.length
        ? `${fmt(seen.size)} ${seen.size === 1 ? 'vulnerability' : 'vulnerabilities'} of ${esc(monthName(mm))} ${seen.size === 1 ? 'is' : 'are'} on your devices: ${fmt(msKev)} known exploited, ${fmt(msCrit)} critical. ${fmt(msDevs)} ${msDevs === 1 ? 'device needs' : 'devices need'} an update.${relDay ? ` Most were released on ${esc(relDay[0])}.` : ''}`
        : `No vulnerability of ${esc(monthName(mm))} is on the devices in view.`}</span><span class="spacer"></span>
        ${ms.length ? '<button class="ghost" id="msExport" type="button">Export CSV</button> ' : ''}<label for="msMonth" class="sub">Release</label> <select id="msMonth">${msMonths.map((m) => `<option value="${m}" ${m === mm ? 'selected' : ''}>${esc(monthName(m))}</option>`).join('')}</select></div>
        ${ms.length ? `<div class="table-wrap"><table class="data plan"><thead><tr><th>Fix</th><th class="num">Devices</th><th class="num">Vulnerabilities</th><th class="num">Known exploited</th><th class="num">Critical</th><th></th></tr></thead><tbody>${msRows}</tbody></table></div>
        ${ms.length > 20 ? `<div class="sub">And ${fmt(ms.length - 20)} more. Select <b>Export CSV</b> for all of them.</div>` : ''}` : ''}</div>`;
    }

    // End of support: the Windows versions and the software on your devices that lose security updates.
    let eolCard = '';
    EOLROWS = [];
    if ((D.meta.eol || {}).enabled) {
      const span = state.eolSpan, end = span ? addDays(today, Math.round(span * 30.44)) : '9999-12-31';
      const all = M.eol.map((it) => ({ it, ids: it.devs.filter((x) => mask[x]) })).filter((r) => r.ids.length);
      const rowsE = all.filter((r) => eolPast(r.it) || r.it.e <= end).sort((x, y) => (x.it.e === y.it.e ? y.ids.length - x.ids.length : x.it.e === 'ended' ? -1 : y.it.e === 'ended' ? 1 : x.it.e < y.it.e ? -1 : 1));
      const past = rowsE.filter((r) => eolPast(r.it)), next = rowsE.filter((r) => !eolPast(r.it));
      const devsOf = (list) => { const s = new Set(); for (const r of list) for (const x of r.ids) s.add(x); return s.size; };
      const kindName = { os: 'Operating system', app: 'Software' };
      EOLROWS = rowsE.map((r) => [r.it.l, kindName[r.it.k], r.it.e === 'ended' ? 'Ended' : r.it.e, r.it.e === 'ended' ? '' : daysUntil(r.it.e), r.ids.length, eolNote(r.it)]);
      const spanText = span ? `the next ${span} months` : 'the years ahead';
      const trs = rowsE.slice(0, state.limit.eol || 25).map((r) => { const it = r.it, note = eolNote(it); return `<tr data-eol="${it.i}"><td><b>${esc(it.l)}</b>${it.lk ? ` <a class="sub" href="${esc(it.lk)}" target="_blank" rel="noopener noreferrer">Vendor page</a>` : ''}${note ? `<div class="sub">${esc(note)}</div>` : ''}</td>
        <td>${kindName[it.k]}</td><td class="nowrap">${eolPast(it) ? '<span class="kevtag">Ended</span> ' : ''}${it.e === 'ended' ? '' : esc(it.e)}</td><td class="nowrap">${it.e === 'ended' ? '-' : esc(timeLeft(daysUntil(it.e)))}</td>
        <td class="num">${fmt(r.ids.length)}</td><td class="nowrap">${btns(it.l, r.ids)} <span class="muted copymsg" aria-live="polite"></span></td></tr>`; }).join('');
      eolCard = `<div class="card" id="eolCard"><div class="card-head"><h2>End of support</h2><span class="sub">${rowsE.length
        ? `${past.length ? `${fmt(past.length)} product ${past.length === 1 ? 'version' : 'versions'} on ${fmt(devsOf(past))} ${devsOf(past) === 1 ? 'device' : 'devices'} ${past.length === 1 ? 'gets' : 'get'} no security updates any more. ` : ''}${next.length ? `${fmt(next.length)} more ${next.length === 1 ? 'loses' : 'lose'} them in ${spanText}, on ${fmt(devsOf(next))} ${devsOf(next) === 1 ? 'device' : 'devices'}.` : `None ${past.length ? 'more ' : ''}in ${spanText}.`}`
        : `No product version on the devices in view loses support in ${spanText}.`} Uses the device filters above.</span><span class="spacer"></span>
        ${rowsE.length ? '<button class="ghost" id="eolExport" type="button">Export CSV</button> ' : ''}<label for="eolSpan" class="sub">Show</label> <select id="eolSpan">${[[6, 'Ended, and the next 6 months'], [12, 'Ended, and the next 12 months'], [24, 'Ended, and the next 24 months'], [0, 'Every date']].map(([n, l]) => `<option value="${n}" ${span === n ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
        <div class="help">After the date the vendor writes no security fix for that version, so new vulnerabilities stay open. Plan the upgrade before the date. Checked: Windows, Windows Server, SQL Server, Office, .NET, Java, Exchange, SharePoint, Visual Studio, PowerShell, Python, Node.js, PHP, Tomcat, PostgreSQL, MySQL, MongoDB and Citrix VDA.</div>
        ${rowsE.length ? `<div class="table-wrap"><table class="data plan"><thead><tr><th>Product version</th><th>Kind</th><th>Security updates end</th><th>Time left</th><th class="num">Devices</th><th></th></tr></thead><tbody>${trs}</tbody></table></div>${moreHtml('eol', Math.min(rowsE.length, state.limit.eol || 25), rowsE.length)}` : ''}</div>`;
    }

    const n5 = Math.min(5, actions.length); let c5 = 0; for (let i = 0; i < n5; i++) c5 += clearedAt[i];
    view.innerHTML = `${followCard}<div class="card" id="planCard"><div class="card-head"><h2>Fix first</h2><span class="sub">${R.withKev
      ? `${fmt(R.withKev)} devices have a known exploited vulnerability. The first ${n5} ${n5 === 1 ? 'action clears' : 'actions clear'} ${fmt(c5)} of them.`
      : 'No device has a known exploited vulnerability.'} Uses the device filters above.</span><span class="spacer"></span>
      <label for="planSort" class="sub">Order</label> <select id="planSort">${[['kev', 'Known exploited first'], ['cves', 'Most vulnerabilities closed'], ['devices', 'Most devices']].map(([k, l]) => `<option value="${k}" ${ps === k ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
      <div class="help">Work from the top. Select an action for its fix steps, its devices and every way to install it. <b>Left after this step</b> counts the devices that still have a known exploited vulnerability when you have done every step down to that row.</div>
      <div class="table-wrap"><table class="data plan"><thead><tr><th class="num">#</th><th>Action</th><th class="num">Devices</th><th class="num">Vulnerabilities</th><th class="num">With a known exploited CVE</th><th class="num">Known exploited CVEs</th><th class="num">Critical CVEs</th><th class="num">Left after this step</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="8" class="empty">Nothing to fix.</td></tr>'}</tbody></table></div>${moreHtml('plan', shown.length, actions.length)}</div>
      ${soonCard}${msCard}${eolCard}
      ${blockRows ? `<div class="card" id="blockCard"><div class="card-head"><h2>Devices that cannot get a fix now</h2><span class="sub">A deployment does not reach these. Clear them, or the numbers above do not move.</span></div>
      <div class="table-wrap"><table class="data plan"><thead><tr><th>What stops the update</th><th class="num">Devices</th><th class="num">With a known exploited CVE</th><th></th></tr></thead><tbody>${blockRows}</tbody></table></div></div>` : ''}`;
    wireMore(view, () => renderPlan(view));
    $('#soonDays').addEventListener('change', (e) => { state.soon = +e.target.value; renderPlan(view); $('#soonCard').scrollIntoView({ block: 'nearest' }); });
    if ($('#soonList')) $('#soonList').addEventListener('click', () => { state.v.soon = state.soon; state.v.due = false; state.v.since = ''; location.hash = '#/vulns'; });
    if ($('#eolSpan')) $('#eolSpan').addEventListener('change', (e) => { state.eolSpan = +e.target.value; renderPlan(view); $('#eolCard').scrollIntoView({ block: 'nearest' }); });
    if ($('#eolExport')) $('#eolExport').addEventListener('click', () => csvDownload('bworld-secure-end-of-support-' + today + '.csv', ['Product version', 'Kind', 'Security updates end', 'Days left', 'Devices', 'Note'], EOLROWS));
    if ($('#msMonth')) $('#msMonth').addEventListener('change', (e) => { state.msMonth = e.target.value; renderPlan(view); $('#msCard').scrollIntoView({ block: 'nearest' }); });
    if ($('#msExport')) $('#msExport').addEventListener('click', () => csvDownload('bworld-secure-microsoft-' + $('#msMonth').value + '.csv', ['Fix', 'Devices', 'Vulnerabilities', 'Known exploited', 'Critical', 'Updates'], MSROWS));
    const followSend = async (b, body) => {
      const msg = $('.followmsg', view) || $('.copymsg', b.parentElement);
      b.disabled = true; if (msg) msg.textContent = 'Saving...';
      const r = await api('api/follow', Object.assign({ demo: !!D.meta.demo }, body));
      if (!r || !r.ok) { b.disabled = false; if (msg) msg.textContent = (r && r.error) || 'Not saved.'; return; }
      applyFollow(r.items); renderPlan(view);
      if ($('#followCard')) $('#followCard').scrollIntoView({ block: 'nearest' });
    };
    $$('[data-follow]', view).forEach((b) => b.addEventListener('click', () => { const a = shown[+b.dataset.follow]; if (a) followSend(b, { action: 'add', key: a.key, label: a.label }); }));
    $$('[data-unfollow]', view).forEach((b) => b.addEventListener('click', () => { if (confirm('Stop following this fix? Its counts are removed.')) followSend(b, { action: 'remove', key: b.dataset.unfollow }); }));
    $('#planSort').addEventListener('change', (e) => { state.planSort = e.target.value; renderPlan(view); });
    $$('[data-planset]', view).forEach((b) => b.addEventListener('click', () => { const s = PLANSETS[+b.dataset.planset]; if (s) showDevices(s.label, s.ids); }));
    // The plan and the runbook of an action are asked for when the action is opened.
    $$('.ai-fix', view).forEach((box) => {
      const a = shown[+box.dataset.aifix], det = box.closest('details');
      if (!a || !det) return;
      const T = { key: 'fix:' + a.key, ask: { fix: a.key }, name: a.label, title: `${fmt(a.nDev)} ${a.nDev === 1 ? 'device' : 'devices'}, ${fmt(a.nCve)} ${a.nCve === 1 ? 'vulnerability' : 'vulnerabilities'}`,
        file: 'fix-' + a.label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60), n: a.nDev };
      let wired = false;
      const go = () => { if (det.open && !wired) { wired = true; aiWire(T, box); } };
      det.addEventListener('toggle', go); go();
    });
  }

  function renderProducts(view) {
    if (!AGG) aggregate();
    const mask = AGG.mask;
    const P = new Map();
    for (const g of M.groups) {
      if (!g.ci.length && !(state.f.possible && g.pi.length)) continue;
      const devs = g.devs.filter((d) => mask[d]);
      if (!devs.length) continue;
      const key = g.prodL;
      const e = P.get(key) || { name: g.prod, cves: new Set(), devs: new Set(), kinds: new Set() };
      for (const c of g.ci) e.cves.add(c);
      if (state.f.possible) for (const c of g.pi) e.cves.add(c);
      for (const d of devs) e.devs.add(d);
      e.kinds.add(g.k === 'dfd' ? 2 : 1);
      P.set(key, e);
    }
    const rows = Array.from(P.values()).map((e) => {
      let kev = 0, crit = 0, high = 0;
      for (const c of e.cves) { const v = M.vulns[c]; if (v.kev) kev++; if (v.sev === 'Critical') crit++; if (v.sev === 'High') high++; }
      return { name: e.name, cves: e.cves.size, kev, crit, high, devices: e.devs.size, by: FOUND[Array.from(e.kinds).reduce((a, b) => a | b, 0)] };
    });
    const get = { prod: (r) => r.name.toLowerCase(), cves: (r) => r.cves, kev: (r) => r.kev, crit: (r) => r.crit, high: (r) => r.high, devices: (r) => r.devices, by: (r) => r.by };
    const [sk, sd] = state.sort.products; sortRows(rows, sk, sd, get);
    const cols = [
      { k: 'prod', h: 'Product', td: (r) => `<td><b>${esc(r.name)}</b></td>` },
      { k: 'devices', h: 'Devices affected', num: true, td: (r) => `<td class="num">${fmt(r.devices)}</td>` },
      { k: 'cves', h: 'CVEs', num: true, td: (r) => `<td class="num">${fmt(r.cves)}</td>` },
      { k: 'kev', h: 'Known exploited', num: true, td: (r) => `<td class="num">${r.kev ? `<b>${fmt(r.kev)}</b>` : '0'}</td>` },
      { k: 'crit', h: 'Critical', num: true, td: (r) => `<td class="num">${fmt(r.crit)}</td>` },
      { k: 'high', h: 'High', num: true, off: true, td: (r) => `<td class="num">${fmt(r.high)}</td>` },
      { k: 'by', h: 'Found by', td: (r) => `<td>${esc(r.by)}</td>` },
    ];
    const shown = rows.slice(0, state.limit.products);
    view.innerHTML = `<div class="card"><div class="card-head"><h2>Products with vulnerabilities</h2><span class="sub">Click a product to list its vulnerabilities.</span><span class="spacer"></span>${colsBtn('products')} <button class="ghost" id="pExport" type="button">Export CSV</button></div>
      ${tableHtml('products', cols, shown, (r) => `data-prod="${esc(r.name)}"`, 'No products match.')}
      ${moreHtml('products', shown.length, rows.length)}</div>${unmatchedHtml()}`;
    if ($('#unmExport', view)) $('#unmExport', view).addEventListener('click', () => csvDownload(`apps-with-no-match-${today}.csv`, ['Installed name', 'Publisher', 'Installs', 'Versions'], (D.meta.unmatched || []).map((a) => [a.n, a.p, a.c, a.v])));
    const rr = () => renderProducts(view);
    wireSort(view, 'products', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-prod]', (tr) => { state.v.prod = tr.dataset.prod; AGG = null; DSTATS = null; location.hash = '#/vulns'; });
    $('#pExport', view).addEventListener('click', () => csvDownload(`products-${today}.csv`, ['Product', 'Devices affected', 'CVEs', 'Known exploited', 'Critical', 'Found by'], rows.map((r) => [r.name, r.devices, r.cves, r.kev, r.crit, r.by])));
  }

  // ------------------------------------------------------------------ groups: workstations and servers, departments, managers
  const GROUP_KEYS = [['type', 'Workstations and servers'], ['dept', 'Department'], ['mgr', 'Manager'], ['ofc', 'Office'], ['site', 'Site'], ['ou', 'OU'], ['rg', 'Intune update ring'], ['os', 'Operating system']];
  const typeOf = (d) => (d.pl === 'Windows' ? (d.srv ? 'Windows servers' : 'Windows workstations') : (d.pl || 'Other'));
  const groupVal = (d, k) => (k === 'type' ? typeOf(d) : k === 'os' ? d.osLabel : (d[k] || ''));
  const groupName = (v) => v || '(not set)';
  const groupKeyLabel = (k) => (GROUP_KEYS.find((g) => g[0] === k) || ['', k])[1];
  function groupKeysInUse() { return GROUP_KEYS.filter(([k]) => k === 'type' || k === 'os' || M.devices.some((d) => d[k])); }
  // One row per group value, for the devices in view.
  function groupStats(k) {
    if (!AGG) aggregate();
    const ds = DSTATS || deviceStats();
    const G = new Map();
    for (const d of M.devices) {
      if (!AGG.mask[d.i]) continue;
      const v = groupVal(d, k);
      let e = G.get(v);
      if (!e) { e = { v, name: groupName(v), n: 0, kev: 0, any: 0, crit: 0, win: 0, cur: 0, b2: 0, uns: 0, mbSum: 0, mbN: 0 }; G.set(v, e); }
      const s = ds[d.i];
      e.n++; if (s.kev) e.kev++; if (s.n) e.any++; if (s.crit) e.crit++;
      if (d.pl === 'Windows') { e.win++; if (d.status === 'current') e.cur++; if (d.status === 'unsupported') e.uns++; if (d.mb != null) { e.mbSum += d.mb; e.mbN++; if (d.mb >= 2) e.b2++; } }
    }
    return Array.from(G.values());
  }
  function renderGroups(view) {
    if (!AGG) aggregate();
    if (!DSTATS) deviceStats();
    const keys = groupKeysInUse();
    if (!keys.some((g) => g[0] === state.gk)) state.gk = 'type';
    const k = state.gk;
    const q = state.gq.toLowerCase();
    const rows = groupStats(k).filter((r) => !q || r.name.toLowerCase().includes(q));
    const get = { name: (r) => r.name.toLowerCase(), n: (r) => r.n, kev: (r) => r.kev, kevp: (r) => (r.n ? r.kev / r.n : 0), any: (r) => r.any, crit: (r) => r.crit, cur: (r) => (r.win ? r.cur / r.win : -1), b2: (r) => r.b2, avg: (r) => (r.mbN ? r.mbSum / r.mbN : -1), uns: (r) => r.uns };
    const [sk, sd] = state.sort.groups; sortRows(rows, sk, sd, get);
    const shown = rows.slice(0, state.limit.groups);
    const cols = [
      { k: 'name', h: groupKeyLabel(k), td: (r) => `<td><b>${esc(r.name)}</b></td>` },
      { k: 'n', h: 'Devices', num: true, td: (r) => `<td class="num">${fmt(r.n)}</td>` },
      { k: 'kev', h: 'With a known exploited CVE', num: true, td: (r) => `<td class="num">${r.kev ? `<b>${fmt(r.kev)}</b>` : '0'}</td>` },
      { k: 'kevp', h: 'Share', num: true, title: 'Devices with a known exploited CVE, as a share of the group', td: (r) => `<td class="num">${pct(r.kev, r.n)}%</td>` },
      { k: 'any', h: 'With any CVE', num: true, td: (r) => `<td class="num">${fmt(r.any)}</td>` },
      { k: 'crit', h: 'With a critical CVE', num: true, td: (r) => `<td class="num">${fmt(r.crit)}</td>` },
      { k: 'cur', h: 'Windows up to date', num: true, td: (r) => `<td class="num">${r.win ? `${pct(r.cur, r.win)}% <span class="muted">(${fmt(r.cur)} of ${fmt(r.win)})</span>` : '-'}</td>` },
      { k: 'b2', h: '2 or more months behind', num: true, title: 'Windows devices that miss two or more monthly updates', td: (r) => `<td class="num">${r.win ? `${r.b2 ? `<b>${fmt(r.b2)}</b>` : '0'} <span class="muted">(${pct(r.b2, r.win)}%)</span>` : '-'}</td>` },
      { k: 'avg', h: 'Average months behind', num: true, title: 'The monthly updates a Windows device in this group misses, on average', td: (r) => `<td class="num">${r.mbN ? (r.mbSum / r.mbN).toFixed(1) : '-'}</td>` },
      { k: 'uns', h: 'Windows out of support', num: true, td: (r) => `<td class="num">${r.uns ? `<b>${fmt(r.uns)}</b>` : '0'}</td>` },
      { k: 'act', h: '', td: (r) => `<td class="nowrap"><button class="ghost small" type="button" data-gcopy="${esc(r.v)}" title="Copies the computer names in this group, one per line">Copy names</button></td>` },
    ];
    // Months behind: the Windows devices in view, by the number of monthly updates they miss.
    const mbSets = new Map();
    const mbOrd = new Map();
    const mbAdd = (label, ord, d) => { if (!mbSets.has(label)) { mbSets.set(label, []); mbOrd.set(label, ord); } mbSets.get(label).push(d.i); };
    const mbLabel = (n, more) => (n === 0 ? 'Up to date' : n >= 6 ? '6 or more months behind' : more ? `${n} or more months behind` : n === 1 ? '1 month behind' : `${n} months behind`);
    let mbWin = 0;
    for (const d of M.devices) {
      if (!AGG.mask[d.i] || d.pl !== 'Windows') continue;
      mbWin++;
      if (d.status === 'unsupported') mbAdd('Windows version out of support', 100, d);
      else if (d.mb == null) mbAdd('Patch level not reported', 101, d);
      else mbAdd(mbLabel(d.mb, d.mbx), Math.min(d.mb, 6) + (d.mbx && d.mb < 6 ? 0.5 : 0), d);
    }
    const mbEntries = Array.from(mbSets.keys()).sort((x, y) => mbOrd.get(x) - mbOrd.get(y)).map((l) => [l, mbSets.get(l).length]);
    const mbKnown = D.meta.osMonths || 0;
    const mbCard = mbWin ? `<div class="card" id="mbCard"><div class="card-head"><h2>Months behind</h2><span class="sub">${fmt(mbWin)} Windows devices, by the monthly updates they miss. Select a line for its devices.${mbKnown ? ` The count goes back ${mbKnown} ${mbKnown === 1 ? 'month' : 'months'}, and further with every month the tool runs.` : ''}</span></div>
      ${barList(mbEntries, mbWin, 'mb', null, 12)}</div>` : '';
    view.innerHTML = `${mbCard}<div class="card"><div class="card-head"><h2>Groups</h2><span class="sub">${fmt(rows.length)} ${rows.length === 1 ? 'group' : 'groups'}. Click a row to list its devices.</span><span class="spacer"></span>
      <label class="muted">Group by <select id="gKey">${keys.map(([kk, l]) => `<option value="${kk}" ${kk === k ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      <label class="muted">Search <input type="search" id="gQ" value="${esc(state.gq)}" placeholder="${esc(groupKeyLabel(k))}"></label>
      <span id="gMsg" class="muted" role="status"></span> <button class="ghost" id="gExport" type="button">Export CSV</button></div>
      ${tableHtml('groups', cols, shown, (r) => `data-grp="${esc(r.v)}"`, 'No groups match.')}${moreHtml('groups', shown.length, rows.length)}</div>`;
    const rr = () => renderGroups(view);
    const mbPick = (el) => { const ids = mbSets.get(el.dataset.v); if (ids) showDevices(el.dataset.v, ids, 'Months behind'); };
    $$('#mbCard .bars [data-m]', view).forEach((el) => { el.addEventListener('click', () => mbPick(el)); el.addEventListener('keydown', (e) => { if (e.key === 'Enter') mbPick(el); }); });
    wireSort(view, 'groups', rr); wireMore(view, rr);
    rowActivate(view, 'tr[data-grp]', (tr) => { state.dgrp = { k, v: tr.dataset.grp }; state.dset = null; location.hash = '#/devices'; });
    $$('[data-gcopy]', view).forEach((b) => b.addEventListener('click', () => copyNames(M.devices.filter((d) => AGG.mask[d.i] && groupVal(d, k) === b.dataset.gcopy).map((d) => d.n), $('#gMsg', view))));
    $('#gKey', view).addEventListener('change', (e) => { state.gk = e.target.value; state.gq = ''; rr(); });
    let qt; $('#gQ', view).addEventListener('input', (e) => { clearTimeout(qt); qt = setTimeout(() => { state.gq = e.target.value.trim(); keepFocus('#gQ', rr); }, 250); });
    $('#gExport', view).addEventListener('click', () => csvDownload(`groups-${k}-${today}.csv`,
      [groupKeyLabel(k), 'Devices', 'With a known exploited CVE', 'Share %', 'With any CVE', 'With a critical CVE', 'Windows devices', 'Windows up to date', 'Windows up to date %', '2 or more months behind', 'Average months behind', 'Windows out of support'],
      rows.map((r) => [r.name, r.n, r.kev, pct(r.kev, r.n), r.any, r.crit, r.win, r.cur, r.win ? pct(r.cur, r.win) : '', r.b2, r.mbN ? (r.mbSum / r.mbN).toFixed(1) : '', r.uns])));
  }

  // ------------------------------------------------------------------ first page: device types and what changed
  function typeStripHtml() {
    const rows = groupStats('type').sort((a, b) => b.n - a.n);
    if (rows.length < 2) return '';
    const plat = { 'Windows workstations': 'wc', 'Windows servers': 'ws', macOS: 'mac', iOS: 'ios', iPadOS: 'ios', Android: 'android' };
    return `<div class="card" id="typeCard"><div class="card-head"><h2>Workstations and servers</h2><span class="sub">Click a row to show only those devices.</span></div>
      <table class="data"><thead><tr><th>Type</th><th class="num">Devices</th><th class="num">With a known exploited CVE</th><th class="num">With any CVE</th><th class="num">Windows up to date</th></tr></thead><tbody>
      ${rows.map((r) => `<tr class="rowlink" tabindex="0" data-plat="${plat[r.v] || 'other'}"><td><b>${esc(r.name)}</b></td><td class="num">${fmt(r.n)}</td><td class="num">${fmt(r.kev)} <span class="muted">(${pct(r.kev, r.n)}%)</span></td><td class="num">${fmt(r.any)}</td><td class="num">${r.win ? `${pct(r.cur, r.win)}%` : '-'}</td></tr>`).join('')}
      </tbody></table></div>`;
  }
  const isoDaysAgo = (n) => new Date(Date.now() - n * day).toISOString().slice(0, 10);
  function changesModel() {
    const age = D.meta.age || {};
    const from = isoDaysAgo(state.chg);
    // The first run has no earlier run to compare with, so nothing from that day counts as new.
    const fresh = M.vulns.filter((v) => AGG.count[v.i] && v.fs && v.fs >= from && v.fs > (age.start || '')).sort((a, b) => (b.kev ? 1 : 0) - (a.kev ? 1 : 0) || AGG.count[b.i] * b.w - AGG.count[a.i] * a.w);
    const late = M.vulns.filter((v) => AGG.count[v.i] && v.od && v.due >= from);
    const fixed = (age.fixed || []).filter((f) => f[2] >= from).sort((a, b) => (a[2] < b[2] ? 1 : -1));
    return { from, fresh, late, fixed, start: age.start || '' };
  }
  function changesHtml() {
    const C = changesModel();
    const kev = C.fresh.filter((v) => v.kev).length;
    const opts = [[1, 'Since yesterday'], [7, 'Last 7 days'], [30, 'Last 30 days']].map(([n, l]) => `<option value="${n}" ${state.chg === n ? 'selected' : ''}>${l}</option>`).join('');
    const item = (v) => `<li><a class="mono" href="#/cve/${encodeURIComponent(v.id)}">${esc(v.id)}</a> ${v.kev ? '<span class="kevtag">Known exploited</span> ' : ''}${esc(v.t || v.prod || '')} <span class="muted">${fmt(AGG.count[v.i])} ${AGG.count[v.i] === 1 ? 'device' : 'devices'}</span></li>`;
    const note = C.start && C.start >= C.from ? `<div class="help">Tracking started on ${esc(C.start)}. Changes are counted from the run after that.</div>` : '';
    return `<div class="card" id="chgCard"><div class="card-head"><h2>What changed</h2><span class="spacer"></span><label class="muted">Show <select id="chgDays">${opts}</select></label></div>
      <div class="tiles">
        <div class="tile${C.fresh.length ? ' link' : ''}" ${C.fresh.length ? 'data-chg="new" tabindex="0" role="button"' : ''}><div class="label">New vulnerabilities</div><div class="value">${fmt(C.fresh.length)}</div><div class="delta ${kev ? 'bad' : ''}">${kev ? `${fmt(kev)} known exploited` : C.fresh.length ? 'Click to list them' : 'None'}</div></div>
        <div class="tile"><div class="label">Fixed on every device</div><div class="value">${fmt(C.fixed.length)}</div><div class="delta ${C.fixed.length ? 'good' : ''}">${C.fixed.length ? 'No longer on any device' : 'None'}</div></div>
        <div class="tile${C.late.length ? ' link' : ''}" ${C.late.length ? 'data-chg="late" tabindex="0" role="button"' : ''}><div class="label">Newly past due</div><div class="value">${fmt(C.late.length)}</div><div class="delta ${C.late.length ? 'bad' : 'good'}">${C.late.length ? 'Click to list them' : 'None'}</div></div>
      </div>
      ${C.fresh.length ? `<div class="section"><h3>New</h3><ul class="chglist">${C.fresh.slice(0, 6).map(item).join('')}</ul>${C.fresh.length > 6 ? `<div class="muted">And ${fmt(C.fresh.length - 6)} more. Click the tile to list them all.</div>` : ''}</div>` : ''}
      ${C.fixed.length ? `<div class="section"><h3>Fixed</h3><div class="chgfixed">${C.fixed.slice(0, 30).map((f) => `<a class="mono" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f[0])}" target="_blank" rel="noopener" title="Found ${esc(f[1])}, fixed ${esc(f[2])}">${esc(f[0])}</a>`).join(' ')}${C.fixed.length > 30 ? ` <span class="muted">and ${fmt(C.fixed.length - 30)} more</span>` : ''}</div></div>` : ''}
      ${note}</div>`;
  }

  // Apps installed on many devices whose name matches no NVD product. A hint for Settings > General > App name fixes.
  function unmatchedHtml() {
    const u = D.meta.unmatched || [];
    if (!u.length) return '';
    const counted = u.some((a) => a.c);
    return `<details class="card" id="unmCard"><summary><b>Apps with no match (${fmt(u.length)})</b> <span class="muted">Most are fine: they have no known vulnerability in the feeds. Look for an app you know is vulnerable.</span></summary>
      <div class="help">These installed apps match no product name in the vulnerability data. If one should match, add a line in Settings &gt; General &gt; App name fixes, for example <span class="mono">Acme PDF Studio =&gt; acme:pdf_studio</span>. This list shows the ${fmt(u.length)} most installed.</div>
      <div class="actions"><button class="ghost" id="unmExport" type="button">Export CSV</button></div>
      <table class="data"><thead><tr><th>Installed name</th><th>Publisher</th>${counted ? '<th class="num">Installs</th>' : ''}<th class="num">Versions</th></tr></thead><tbody>
      ${u.map((a) => `<tr><td>${esc(a.n)}</td><td>${esc(a.p)}</td>${counted ? `<td class="num">${fmt(a.c)}</td>` : ''}<td class="num">${fmt(a.v)}</td></tr>`).join('')}
      </tbody></table></details>`;
  }

  // ------------------------------------------------------------------ view: coverage
  function renderCoverage(view) {
    if (!AGG) aggregate();
    const mask = AGG.mask;
    const lists = {
      notDefender: { label: 'Computers not in Defender', help: 'Windows, macOS and Linux devices in SCCM or Intune with no matching Defender machine. Check Defender onboarding.', test: (d) => (d.pl === 'Windows' || d.pl === 'macOS' || d.pl === 'Linux') && (d.src.includes('sccm') || d.src.includes('intune')) && !d.src.includes('defender') },
      defOnly: { label: 'In Defender only', help: 'Defender sees these machines, but SCCM and Intune do not manage them.', test: (d) => d.src.length === 1 && d.src[0] === 'defender' },
      noPatch: { label: 'Patch level not reported', help: 'Windows devices with no full build number. OS patch status cannot be checked.', test: (d) => d.status === 'unknown' },
      unsupported: { label: 'Unsupported Windows version', help: 'Windows versions that no longer get monthly security updates.', test: (d) => d.status === 'unsupported' },
      stale: { label: `Not seen in ${D.meta.staleDays} days`, help: 'Hidden from other views unless the stale filter is on.', test: (d) => d.stale, ignoreMask: true },
    };
    const by = { SCCM: 0, Intune: 0, 'This computer': 0, 'Defender only': 0 };
    for (const d of M.devices) if (mask[d.i]) by[d.src.includes('sccm') ? 'SCCM' : d.src.includes('intune') ? 'Intune' : d.src.includes('local') ? 'This computer' : 'Defender only']++;
    const parts = [{ label: 'SCCM', n: by.SCCM, color: 'var(--s1)' }, { label: 'Intune', n: by.Intune, color: 'var(--s2)' }, { label: 'Defender only', n: by['Defender only'], color: 'var(--s3)' }];
    if (by['This computer']) parts.push({ label: 'This computer', n: by['This computer'], color: 'var(--none)' });
    const counts = {};
    for (const k of Object.keys(lists)) counts[k] = M.devices.filter((d) => (lists[k].ignoreMask ? true : mask[d.i]) && lists[k].test(d)).length;
    const cur = lists[state.coverageList] ? state.coverageList : 'notDefender';
    const L = lists[cur];
    const rows = M.devices.filter((d) => (L.ignoreMask ? true : mask[d.i]) && L.test(d));
    const [sk, sd] = state.sort.coverage; sortRows(rows, sk, sd, devGets((d) => d));
    const cols = devCols((d) => d, [], ['n', 'src', 'os', 'b', 'seen', 'u', 'site']);
    const shown = rows.slice(0, state.limit.coverage);
    const srcCards = (D.meta.sources || []).map((s) => `<div class="tile"><div class="label">${esc(s.name)}</div><div class="value">${s.ok ? fmt(s.devices) : 'Failed'}</div><div class="delta ${s.ok ? '' : 'bad'}">${s.ok ? 'devices read in the last run' : esc(s.error || '')}</div></div>`).join('');
    const j = D.meta.join;
    const joinHtml = j && j.multi ? `<p class="sub" id="joinLine">${fmt(j.multi)} devices are in more than one source. Records joined by Entra device ID: ${fmt(j.aad)}. By serial number: ${fmt(j.serial)}. By computer name: ${fmt(j.name)}.</p>` : '';
    view.innerHTML = `
      <div class="card"><div class="card-head"><h2>Where devices come from</h2><span class="sub">${fmt(AGG.maskN)} devices in view</span></div>
        <div class="tiles" style="margin-bottom:14px">${srcCards}</div>
        ${segBar(parts, AGG.maskN, 'Devices by managing source')}
        ${joinHtml}
      </div>
      <div class="tiles" style="margin:16px 0">${Object.keys(lists).map((k) => `<div class="tile link" data-list="${k}" tabindex="0" role="button" ${k === cur ? 'style="border-color:var(--accent)"' : ''}><div class="label">${esc(lists[k].label)}</div><div class="value">${fmt(counts[k])}</div><div class="delta">${esc(lists[k].help)}</div></div>`).join('')}</div>
      <div class="card"><div class="card-head"><h2>${esc(L.label)}</h2><span class="sub">${fmt(rows.length)} devices</span><span class="spacer"></span>${colsBtn('coverage')} ${copyBtn('covCopy')} <button class="ghost" id="covExport" type="button">Export CSV</button></div>
        ${tableHtml('coverage', cols, shown, (d) => `data-dev="${d.i}"`, 'None.')}${moreHtml('coverage', shown.length, rows.length)}</div>`;
    fitSegLabels(view); wireTips(view);
    const rr = () => renderCoverage(view);
    wireSort(view, 'coverage', rr); wireMore(view, rr);
    $$('[data-list]', view).forEach((t) => { const go = () => { state.coverageList = t.dataset.list; state.limit.coverage = 200; rr(); }; t.addEventListener('click', go); t.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); }); });
    rowActivate(view, 'tr[data-dev]', (tr) => openDevice(+tr.dataset.dev));
    $('#covCopy', view).addEventListener('click', () => copyNames(rows.map((d) => d.n), $('#covCopyMsg', view)));
    $('#covExport', view).addEventListener('click', () => csvDownload(`coverage-${cur}-${today}.csv`, ['Device', 'Source', 'OS', 'Build or version', 'Last seen', 'Primary user', 'Site', 'Serial'], rows.map((d) => [d.n, srcLabel(d), d.osLabel, d.b, d.ls, d.u, d.site, d.sn])));
  }

  // ------------------------------------------------------------------ view: management report
  // A printable report: where we are, where we need to go, and the top actions.
  // Fixed light colours so it prints and exports the same in any theme.
  const RX = { good: '#0aac23', warning: '#fbb315', serious: '#f18a59', critical: '#dc3c3d', none: '#b8b8b8', s1: '#257de0', s2: '#f47230', s3: '#00b894' };
  const RPT_DEFAULTS = { OrgName: '', PreparedBy: '', TargetPatchPct: 95, TargetKevPct: 5, TargetDays: 30 };
  const RPT_CSS = `
.rpt{font-family:"Segoe UI",system-ui,-apple-system,Arial,sans-serif;color:#191919;font-size:13.5px;line-height:1.5;max-width:860px;margin:0 auto}
.rpt *{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.rpt h1{font-size:30px;margin:6px 0 4px;font-weight:650;letter-spacing:-.01em}
.rpt h2{font-size:19px;margin:30px 0 10px;padding-bottom:6px;border-bottom:2px solid #191919}
.rpt h3{font-size:12px;margin:22px 0 8px;color:#5c5c5c;text-transform:uppercase;letter-spacing:.05em}
.rpt p{margin:6px 0}
.rpt-cover{padding:4px 0 14px;border-bottom:1px solid #e0e0e0}
.rpt-brand{font-weight:700;color:#1757ac;font-size:12px;letter-spacing:.08em;text-transform:uppercase}
.rpt-meta{color:#5c5c5c}.rpt-scope{color:#5c5c5c;font-size:12.5px;margin-top:4px}
.rpt-demo{margin:10px 0;padding:8px 12px;border:1.5px solid #dc3c3d;color:#b42324;font-weight:600}
.rpt-lead{font-size:15px;line-height:1.6;margin:10px 0 16px}
.rpt-kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.rpt-kpi{border:1px solid #e0e0e0;border-top:4px solid #257de0;padding:10px 12px}
.rpt-kpi .v{font-size:28px;font-weight:650;line-height:1.1}
.rpt-kpi .l{font-size:12px;color:#5c5c5c;margin-top:3px}
.rpt-kpi .t{font-size:12px;margin-top:6px}
.rpt-ok{color:#006c10;font-weight:600}.rpt-gap{color:#b42324;font-weight:600}
.rpt-seg{display:flex;gap:2px;height:22px}.rpt-seg div{height:100%}
.rpt-seg div:first-child{border-radius:3px 0 0 3px}.rpt-seg div:last-child{border-radius:0 3px 3px 0}
.rpt-legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:8px;font-size:12.5px}
.rpt-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.rpt-bars{display:grid;grid-template-columns:minmax(150px,230px) 1fr;gap:6px 12px;align-items:center}
.rb-l{font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rb-t{display:flex;align-items:center;gap:8px}.rb-b{height:14px;border-radius:0 3px 3px 0;min-width:2px}
.rb-t span{font-size:12px;font-variant-numeric:tabular-nums;white-space:nowrap}.rb-t em{color:#5c5c5c;font-style:normal}
.rpt table{width:100%;border-collapse:collapse;font-size:12.5px}
.rpt th{text-align:left;font-weight:600;color:#5c5c5c;border-bottom:1.5px solid #191919;padding:6px 8px;vertical-align:bottom}
.rpt td{border-bottom:1px solid #e7e7e7;padding:7px 8px;vertical-align:top}
.rpt td.n,.rpt th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.rpt td .sub{color:#5c5c5c;font-size:12px}
.rpt-mark{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.rpt-grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px}
.rpt-notes li{margin:4px 0}
.rpt-foot{margin-top:28px;color:#8a8a8a;font-size:11.5px;border-top:1px solid #e7e7e7;padding-top:8px}
.rpt-break{break-before:page}
.rpt tr,.rpt-kpi,.rpt-bars,.rpt svg{break-inside:avoid}
.rpt h2,.rpt h3{break-after:avoid}
@page{size:letter;margin:16mm 14mm}
body.rpt-doc{margin:28px;background:#fff}
@media (max-width:720px){.rpt-kpis{grid-template-columns:1fr 1fr}.rpt-grid2{grid-template-columns:1fr}}`;

  let MSROWS = [];
  let EOLROWS = [];
  function actionKey(g) {
    if (g.k === 'os') return (g.st === 'unsupported' ? 'osu|' : 'os|') + g.prod;
    if (g.k === 'dfd' && /^windows/i.test(g.prod)) return 'os|' + g.prod;
    return 'p|' + g.prodL;
  }
  function actionLabel(a) {
    if (a.kind === 'os') return /^windows/i.test(a.prod) ? `Install the latest monthly update on ${a.prod}` : `Update ${a.prod} devices to the latest version`;
    if (a.kind === 'osu') return `Upgrade ${a.prod} devices to a supported version`;
    return `${retiredOf(a.prod) ? 'Remove' : 'Update'} ${a.prod}`;
  }

  function reportModel(cfg) {
    if (!AGG) aggregate();
    const ds = DSTATS || deviceStats();
    const mask = AGG.mask, N = AGG.maskN;
    const lists = (g) => { const a = state.f.possible ? Array.from(g.ci).concat(Array.from(g.pi)) : Array.from(g.ci); return state.f.accepted ? a : a.filter((c) => !M.vulns[c].acc); };
    let withKev = 0, withAny = 0, windows = 0, notDef = 0, defOnly = 0;
    const st = {}, src = { SCCM: 0, Intune: 0, 'This computer': 0, 'Defender only': 0 };
    for (const d of M.devices) {
      if (!mask[d.i]) continue;
      const s = ds[d.i]; if (s.kev) withKev++; if (s.n) withAny++;
      if (d.pl === 'Windows') { windows++; st[d.status] = (st[d.status] || 0) + 1; }
      const managed = d.src.includes('sccm') || d.src.includes('intune') || d.src.includes('local');
      src[d.src.includes('sccm') ? 'SCCM' : d.src.includes('intune') ? 'Intune' : d.src.includes('local') ? 'This computer' : 'Defender only']++;
      if ((d.pl === 'Windows' || d.pl === 'macOS' || d.pl === 'Linux') && managed && !d.src.includes('defender')) notDef++;
      if (!managed) defOnly++;
    }
    let cves = 0, kevCves = 0, critCves = 0, overdue = 0, pastDue = 0;
    for (const v of M.vulns) { if (!AGG.count[v.i]) continue; cves++; if (v.kev) kevCves++; if (v.sev === 'Critical') critCves++; if (v.kevDue) overdue++; if (v.od) pastDue++; }
    const stale = M.devices.filter((d) => d.stale).length;
    const current = st.current || 0, unsupported = st.unsupported || 0;

    // Actions: one per product (one per Windows family), Defender findings joined in.
    const A = new Map(); const gKev = []; const kp = new Map();
    M.groups.forEach((g, gi) => {
      const cs = lists(g);
      gKev[gi] = cs.some((c) => M.vulns[c].kev);
      if (!cs.length) return;
      const devs = g.devs.filter((x) => mask[x]); if (!devs.length) return;
      const key = actionKey(g);
      let e = A.get(key);
      if (!e) { e = { key, kind: key.split('|')[0], prod: g.prod, fixes: new Set(), devs: new Set(), kevDevs: new Set(), cves: new Set() }; A.set(key, e); }
      if (g.k === 'app' || g.k === 'kb' || retiredGroup(g)) { if (g.fix) e.fixes.add(fixText(g)); }
      for (const x of devs) { e.devs.add(x); if (gKev[gi]) e.kevDevs.add(x); }
      for (const c of cs) e.cves.add(c);
      if (gKev[gi]) { const p = kp.get(g.prodL) || { name: g.prod, devs: new Set() }; for (const x of devs) p.devs.add(x); kp.set(g.prodL, p); }
    });
    const actions = Array.from(A.values()).map((e) => {
      let kev = 0, crit = 0; for (const c of e.cves) { const v = M.vulns[c]; if (v.kev) kev++; if (v.sev === 'Critical') crit++; }
      return Object.assign(e, { kev, crit, nDev: e.devs.size, nKevDev: e.kevDevs.size, nCve: e.cves.size, label: actionLabel(e) });
    }).sort((a, b) => b.nKevDev - a.nKevDev || b.crit * b.nDev - a.crit * a.nDev || b.nDev - a.nDev);
    const top = actions.slice(0, 10);
    const topKeys = new Set(top.map((a) => a.key));
    let cleared = 0;
    for (const d of M.devices) {
      if (!mask[d.i] || !ds[d.i].kev) continue;
      if (d.g.every((gi) => !gKev[gi] || topKeys.has(actionKey(M.groups[gi])))) cleared++;
    }
    const kevProducts = Array.from(kp.values()).map((p) => [p.name, p.devs.size]).sort((a, b) => b[1] - a[1]).slice(0, 8);

    const tp = +cfg.TargetPatchPct, tk = +cfg.TargetKevPct, days = +cfg.TargetDays;
    const needCurrent = Math.max(0, Math.ceil((tp / 100) * windows) - current);
    const kevAllowed = Math.floor((tk / 100) * N);
    const needKev = Math.max(0, withKev - kevAllowed);
    const gen = new Date(D.meta.generated);
    const targets = [
      { m: 'Windows devices on the current monthly update', now: `${pct(current, windows)}%`, target: `${tp}% or more`, met: needCurrent === 0, gap: `${fmt(needCurrent)} more devices`, csv: [pct(current, windows), tp] },
      { m: 'Devices with a known exploited vulnerability', now: `${pct(withKev, N)}% (${fmt(withKev)})`, target: `${tk}% or less`, met: needKev === 0, gap: `${fmt(needKev)} fewer devices`, csv: [pct(withKev, N), tk] },
      { m: 'Known exploited vulnerabilities past the CISA due date', now: fmt(overdue), target: '0', met: !overdue, gap: `${fmt(overdue)} to close`, csv: [overdue, 0] },
      { m: 'Vulnerabilities past your fix-time target', now: fmt(pastDue), target: '0', met: !pastDue, gap: `${fmt(pastDue)} to fix`, csv: [pastDue, 0] },
      { m: 'Windows devices on unsupported versions', now: fmt(unsupported), target: '0', met: !unsupported, gap: `${fmt(unsupported)} to upgrade`, csv: [unsupported, 0] },
      { m: 'Computers not in Defender', now: fmt(notDef), target: '0', met: !notDef, gap: `${fmt(notDef)} to onboard`, csv: [notDef, 0] },
      { m: `Devices not seen in ${D.meta.staleDays} days`, now: fmt(stale), target: '0', met: !stale, gap: `${fmt(stale)} to check or retire`, csv: [stale, 0] },
    ];
    const hist = HIST.filter((h) => !!h.demo === !!D.meta.demo && h.devices);
    const age = D.meta.age || {};
    const types = groupStats('type').sort((a, b) => b.n - a.n);
    return { types, N, withKev, withAny, windows, st, src, current, unsupported, notDef, defOnly, stale, cves, kevCves, critCves, overdue, pastDue,
      mttr: age.mttr, closed90: age.closed90 || 0, acc: accActive(),
      actions, gKev, top, cleared, kevProducts, targets, kevAllowed, needCurrent, tp, tk, days, gen, due: new Date(gen.getTime() + days * day), hist, cfg };
  }

  const longDate = (d) => d.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  function scopeText(R) {
    const f = state.f;
    const srcT = { all: 'SCCM, Intune and Defender', sccm: 'SCCM', intune: 'Intune', defender: 'Defender', nodef: 'SCCM and Intune, not in Defender', defonly: 'Defender only' }[f.src];
    const platT = { all: '', wc: 'Windows clients', ws: 'Windows servers', mac: 'macOS', ios: 'iOS and iPadOS', android: 'Android', other: 'other platforms' }[f.plat];
    return `${fmt(R.N)} devices from ${srcT}${platT ? `, ${platT} only` : ''}. ${f.stale ? 'Includes' : 'Excludes'} devices not seen in ${D.meta.staleDays} days.${f.possible ? ' Includes possible software matches.' : ''}`;
  }
  function summaryText(R) {
    const s = [`On ${longDate(R.gen)}, ${fmt(R.withAny)} of ${fmt(R.N)} devices (${pct(R.withAny, R.N)}%) had at least one known vulnerability.`];
    if (R.withKev) s.push(`${fmt(R.withKev)} devices (${pct(R.withKev, R.N)}%) have a vulnerability that attackers are known to use, from the CISA known exploited list.`);
    else s.push('No device has a vulnerability from the CISA known exploited list.');
    if (R.windows) s.push(`${pct(R.current, R.windows)}% of Windows devices have the current monthly update. The target is ${R.tp}%.`);
    if (R.pastDue) s.push(`${fmt(R.pastDue)} vulnerabilities are past your fix-time target.`);
    if (R.withKev && R.top.length) s.push(`The ${R.top.length} actions in this report clear every known exploited vulnerability from ${fmt(R.cleared)} of those ${fmt(R.withKev)} devices (${pct(R.cleared, R.withKev)}%).`);
    return s;
  }
  function rptBars(rows) {
    const max = Math.max(1, ...rows.map((r) => r[1]));
    return `<div class="rpt-bars">${rows.map(([l, n, color, note]) => `<div class="rb-l" title="${esc(l)}">${esc(l)}</div><div class="rb-t"><div class="rb-b" style="width:${(n / max) * 82}%;background:${color}"></div><span>${fmt(n)}${note ? ` <em>${esc(note)}</em>` : ''}</span></div>`).join('')}</div>`;
  }
  function rptTrend(hist) {
    const pts = hist.map((h) => ({ d: h.date, kev: (h.kevDevices / h.devices) * 100, cur: h.windows ? (h.current / h.windows) * 100 : null }));
    if (pts.length < 2) return '';
    const W = 680, H = 210, L = 40, Rm = 170, T = 12, B = 26;
    const x = (i) => L + (i * (W - L - Rm)) / (pts.length - 1);
    const y = (v) => T + ((100 - v) * (H - T - B)) / 100;
    const grid = [0, 25, 50, 75, 100].map((v) => `<line x1="${L}" x2="${W - Rm}" y1="${y(v)}" y2="${y(v)}" stroke="#e7e7e7"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11" fill="#5c5c5c">${v}%</text>`).join('');
    const series = [{ k: 'cur', name: 'Windows up to date', c: RX.s1 }, { k: 'kev', name: 'Devices with a known exploited CVE', c: RX.s2 }]
      .filter((s) => pts.some((p) => p[s.k] != null));
    const ends = series.map((s) => ({ s, v: pts[pts.length - 1][s.k], ly: y(pts[pts.length - 1][s.k]) }));
    if (ends.length === 2 && Math.abs(ends[0].ly - ends[1].ly) < 26) { const mid = (ends[0].ly + ends[1].ly) / 2, up = ends[0].ly <= ends[1].ly ? 0 : 1; ends[up].ly = mid - 13; ends[1 - up].ly = mid + 13; }
    const lines = series.map((s) => `<polyline fill="none" stroke="${s.c}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="${pts.map((p, i) => (p[s.k] == null ? '' : `${x(i)},${y(p[s.k])}`)).join(' ')}"/><circle cx="${x(pts.length - 1)}" cy="${y(pts[pts.length - 1][s.k])}" r="4" fill="${s.c}" stroke="#fff" stroke-width="2"/>`).join('');
    const labels = ends.map((e) => `<text x="${x(pts.length - 1) + 12}" y="${e.ly + 4}" font-size="11.5" fill="#191919"><tspan font-weight="600">${Math.round(e.v)}%</tspan> ${esc(e.s.name)}</text>`).join('');
    const xl = `<text x="${L}" y="${H - 6}" font-size="11" fill="#5c5c5c">${esc(pts[0].d)}</text><text x="${W - Rm}" y="${H - 6}" font-size="11" fill="#5c5c5c" text-anchor="end">${esc(pts[pts.length - 1].d)}</text>`;
    return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Trend of Windows devices up to date and devices with a known exploited vulnerability">${grid}${lines}${labels}${xl}</svg>`;
  }

  function reportHtml(R) {
    const c = R.cfg;
    const statusParts = [['current', 'Up to date', RX.good], ['behind1', '1 month behind', RX.warning], ['behind2', '2+ months behind', RX.serious], ['unsupported', 'Unsupported version', RX.critical], ['unknown', 'Not reported', RX.none]]
      .map(([k, l, col]) => ({ n: R.st[k] || 0, l, col }));
    const kpi = (v, l, t) => `<div class="rpt-kpi"><div class="v">${v}</div><div class="l">${l}</div>${t ? `<div class="t">${t}</div>` : ''}</div>`;
    const met = (ok, gap) => (ok ? '<span class="rpt-ok">&#10003; On target</span>' : `<span class="rpt-gap">&#9650; Gap: ${esc(gap)}</span>`);
    const T = R.targets;
    const srcOk = (D.meta.sources || []).filter((s) => s.ok).map((s) => `${s.name}: ${fmt(s.devices)} devices`).join('; ');
    return `<div class="rpt">
  <section class="rpt-cover">
    ${rptBrandHtml(c)}
    <h1>Vulnerability status report</h1>
    <div class="rpt-meta">${esc(longDate(R.gen))}${c.PreparedBy ? ` · Prepared by ${esc(c.PreparedBy)}` : ''}</div>
    <div class="rpt-scope">Scope: ${esc(scopeText(R))}</div>
    ${D.meta.demo ? '<div class="rpt-demo">Demo data: the devices in this report are made up.</div>' : ''}
  </section>
  <section>
    <h2>Summary</h2>
    <p class="rpt-lead">${summaryText(R).map(esc).join(' ')}</p>
    <div class="rpt-kpis">
      ${kpi(`${pct(R.withKev, R.N)}%`, `Devices with a known exploited vulnerability (${fmt(R.withKev)})`, met(T[1].met, T[1].gap) + `<div class="sub">Target: ${esc(T[1].target)}</div>`)}
      ${kpi(`${pct(R.current, R.windows)}%`, 'Windows devices on the current monthly update', met(T[0].met, T[0].gap) + `<div class="sub">Target: ${esc(T[0].target)}</div>`)}
      ${kpi(fmt(R.overdue), 'Known exploited vulnerabilities past the CISA due date', met(T[2].met, T[2].gap))}
      ${kpi(fmt(R.cleared), `Devices the top ${R.top.length} actions clear of known exploited vulnerabilities`, `<span class="sub">${pct(R.cleared, R.withKev)}% of exposed devices</span>`)}
      ${kpi(R.mttr != null ? `${R.mttr} days` : 'Not yet', 'Average time to fix a vulnerability (last 90 days)', `<span class="sub">${R.mttr != null ? `${fmt(R.closed90)} vulnerabilities fixed` : 'Shows once vulnerabilities are fixed between runs'}</span>`)}
    </div>
  </section>
  <section>
    <h2>Where we are</h2>
    <h3>Windows patch status (${fmt(R.windows)} devices)</h3>
    <div class="rpt-seg">${statusParts.filter((p) => p.n).map((p) => `<div style="width:${(p.n / Math.max(1, R.windows)) * 100}%;background:${p.col}"></div>`).join('')}</div>
    <div class="rpt-legend">${statusParts.map((p) => `<span><i style="background:${p.col}"></i>${esc(p.l)} <b>${fmt(p.n)}</b> (${pct(p.n, R.windows)}%)</span>`).join('')}</div>
    ${R.types.length > 1 ? `<h3>Workstations and servers</h3><table><thead><tr><th>Type</th><th class="n">Devices</th><th class="n">With a known exploited CVE</th><th class="n">Windows up to date</th></tr></thead><tbody>${R.types.map((r) => `<tr><td>${esc(r.name)}</td><td class="n">${fmt(r.n)}</td><td class="n">${fmt(r.kev)} (${pct(r.kev, r.n)}%)</td><td class="n">${r.win ? `${pct(r.cur, r.win)}%` : '-'}</td></tr>`).join('')}</tbody></table>` : ''}
    ${R.kevProducts.length ? `<h3>Products behind the known exploited exposure (devices)</h3>${rptBars(R.kevProducts.map(([l, n]) => [l, n, RX.s1, `${pct(n, R.N)}%`]))}` : ''}
    ${R.hist.length > 1 ? `<h3>Trend</h3>${rptTrend(R.hist)}` : ''}
    <div class="rpt-grid2">
      <div><h3>Where devices come from</h3>${rptBars([['SCCM', R.src.SCCM, RX.s1], ['Intune', R.src.Intune, RX.s2], ['Defender only', R.src['Defender only'], RX.s3]].concat(R.src['This computer'] ? [['This computer', R.src['This computer'], RX.none]] : []))}</div>
      <div><h3>Coverage to close</h3><table><tbody>
        <tr><td>Computers not in Defender</td><td class="n">${fmt(R.notDef)}</td></tr>
        <tr><td>Devices only in Defender (not managed)</td><td class="n">${fmt(R.defOnly)}</td></tr>
        <tr><td>Windows devices on unsupported versions</td><td class="n">${fmt(R.unsupported)}</td></tr>
        <tr><td>Devices not seen in ${D.meta.staleDays} days</td><td class="n">${fmt(R.stale)}</td></tr>
      </tbody></table></div>
    </div>
  </section>
  <section>
    <h2>Where we need to go</h2>
    <p>Targets for <b>${esc(longDate(R.due))}</b>, ${R.days} days after this report.</p>
    <table><thead><tr><th>Measure</th><th class="n">Now</th><th class="n">Target</th><th>Status</th></tr></thead><tbody>
      ${T.map((t) => `<tr><td>${esc(t.m)}</td><td class="n">${esc(t.now)}</td><td class="n">${esc(t.target)}</td><td><span class="rpt-mark" style="background:${t.met ? RX.good : RX.critical}"></span>${t.met ? 'On target' : `Gap: ${esc(t.gap)}`}</td></tr>`).join('')}
    </tbody></table>
    ${R.withKev ? `<h3>Devices with a known exploited vulnerability</h3>${rptBars([['Now', R.withKev, RX.s2], [`After the top ${R.top.length} actions`, R.withKev - R.cleared, RX.s1], [`Target (${R.tk}% of devices)`, R.kevAllowed, RX.none]])}` : ''}
    <h3>Action plan, in priority order</h3>
    <table><thead><tr><th>#</th><th>Action</th><th class="n">Devices</th><th class="n">CVEs fixed</th><th class="n">Known exploited</th><th class="n">Critical</th></tr></thead><tbody>
      ${R.top.map((a, i) => `<tr><td>${i + 1}</td><td><b>${esc(a.label)}</b>${a.fixes.size ? `<div class="sub">${esc(Array.from(a.fixes).slice(0, 2).join('; '))}</div>` : ''}</td><td class="n">${fmt(a.nDev)}</td><td class="n">${fmt(a.nCve)}</td><td class="n">${fmt(a.kev)}</td><td class="n">${fmt(a.crit)}</td></tr>`).join('') || '<tr><td colspan="6">No actions needed.</td></tr>'}
    </tbody></table>
    ${R.acc.length ? `<h3>Accepted risks (${fmt(R.acc.length)})</h3><p>${state.f.accepted ? 'These are included in the numbers above.' : 'These are left out of the numbers above until their end date.'}</p>
    <table><thead><tr><th>Type</th><th>Name</th><th>Reason</th><th>Until</th><th>Accepted by</th></tr></thead><tbody>
      ${R.acc.map((a) => `<tr><td>${a.kind === 'cve' ? 'CVE' : 'Device'}</td><td>${esc(a.key)}</td><td>${esc(a.reason)}</td><td>${esc(a.until)}</td><td>${esc(a.by || '')}</td></tr>`).join('')}
    </tbody></table>` : ''}
  </section>
  <section class="rpt-notes">
    <h3>How to read this report</h3>
    <ul>
      <li><b>Known exploited</b> means the vulnerability is on the CISA Known Exploited Vulnerabilities list. Attackers use these now.</li>
      <li><b>Past your fix-time target</b> means a vulnerability is open longer than the target for its severity (Critical ${slaDays('Critical')} days, High ${slaDays('High')}, Medium ${slaDays('Medium')}, Low ${slaDays('Low')}), counted from the first run that found it, or it is past its CISA due date.</li>
      <li><b>Up to date</b> means the Windows build is at or above the latest monthly update Microsoft released for that version.</li>
      <li><b>Devices</b> are active devices. A machine found in several tools counts once.</li>
      <li><b>Actions</b> are ranked by the devices with a known exploited vulnerability they fix, then by critical vulnerabilities. A device is cleared when no known exploited vulnerability is left on it.</li>
      <li><b>Sources:</b> ${esc(srcOk || 'none')}. Vulnerability data from CISA, Microsoft, NIST NVD and FIRST EPSS.</li>
    </ul>
    <div class="rpt-foot">Bworld Secure · data from ${esc(R.gen.toLocaleString('en-US'))}</div>
  </section>
</div>`;
  }

  // ------------------------------------------------------------------ branding of the report, the plan and the runbook
  // The logo, two colors and a font from Settings > Management report. Empty values keep the standard look.
  const BRAND_FONTS = { Arial: 'Arial,Helvetica,sans-serif', Calibri: 'Calibri,"Segoe UI",Arial,sans-serif', Georgia: 'Georgia,"Times New Roman",serif', 'Times New Roman': '"Times New Roman",Times,serif', Verdana: 'Verdana,Geneva,sans-serif' };
  const hexOk = (h) => /^#[0-9a-f]{6}$/i.test(String(h || ''));
  const logoOk = (s) => /^data:image\/(png|jpeg);base64,[A-Za-z0-9+/]+=*$/.test(String(s || ''));
  const hexRgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const rgbHex = (r, g, b) => '#' + [r, g, b].map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');
  function hexLum(h) {
    const [r, g, b] = hexRgb(h).map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  // A brand color for text on white paper: made darker until it can be read.
  function inkOf(h) {
    let [r, g, b] = hexRgb(h), out = h;
    for (let i = 0; i < 24 && 1.05 / (hexLum(out) + 0.05) < 4.5; i++) { r *= 0.9; g *= 0.9; b *= 0.9; out = rgbHex(r, g, b); }
    return out;
  }
  function hexHsl(h) {
    const [r, g, b] = hexRgb(h).map((v) => v / 255), max = Math.max(r, g, b), min = Math.min(r, g, b), l = (max + min) / 2, d = max - min;
    if (d < 0.00001) return { h: 0, s: 0, l };
    const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    const hue = max === r ? (g - b) / d + (g < b ? 6 : 0) : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
    return { h: hue / 6, s, l };
  }
  // The same choice as the server makes for a website: the dark, strong color used most is the main color,
  // and a brighter color with another hue is the second color. Greys, near white and near black are left out.
  function pickBrand(counts) {
    const rows = [];
    for (const [c, n] of counts) { const x = hexHsl(c); if (x.s > 0.18 && x.l > 0.12 && x.l < 0.9) rows.push(Object.assign({ c, n }, x)); }
    if (!rows.length) {
      // A black or grey logo: its darkest much-used color is the main color.
      const dark = Array.from(counts).filter(([c]) => hexHsl(c).l < 0.5).sort((a, b) => b[1] - a[1])[0];
      return { primary: dark ? dark[0] : '', accent: '' };
    }
    const by = (a, b) => b.n - a.n || a.l - b.l;
    const darks = rows.filter((r) => r.l < 0.42).sort(by);
    const main = darks[0] || rows.slice().sort(by)[0];
    const brights = rows.filter((r) => r.c !== main.c && r.l >= 0.42 && r.s > 0.35).sort((a, b) => b.n - a.n || b.s - a.s);
    const gap = (a, b) => { const d = Math.abs(a.h - b.h); return d > 0.5 ? 1 - d : d; };
    const acc = brights.find((r) => gap(r, main) > 0.06) || brights[0];
    return { primary: main.c, accent: acc ? acc.c : '' };
  }
  function loadImage(src) { return new Promise((ok, bad) => { const im = new Image(); im.onload = () => ok(im); im.onerror = () => bad(new Error('The picture could not be read.')); im.src = src; }); }
  // Counts the colors of a logo. Clear pixels are skipped, and close colors count as one.
  async function logoColors(dataUrl) {
    const im = await loadImage(dataUrl), w = Math.min(96, im.naturalWidth), h = Math.max(1, Math.round(im.naturalHeight * w / im.naturalWidth));
    const cv = document.createElement('canvas'); cv.width = w; cv.height = h;
    const cx = cv.getContext('2d'); cx.drawImage(im, 0, 0, w, h);
    const px = cx.getImageData(0, 0, w, h).data, groups = new Map();
    for (let i = 0; i < px.length; i += 4) {
      if (px[i + 3] < 128) continue;
      const q = (v) => Math.round(v / 16);
      const k = (q(px[i]) << 16) | (q(px[i + 1]) << 8) | q(px[i + 2]);
      const g = groups.get(k) || [0, 0, 0, 0];
      g[0]++; g[1] += px[i]; g[2] += px[i + 1]; g[3] += px[i + 2];
      groups.set(k, g);
    }
    // Each group counts under its own average color, so a flat logo color comes out exact.
    const counts = new Map();
    for (const g of groups.values()) { const c = rgbHex(g[1] / g[0], g[2] / g[0], g[3] / g[0]); counts.set(c, (counts.get(c) || 0) + g[0]); }
    return counts;
  }
  // Makes an uploaded picture small enough to save with the settings. Always a PNG, so nothing else rides along.
  async function logoShrink(file) {
    if (!/^image\/(png|jpeg)$/.test(file.type)) throw new Error('Pick a PNG or JPEG picture.');
    if (file.size > 8 * 1024 * 1024) throw new Error('The picture is larger than 8 MB.');
    const src = await new Promise((ok, bad) => { const fr = new FileReader(); fr.onload = () => ok(fr.result); fr.onerror = () => bad(new Error('The file could not be read.')); fr.readAsDataURL(file); });
    const im = await loadImage(src);
    for (const max of [520, 360, 240, 160]) {
      const k = Math.min(1, max / im.naturalWidth, (max / 2) / im.naturalHeight);
      const cv = document.createElement('canvas'); cv.width = Math.max(1, Math.round(im.naturalWidth * k)); cv.height = Math.max(1, Math.round(im.naturalHeight * k));
      cv.getContext('2d').drawImage(im, 0, 0, cv.width, cv.height);
      const out = cv.toDataURL('image/png');
      if (out.length <= 260000) return out;
    }
    throw new Error('The picture stays too large. Use a simpler logo.');
  }
  const DOC_CSS = `
.rpt-logo{display:block;max-height:64px;max-width:280px;margin:0 0 12px}
.rpt-steps{padding-left:22px;margin:6px 0}.rpt-steps li{margin:7px 0}
.rpt-cmd{display:block;font-family:Consolas,"Courier New",monospace;font-size:12.5px;background:#f3f3f3;border:1px solid #e0e0e0;padding:5px 8px;margin:4px 0;white-space:pre-wrap;word-break:break-all}
.rpt-res{color:#5c5c5c;font-size:12.5px;margin-top:2px}
.rpt-kv{display:grid;grid-template-columns:190px 1fr;gap:8px 16px}.rpt-kv .k{font-weight:600}
.rpt-check{list-style:none;padding:0;margin:6px 0}.rpt-check li{margin:7px 0;padding-left:26px;position:relative}
.rpt-check li:before{content:"";position:absolute;left:0;top:3px;width:13px;height:13px;border:1.5px solid #191919}
.rpt-sign{display:grid;grid-template-columns:2fr 1fr;gap:34px 28px;margin-top:40px}.rpt-sign div{border-top:1px solid #191919;padding-top:4px;font-size:12px;color:#5c5c5c}
@media print{.rpt h2{break-after:avoid}.rpt-steps li,.rpt-kv,.rpt-sign{break-inside:avoid}}`;
  function rptCss(c) {
    c = c || {};
    let x = RPT_CSS + DOC_CSS;
    if (BRAND_FONTS[c.Font]) x += `\n.rpt{font-family:${BRAND_FONTS[c.Font]}}`;
    if (hexOk(c.Color)) x += `\n.rpt-brand{color:${inkOf(c.Color)}}.rpt h2{border-bottom-color:${c.Color}}.rpt-cover{border-top:8px solid ${c.Color};padding-top:16px}`;
    const a = hexOk(c.Accent) ? c.Accent : hexOk(c.Color) ? c.Color : '';
    if (a) x += `\n.rpt-kpi{border-top-color:${a}}`;
    return x;
  }
  const rptBrandHtml = (c) => `${logoOk(c.Logo) ? `<img class="rpt-logo" src="${c.Logo}" alt="${esc(c.OrgName || 'Logo')}">` : ''}<div class="rpt-brand">${esc(c.OrgName || 'Bworld Secure')}</div>`;
  // The report settings, read once. Saving the settings reads them again.
  let RPTCFG = null;
  async function reportCfg() {
    if (RPTCFG) return RPTCFG;
    let cfg = Object.assign({}, RPT_DEFAULTS);
    if (SERVER) { const j = await api('api/settings'); if (j && j.config && j.config.Report) cfg = Object.assign(cfg, j.config.Report); }
    RPTCFG = cfg;
    return cfg;
  }
  // ------------------------------------------------------------------ evidence: found, fixed and accepted, as a document
  const ACC_ACT = { add: 'Accepted', date: 'End date changed', remove: 'Removed' };
  const arr = (x) => [].concat(x || []);
  function evDoc(title, sub, body, c) {
    return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title><style>${rptCss(c)}
.rpt td.d{white-space:nowrap}</style></head><body class="rpt-doc"><div class="rpt">
<section class="rpt-cover">${rptBrandHtml(c)}<h1>${esc(title)}</h1>
<div class="rpt-meta">${esc(sub)} · Made on ${esc(longDate(new Date()))}${c.PreparedBy ? ` · Prepared by ${esc(c.PreparedBy)}` : ''}</div>
${D.meta.demo ? '<div class="rpt-demo">Demo data: the devices in this document are made up.</div>' : ''}</section>
${body}
<div class="rpt-foot">Made from the Bworld Secure run of ${esc(new Date(D.meta.generated).toLocaleString())}. · Bworld Secure</div></div></body></html>`;
  }
  function evLogHtml(log) {
    if (!log.length) return '<p>None.</p>';
    return `<table><thead><tr><th>When</th><th>What</th><th>Type</th><th>Name</th><th>End date</th><th>By</th><th>Reason</th></tr></thead><tbody>${log.map((l) =>
      `<tr><td class="d">${esc(l.at)}</td><td>${esc(ACC_ACT[l.action] || l.action)}</td><td>${l.kind === 'cve' ? 'CVE' : 'Device'}</td><td class="d">${esc(l.key)}</td><td class="d">${esc(l.until)}${l.from ? `<div class="sub">was ${esc(l.from)}</div>` : ''}</td><td>${esc(l.by)}</td><td>${esc(l.reason)}</td></tr>`).join('')}</tbody></table>`;
  }
  // One CVE: what it is, since when, the fix, the accepted risk, and each device with the record that put it on the list.
  function evidenceCveHtml(v, rows, log, c) {
    const kv = (l, x) => (x ? `<div class="k">${l}</div><div>${x}</div>` : '');
    const a = accFor('cve', v.id);
    const fixes = [...new Set(rows.flatMap((r) => r.gs.map((gi) => fixText(M.groups[gi]))))];
    const lines = rows.flatMap((r) => r.gs.map((gi) => ({ d: r.d, e: evOf(r.d, M.groups[gi]) })));
    const body = `<h2>The vulnerability</h2><div class="rpt-kv">${kv('CVE', esc(v.id))}${kv('Title', esc(v.t))}
${kv('Severity', esc(v.sev) + (v.cvss != null ? `, CVSS ${v.cvss.toFixed(1)}` : ''))}
${kv('Known exploited', v.kev ? `Yes. CISA added it on ${esc(v.kev.a)}. CISA due date ${esc(v.kev.d)}.` : 'Not on the CISA list')}
${kv('Published', esc((v.pub || '').slice(0, 10)))}${kv('First found here', v.fs ? `${esc(v.fs)}, open for ${fmt(v.open)} ${v.open === 1 ? 'day' : 'days'}` : '')}
${kv('Due', v.due ? `${esc(v.due)}${v.od ? ' (past due)' : ''}` : '')}${kv('Fix', fixes.map(esc).join('; '))}</div>
<h2>Accepted risk</h2>${a ? `<p>Accepted until ${esc(a.until)}${a.by ? ` by ${esc(a.by)}` : ''}: ${esc(a.reason)}</p>` : '<p>Not accepted as a risk.</p>'}
${log.length ? evLogHtml(log) : ''}
<h2>Devices listed now (${fmt(rows.length)})</h2>
<p class="rpt-scope">Each line is the inventory record that put the device on the list. The device filters of the page apply.</p>
<table><thead><tr><th>Device</th><th>Found as</th><th>Version on the device</th><th>Reported by</th><th>Matched to</th><th>Last seen</th></tr></thead><tbody>
${lines.map((x) => `<tr><td>${esc(x.d.n)}</td><td>${esc(x.e.name)}</td><td>${esc(x.e.ver)}</td><td>${esc(x.e.from)}</td><td>${esc(x.e.to)}</td><td class="d">${esc(String(x.d.ls || '').slice(0, 10))}</td></tr>`).join('')}
</tbody></table>`;
    return evDoc(`Evidence for ${v.id}`, v.t || '', body, c);
  }
  // One month: the runs, what was fixed and how fast, what was found, and every change to the accepted risks.
  function evidenceMonthHtml(E, c) {
    const month = new Date(E.from + 'T00:00:00').toLocaleDateString('en-US', { year: 'numeric', month: 'long' });
    const dueOf = (r) => { let due = addDays(r.first, slaDays(r.sev)); if (r.kevDue && r.kevDue < due) due = r.kevDue; return due; };
    const days = (a, b) => Math.round((Date.parse(b) - Date.parse(a)) / day);
    const tracked = (r) => !E.start || r.first >= E.start;
    const fixed = arr(E.fixed).sort((a, b) => a.fixed.localeCompare(b.fixed) || a.id.localeCompare(b.id));
    const found = arr(E.found).sort((a, b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id));
    const timed = fixed.filter(tracked);
    const inTime = timed.filter((r) => r.fixed <= dueOf(r)).length;
    const avg = timed.length ? Math.round(timed.reduce((s, r) => s + days(r.first, r.fixed), 0) / timed.length) : null;
    const runs = HIST.filter((h) => !!h.demo === !!D.meta.demo && h.date >= E.from && h.date <= E.to).sort((a, b) => a.date.localeCompare(b.date));
    const log = arr(E.log);
    const acc = arr(E.accepted).filter((a) => String(a.until) >= today).sort((a, b) => String(a.until).localeCompare(String(b.until)));
    const kpi = (val, l, t) => `<div class="rpt-kpi"><div class="v">${val}</div><div class="l">${l}</div>${t ? `<div class="t">${t}</div>` : ''}</div>`;
    const name = (r) => `${esc(r.id)}${r.t ? `<div class="sub">${esc(r.t)}</div>` : ''}`;
    const body = `<h2>Summary</h2><div class="rpt-kpis">
${kpi(fmt(found.length), 'Vulnerabilities first found')}${kpi(fmt(fixed.length), 'Fixed on every device')}
${kpi(timed.length ? `${fmt(inTime)} of ${fmt(timed.length)}` : '-', 'Fixed before the due date', timed.length < fixed.length ? `${fmt(fixed.length - timed.length)} more were open before the first run` : '')}
${kpi(avg == null ? '-' : fmt(avg), 'Average days to fix')}${kpi(fmt(E.openAtEnd), 'Open at the end of the month')}</div>
<h2>Runs in ${esc(month)} (${fmt(runs.length)})</h2>
${runs.length ? `<table><thead><tr><th>Day</th><th class="n">Devices</th><th class="n">With a vulnerability</th><th class="n">With a known exploited one</th><th class="n">Vulnerabilities</th><th class="n">Known exploited</th></tr></thead><tbody>
${runs.map((h) => `<tr><td>${esc(h.date)}</td><td class="n">${fmt(h.devices)}</td><td class="n">${fmt(h.exposed)}</td><td class="n">${fmt(h.kevDevices)}</td><td class="n">${fmt(h.cves)}</td><td class="n">${fmt(h.kevCves)}</td></tr>`).join('')}</tbody></table>` : '<p>No run of this month is in the trend history.</p>'}
<h2>Fixed on every device (${fmt(fixed.length)})</h2>
${fixed.length ? `<table><thead><tr><th>Vulnerability</th><th>Severity</th><th>First found</th><th>Fixed</th><th class="n">Days</th><th>Due</th><th>In time</th></tr></thead><tbody>
${fixed.map((r) => { const t = tracked(r), due = dueOf(r); return `<tr><td>${name(r)}</td><td>${esc(r.sev)}${r.kevDue ? '<div class="sub">Known exploited</div>' : ''}</td><td>${esc(r.first)}</td><td>${esc(r.fixed)}</td><td class="n">${t ? fmt(days(r.first, r.fixed)) : '-'}</td><td>${t ? esc(due) : '-'}</td><td>${!t ? '<span class="sub">Open before the first run</span>' : r.fixed <= due ? '<span class="rpt-ok">Yes</span>' : '<span class="rpt-gap">No</span>'}</td></tr>`; }).join('')}</tbody></table>` : '<p>None.</p>'}
<h2>First found (${fmt(found.length)})</h2>
${found.length ? `<table><thead><tr><th>Vulnerability</th><th>Severity</th><th>First found</th><th>Due</th><th>Now</th></tr></thead><tbody>
${found.map((r) => `<tr><td>${name(r)}</td><td>${esc(r.sev)}${r.kevDue ? '<div class="sub">Known exploited</div>' : ''}</td><td>${esc(r.first)}</td><td>${esc(dueOf(r))}</td><td>${r.fixed ? `Fixed on ${esc(r.fixed)}` : 'Open'}</td></tr>`).join('')}</tbody></table>` : '<p>None.</p>'}
<h2>Changes to accepted risks (${fmt(log.length)})</h2>${evLogHtml(log)}
<h2>Accepted risks in force today (${fmt(acc.length)})</h2>
${acc.length ? `<table><thead><tr><th>Type</th><th>Name</th><th>Reason</th><th>Until</th><th>Accepted by</th><th>Since</th></tr></thead><tbody>
${acc.map((a) => `<tr><td>${a.kind === 'cve' ? 'CVE' : 'Device'}</td><td>${esc(a.key)}</td><td>${esc(a.reason)}</td><td>${esc(a.until)}</td><td>${esc(a.by)}</td><td>${esc(a.created)}</td></tr>`).join('')}</tbody></table>` : '<p>None.</p>'}
<p class="rpt-scope">A vulnerability counts as fixed when a run finds it on no device. Due dates use the fix-time targets of the report, or the CISA date when it is sooner.${E.start ? ` Bworld Secure has tracked dates since ${esc(E.start)}.` : ''}</p>`;
    return evDoc(`Vulnerability evidence, ${month}`, `${E.from} to ${E.to}`, body, c);
  }

  // The plan or the runbook as a document with the company look, to print or to save as a PDF.
  function aiDocHtml(T, st, kind, c) {
    const p = st.plan || {}, rb = st.runbook || {}, x = kind === 'plan' ? p : rb;
    const title = kind === 'plan' ? 'Change plan' : 'Runbook';
    const when = x.at ? new Date(x.at) : new Date();
    const scope = aiScope(p.basis);
    const kv = (l, v) => (v ? `<div class="k">${l}</div><div>${esc(v)}</div>` : '');
    let body;
    if (kind === 'plan') {
      body = `<p class="rpt-lead">${esc(p.summary)}</p>
${scope ? `<h2>What the scan found</h2><p>${esc(scope)}</p>` : ''}
${p.why ? `<h2>Why it matters</h2><p>${esc(p.why)}</p>` : ''}
<h2>What will be done</h2><ol class="rpt-steps">${(p.steps || []).map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
<h2>What to expect</h2><div class="rpt-kv">${kv('What people will notice', p.impact)}${kv('Restart', AI_RESTART[p.restart] || AI_RESTART.unknown)}${kv('What can go wrong', p.watch)}${kv('How it is undone', p.rollback)}${kv('Until it is done', p.workaround)}${kv('It worked when', p.success)}</div>
<h2>Approval</h2><div class="rpt-sign"><div>Requested by</div><div>Date</div><div>Approved by</div><div>Date</div></div>`;
    } else {
      body = `${rb.goal ? `<p class="rpt-lead">${esc(rb.goal)}</p>` : ''}
${scope ? `<h2>What the scan found</h2><p>${esc(scope)}</p>` : ''}
${(rb.phases || []).map((ph, i) => `<h2>${i + 1}. ${esc(ph.name)}</h2><ol class="rpt-steps">${(ph.steps || []).map((s) =>
    `<li>${esc(s.do)}${s.cmd ? `<code class="rpt-cmd">${esc(s.cmd)}</code>` : ''}<div class="rpt-res"><b>Result:</b> ${esc(s.result)}</div></li>`).join('')}</ol>`).join('')}
<h2>Done when</h2><ul class="rpt-check">${(rb.done || []).concat([aiDoneLine(T)]).map((d) => `<li>${esc(d)}</li>`).join('')}</ul>`;
    }
    const note = kind === 'plan' ? 'Check it against the vendor advisory before you act.' : 'Check each command before you run it.';
    return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}: ${esc(T.name)}</title><style>${rptCss(c)}</style></head><body class="rpt-doc"><div class="rpt">
<section class="rpt-cover">${rptBrandHtml(c)}<h1>${title}</h1>
<div class="rpt-meta">${esc(T.name)} · ${esc(longDate(when))}${c.PreparedBy ? ` · Prepared by ${esc(c.PreparedBy)}` : ''}</div>
${T.title ? `<div class="rpt-scope">${esc(T.title)}</div>` : ''}${D.meta.demo ? '<div class="rpt-demo">Demo data: the devices in this document are made up.</div>' : ''}</section>
${body}
<div class="rpt-foot">Written by ${esc(x.model || 'an AI model')} on ${esc(String(x.at || '').slice(0, 10))}. ${note} · Bworld Secure</div>
</div></body></html>`;
  }
  // ---------------------------------------------------------------- the plan as slides
  // A PowerPoint file is a zip of XML parts. The page writes it itself, so no library is needed.
  const PPTX_MIME = 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  const xmlEsc = (s) => esc(String(s == null ? '' : s).replace(/[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD]/g, ''));
  const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  function crc32(u8) { let c = 0xFFFFFFFF; for (let i = 0; i < u8.length; i++) c = CRC_T[(c ^ u8[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  // files: [[name, Uint8Array]]. Stored without compression.
  function zipStore(files, type) {
    const enc = new TextEncoder(), parts = [], central = [];
    let off = 0;
    for (const [name, data] of files) {
      const nm = enc.encode(name), crc = crc32(data);
      const h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(12, 0x21, true);
      h.setUint32(14, crc, true); h.setUint32(18, data.length, true); h.setUint32(22, data.length, true); h.setUint16(26, nm.length, true);
      parts.push(new Uint8Array(h.buffer), nm, data);
      const c = new DataView(new ArrayBuffer(46));
      c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(14, 0x21, true);
      c.setUint32(16, crc, true); c.setUint32(20, data.length, true); c.setUint32(24, data.length, true); c.setUint16(28, nm.length, true); c.setUint32(42, off, true);
      central.push(new Uint8Array(c.buffer), nm);
      off += 30 + nm.length + data.length;
    }
    const size = central.reduce((a, x) => a + x.length, 0);
    const e = new DataView(new ArrayBuffer(22));
    e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true); e.setUint32(12, size, true); e.setUint32(16, off, true);
    return new Blob(parts.concat(central, [new Uint8Array(e.buffer)]), { type });
  }
  // The plan as a slide deck for the people who approve the change. Same words as the plan, same company look.
  async function aiDeckBlob(T, st, c) {
    c = c || {};
    const p = st.plan || {}, b = p.basis || {};
    const font = BRAND_FONTS[c.Font] ? c.Font : 'Segoe UI';
    const hx = (h) => h.slice(1).toUpperCase();
    const main = hexOk(c.Color) ? c.Color : '#1757ac';
    const INK = hx(inkOf(main)), MAIN = hx(main), ACC = hx(hexOk(c.Accent) ? c.Accent : main), DARK = '191919', GREY = '5C5C5C';
    const E = (inch) => Math.round(inch * 914400);
    const W = 13.333, L = 0.75, CW = W - 2 * L;
    const org = c.OrgName || 'Bworld Secure';
    const when = p.at ? new Date(p.at) : new Date();
    let logo = null;
    if (logoOk(c.Logo)) {
      try {
        const im = await loadImage(c.Logo), bin = atob(c.Logo.split(',')[1]), u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        logo = { u8, w: im.naturalWidth, h: im.naturalHeight, ext: /^data:image\/png/.test(c.Logo) ? 'png' : 'jpeg' };
      } catch (e) { logo = null; }
    }
    const pick = (text, tiers, low) => { const n = String(text || '').length; for (const [max, size] of tiers) if (n <= max) return size; return low; };
    const run = (text, size, color, bold) => `<a:r><a:rPr lang="en-US" sz="${Math.round(size * 100)}"${bold ? ' b="1"' : ''} dirty="0"><a:solidFill><a:srgbClr val="${color}"/></a:solidFill><a:latin typeface="${font}"/><a:cs typeface="${font}"/></a:rPr><a:t>${xmlEsc(text)}</a:t></a:r>`;
    // o: { num: numbered, after: points after, right: right aligned }
    const para = (runs, o) => {
      o = o || {};
      const sp = `<a:spcAft><a:spcPts val="${Math.round((o.after == null ? 6 : o.after) * 100)}"/></a:spcAft>`;
      const pr = o.num ? `<a:pPr marL="457200" indent="-457200">${sp}<a:buFont typeface="+mj-lt"/><a:buAutoNum type="arabicPeriod"/></a:pPr>` : `<a:pPr${o.right ? ' algn="r"' : ''}>${sp}<a:buNone/></a:pPr>`;
      return `<a:p>${pr}${runs}</a:p>`;
    };
    const geom = (x, y, w, h) => `<a:xfrm><a:off x="${E(x)}" y="${E(y)}"/><a:ext cx="${E(w)}" cy="${E(h)}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom>`;
    const box = (s, x, y, w, h, paras, anchor) => {
      const id = ++s.id;
      s.xml.push(`<p:sp><p:nvSpPr><p:cNvPr id="${id}" name="Text ${id}"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr>${geom(x, y, w, h)}<a:noFill/></p:spPr><p:txBody><a:bodyPr wrap="square" lIns="0" tIns="0" rIns="0" bIns="0" rtlCol="0" anchor="${anchor || 't'}"><a:noAutofit/></a:bodyPr><a:lstStyle/>${paras}</p:txBody></p:sp>`);
    };
    const rect = (s, x, y, w, h, color) => {
      const id = ++s.id;
      s.xml.push(`<p:sp><p:nvSpPr><p:cNvPr id="${id}" name="Shape ${id}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr>${geom(x, y, w, h)}<a:solidFill><a:srgbClr val="${color}"/></a:solidFill><a:ln><a:noFill/></a:ln></p:spPr></p:sp>`);
    };
    // Draws the logo inside a box of wmax by hmax. With right, the box is measured from its right edge.
    const pic = (s, x, y, wmax, hmax, right) => {
      if (!logo) return 0;
      const k = Math.min(wmax / logo.w, hmax / logo.h), w = logo.w * k, h = logo.h * k, id = ++s.id;
      s.pic = true;
      s.xml.push(`<p:pic><p:nvPicPr><p:cNvPr id="${id}" name="Logo" descr="${xmlEsc(org)} logo"/><p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="rId2"/><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr>${geom(right ? x - w : x, y, w, h)}</p:spPr></p:pic>`);
      return h;
    };
    const frame = (s, title, n, total) => {
      rect(s, 0, 0, W, 0.14, MAIN);
      pic(s, W - L, 0.42, 2.2, 0.6, true);
      box(s, L, 0.5, CW - 2.6, 0.8, para(run(title, 30, DARK, true), { after: 0 }), 'b');
      rect(s, L, 1.42, CW, 0.025, MAIN);
      box(s, L, 6.92, CW - 1.5, 0.3, para(run(`${org} · Change plan: ${T.name}`, 10.5, GREY), { after: 0 }));
      box(s, W - L - 1.4, 6.92, 1.4, 0.3, para(run(`${n} / ${total}`, 10.5, GREY), { after: 0, right: true }));
    };
    const label = (text) => para(run(text, 14, INK, true), { after: 3 });
    const defs = [];
    // 1. The cover.
    defs.push((s) => {
      rect(s, 0, 0, W, 0.3, MAIN);
      const top = 1.0, lh = pic(s, L, top, 4.2, 1.15, false);
      let y = top + (lh ? lh + 0.35 : 0.6);
      box(s, L, y, CW, 0.35, para(run(org.toUpperCase(), 14, INK, true), { after: 0 })); y += 0.45;
      box(s, L, y, CW, 0.9, para(run('Change plan', 44, DARK, true), { after: 0 })); y += 1.0;
      box(s, L, y, CW, 1.0, para(run(T.name, pick(T.name, [[60, 26], [110, 22]], 18), DARK), { after: 0 })); y += 1.05;
      box(s, L, y, CW, 0.35, para(run(`${longDate(when)}${c.PreparedBy ? ` · Prepared by ${c.PreparedBy}` : ''}`, 14, GREY), { after: 0 })); y += 0.4;
      if (T.title) { box(s, L, y, CW, 0.35, para(run(T.title, 14, GREY), { after: 0 })); y += 0.4; }
      if (D.meta.demo) box(s, L, 6.55, CW, 0.35, para(run('Demo data: the devices in this document are made up.', 13, 'B3261E', true), { after: 0 }));
    });
    // 2. The summary and the numbers of the scan.
    defs.push((s, n, total) => {
      frame(s, 'Summary', n, total);
      box(s, L, 1.75, CW, 1.7, para(run(p.summary || '', pick(p.summary, [[200, 22], [380, 19]], 16), DARK), { after: 0 }));
      const tiles = [];
      if (b.devices) tiles.push([fmt(b.devices), b.devices === 1 ? 'device' : 'devices', b.servers && b.servers < b.devices ? `${aiCount(b.servers, 'server', 'servers')}, ${aiCount(b.devices - b.servers, 'workstation', 'workstations')}` : b.servers ? 'all servers' : '']);
      if (b.cves) tiles.push([fmt(b.cves), b.cves === 1 ? 'vulnerability' : 'vulnerabilities', '']);
      if (b.kev) tiles.push([fmt(b.kev), 'known exploited', 'on the CISA list']);
      tiles.forEach(([num, what, sub], i) => {
        const x = L + i * 4.05, w = 3.75;
        rect(s, x, 3.6, w, 1.85, 'F4F4F4'); rect(s, x, 3.6, w, 0.08, ACC);
        box(s, x + 0.25, 3.85, w - 0.5, 1.5, para(run(num, 38, DARK, true), { after: 0 }) + para(run(what, 15, DARK), { after: 2 }) + (sub ? para(run(sub, 12, GREY), { after: 0 }) : ''));
      });
      const src = ((b.sources || []).length ? `Listed by ${b.sources.join(', ')}. ` : '') + (b.run ? `Scan of ${String(b.run).slice(0, 10)}.` : '');
      if (src) box(s, L, 5.75, CW, 0.6, para(run(src, 13, GREY), { after: 0 }));
    });
    // 3. Why, and what helps until the change is done.
    if (p.why || p.workaround) defs.push((s, n, total) => {
      frame(s, 'Why it matters', n, total);
      let paras = '';
      if (p.why) paras += para(run(p.why, pick(p.why, [[220, 22], [420, 19]], 16), DARK), { after: 22 });
      if (p.workaround) paras += label('Until it is done') + para(run(p.workaround, pick(p.workaround, [[300, 17]], 15), DARK), { after: 0 });
      box(s, L, 1.8, CW, 4.8, paras);
    });
    // 4. The steps, six on a slide.
    const steps = p.steps || [];
    for (let i = 0; i < steps.length; i += 6) {
      const part = steps.slice(i, i + 6), more = steps.length > 6;
      defs.push((s, n, total) => {
        frame(s, `What will be done${more ? ` (${i / 6 + 1} of ${Math.ceil(steps.length / 6)})` : ''}`, n, total);
        const size = pick(part.join(''), [[420, 20], [700, 18]], 15);
        const first = para(run(part[0], size, DARK), { num: true, after: 10 }).replace('type="arabicPeriod"', `type="arabicPeriod" startAt="${i + 1}"`);
        box(s, L, 1.8, CW, 4.9, first + part.slice(1).map((t) => para(run(t, size, DARK), { num: true, after: 10 })).join(''));
      });
    }
    // 5. What to expect, in a grid of four.
    const cells = [['What people will notice', p.impact], ['Restart', AI_RESTART[p.restart] || AI_RESTART.unknown], ['What can go wrong', p.watch], ['How it is undone', p.rollback]].filter((x) => x[1]);
    if (cells.length) defs.push((s, n, total) => {
      frame(s, 'What to expect', n, total);
      cells.forEach(([l, v], i) => {
        const x = L + (i % 2) * 6.07, y = 1.8 + Math.floor(i / 2) * 2.45;
        box(s, x, y, 5.76, 2.3, label(l) + para(run(v, pick(v, [[200, 16], [330, 14.5]], 13), DARK), { after: 0 }));
      });
    });
    // 6. The decision.
    defs.push((s, n, total) => {
      frame(s, 'Approval', n, total);
      if (p.success) box(s, L, 1.8, CW, 1.7, label('It worked when') + para(run(p.success, pick(p.success, [[240, 18]], 15), DARK), { after: 0 }));
      [['Requested by', 4.35], ['Approved by', 5.45]].forEach(([who, y]) => {
        rect(s, L, y, 7.2, 0.015, DARK); box(s, L, y + 0.07, 7.2, 0.3, para(run(who, 12, GREY), { after: 0 }));
        rect(s, L + 7.8, y, 4.03, 0.015, DARK); box(s, L + 7.8, y + 0.07, 4.03, 0.3, para(run('Date', 12, GREY), { after: 0 }));
      });
      box(s, L, 6.3, CW, 0.4, para(run(`Written by ${p.model || 'an AI model'} on ${String(p.at || '').slice(0, 10)}. Check it against the vendor advisory before you act.`, 11, GREY), { after: 0 }));
    });

    const NS = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"';
    const HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
    const REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
    const rels = (rows) => `${HEAD}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${rows.map(([id, type, target]) => `<Relationship Id="${id}" Type="${REL}/${type}" Target="${target}"/>`).join('')}</Relationships>`;
    const tree = (inner) => `<p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>${inner}</p:spTree>`;
    const enc = new TextEncoder(), files = [], add = (name, text) => files.push([name, enc.encode(text)]);
    const total = defs.length;
    const CT = 'application/vnd.openxmlformats-officedocument.presentationml';
    add('[Content_Types].xml', `${HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Override PartName="/ppt/presentation.xml" ContentType="${CT}.presentation.main+xml"/><Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="${CT}.slideMaster+xml"/><Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="${CT}.slideLayout+xml"/><Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>${defs.map((d, i) => `<Override PartName="/ppt/slides/slide${i + 1}.xml" ContentType="${CT}.slide+xml"/>`).join('')}</Types>`);
    add('_rels/.rels', rels([['rId1', 'officeDocument', 'ppt/presentation.xml']]));
    add('ppt/presentation.xml', `${HEAD}<p:presentation ${NS}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst>${defs.map((d, i) => `<p:sldId id="${256 + i}" r:id="rId${i + 3}"/>`).join('')}</p:sldIdLst><p:sldSz cx="12192000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>`);
    add('ppt/_rels/presentation.xml.rels', rels([['rId1', 'slideMaster', 'slideMasters/slideMaster1.xml'], ['rId2', 'theme', 'theme/theme1.xml']].concat(defs.map((d, i) => [`rId${i + 3}`, 'slide', `slides/slide${i + 1}.xml`]))));
    add('ppt/slideMasters/slideMaster1.xml', `${HEAD}<p:sldMaster ${NS}><p:cSld><p:bg><p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef></p:bg>${tree('')}</p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/><p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst><p:txStyles><p:titleStyle><a:lvl1pPr><a:defRPr sz="3000"/></a:lvl1pPr></p:titleStyle><p:bodyStyle><a:lvl1pPr><a:defRPr sz="1800"/></a:lvl1pPr></p:bodyStyle><p:otherStyle><a:lvl1pPr><a:defRPr sz="1800"/></a:lvl1pPr></p:otherStyle></p:txStyles></p:sldMaster>`);
    add('ppt/slideMasters/_rels/slideMaster1.xml.rels', rels([['rId1', 'slideLayout', '../slideLayouts/slideLayout1.xml'], ['rId2', 'theme', '../theme/theme1.xml']]));
    add('ppt/slideLayouts/slideLayout1.xml', `${HEAD}<p:sldLayout ${NS} type="blank" preserve="1"><p:cSld name="Blank">${tree('')}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>`);
    add('ppt/slideLayouts/_rels/slideLayout1.xml.rels', rels([['rId1', 'slideMaster', '../slideMasters/slideMaster1.xml']]));
    const clr = (tag, v) => `<a:${tag}><a:srgbClr val="${v}"/></a:${tag}>`, three = (x) => x + x + x;
    const fonts = (tag) => `<a:${tag}><a:latin typeface="${font}"/><a:ea typeface=""/><a:cs typeface=""/></a:${tag}>`;
    add('ppt/theme/theme1.xml', `${HEAD}<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Change plan"><a:themeElements><a:clrScheme name="Brand">${clr('dk1', DARK)}${clr('lt1', 'FFFFFF')}${clr('dk2', INK)}${clr('lt2', 'F4F4F4')}${clr('accent1', MAIN)}${clr('accent2', ACC)}${clr('accent3', GREY)}${clr('accent4', '8A8A8A')}${clr('accent5', 'B3261E')}${clr('accent6', '0A7D33')}${clr('hlink', INK)}${clr('folHlink', GREY)}</a:clrScheme><a:fontScheme name="Brand">${fonts('majorFont')}${fonts('minorFont')}</a:fontScheme><a:fmtScheme name="Plain"><a:fillStyleLst>${three('<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>')}</a:fillStyleLst><a:lnStyleLst>${three('<a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln>')}</a:lnStyleLst><a:effectStyleLst>${three('<a:effectStyle><a:effectLst/></a:effectStyle>')}</a:effectStyleLst><a:bgFillStyleLst>${three('<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>')}</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>`);
    defs.forEach((draw, i) => {
      const s = { id: 1, xml: [], pic: false };
      draw(s, i + 1, total);
      add(`ppt/slides/slide${i + 1}.xml`, `${HEAD}<p:sld ${NS}><p:cSld>${tree(s.xml.join(''))}</p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>`);
      add(`ppt/slides/_rels/slide${i + 1}.xml.rels`, rels([['rId1', 'slideLayout', '../slideLayouts/slideLayout1.xml']].concat(s.pic ? [['rId2', 'image', `../media/logo.${logo.ext}`]] : [])));
    });
    if (logo) files.push([`ppt/media/logo.${logo.ext}`, logo.u8]);
    return zipStore(files, PPTX_MIME);
  }
  // Settings > Management report: the logo, the color pickers and the three ways to fill them in.
  function wireBrand(view) {
    const el = (k) => $(`#cfg-Report-${k}`, view);
    if (!el('Logo')) return;
    const res = $('#res-Brand', view), say = (t) => { res.textContent = t; };
    const showLogo = () => { const v = el('Logo').value, im = $('#cfg-Report-Logo-img', view); im.hidden = !v; if (v) im.src = v; else im.removeAttribute('src'); $('#cfg-Report-Logo-rm', view).hidden = !v; };
    const setColor = (k, v) => { el(k).value = v || ''; const pk = $(`#cfg-Report-${k}-pick`, view); if (hexOk(v)) pk.value = v; };
    for (const k of ['Color', 'Accent']) {
      const pk = $(`#cfg-Report-${k}-pick`, view);
      pk.addEventListener('input', () => { el(k).value = pk.value; });
      el(k).addEventListener('input', () => { if (hexOk(el(k).value)) pk.value = el(k).value; });
    }
    const fill = (r) => {
      if (r.primary) setColor('Color', r.primary);
      if (r.primary) setColor('Accent', r.accent || '');
      if (r.font) el('Font').value = r.font;
      if (r.voice) el('Voice').value = r.voice;
      if (r.name && !el('OrgName').value) el('OrgName').value = r.name;
      say(r.note || 'Check the values, then select Save settings.');
    };
    $('#cfg-Report-Logo-file', view).addEventListener('change', async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try { el('Logo').value = await logoShrink(f); showLogo(); say('Logo added. Select Save settings to keep it.'); } catch (err) { say(err.message); }
      e.target.value = '';
    });
    $('#cfg-Report-Logo-rm', view).addEventListener('click', () => { el('Logo').value = ''; showLogo(); say('Logo removed. Select Save settings to keep that.'); });
    $('#brLogo', view).addEventListener('click', async () => {
      if (!logoOk(el('Logo').value)) { say('Add a logo first.'); return; }
      try {
        const pick = pickBrand(await logoColors(el('Logo').value));
        if (!pick.primary) { say('The logo has no color to take. Fill in the colors.'); return; }
        fill({ primary: pick.primary, accent: pick.accent, note: 'Taken from the logo. Check the colors, then select Save settings.' });
      } catch (err) { say(err.message); }
    });
    const ask = async (btn, body, busy) => {
      btn.disabled = true; say(busy);
      const r = await api('api/brand', body);
      btn.disabled = false;
      if (r && r.ok) fill(r); else say((r && r.error) || 'The page got no answer.');
    };
    $('#brSite', view).addEventListener('click', (e) => ask(e.currentTarget, { from: 'website', url: el('Website').value }, 'Reading the website...'));
    $('#brRead', view).addEventListener('click', (e) => ask(e.currentTarget, { from: 'guide', text: $('#brGuide', view).value }, 'The AI model is reading the brand guide. A local model can take a minute.'));
  }

  async function renderReport(view) {
    RPTCFG = null;
    const cfg = await reportCfg();
    for (const [k, n] of [['Critical', 'SlaCritical'], ['High', 'SlaHigh'], ['Medium', 'SlaMedium'], ['Low', 'SlaLow']]) if (+cfg[n] > 0) SLA[k] = +cfg[n];
    SLA.Unknown = SLA.Low; applyAges();
    if (route().tab !== 'report') return;
    if (!$('#rptCss')) { const s = document.createElement('style'); s.id = 'rptCss'; document.head.appendChild(s); }
    $('#rptCss').textContent = rptCss(cfg);
    const R = reportModel(cfg);
    const html = reportHtml(R);
    const stamp = R.gen.toISOString().slice(0, 10);
    view.innerHTML = `<div class="card rpt-toolbar"><div class="card-head"><h2>Management report</h2><span class="sub">Uses the device filters above. Set the targets and names in Settings.</span><span class="spacer"></span>
        <button class="primary" id="rPrint" type="button">Print or save as PDF</button>
        <button class="ghost" id="rHtml" type="button">Download report (HTML)</button>
        <button class="ghost" id="rCsv" type="button">Download data (CSV)</button>
        <button class="ghost" id="rCopy" type="button">Copy summary</button><span id="rMsg" class="muted" aria-live="polite"></span></div>
        ${SERVER ? `<div class="card-head ev-row"><h2>Evidence for one month</h2><span class="sub">What was found, what was fixed and how fast, and every change to the accepted risks.</span><span class="spacer"></span>
        <label for="rEvMonth">Month</label> <input type="month" id="rEvMonth" value="${today.slice(0, 7)}" max="${today.slice(0, 7)}">
        <button class="ghost" id="rEvid" type="button">Download evidence (HTML)</button><span id="rEvMsg" class="muted" aria-live="polite"></span></div>` : ''}</div>
      <div class="rpt-paper">${html}</div>`;
    if ($('#rEvid')) $('#rEvid').addEventListener('click', async () => {
      const m = $('#rEvMonth').value, msg = $('#rEvMsg');
      msg.textContent = 'Reading...';
      const E = await api(`api/evidence?month=${encodeURIComponent(m)}${D.meta.demo ? '&demo=1' : ''}`);
      if (!E || !E.ok) { msg.textContent = (E && E.error) || 'Could not read the evidence.'; return; }
      msg.textContent = '';
      saveFile(`vulnerability-evidence-${m}.html`, new Blob([evidenceMonthHtml(E, cfg)], { type: 'text/html' }));
    });
    $('#rPrint').addEventListener('click', () => {
      const old = document.title; document.title = `Vulnerability status report ${stamp}`;
      window.addEventListener('afterprint', () => { document.title = old; }, { once: true });
      window.print();
    });
    $('#rHtml').addEventListener('click', () => {
      const doc = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Vulnerability status report ${stamp}</title><style>${rptCss(cfg)}</style></head><body class="rpt-doc">${html}</body></html>`;
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([doc], { type: 'text/html' })); a.download = `vulnerability-report-${stamp}.html`;
      document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    });
    $('#rCsv').addEventListener('click', () => {
      const rows = [
        ['Summary', 'Devices in scope', R.N, '', ''], ['Summary', 'Devices with any vulnerability', R.withAny, '', ''],
        ['Summary', 'Devices with a known exploited vulnerability', R.withKev, '', ''], ['Summary', 'Windows devices', R.windows, '', ''],
        ['Summary', 'Windows devices up to date', R.current, '', ''], ['Summary', 'Distinct CVEs on devices', R.cves, '', ''],
        ['Summary', 'Known exploited CVEs on devices', R.kevCves, '', ''], ['Summary', 'Critical CVEs on devices', R.critCves, '', ''],
        ['Summary', `Devices cleared by the top ${R.top.length} actions`, R.cleared, '', ''],
      ].concat(R.types.map((r) => ['Device type', r.name, r.n, '', `${r.kev} with a known exploited CVE; ${r.win ? pct(r.cur, r.win) + '% of Windows up to date' : 'no Windows devices'}`]))
        .concat(R.targets.map((t) => ['Target', t.m, t.csv[0], t.csv[1], t.met ? 'On target' : 'Gap: ' + t.gap]))
        .concat(R.top.map((a, i) => ['Action ' + (i + 1), a.label, a.nDev, '', `${a.nKevDev} devices with a known exploited CVE; ${a.nCve} CVEs; ${a.kev} known exploited; ${a.crit} critical; ${Array.from(a.fixes).join('; ')}`]))
        .concat([['Summary', 'Vulnerabilities past your fix-time target', R.pastDue, 0, ''], ['Summary', 'Average days to fix (last 90 days)', R.mttr == null ? '' : R.mttr, '', `${R.closed90} fixed`]])
        .concat(R.acc.map((a) => ['Accepted risk', a.key, a.kind === 'cve' ? 'CVE' : 'Device', a.until, `${a.reason} (accepted by ${a.by || 'unknown'})`]));
      csvDownload(`vulnerability-report-${stamp}.csv`, ['Section', 'Item', 'Value', 'Target', 'Detail'], rows);
    });
    $('#rCopy').addEventListener('click', async () => {
      const lines = [`Vulnerability status report, ${longDate(R.gen)}`, '', summaryText(R).join(' '), '', `Targets for ${longDate(R.due)}:`]
        .concat(R.targets.map((t) => `- ${t.m}: now ${t.now}, target ${t.target}${t.met ? ' (on target)' : ` (gap: ${t.gap})`}`))
        .concat(['', 'Top actions:'], R.top.map((a, i) => `${i + 1}. ${a.label}: ${fmt(a.nDev)} devices, ${fmt(a.kev)} known exploited CVEs`));
      try { await navigator.clipboard.writeText(lines.join('\n')); $('#rMsg').textContent = 'Copied.'; } catch (e) { $('#rMsg').textContent = 'Could not copy. Select the text in the report instead.'; }
    });
  }

  // ------------------------------------------------------------------ view: settings
  const SCHEMA = [
    { sec: 'General', title: 'General', fields: [
      { k: 'DemoMode', label: 'Use demo data', type: 'bool', help: 'Builds a made-up fleet instead of reading SCCM, Intune and Defender. The vulnerability feeds stay real.' },
      { k: 'StaleDays', label: 'Hide devices not seen for (days)', type: 'number', help: 'These devices are hidden by default and listed under Coverage.' },
      { k: 'MsrcMonths', label: 'Microsoft months to read', type: 'number', help: 'How many monthly Microsoft security releases to check. Default 3. Months behind counts back this far on the first run, and one month further with every month the tool runs.' },
      { k: 'NvdRecentDays', label: 'Recent NVD CVEs (days)', type: 'number', help: 'Also check new CVEs from this many days back, besides all known exploited ones. 0 turns this off.' },
      { k: 'NvdSeverities', label: 'Recent NVD severities', type: 'text', help: 'Comma list from CRITICAL, HIGH, MEDIUM, LOW.' },
      { k: 'EolEnabled', label: 'Read end of support dates', type: 'bool', help: 'Shows on Fix first which Windows versions and which server software lose security updates, and when. Downloads the dates of a fixed list of products from endoflife.date, once a week. Nothing about your devices is sent.' },
      { k: 'CveOrgEnabled', label: 'Use CVE.org product data for new CVEs', type: 'bool', help: 'NVD names the affected product days or weeks after a CVE is published. With this on, a new CVE is matched from its CVE.org record until NVD has the data. Uses the days and severities above. Downloads one file a day from github.com.' },
      { k: 'NvdApiKey', label: 'NVD API key', type: 'secret', help: 'Optional and free. Makes NVD downloads about ten times faster.', test: 'nvd' },
      { k: 'ProxyUrl', label: 'Proxy address', type: 'text', help: 'Leave blank to use the Windows proxy setting. Example: http://proxy:8080' },
      { k: 'HistoryDays', label: 'Keep trend history (days)', type: 'number' },
      { k: 'AppMappings', label: 'App name fixes', type: 'textarea', help: 'For installed software that is not matched because its name differs from the NVD product name. One per line: part of the installed name => vendor:product. Example: Acme PDF Studio => acme:pdf_studio. Takes effect at the next run.' },
    ], tests: [['feeds', 'Test internet feeds'], ['nvd', 'Test NVD key']] },
    { sec: 'Sccm', title: 'SCCM', fields: [
      { k: 'Enabled', label: 'Read SCCM', type: 'bool' },
      { k: 'SqlServer', label: 'SQL server', type: 'text', help: 'Name of the SQL server that holds the SCCM database. Add \\instance or ,port if needed.' },
      { k: 'Database', label: 'Site database', type: 'text', help: 'CM_ followed by your site code, for example CM_P01.' },
      { k: 'SqlAuth', label: 'Sign in with', type: 'select', options: [['Windows', 'My Windows account'], ['Sql', 'A SQL login']] },
      { k: 'SqlUser', label: 'SQL login', type: 'text', help: 'Only for a SQL login.' },
      { k: 'SqlPassword', label: 'SQL password', type: 'secret', help: 'Only for a SQL login.' },
      { k: 'Encrypt', label: 'Encrypt the SQL connection', type: 'bool', help: 'Keep this on. It protects the data on the network between this server and SQL.' },
      { k: 'TrustServerCertificate', label: 'Trust the SQL server certificate', type: 'bool', help: 'Leave off. Tick it only if the SQL server uses a self-signed certificate and the test says the certificate is not trusted.' },
      { k: 'SoftwareSource', label: 'Installed software from', type: 'select', options: [['ARP', 'Add or Remove Programs'], ['InstalledSoftware', 'Installed Software']], help: 'Add or Remove Programs is the default. Installed Software needs the asset intelligence class turned on.' },
      { k: 'UseUpdateCompliance', label: 'Use SCCM missing-update data', type: 'bool', help: 'Finds Office, .NET, SQL and Exchange fixes that SCCM reports as required.' },
      { k: 'UsePrimaryUser', label: 'Use primary user', type: 'bool', help: 'Uses the SCCM primary user. Off uses the last logged-on user.' },
      { k: 'CollectionFilter', label: 'Collections to show', type: 'text', help: 'Comma list of words. Only collections whose name contains one of them are shown. Blank shows all custom collections.' },
      { k: 'ToolsDatabase', label: 'CM_SysSupport database', type: 'text', help: 'Name of the database that holds the CM_SysSupport views, for example TOOLS. It must be on the same SQL server. Adds the owner, department, office, job title, manager and the Lenovo model name to each SCCM device. Leave blank to skip. The test button checks it.' },
    ], tests: [['sccm', 'Test SCCM connection']] },
    { sec: 'Azure', title: 'Azure app (used by Intune and Defender)', fields: [
      { k: 'Cloud', label: 'Cloud', type: 'select', options: [['Global', 'Commercial'], ['USGovGCC', 'US Government GCC'], ['USGov', 'US Government GCC High'], ['USGovDoD', 'US Government DoD']] },
      { k: 'TenantId', label: 'Tenant ID', type: 'text' },
      { k: 'ClientId', label: 'Application (client) ID', type: 'text' },
      { k: 'AuthMode', label: 'Sign in with', type: 'select', options: [['Certificate', 'Certificate (recommended)'], ['Secret', 'Client secret']] },
      { k: 'CertThumbprint', label: 'Certificate thumbprint', type: 'text', help: 'The certificate must be in the LocalMachine or your personal certificate store on this server.' },
      { k: 'ClientSecret', label: 'Client secret', type: 'secret', help: 'Only when signing in with a client secret.' },
    ], tests: [] },
    { sec: 'Intune', title: 'Intune', fields: [
      { k: 'Enabled', label: 'Read Intune', type: 'bool' },
      { k: 'IncludeApps', label: 'Read installed apps', type: 'bool', help: 'Uses the Intune app inventory report.' },
      { k: 'IncludeUserDetails', label: 'Read user department and office', type: 'bool', help: 'Needs the User.Read.All permission. Fills Department and Site.' },
      { k: 'IncludeUpdateRings', label: 'Read update rings', type: 'bool', help: 'Needs the DeviceManagementConfiguration.Read.All permission. Shows the update ring of each Windows device, and devices in no ring.' },
    ], tests: [['intune', 'Test Intune connection']] },
    { sec: 'Defender', title: 'Defender', fields: [
      { k: 'Enabled', label: 'Read Defender', type: 'bool', help: 'Adds Defender vulnerability findings and machines. Uses the Azure app above.' },
    ], tests: [['defender', 'Test Defender connection']] },
    { sec: 'Local', title: 'This computer', fields: [
      { k: 'Enabled', label: 'Read this computer', type: 'bool', help: 'Adds the computer that runs Bworld Secure as one device: its Windows build and its installed programs. Needs no SCCM, Intune or Defender.' },
      { k: 'CheckUpdates', label: 'Ask Windows Update what is missing', type: 'bool', help: 'Searches for updates that this computer still needs. It installs nothing. The search can add a few minutes to a run.' },
    ], tests: [['local', 'Test this computer']] },
    { sec: 'Report', title: 'Management report', fields: [
      { k: 'OrgName', label: 'Organization name', type: 'text', help: 'Shown on the report cover.' },
      { k: 'PreparedBy', label: 'Prepared by', type: 'text', help: 'Your name or team, shown on the report cover.' },
      { k: 'TargetPatchPct', label: 'Target: Windows up to date (%)', type: 'number', help: 'Share of Windows devices on the current monthly update. Default 95.' },
      { k: 'TargetKevPct', label: 'Target: devices with a known exploited CVE (%)', type: 'number', help: 'The most you accept. Default 5.' },
      { k: 'TargetDays', label: 'Target date (days from the report)', type: 'number', help: 'When the targets should be met. Default 30.' },
      { k: 'SlaCritical', label: 'Fix within (days): Critical', type: 'number', help: 'Counted from the first run that found the CVE on a device. A sooner CISA due date wins. Default 15.' },
      { k: 'SlaHigh', label: 'Fix within (days): High', type: 'number', help: 'Default 30.' },
      { k: 'SlaMedium', label: 'Fix within (days): Medium', type: 'number', help: 'Default 60.' },
      { k: 'SlaLow', label: 'Fix within (days): Low and unknown', type: 'number', help: 'Default 90.' },
      { k: 'Logo', label: 'Logo', type: 'logo', help: 'PNG or JPEG. Shown on the report, the plan and the runbook. The picture is made smaller and saved with the settings.' },
      { k: 'Color', label: 'Main color', type: 'color', help: 'For the top line and the headings. Leave it empty for the standard look.' },
      { k: 'Accent', label: 'Second color', type: 'color', help: 'For the number tiles. Leave it empty to use the main color.' },
      { k: 'Font', label: 'Font', type: 'select', options: [['', 'Standard (Segoe UI)'], ['Arial', 'Arial'], ['Calibri', 'Calibri'], ['Georgia', 'Georgia'], ['Times New Roman', 'Times New Roman'], ['Verdana', 'Verdana']] },
      { k: 'Voice', label: 'How the organization writes', type: 'text', help: 'A few words, such as: plain, direct, no hype. The AI model writes the plan and the runbook this way.' },
      { k: 'Website', label: 'Company website', type: 'text', help: 'Only read when you select Read the colors from the website.' },
    ], tests: [] },
    { sec: 'Email', title: 'Email summary', fields: [
      { k: 'Enabled', label: 'Send a summary after each run', type: 'bool', help: 'Lists new known exploited CVEs, new CVEs, what was fixed and what is past due. The first run sends nothing, because there is nothing to compare yet.' },
      { k: 'To', label: 'Send to', type: 'text', help: 'One address, or several separated by commas.' },
      { k: 'From', label: 'Send from', type: 'text', help: 'For example bworld-secure@yourcompany.com. Your mail server must accept this sender.' },
      { k: 'SmtpServer', label: 'Mail server (SMTP)', type: 'text', help: 'For example your internal relay or smtp.office365.com.' },
      { k: 'Port', label: 'Port', type: 'number', help: '25 for an internal relay. 587 for a server that needs a sign-in.' },
      { k: 'UseSsl', label: 'Use TLS', type: 'bool', help: 'Keep this on unless your internal relay does not support TLS.' },
      { k: 'SmtpUser', label: 'Mail sign-in', type: 'text', help: 'Leave blank for a relay that needs no sign-in.' },
      { k: 'SmtpPassword', label: 'Mail password', type: 'secret', help: 'Only with a mail sign-in.' },
      { k: 'SendWhen', label: 'Send', type: 'select', options: [['Always', 'After every run'], ['Changes', 'Only when something is new or fixed']] },
      { k: 'OnFailure', label: 'Email me when a run fails', type: 'bool', help: 'Also when a run finishes but SCCM, Intune or Defender was not read.' },
    ], tests: [['email', 'Send a test email']] },
    { sec: 'Alerts', title: 'Alerts', fields: [
      { k: 'Watch', label: 'Watched devices', type: 'textarea', help: 'Your key servers, such as domain controllers. One name or pattern per line, for example DC* or *SQL*. A new known exploited CVE on one of them raises a critical alert.' },
      { k: 'SpikeDevices', label: 'Alert when devices with a known exploited CVE rise by', type: 'number', help: 'Compared with the run before. Default 25. Use 0 for no alert.' },
      { k: 'EpssPct', label: 'High alert from this chance of exploitation (%)', type: 'number', help: 'A new CVE with an EPSS score at or above this gets a high alert. Default 50. Use 0 for no alert.' },
      { k: 'KeepDays', label: 'Keep alerts for (days)', type: 'number', help: 'Default 90.' },
    ], tests: [] },
    { sec: 'Code', title: 'Code scan', fields: [
      { k: 'Enabled', label: 'Check the libraries in code projects', type: 'bool', help: 'Each run downloads the public library advisories (OSV), about 350 MB the first time, and reads the results that came back. The first run takes several minutes longer.' },
      { k: 'KitPath', label: 'Kit folder', type: 'text', help: 'A shared folder, such as \\\\server\\share\\CodeScan. Each run writes the scanner and the advisory files there. People start "Scan my code.cmd" in it, and their results come back into its results folder. Give people Read on the folder and Modify on the results folder only.' },
      { k: 'Folders', label: 'Company code folders', type: 'textarea', help: 'Folders with company repositories that this server can read. One full path per line. They are scanned in each run.' },
      { k: 'ApprovedHosts', label: 'Approved places for code', type: 'textarea', help: 'Where company code may be pushed. One per line, with your organisation, such as github.com/contoso or dev.azure.com/contoso. Use * for any text. A project that is pushed anywhere else shows as not approved and raises an alert. Leave it empty for no check.' },
      { k: 'KeepDays', label: 'Keep results for (days)', type: 'number', help: 'A result that is older is left out. Default 90.' },
    ], tests: [['codekit', 'Write the kit now']] },
    { sec: 'Live', title: 'Live check', fields: [
      { k: 'Enabled', label: 'Switch on the live check', type: 'bool', help: 'Adds a "Check live" button to device lists. Bworld Secure then asks those devices directly, from this computer, and compares the answers with the inventory. It shows each device as fixed, still vulnerable, or restart needed. It only reads. The account that runs Bworld Secure needs administrator rights on the devices. This also switches on the Custom checks tab.' },
      { k: 'MaxDevices', label: 'Most devices in one check', type: 'number', help: 'Default 500. A larger list is refused.' },
      { k: 'Threads', label: 'Devices asked at the same time', type: 'number', help: 'Default 30. A lower number is slower and puts less load on the network.' },
      { k: 'HealthSeconds', label: 'WMI health test: longest wait for one device (seconds)', type: 'number', help: 'Default 30. A device that does not finish the test in this time is reported as "WMI hangs" and is left out of later runs. Raise it for slow links.' },
      { k: 'AnyName', label: 'Allow computers that are not in the results', type: 'bool', help: 'For the Custom checks tab. When this is on, you can type or paste any computer name. When it is off, only devices that SCCM, Intune or Defender reported are asked.' },
    ] , tests: [] },
    { sec: 'Api', title: 'API and MCP', fields: [
      { k: 'Enabled', label: 'Switch on the API and MCP address', type: 'bool', help: 'Lets other tools and AI assistants read Bworld Secure data with a key. Read-only. It runs on its own port, so this page and its Settings stay on this computer. Make the keys on the API tab.' },
      { k: 'Port', label: 'Port', type: 'number', help: 'Default 5529. It must differ from the port of this page.' },
      { k: 'Network', label: 'Answer on the network', type: 'bool', help: 'Off: only programs on this computer can use it, and no setup is needed. On: other computers can use it over HTTPS. Select "Set up the network address" once after you switch it on, and again after you change the port or the certificate.' },
      { k: 'CertThumbprint', label: 'Certificate thumbprint', type: 'text', help: 'A server certificate from your own certificate authority, in the Personal store of this computer. Leave it empty and the setup makes a self-signed one, which other computers must be told to trust.' },
      { k: 'AllowedIps', label: 'Allowed addresses', type: 'textarea', help: 'Only these IPv4 addresses or ranges may connect. One per line, such as 10.20.0.0/16. Leave it empty to allow every address that Windows Firewall lets in.' },
      { k: 'WindowsGroup', label: 'Windows group that needs no key', type: 'text', help: 'Optional, for the API only. Members of this group, such as CONTOSO\\Security Team, can sign in with their Windows account and see real names. Leave it empty to ask everyone for a key.' },
      { k: 'RatePerMinute', label: 'Requests each minute, for each key', type: 'number', help: 'Default 120. More than this gets the answer "too many requests".' },
    ], tests: [['apisetup', 'Set up the network address']] },
    { sec: 'Ai', title: 'AI help', fields: [
      { k: 'Enabled', label: 'Switch on AI help', type: 'bool', help: 'Adds a Plan and a Runbook to each Fix first action and each vulnerability page, written by the AI model below from what the last run found. The plan is for the managers who approve the change. The runbook is for the technicians. Sent: the product, the installed and fixed versions, the device counts and the public facts of the CVEs. Never sent: a device name, a user name or a serial number.' },
      { k: 'Provider', label: 'AI model from', type: 'select', options: [['Compatible', 'Local or OpenAI-type address'], ['Anthropic', 'Claude (Anthropic)']], help: 'Set by the company you pick above. OpenAI, Gemini, DeepSeek, Grok and most others use the OpenAI-type address.' },
      { k: 'Address', label: 'Address', type: 'text', help: 'Filled in when you pick a company above. Not used for Claude. You can type any other OpenAI-type address.' },
      { k: 'Model', label: 'Model name', type: 'text', help: 'The name that the address knows. Select Show the models below to pick one. Leave it empty for Claude to use claude-opus-5-5.' },
      { k: 'ApiKey', label: 'Key', type: 'secret', help: 'The key from the company you picked. Leave it empty for a local model that needs no key.' },
    ], tests: [['ai', 'Test the AI model']] },
    { sec: 'Siem', title: 'Send alerts to a SIEM', fields: [
      { k: 'Enabled', label: 'Send alerts by syslog', type: 'bool', help: 'After each run, the new alerts go to your SIEM or log collector. Demo runs send nothing.' },
      { k: 'Server', label: 'SIEM server', type: 'text', help: 'The computer name or IP address of the syslog collector.' },
      { k: 'Port', label: 'Port', type: 'number', help: 'Usually 514.' },
      { k: 'Protocol', label: 'Protocol', type: 'select', options: [['UDP', 'UDP'], ['TCP', 'TCP']], help: 'Syslog is not encrypted. Use it inside your own network.' },
      { k: 'Format', label: 'Format', type: 'select', options: [['CEF', 'CEF (Sentinel, ArcSight, QRadar, Splunk)'], ['JSON', 'JSON']] },
      { k: 'MinSeverity', label: 'Lowest severity to send', type: 'select', options: [['Info', 'Info'], ['Low', 'Low'], ['Medium', 'Medium'], ['High', 'High'], ['Critical', 'Critical']] },
      { k: 'WriteFile', label: 'Write alerts to a file', type: 'bool', help: 'For a SIEM agent that reads files. Each alert is one JSON line in data\\alerts.jsonl, in the Bworld Secure folder.' },
    ], tests: [['siem', 'Send a test alert']] },
    { sec: 'Snapshot', title: 'Read-only copy for other people', fields: [
      { k: 'Enabled', label: 'Write a read-only copy after each run', type: 'bool', help: 'Other people open the copy from a shared folder. It has no Settings and no buttons that change anything. Demo runs are not copied.' },
      { k: 'Path', label: 'Folder', type: 'text', help: 'An empty folder, such as \\\\server\\share\\BworldSecure. People open "Bworld Secure.html" in it. The copy shows device names and user names, so give read access only to people who may see them. The account that runs Bworld Secure needs Modify rights.' },
    ], tests: [['snapshot', 'Write the copy now']] },
    { sec: 'Web', title: 'This page', fields: [
      { k: 'Port', label: 'Port', type: 'number', help: 'The page only answers on this server (localhost).' },
      { k: 'SignIn', label: 'Ask Windows who opens the page', type: 'bool', help: 'The browser signs in with the Windows account. Edge and Chrome show no password box at http://localhost. Use that address, not 127.0.0.1. When this is off, every account on this server can open the page and change the settings.' },
      { k: 'AdminGroup', label: 'Administrators group', type: 'text', help: 'A Windows group, such as CONTOSO\\Vulnerability Admins. Its members can do everything here. The account that runs Bworld Secure always can. Leave it empty to allow only that account.' },
      { k: 'ViewerGroup', label: 'Viewers group', type: 'text', help: 'A Windows group. Its members read, filter and export the lists and the report. They cannot open Settings, start a run, accept a risk or use AI help.' },
    ], tests: [['access', 'Check the groups']] },
    { sec: 'Update', title: 'Updates', update: true, fields: [
      { k: 'Source', label: 'Get updates from', type: 'text', help: 'A GitHub repository (owner/name), a folder such as \\\\server\\share\\BworldSecure, or a .zip file. In a folder of zip files, the newest zip is used.' },
      { k: 'Channel', label: 'Install from GitHub', type: 'select', options: [['Release', 'Published releases'], ['Branch', 'The newest code on the branch']], help: 'Published releases have passed the automatic checks. The newest code can be between releases.' },
      { k: 'Branch', label: 'GitHub branch', type: 'text', help: 'Only for GitHub. Usually main.' },
      { k: 'GitHubToken', label: 'GitHub token', type: 'secret', help: 'Only for a private GitHub repository. Make a fine-grained token for this one repository with read-only access to Contents.' },
      { k: 'SigningThumbprint', label: 'Code-signing certificate thumbprint', type: 'text', help: 'Optional. For servers that only run signed scripts. After each update, every script is signed with this certificate. It must be in your personal or the computer certificate store.' },
    ], tests: [] },
  ];

  let CFG = null;
  async function api(path, body) {
    const opt = body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-BworldSecure': '1' }, body: JSON.stringify(body) };
    const r = await fetch(path, opt);
    let j = null; try { j = await r.json(); } catch (e) { j = { ok: false, error: `The server answered ${r.status}.` }; }
    if (!r.ok && j && j.ok !== false) j.ok = false;
    return j;
  }

  function formValues() {
    const out = {};
    for (const s of SCHEMA) {
      out[s.sec] = {};
      for (const f of s.fields) {
        const el = $(`#cfg-${s.sec}-${f.k}`);
        if (!el) continue;
        if (f.type === 'bool') out[s.sec][f.k] = el.checked;
        else if (f.type === 'secret') {
          const clr = $(`#clr-${s.sec}-${f.k}`);
          out[s.sec][f.k] = clr && clr.checked ? '__clear__' : el.value;
        } else out[s.sec][f.k] = el.value;
      }
    }
    out.General.ScheduleTime = ($('#schedTime') || {}).value || (CFG ? CFG.config.General.ScheduleTime : '05:30');
    out.General.ScheduleEvery = ($('#schedEvery') || {}).value || (CFG ? CFG.config.General.ScheduleEvery : 24);
    return out;
  }

  // Settings cards fall into the shortest column, like bricks. A card stays in its column when it grows later
  // (a test result, the run log), so nothing jumps while you work.
  const SET_MIN = 440, SET_GAP = 16;
  function layoutSettings(force, fold) {
    const box = $('.settings'); if (!box) return;
    if (!box._cards) box._cards = Array.from(box.children);
    const n = Math.max(1, Math.min(4, Math.floor((box.clientWidth + SET_GAP) / (SET_MIN + SET_GAP))));
    if (!force && n === box._n) return;
    if (!fold && box._n && box.contains(document.activeElement) && document.activeElement !== document.body && n === box._n) return;
    const y = window.scrollY;
    box._n = n;
    box.classList.add('cols');
    const cols = [];
    for (let i = 0; i < n; i++) { const c = document.createElement('div'); c.className = 'settings-col'; cols.push(c); }
    box.replaceChildren(...cols);
    for (const card of box._cards) {
      let best = cols[0];
      for (const c of cols) if (c.offsetHeight < best.offsetHeight) best = c;
      best.appendChild(card);
    }
    window.scrollTo(0, y);
  }
  // Some cards load their content a moment after the page. Sort again while they settle, then leave the cards alone.
  function settleSettings() {
    layoutSettings(true);
    const box = $('.settings'); if (!box || !window.ResizeObserver) return;
    let timer = 0;
    const ro = new ResizeObserver(() => { clearTimeout(timer); timer = setTimeout(() => { if ($('.settings') === box) layoutSettings(true); }, 60); });
    box._cards.forEach((c) => ro.observe(c));
    setTimeout(() => ro.disconnect(), 4000);
  }
  window.addEventListener('resize', () => layoutSettings(false));

  // Settings cards open and close. The browser remembers which ones are open.
  const FOLDKEY = 'bworld-secure-settings-open';
  function wireFolds(view) {
    let open = null;
    try { open = JSON.parse(localStorage.getItem(FOLDKEY) || 'null'); } catch (e) { open = null; }
    if (!Array.isArray(open)) open = ['run'];
    const cards = $$('.settings .card[data-fold]', view);
    const keep = () => { try { localStorage.setItem(FOLDKEY, JSON.stringify(cards.filter((c) => !c.classList.contains('shut')).map((c) => c.dataset.fold))); } catch (e) { /* private mode: keep for this visit */ } };
    const set = (card, on) => { card.classList.toggle('shut', !on); $('.fold', card).setAttribute('aria-expanded', on ? 'true' : 'false'); };
    cards.forEach((card) => {
      const head = $('.card-head', card); const h = $('h2', head);
      h.innerHTML = `<button type="button" class="fold">${h.innerHTML}</button>`;
      set(card, open.includes(card.dataset.fold));
      // The columns are sorted again. The cards above this one stay where they are, and so does this one.
      head.addEventListener('click', () => { set(card, card.classList.contains('shut')); keep(); layoutSettings(true, true); $('.fold', card).focus({ preventScroll: true }); });
    });
    $('#foldOpen', view).addEventListener('click', () => { cards.forEach((c) => set(c, true)); keep(); layoutSettings(true, true); $('#foldOpen', view).focus({ preventScroll: true }); });
    $('#foldShut', view).addEventListener('click', () => { cards.forEach((c) => set(c, false)); keep(); layoutSettings(true, true); window.scrollTo(0, 0); });
    $$('[data-onoff]', view).forEach((tag) => {
      const box = $(`#cfg-${tag.dataset.onoff}-Enabled`, view);
      const show = () => { tag.textContent = box.checked ? 'On' : 'Off'; tag.classList.toggle('on', box.checked); };
      box.addEventListener('change', show); show();
    });
  }

  // AI help: the companies that Settings can fill in. Each row: id, name, kind of address, address, what to know.
  const AI_CLOUD = 'Needs a key from this company. Type the key, then select Show the models to pick a model.';
  const AI_PRESETS = [
    ['ollama', 'Ollama (local model)', 'Compatible', 'http://localhost:11434/v1', 'Runs on your own network. No key needed. The model name is the one Ollama shows, such as llama3.1.'],
    ['lmstudio', 'LM Studio (local model)', 'Compatible', 'http://localhost:1234/v1', 'Runs on your own network. No key needed. The model name is the one LM Studio shows.'],
    ['anthropic', 'Anthropic (Claude)', 'Anthropic', '', 'Needs a key from Anthropic. The address is not used. Leave the model name empty to use claude-opus-5-5.'],
    ['openai', 'OpenAI (ChatGPT models)', 'Compatible', 'https://api.openai.com/v1', AI_CLOUD],
    ['azure', 'Microsoft Azure OpenAI', 'Compatible', 'https://YOUR-RESOURCE.openai.azure.com/openai/v1', 'Replace YOUR-RESOURCE with the name of your Azure OpenAI resource. The model name is the name of your deployment. Needs the key of that resource.'],
    ['gemini', 'Google (Gemini)', 'Compatible', 'https://generativelanguage.googleapis.com/v1beta/openai', AI_CLOUD],
    ['deepseek', 'DeepSeek', 'Compatible', 'https://api.deepseek.com/v1', AI_CLOUD],
    ['xai', 'xAI (Grok)', 'Compatible', 'https://api.x.ai/v1', AI_CLOUD],
    ['mistral', 'Mistral', 'Compatible', 'https://api.mistral.ai/v1', AI_CLOUD],
    ['cohere', 'Cohere', 'Compatible', 'https://api.cohere.ai/compatibility/v1', AI_CLOUD],
    ['perplexity', 'Perplexity', 'Compatible', 'https://api.perplexity.ai', AI_CLOUD],
    ['groq', 'Groq', 'Compatible', 'https://api.groq.com/openai/v1', AI_CLOUD],
    ['cerebras', 'Cerebras', 'Compatible', 'https://api.cerebras.ai/v1', AI_CLOUD],
    ['together', 'Together AI', 'Compatible', 'https://api.together.xyz/v1', AI_CLOUD],
    ['fireworks', 'Fireworks AI', 'Compatible', 'https://api.fireworks.ai/inference/v1', AI_CLOUD],
    ['openrouter', 'OpenRouter (many companies with one key)', 'Compatible', 'https://openrouter.ai/api/v1', AI_CLOUD],
  ];
  function wireAiPreset(view) {
    const sel = $('#aiPreset', view), prov = $('#cfg-Ai-Provider', view), addr = $('#cfg-Ai-Address', view), note = $('#aiPresetNote', view);
    if (!sel || !prov || !addr) return;
    const show = (p) => { note.textContent = p ? p[4] : 'Any other address that speaks the OpenAI chat format works too. Type it in the Address field.'; };
    const cur = AI_PRESETS.find((p) => (prov.value === 'Anthropic' ? p[2] === 'Anthropic' : p[2] === 'Compatible' && p[3].toLowerCase() === addr.value.trim().replace(/\/+$/, '').toLowerCase()));
    if (cur) sel.value = cur[0];
    show(cur);
    sel.addEventListener('change', () => {
      const p = AI_PRESETS.find((x) => x[0] === sel.value);
      if (p) {
        prov.value = p[2];
        if (p[3]) addr.value = p[3];
        for (const el of [prov, addr]) { el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); }
      }
      show(p);
    });
  }

  async function renderSettings(view) {
    if (!SERVER) {
      view.innerHTML = `<div class="card welcome"><h1>Settings need the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder. That opens the page with Settings, Run now and the Test buttons.</p></div>`;
      return;
    }
    if (WHO && !WHO.admin) { view.innerHTML = '<div class="card empty">Only administrators can change settings.</div>'; return; }
    view.innerHTML = '<div class="card empty">Loading settings...</div>';
    CFG = await api('api/settings');
    if (!CFG || CFG.ok === false) { view.innerHTML = `<div class="card empty">Could not load settings: ${esc(CFG && CFG.error)}</div>`; return; }
    const c = CFG.config;
    const field = (s, f) => {
      const id = `cfg-${s}-${f.k}`; const v = c[s][f.k];
      let input;
      if (f.type === 'bool') input = `<input type="checkbox" id="${id}" ${v ? 'checked' : ''}>`;
      else if (f.type === 'select') input = `<select id="${id}">${f.options.map(([k, l]) => `<option value="${k}" ${k === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
      else if (f.type === 'secret') {
        const set = CFG.secretsSet[`${s}.${f.k}`];
        input = `<div><input type="password" id="${id}" autocomplete="new-password" placeholder="${set ? 'Saved. Leave blank to keep it.' : 'Not set'}">${set ? `<label class="secret-note"><input type="checkbox" id="clr-${s}-${f.k}"> Remove the saved value</label>` : ''}</div>`;
      } else if (f.type === 'logo') input = `<div class="logo-field"><input type="hidden" id="${id}" value="${logoOk(v) ? v : ''}"><img id="${id}-img" alt="Logo" ${logoOk(v) ? `src="${v}"` : 'hidden'}><input type="file" id="${id}-file" accept="image/png,image/jpeg" aria-label="Logo file"><button class="ghost small" id="${id}-rm" type="button" ${logoOk(v) ? '' : 'hidden'}>Remove the logo</button></div>`;
      else if (f.type === 'color') input = `<div class="color-field"><input type="color" id="${id}-pick" value="${hexOk(v) ? esc(v) : '#1757ac'}" aria-label="${esc(f.label)} picker"><input type="text" id="${id}" value="${esc(v)}" placeholder="Standard" maxlength="7" spellcheck="false"></div>`;
      else if (f.type === 'textarea') input = `<textarea id="${id}" rows="4" spellcheck="false">${esc(v)}</textarea>`;
      else input = `<input type="${f.type === 'number' ? 'number' : 'text'}" id="${id}" value="${esc(v)}" spellcheck="false">`;
      return `<label for="${id}">${esc(f.label)}</label>${input}${f.help ? `<div class="help">${esc(f.help)}</div>` : ''}`;
    };
    const U = CFG.update || {};
    const lastUpd = U.last ? `Last change: ${esc(U.last.from)} to ${esc(U.last.to)} on ${esc(new Date(U.last.at).toLocaleString())}.${U.last.commit ? ` GitHub commit ${esc(U.last.commit)}.` : ''}${U.last.sha256 ? ` Zip file SHA-256 ${esc(U.last.sha256)}.` : ''}` : '';
    const updActions = `<div class="actions"><button class="ghost" id="updCheck" type="button">Check for update</button><button class="primary" id="updInstall" type="button" hidden>Update now</button>${U.canUndo ? `<button class="ghost" id="updUndo" type="button">Go back to ${esc(U.undoTo || 'the previous version')}</button>` : ''}<button class="ghost" id="updSign" type="button">Sign scripts now</button></div>
      <div class="help">Updating keeps your settings and data. It checks the new scripts, saves a backup copy, then restarts this page.</div><div class="result" id="res-Update">${lastUpd}</div><div id="updNotes"></div>`;
    const azureExtra = '<div class="actions"><button class="ghost" id="certFind" type="button">Find certificates on this server</button><a href="#/help" id="azureHelp">How to get these values</a></div><div id="certList"></div>';
    const brandExtra = `<div class="actions"><button class="ghost" id="brLogo" type="button">Take the colors from the logo</button><button class="ghost" id="brSite" type="button">Read the colors from the website</button></div>
      <div class="form"><label for="brGuide">Brand guide</label><textarea id="brGuide" rows="4" spellcheck="false" placeholder="Paste the text of your brand guide: the colors, the font and how you write."></textarea>
      <div class="help">The AI model of Settings &gt; AI help reads this text and fills in the colors, the font and the voice. The text is sent to that model, and it is not saved.</div></div>
      <div class="actions"><button class="ghost" id="brRead" type="button">Read the brand guide with the AI model</button></div><div class="result" id="res-Brand" aria-live="polite"></div>`;
    const aiExtra = '<div class="actions"><button class="ghost" id="aiModels" type="button">Show the models</button></div><div class="help">Asks the address above for its list of models, with the key. Nothing of a run is sent. Pick one to fill in the model name.</div><div id="aiModelList" aria-live="polite"></div>';
    const aiPre = `<label for="aiPreset">AI company</label><select id="aiPreset"><option value="">Other, or keep what is set</option>${AI_PRESETS.map((p) => `<option value="${p[0]}">${esc(p[1])}</option>`).join('')}</select><div class="help" id="aiPresetNote" aria-live="polite"></div>`;
    const sections = SCHEMA.map((s) => `<div class="card" data-fold="${s.sec}"><div class="card-head"><h2>${esc(s.title)}</h2>${s.fields.some((f) => f.k === 'Enabled' && f.type === 'bool') ? `<span class="onoff" data-onoff="${s.sec}"></span>` : ''}</div><div class="form">${s.fields.map((f, i) => field(s.sec, f) + (s.sec === 'Ai' && i === 0 ? aiPre : '')).join('')}</div>
      ${s.tests.length ? `<div class="actions">${s.tests.map(([t, l]) => `<button class="ghost" data-test="${t}" type="button">${esc(l)}</button>`).join('')}</div><div class="result" id="res-${s.sec}"></div>` : ''}${s.update ? updActions : ''}${s.sec === 'Azure' ? azureExtra : ''}${s.sec === 'Ai' ? aiExtra : ''}${s.sec === 'Report' ? brandExtra : ''}</div>`).join('');
    view.innerHTML = `
      <div class="actions fold-all"><button class="ghost small" id="foldOpen" type="button">Open all</button><button class="ghost small" id="foldShut" type="button">Close all</button></div>
      <div class="settings">
        <div class="card" id="runCard" data-fold="run"><div class="card-head"><h2>Data collection</h2></div><div id="runBody">Loading...</div></div>
        <div class="card" id="accCard" data-fold="acc"><div class="card-head"><h2>Accepted risks</h2></div><div id="accBody">Loading...</div></div>
        ${sections}
        <div class="card" id="pageCard" data-fold="page"><div class="card-head"><h2>Run without a window</h2></div><div id="pageBody">Loading...</div></div>
        <div class="card" id="logCard" data-fold="log"><div class="card-head"><h2>Run log for support</h2></div>
          <div class="help">Makes a copy of a run log that is safe to share. Server names, database names, accounts, IDs and addresses are replaced with labels. The lines that start with Status hold the counts that support asks for. Nothing is sent. Read the text before you share it.</div>
          <div class="help"><b>Report on GitHub</b> opens a new issue in your browser, with the Status lines filled in. You need a GitHub account. The issue is public. Nothing is posted until you select Create on GitHub.</div>
          <div class="actions"><label for="logPick">Run</label><select id="logPick"><option value="">Last run</option></select><button class="ghost" id="logShow" type="button">Show cleaned run log</button><button class="ghost" id="logCopy" type="button" hidden>Copy</button><button class="ghost" id="logSave" type="button" hidden>Download</button><button class="ghost" id="logIssue" type="button" hidden>Report on GitHub</button><span id="logMsg" class="muted"></span></div>
          <textarea id="logText" class="logtext" rows="18" readonly spellcheck="false" aria-label="Cleaned run log" hidden></textarea>
        </div>
      </div>
      <div class="card" style="margin-top:16px;position:sticky;bottom:0;z-index:5"><div class="actions" style="margin:0"><button class="primary" id="saveBtn" type="button">Save settings</button><span id="saveRes" class="muted"></span><span class="spacer"></span><span class="muted">Bworld Secure ${esc(CFG.version || '')} · ${esc(CFG.path || '')}</span></div></div>`;
    wireFolds(view);
    settleSettings();
    wireBrand(view);
    wireAiPreset(view);
    // Run log for support: the server cleans the log, this page only shows it.
    const logName = (n) => { const m = /^collect-(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)\.log$/.exec(n); return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}` : n; };
    let logFile = '';
    $('#logShow').addEventListener('click', async () => {
      const msg = $('#logMsg'); const ta = $('#logText'); const pick = $('#logPick');
      msg.textContent = 'Reading...';
      const r = await api('api/log?name=' + encodeURIComponent(pick.value));
      if (!r.ok) { msg.textContent = r.error || 'The run log could not be read.'; return; }
      if (!r.logs.length) { msg.textContent = 'There is no run log yet. Select Run now first.'; return; }
      const cur = pick.value;
      pick.innerHTML = '<option value="">Last run</option>' + r.logs.map((n) => `<option value="${esc(n)}" ${n === cur ? 'selected' : ''}>${esc(logName(n))}</option>`).join('');
      logFile = r.name; ta.value = r.text; ta.hidden = false; $('#logCopy').hidden = false; $('#logSave').hidden = false; $('#logIssue').hidden = false;
      msg.textContent = `Run of ${logName(r.name)}. Read it, then copy or download it.`;
    });
    $('#logCopy').addEventListener('click', async () => {
      const ta = $('#logText'); let ok = false;
      try { await navigator.clipboard.writeText(ta.value); ok = true; } catch (e) { ta.focus(); ta.select(); try { ok = document.execCommand('copy'); } catch (e2) { ok = false; } }
      $('#logMsg').textContent = ok ? 'Copied.' : 'Could not copy. Select the text and press Ctrl+C.';
    });
    // Report on GitHub: opens a new issue in the administrator's browser, with the status lines filled in.
    // The server sends nothing. The administrator reads the text on GitHub and decides to submit it.
    $('#logIssue').addEventListener('click', () => {
      const src = String(((CFG.config || {}).Update || {}).Source || '');
      const repo = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(src) ? src : 'weellio/bworld-secure';
      const url = `https://github.com/${repo}/issues/new?title=${encodeURIComponent('Status report, version ' + (CFG.version || ''))}&body=${encodeURIComponent(issueBody($('#logText').value))}`;
      window.open(url, '_blank', 'noopener');
      $('#logMsg').textContent = 'GitHub opened in a new tab. Read the text there and add your question. Then select Create on GitHub. For the whole log, select Download here and drag the file into the issue.';
    });
    $('#logSave').addEventListener('click', () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([$('#logText').value], { type: 'text/plain' })); a.download = 'bworld-secure-' + logFile.replace(/\.log$/, '') + '-cleaned.txt';
      document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    const snapState = CFG.snapshot;
    if (snapState && $('#res-Snapshot')) {
      const so = $('#res-Snapshot'); so.className = 'result ' + (snapState.ok ? 'ok' : 'bad');
      so.textContent = `${new Date(snapState.at).toLocaleString()}: ${snapState.ok ? snapState.message : 'Not written. ' + snapState.message}`;
    }
    $$('[data-test]', view).forEach((b) => b.addEventListener('click', async () => {
      const sec = SCHEMA.find((s) => s.tests.some((t) => t[0] === b.dataset.test)).sec;
      const out = $(`#res-${sec}`); out.className = 'result'; out.textContent = 'Testing...'; b.disabled = true;
      const r = await api('api/test', { target: b.dataset.test, config: formValues() });
      b.disabled = false;
      out.className = 'result ' + (r.ok ? 'ok' : 'bad'); out.textContent = r.ok ? r.message : `Failed: ${r.error}`;
    }));
    $('#aiModels').addEventListener('click', async () => {
      const box = $('#aiModelList'), btn = $('#aiModels'); box.innerHTML = '<div class="muted">Reading...</div>'; btn.disabled = true;
      // The list needs the address and the key only, so an empty model name must not stop it.
      const cfg = formValues(); if (cfg.Ai) cfg.Ai.Enabled = false;
      const r = await api('api/aimodels', { config: cfg });
      btn.disabled = false;
      if (!r || !r.ok) { box.innerHTML = `<div class="result bad">${esc((r && r.error) || 'The models could not be read.')}</div>`; return; }
      box.innerHTML = `<div class="form"><label for="aiModelPick">Models</label><select id="aiModelPick"><option value="">Pick one of ${fmt(r.models.length)} models</option>${r.models.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('')}</select></div>`;
      $('#aiModelPick').addEventListener('change', (e) => {
        if (!e.target.value) return;
        $('#cfg-Ai-Model').value = e.target.value;
        $('#saveRes').textContent = 'The model name is filled in. Select Test the AI model, then Save settings.';
      });
    });
    $('#certFind').addEventListener('click', async () => {
      const box = $('#certList'); box.innerHTML = '<div class="muted">Reading...</div>';
      const r = await api('api/certs');
      if (!r || !r.ok) { box.innerHTML = `<div class="result bad">${esc((r && r.error) || 'The certificates could not be read.')}</div>`; return; }
      if (!r.certs.length) { box.innerHTML = '<div class="result" id="certNone">No certificate with a private key is on this server. The <a href="#/help">Help</a> tab shows how to get one.</div>'; return; }
      const note = (x) => (x.expired ? 'Expired' : x.notYet ? 'Not valid yet' : !x.rsa ? 'Not an RSA key' : x.bits && x.bits < 2048 ? 'Key shorter than 2048 bits' : '');
      box.innerHTML = `<div id="certTable">${r.certs.map((x) => `<div class="cert-row"><div><b>${esc(x.subject)}</b> <span class="muted">${esc(x.store)} &middot; expires ${esc(x.expires)}</span>${note(x) ? ` <b class="bad">${note(x)}</b>` : ''}<div class="mono">${esc(x.thumbprint)}</div></div><button class="ghost small" type="button" data-usecert="${esc(x.thumbprint)}" ${x.expired || x.notYet || !x.rsa ? 'disabled' : ''}>Use</button></div>`).join('')}</div>`;
      $$('[data-usecert]', box).forEach((b) => b.addEventListener('click', () => {
        $('#cfg-Azure-CertThumbprint').value = b.dataset.usecert; $('#cfg-Azure-AuthMode').value = 'Certificate';
        $('#saveRes').textContent = 'The thumbprint is filled in. Select Save settings.';
      }));
    });
    $('#saveBtn').addEventListener('click', async () => {
      const res = $('#saveRes'); res.textContent = 'Saving...';
      const r = await api('api/settings', formValues());
      if (!r.ok) { res.textContent = `Not saved: ${r.error}`; return; }
      res.textContent = 'Saved. ' + (r.notes || []).join(' ');
      RPTCFG = null;
      loadServerState();
      if (r.reload) setTimeout(() => { if (String(r.port) === location.port) location.reload(); else location.href = `http://localhost:${r.port}/#/settings`; }, 2500);
      else setTimeout(() => renderSettings(view), 800);
    });
    wireUpdate(view);
    renderRunCard();
    renderPageCard();
    renderAccCard();
  }

  async function renderAccCard() {
    const body = $('#accBody'); if (!body) return;
    const r = await api('api/accepted');
    if (!r || !r.ok) { body.innerHTML = `<div class="muted">Could not load the list: ${esc(r && r.error)}</div>`; return; }
    applyAccepted(r.items);
    const list = ACC.slice().sort((a, b) => String(a.until).localeCompare(String(b.until)));
    body.innerHTML = `<div class="help">CVEs and devices accepted as a risk until an end date. Add one from a CVE page or a device panel. They are left out of counts, lists and the report until the end date.</div>
      ${list.length ? `<div class="table-wrap"><table class="data"><thead><tr><th>Type</th><th>Name</th><th>Reason</th><th>Until</th><th>Accepted by</th><th></th></tr></thead><tbody>
      ${list.map((a) => `<tr><td>${a.kind === 'cve' ? 'CVE' : 'Device'}</td><td class="mono">${a.kind === 'cve' ? `<a href="#/cve/${encodeURIComponent(a.key)}">${esc(a.key)}</a>` : esc(a.key)}</td><td>${esc(a.reason)}</td><td class="nowrap">${esc(a.until)}${String(a.until) < today ? ' <span class="muted">(ended)</span>' : ''}${a.changed ? `<div class="muted">${accChanged(a)}</div>` : ''}</td><td>${esc(a.by || '')}</td><td><button class="ghost small" type="button" data-accrm="${esc(a.id)}">Remove</button>${accDateHtml(a)}</td></tr>`).join('')}
      </tbody></table></div>` : '<p class="muted">None yet.</p>'}<span class="muted accmsg" aria-live="polite"></span>`;
  }

  function wireUpdate(view) {
    const out = $('#res-Update');
    const show = (ok, text) => { out.className = 'result ' + (ok ? 'ok' : 'bad'); out.textContent = text; };
    const busy = (on) => ['#updCheck', '#updInstall', '#updUndo'].forEach((id) => { const b = $(id); if (b) b.disabled = on; });
    $('#updCheck').addEventListener('click', async () => {
      out.className = 'result'; out.textContent = 'Checking...'; busy(true);
      const r = await api('api/update/check', { config: formValues() });
      busy(false);
      show(r.ok, r.ok ? r.message : `Could not check: ${r.error}`);
      const notes = r.ok ? [].concat(r.notes || []).filter((n) => n && n.v) : [];
      $('#updNotes').innerHTML = notes.map((n) => `<h3 class="section">What is new in ${esc(n.v)}</h3><ul class="steps">${[].concat(n.items || []).map((i) => `<li>${esc(i)}</li>`).join('')}</ul>`).join('');
      const inst = $('#updInstall');
      inst.hidden = !(r.ok && r.newer);
      if (r.ok && r.newer) inst.textContent = `Update to ${r.latest}`;
    });
    const change = async (what, question) => {
      if (!confirm(question)) return;
      out.className = 'result'; out.textContent = what === 'undo' ? 'Going back...' : 'Downloading and checking the update...'; busy(true);
      const r = await api(`api/update/${what}`, { config: formValues() });
      if (!r.ok) { busy(false); show(false, `Nothing was changed. ${r.error}`); return; }
      show(true, r.message);
      const until = Date.now() + 90000;
      const wait = async () => {
        try { const c = await (await fetch('api/settings', { cache: 'no-store' })).json(); if (c.version === r.to) { location.reload(); return; } } catch (e) { /* restarting */ }
        if (Date.now() > until) { show(false, `Bworld Secure did not come back. Check the Bworld Secure window, then reload this page.`); return; }
        setTimeout(wait, 1500);
      };
      setTimeout(wait, 1500);
    };
    $('#updSign').addEventListener('click', async () => {
      out.className = 'result'; out.textContent = 'Signing...'; busy(true); $('#updSign').disabled = true;
      const r = await api('api/sign', { config: formValues() });
      busy(false); $('#updSign').disabled = false;
      show(r.ok, r.ok ? r.message : `Not signed: ${r.error}`);
    });
    $('#updInstall').addEventListener('click', () => change('install', `Update Bworld Secure now? Your settings and data stay. The page restarts.`));
    if ($('#updUndo')) $('#updUndo').addEventListener('click', () => change('undo', `Go back to version ${(CFG.update || {}).undoTo || 'the previous version'}? Your settings and data stay. The page restarts.`));
  }

  // Run without a window: a scheduled task starts the page at sign-in or with the server.
  async function renderPageCard() {
    const body = $('#pageBody'); if (!body) return;
    const st = await api('api/status');
    if (!body.isConnected) return;   // the person left Settings while the server answered
    body.innerHTML = `
      <p>${st.pageTask ? 'Bworld Secure starts by itself, without a window.' : 'Bworld Secure runs only while its PowerShell window is open.'}${st.background ? ' It is running without a window now.' : ''}</p>
      <div class="form">
        <label for="pagePw">Your Windows password</label><input type="password" id="pagePw" autocomplete="off" placeholder="Optional">
        <div class="help">With a password, Bworld Secure starts with the server, also when nobody is signed in. The password goes to Windows Task Scheduler. Bworld Secure does not keep it. Without it, Bworld Secure starts when you sign in. The page still answers only on this server.</div>
      </div>
      <div class="actions"><button class="ghost" id="pageOn" type="button">${st.pageTask ? 'Update' : 'Start by itself, without a window'}</button>${st.pageTask ? '<button class="ghost" id="pageOff" type="button">Do not start by itself</button>' : ''}${st.background ? '<button class="ghost" id="pageStop" type="button">Stop Bworld Secure now</button>' : ''}</div>
      <div class="result" id="pageRes"></div>`;
    const act = async (action) => {
      const out = $('#pageRes'); out.className = 'result'; out.textContent = 'Working...';
      const r = await api('api/pagetask', { action, password: $('#pagePw').value });
      out.className = 'result ' + (r.ok ? 'ok' : 'bad'); out.textContent = r.ok ? r.message : `Failed: ${r.error}`;
      $('#pagePw').value = '';
      if (r.ok && action !== 'stop') setTimeout(async () => { const keep = out.textContent, cls = out.className; await renderPageCard(); const o = $('#pageRes'); if (o) { o.textContent = keep; o.className = cls; } }, 1200);
    };
    $('#pageOn').addEventListener('click', () => act('on'));
    if ($('#pageOff')) $('#pageOff').addEventListener('click', () => act('off'));
    if ($('#pageStop')) $('#pageStop').addEventListener('click', () => { if (confirm('Stop Bworld Secure now? The page stops answering until you start it again.')) act('stop'); });
  }

  async function renderRunCard() {
    const body = $('#runBody'); if (!body) return;
    const st = await api('api/status');
    if (!body.isConnected) return;
    const c = CFG ? CFG.config : null;
    const last = st.finished ? new Date(st.finished).toLocaleString() : 'never';
    const stateText = st.running ? `Running: ${esc(st.phase)}` : st.state === 'error' ? `Last run failed: ${esc(st.error)}` : st.state === 'done' ? esc(st.phase) : 'No run yet.';
    const steps = [].concat(st.steps || []).filter((x) => x && x.step);
    const stepSum = steps.reduce((n, x) => n + (+x.seconds || 0), 0);
    const stepMax = steps.reduce((n, x) => Math.max(n, +x.seconds || 0), 0);
    const stepHtml = steps.length && !st.running ? `<details id="stepTimes"><summary>Time per step in the last run</summary>
      <div class="table-wrap"><table class="data"><thead><tr><th>Step</th><th class="num">Seconds</th><th class="num">Share</th></tr></thead><tbody>${steps.map((x) => {
        const sec = +x.seconds || 0; const top = sec === stepMax && stepMax > 0;
        return `<tr><td>${top ? '<b>' : ''}${esc(x.step)}${top ? '</b>' : ''}</td><td class="num">${sec.toFixed(1)}</td><td class="num">${stepSum ? Math.round(100 * sec / stepSum) : 0}%</td></tr>`;
      }).join('')}</tbody></table></div></details>` : '';
    body.innerHTML = `
      <p class="${st.state === 'error' ? 'delta bad' : ''}">${stateText}</p>
      <p class="muted">Last finished: ${esc(last)}${st.nextRun ? ` · Next run: ${esc(new Date(st.nextRun).toLocaleString())}` : ''}</p>
      <div class="actions"><button class="primary" id="runNow" type="button" ${st.running ? 'disabled' : ''}>Run now</button>
        <button class="ghost" id="runDemo" type="button" ${st.running ? 'disabled' : ''}>Run with demo data</button></div>
      <div class="section"><h3>Scheduled run</h3>
        <div class="form">
          <label for="schedEvery">Run</label><select id="schedEvery">${[[24, 'Once a day'], [12, 'Every 12 hours'], [8, 'Every 8 hours'], [6, 'Every 6 hours'], [4, 'Every 4 hours'], [2, 'Every 2 hours'], [1, 'Every hour']].map(([n, l]) => `<option value="${n}" ${+(c ? c.General.ScheduleEvery : 24) === n ? 'selected' : ''}>${l}</option>`).join('')}</select>
          <div class="help">A run reads SCCM, Intune and Defender each time. Start with once a day. Run more often only if the DBA agrees to the extra reads.</div>
          <label for="schedTime">Starting at</label><input type="time" id="schedTime" value="${esc(c ? c.General.ScheduleTime : '05:30')}">
          <label for="schedPw">Your Windows password</label><input type="password" id="schedPw" autocomplete="off" placeholder="Optional">
          <div class="help">With a password, the run also happens when you are signed out. The password goes to Windows Task Scheduler. Bworld Secure does not keep it. Without it, the run only happens while you are signed in.</div>
        </div>
        <div class="actions"><button class="ghost" id="schedOn" type="button">${st.taskExists ? 'Update scheduled run' : 'Turn on scheduled run'}</button>${st.taskExists ? '<button class="ghost" id="schedOff" type="button">Turn off scheduled run</button>' : ''}</div>
        <div class="result" id="schedRes"></div>
      </div>
      ${stepHtml}
      ${st.logTail && st.logTail.length ? `<details ${st.state === 'error' || st.running ? 'open' : ''}><summary>Log of the latest run</summary><pre class="log">${esc(st.logTail.join('\n'))}</pre></details>` : ''}`;
    const start = async (demo) => { const r = await api('api/run', { demo }); if (!r.ok) alert(r.error); pollStatus(true); renderRunCard(); };
    $('#runNow').addEventListener('click', () => start(false));
    $('#runDemo').addEventListener('click', () => start(true));
    const sched = async (enable) => {
      const out = $('#schedRes'); out.className = 'result'; out.textContent = 'Working...';
      const r = await api('api/schedule', { enable, time: $('#schedTime').value, password: $('#schedPw').value, every: +$('#schedEvery').value });
      out.className = 'result ' + (r.ok ? 'ok' : 'bad'); out.textContent = r.ok ? r.message : `Failed: ${r.error}`;
      $('#schedPw').value = '';
      if (r.ok) setTimeout(renderRunCard, 1200);
    };
    $('#schedOn').addEventListener('click', () => sched(true));
    if ($('#schedOff')) $('#schedOff').addEventListener('click', () => sched(false));
  }

  // ------------------------------------------------------------------ welcome (no data yet)
  function renderWelcome(view) {
    view.innerHTML = `<div class="card welcome"><h1>No data yet</h1>
      <p>Bworld Secure compares the latest vulnerabilities with the devices in SCCM, Intune and Defender.</p>
      <ol class="steps"><li>Open <a href="#/settings">Settings</a>.</li><li>Fill in SCCM, the Azure app, Intune and Defender. Press each Test button. The <a href="#/help">Help</a> tab shows how to get the Azure app values.</li><li>Press <b>Run now</b>. The first run takes a few minutes.</li></ol>
      ${SERVER && !ADMIN ? '<p>An administrator of Bworld Secure must start the first run.</p>' : ADMIN ? '<div class="actions"><button class="primary" id="goSettings" type="button">Open Settings</button><button class="ghost" id="tryDemo" type="button">Try it with demo data</button></div>' : '<p>Start Bworld Secure with <b>Start Bworld Secure.cmd</b> to use Settings.</p>'}</div>`;
    if (ADMIN) {
      $('#goSettings').addEventListener('click', () => { location.hash = '#/settings'; });
      $('#tryDemo').addEventListener('click', async () => { const r = await api('api/run', { demo: true }); if (!r.ok) alert(r.error); pollStatus(true); });
    }
  }

  // ------------------------------------------------------------------ run status in the header
  let pollTimer = null;
  async function pollStatus(force) {
    if (!SERVER) return;
    clearTimeout(pollTimer);
    let st;
    try { st = await api('api/status'); } catch (e) { return; }
    const el = $('#runstate');
    if (st.running) {
      el.className = 'runstate busy'; el.textContent = `Collecting: ${st.phase || ''}`;
      state.wasRunning = true;
      pollTimer = setTimeout(pollStatus, 2500);
      if (route().tab === 'settings') renderRunCard();
    } else {
      el.className = 'runstate';
      if (state.wasRunning) {
        state.wasRunning = false;
        if (st.state === 'done') { location.reload(); return; }
        el.textContent = 'The last run failed. See Settings.';
        if (route().tab === 'settings') renderRunCard();
      } else if (D) {
        el.textContent = `Data from ${new Date(D.meta.generated).toLocaleString()}`;
      }
      if (force) pollTimer = setTimeout(pollStatus, 1500);
    }
  }

  // ------------------------------------------------------------------ code
  // Results of the code scan: the libraries in people's projects against library advisories. The server only passes the file on.
  let CODE = null;
  const CODE_SEV = ['Malware', 'Critical', 'High', 'Medium', 'Low', 'Unknown'];
  function codeModel() {
    const projects = [];
    for (const s of CODE.sets || []) {
      for (const p of s.projects || []) {
        const fs = p.findings || [];
        const m = /\\Users\\([^\\]+)\\/i.exec(p.path || '');
        const c = { mal: 0, kev: 0, Critical: 0, High: 0, other: 0, sec: 0, vuln: 0 };
        const libs = new Map();
        for (const f of fs) {
          if (f.t === 'secret') { c.sec++; continue; }
          const k = `${f.eco}|${f.pkg}|${f.ver}`;
          let L = libs.get(k);
          if (!L) { L = { eco: f.eco, pkg: f.pkg, ver: f.ver, file: f.file, n: 0, kev: 0, mal: false, sev: 'Unknown', fix: '', nofix: false, ids: [] }; libs.set(k, L); }
          L.n++; L.ids.push(f.cve || f.id);
          if (f.t === 'malware') { L.mal = true; L.sev = 'Malware'; continue; }
          if (f.kev) L.kev++;
          if (CODE_SEV.indexOf(f.sev) < CODE_SEV.indexOf(L.sev)) L.sev = f.sev;
          if (f.fix) { if (!L.fix || verCmp(f.fix, L.fix) > 0) L.fix = f.fix; } else L.nofix = true;
        }
        for (const L of libs.values()) { if (L.mal) c.mal++; else { c.vuln++; if (L.kev) c.kev++; if (L.sev === 'Critical' || L.sev === 'High') c[L.sev]++; else c.other++; } }
        const host = p.remote ? String(p.remote).split('/')[0] : '';
        projects.push({ computer: s.computer || '', user: s.user || '', owner: m ? m[1] : (s.user || ''), name: p.name || '(no name)', path: p.path || '', remote: p.remote || '', host, git: !!p.git, deps: p.deps || 0,
          ecos: p.ecos || [], at: p.at || s.at, c, libs: Array.from(libs.values()), secrets: fs.filter((f) => f.t === 'secret'), i: p.i == null ? -1 : p.i, ln: p.ln || 0, out: !!p.out, outAt: p.outAt || '',
          risk: c.mal * 1000 + c.kev * 100 + (p.out ? 50 : 0) + c.Critical * 10 + c.High * 3 + c.sec * 5 + c.other });
      }
    }
    projects.sort((a, b) => b.risk - a.risk || a.name.localeCompare(b.name));
    return projects;
  }
  // Compares two version texts well enough to pick the higher fixed version.
  function verCmp(a, b) {
    const t = (v) => String(v).toLowerCase().replace(/^v/, '').match(/\d+|[a-z]+/g) || [];
    const x = t(a), y = t(b);
    for (let i = 0; i < Math.max(x.length, y.length); i++) {
      const p = x[i], q = y[i];
      if (p === undefined) return /^\d/.test(q) ? -1 : 1;
      if (q === undefined) return /^\d/.test(p) ? 1 : -1;
      const pn = /^\d/.test(p), qn = /^\d/.test(q);
      if (pn && qn) { if (+p !== +q) return +p < +q ? -1 : 1; } else if (pn !== qn) return pn ? 1 : -1; else if (p !== q) return p < q ? -1 : 1;
    }
    return 0;
  }
  // Package address (purl) for a library list in CycloneDX form.
  const PURL = { npm: 'npm', PyPI: 'pypi', NuGet: 'nuget', Maven: 'maven', Go: 'golang', 'crates.io': 'cargo', Packagist: 'composer', RubyGems: 'gem', Pub: 'pub', Hex: 'hex', 'GitHub Actions': 'githubactions', SwiftURL: 'swift' };
  function purl(eco, name, ver) {
    const t = PURL[eco];
    if (!t) return '';
    let n = String(name);
    if (eco === 'Maven') n = n.replace(/:/g, '/');
    else if (eco === 'PyPI') n = n.toLowerCase().replace(/[-_.]+/g, '-');
    else if (eco === 'SwiftURL') n = n.replace(/^[a-z]+:\/\//, '').replace(/\.git$/, '');
    return `pkg:${t}/${n.split('/').map(encodeURIComponent).join('/')}@${encodeURIComponent(ver)}`;
  }
  // ------------------------------------------------------------------ api
  // The read-only API and MCP address: is it on, its address, the keys, and how to connect a tool. The keys are made and removed here.
  let APIS = null;
  const AI_TOOLS = [['claude', 'Claude Code'], ['desktop', 'Claude Desktop'], ['vscode', 'VS Code with GitHub Copilot'], ['cursor', 'Cursor'], ['windsurf', 'Windsurf'], ['cline', 'Cline'], ['gemini', 'Gemini CLI'], ['lmstudio', 'LM Studio'],
    ['http', 'Another tool: it asks for an MCP address'], ['stdio', 'Another tool: it starts a program (Windows)'], ['node', 'Another tool: it starts a program (Mac or Linux)'], ['openapi', 'Open WebUI, or a tool with no MCP']];
  const API_AREAS = [['vuln', 'Vulnerabilities and devices'], ['alerts', 'Alerts'], ['code', 'Code scan']];
  async function copyText(text, btn) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (e) {
      const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); try { ok = document.execCommand('copy'); } catch (e2) { ok = false; } ta.remove();
    }
    if (btn) { const old = btn.dataset.label || btn.textContent; btn.dataset.label = old; btn.textContent = ok ? 'Copied' : 'Could not copy'; setTimeout(() => { btn.textContent = old; }, 1500); }
  }
  let LIVE = null, liveTimer = null;
  // Colour says what the device itself answered: green fixed, red still vulnerable, yellow a restart is needed.
  // The comparison with the inventory has no colour, so the two are not mixed up.
  const LIVE_RES = { same: ['Same as the inventory', ''], old: ['Inventory is old', ''], missed: ['Missed', ''], noanswer: ['No answer', 'muted'], na: ['Could not compare', 'muted'] };
  const LIVE_STATE = { fixed: ['Fixed', 'st-good'], bad: ['Still vulnerable', 'st-bad'], reboot: ['Restart needed', 'st-warn'] };
  const LIVE_SORT = ['bad', 'reboot', 'fixed', ''];
  const livePill = (s) => (LIVE_STATE[s] ? `<span class="st ${LIVE_STATE[s][1]}">${LIVE_STATE[s][0]}</span>` : '');
  const liveItemPill = (i) => (i.res === 'na' ? '<span class="muted">Could not compare</span>' : livePill(i.done ? 'fixed' : 'bad'));
  const LIVE_STATUS = { ok: 'Answered', offline: 'Offline', notfound: 'Not in DNS', noaccess: 'No access', nowmi: 'WMI blocked', error: 'Error', skip: 'Not Windows', stuck: 'WMI hangs', hung: 'Not asked' };
  const liveItemRes = (it) => (it.res === 'same' ? ['As the inventory says', ''] : it.res === 'newer' ? ['Newer than the inventory says', ''] : it.res === 'older' ? ['Older than the inventory says', ''] : ['Could not compare', '']);
  async function renderLive(view) {
    if (!SERVER) { view.innerHTML = '<div class="card welcome"><h1>The live check needs the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder.</p></div>'; return; }
    if (liveTimer) { clearTimeout(liveTimer); liveTimer = null; }
    const load = async () => { try { LIVE = await fetch('api/livescan', { cache: 'no-store' }).then((r) => r.json()); } catch (e) { LIVE = null; } };
    if (!LIVE) view.innerHTML = '<div class="card empty">Loading...</div>';
    await load();
    if (route().tab !== 'live') return;
    if (!LIVE || !LIVE.ok) { view.innerHTML = '<div class="card empty">Could not load the live check. Reload the page.</div>'; return; }
    const st = state.live, L = LIVE;
    const R = L.results || [];
    const running = L.state === 'running';
    const n = (k) => R.filter((r) => r.res === k).length;
    const answered = R.filter((r) => r.status === 'ok').length;
    const fixedDev = R.filter((r) => r.res === 'old' && (r.items || []).some((i) => i.res === 'newer' && i.done)).length;
    const ns = (k) => R.filter((r) => r.state === k).length;
    // Devices where SCCM is one of the sources and the device says something else.
    const sccmOff = R.filter((r) => (r.res === 'old' || r.res === 'missed') && (r.src || []).includes('sccm')).map((r) => r.n);
    // Devices that were left out because WMI hung on them before, and devices that hung in this check.
    const notAsked = R.filter((r) => r.status === 'hung').map((r) => r.n);
    const stuckNow = R.filter((r) => r.status === 'stuck').map((r) => r.n);
    const dv = (k) => `${fmt(k)} ${k === 1 ? 'device' : 'devices'}`;
    const how = `<ol class="steps"><li>Open <b>Devices</b>, a vulnerability, or <b>Fix first</b>.</li><li>Filter the list to the devices you want to check.</li><li>Select <b>Check live</b>.</li></ol>`;
    const intro = `<p>Asks devices directly, from this server, and compares each answer with what SCCM, Intune or Defender say. Use it to see whether the inventory is right, and to prove that a patch is on a device.</p>
      <p>It only reads: the Windows build, the installed updates, the installed programs and whether a restart is waiting. It runs nothing on a device and changes nothing.</p>`;
    if (!L.enabled && L.state === 'none') {
      view.innerHTML = `<div class="card welcome"><h1>Live check</h1>${intro}<ol class="steps"><li>Open <a href="#/settings">Settings</a> and find <b>Live check</b>.</li><li>Tick <b>Switch on the live check</b> and select <b>Save</b>.</li><li>Open <b>Devices</b>, a vulnerability, or <b>Fix first</b>, filter the list, and select <b>Check live</b>.</li></ol>
        <p class="muted">The account that runs Bworld Secure needs administrator rights on the devices. Tell your security team before a large check: one server that asks many devices can look like an attack to their tools.</p></div>`;
      return;
    }
    // How often each source was right, of the devices that could be compared.
    const srcAgg = new Map();
    for (const r of R) { if (!['same', 'old', 'missed'].includes(r.res)) continue; for (const s of r.src || []) { const e = srcAgg.get(s) || { n: 0, same: 0, old: 0, missed: 0 }; e.n++; e[r.res]++; srcAgg.set(s, e); } }
    const srcName = (s) => ({ sccm: 'SCCM', intune: 'Intune', defender: 'Defender' }[s] || s);
    const srcRows = Array.from(srcAgg.entries()).sort((a, b) => b[1].n - a[1].n).map(([s, e]) => `<tr><td><b>${esc(srcName(s))}</b></td><td class="num">${fmt(e.n)}</td><td class="num">${fmt(e.same)}</td><td class="num">${fmt(e.old)}</td><td class="num">${fmt(e.missed)}</td><td class="num"><b>${Math.round((100 * e.same) / e.n)}%</b></td></tr>`).join('');
    const q = st.q.trim().toLowerCase();
    const rows = R.filter((r) => (st.filter === 'all' || r.res === st.filter || r.state === st.filter) && (!q || `${r.n} ${r.os} ${(r.items || []).map((i) => i.what).join(' ')}`.toLowerCase().includes(q)))
      .sort((a, b) => LIVE_SORT.indexOf(a.state || '') - LIVE_SORT.indexOf(b.state || '') || ['missed', 'old', 'same', 'na', 'noanswer'].indexOf(a.res) - ['missed', 'old', 'same', 'na', 'noanswer'].indexOf(b.res) || a.n.localeCompare(b.n));
    const osItem = (r) => (r.items || []).find((i) => i.k === 'os');
    const detail = (r) => {
      const its = (r.items || []).map((i) => { const l = liveItemRes(i)[0]; return `<tr><td>${esc(i.what)}</td><td class="mono">${esc(i.inv)}</td><td class="mono">${esc(i.live)}</td><td class="mono">${esc(i.fix || '')}</td><td>${liveItemPill(i)}<div class="muted">${i.res === 'na' ? '' : `${l}. `}${esc(i.note || '')}</div></td><td class="num">${i.cves ? fmt(i.cves) : ''}${i.kev ? ` <span class="muted">(${fmt(i.kev)} known exploited)</span>` : ''}</td></tr>`; }).join('');
      const rb = (r.reboot || []).length ? `<p><span class="st st-warn">Restart waiting</span> Reported by: ${esc(r.reboot.join(', '))}. An installed update counts only after the restart.</p>` : '';
      return `<tr class="live-detail"><td colspan="7">${r.why ? `<p>${esc(r.why)}</p>` : ''}${rb}${its ? `<table class="data"><thead><tr><th>What</th><th>Inventory says</th><th>Device says</th><th>Fixed in</th><th>On the device</th><th class="num">Vulnerabilities</th></tr></thead><tbody>${its}</tbody></table>` : ''}
        <p class="muted">${r.ip ? `Address ${esc(r.ip)}. ` : ''}${r.boot ? `Last restart ${esc(new Date(r.boot).toLocaleString())}. ` : ''}${r.ms ? `Took ${(r.ms / 1000).toFixed(1)} s. ` : ''}<a href="#/devices" data-livedev="${esc(r.n)}">Open the device</a></p></td></tr>`;
    };
    const body = rows.slice(0, st.limit).map((r) => {
      const [l, c] = LIVE_RES[r.res] || LIVE_RES.na; const o = osItem(r);
      const bits = (r.items || []).filter((i) => i.k !== 'os'); const diff = bits.filter((i) => i.res === 'newer' || i.res === 'older').length;
      return `<tr class="live-row${LIVE_STATE[r.state] ? ` live-${r.state}` : ''}" data-live="${esc(r.n)}" tabindex="0"><td><b>${esc(r.n)}</b>${r.srv ? ' <span class="chip">Server</span>' : ''}</td><td>${livePill(r.state)}</td><td>${esc(LIVE_STATUS[r.status] || r.status)}</td><td><span class="${c}">${l}</span></td>
        <td class="mono">${o ? `${esc(o.inv)}${o.live && o.live !== o.inv ? ` &rarr; <b>${esc(o.live)}</b>` : ''}` : ''}</td><td>${bits.length ? `${fmt(bits.length)} checked${diff ? `, <b>${fmt(diff)} differ</b>` : ''}` : ''}</td><td>${esc((r.src || []).map(srcName).join(', '))}</td></tr>${st.open[r.n] ? detail(r) : ''}`;
    }).join('');
    const pct = L.total ? Math.round((100 * (L.done || 0)) / L.total) : 0;
    const stateLine = running ? `Checking: ${fmt(L.done || 0)} of ${fmt(L.total || 0)} devices` : L.state === 'done' ? `Finished ${esc(new Date(L.finished).toLocaleString())}` : L.state === 'stopped' ? `Stopped at ${fmt(L.done || 0)} of ${fmt(L.total || 0)} devices` : L.state === 'failed' ? 'The check failed' : 'No check yet';
    const opt = (v, l) => `<option value="${v}" ${st.filter === v ? 'selected' : ''}>${l}</option>`;
    const tile = (k, cls, label, num, sub) => `<div class="tile link ${cls}${st.filter === k ? ' on' : ''}" data-livef="${k}" tabindex="0" role="button" title="Show only these devices"><div class="label">${label}</div><div class="value">${fmt(num)}</div><div class="delta">${sub}</div></div>`;
    view.innerHTML = `
      ${L.demo && L.state !== 'none' ? '<div class="card warn-card"><b>Demo data.</b> These devices do not exist, so these answers are made up. With real sources, the answers come from the devices.</div>' : ''}
      ${st.err ? `<div class="card warn-card" id="liveErr"><b>The live check did not start.</b> ${esc(st.err)}</div>` : ''}
      ${L.state === 'failed' ? `<div class="card warn-card"><b>The live check failed.</b> ${esc(L.error || '')}</div>` : ''}
      <div class="card">
        <div class="card-head"><h1 style="margin:0">Live check</h1><span class="sub" id="liveState">${stateLine}${L.title ? `: ${esc(L.title)}` : ''}</span><span class="spacer"></span>${running ? '<button class="ghost" id="liveStop" type="button">Stop</button>' : ''}</div>
        ${running ? `<div class="live-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><div style="width:${pct}%"></div></div>` : ''}
        ${L.state === 'none' ? `${intro}${how}` : `<p class="muted">To check another list: open <b>Devices</b>, a vulnerability, or <b>Fix first</b>, filter it, and select <b>Check live</b>. One check takes ${fmt(L.max || 0)} devices at most.</p>`}
      </div>
      ${L.state === 'none' ? '' : `
      <div class="tiles" id="liveOn" style="margin-top:16px">
        ${tile('fixed', 't-good', 'Fixed', ns('fixed'), 'The fix is on the device')}
        ${tile('bad', 't-bad', 'Still vulnerable', ns('bad'), 'The fix is not on the device')}
        ${tile('reboot', 't-warn', 'Restart needed', ns('reboot'), 'Not fixed yet, and a restart is waiting')}
        ${tile('noanswer', '', 'No answer', n('noanswer'), 'Off, not found, or no access')}
      </div>
      <div class="tiles" id="liveInv" style="margin-top:12px">
        <div class="tile"><div class="label">Devices that answered</div><div class="value">${fmt(answered)}</div><div class="delta">of ${fmt(R.length)} checked</div></div>
        ${tile('same', '', 'Same as the inventory', n('same'), 'The inventory is right')}
        ${tile('old', '', 'Inventory is old', n('old'), `${fmt(fixedDev)} with a fix that the inventory does not show`)}
        ${tile('missed', '', 'Missed', n('missed'), 'Older than the inventory says')}
      </div>
      ${(notAsked.length || stuckNow.length) && !running ? `<div class="card warn-card" id="liveHung" style="margin-top:16px">
        ${notAsked.length ? `<p><b>${dv(notAsked.length)} not asked.</b> WMI hung on ${notAsked.length === 1 ? 'it' : 'them'} in an earlier run, so this check left ${notAsked.length === 1 ? 'it' : 'them'} out.</p>` : ''}
        ${stuckNow.length ? `<p><b>WMI hangs on ${dv(stuckNow.length)}.</b> ${stuckNow.length === 1 ? 'It' : 'Each one'} gave no answer in 4 minutes. Later checks leave ${stuckNow.length === 1 ? 'it' : 'them'} out.</p>` : ''}
        <div class="actions"><button class="ghost" id="liveHungAsk" type="button" title="Starts a live check of only these devices. A device that answers is asked again in later checks.">Ask them now</button> <button class="ghost" id="liveHungCopy" type="button">Copy their names</button><span class="muted copymsg" id="liveHungMsg" aria-live="polite"></span> <a href="#/checks">Test WMI on the Custom checks tab</a></div></div>` : ''}
      ${srcRows ? `<div class="card" style="margin-top:16px"><div class="card-head"><h2>How right was each source</h2><span class="sub">Of the devices that answered and could be compared.</span></div>
        <table class="data" id="liveSrc"><thead><tr><th>Source</th><th class="num">Devices compared</th><th class="num">Same</th><th class="num">Inventory is old</th><th class="num">Missed</th><th class="num">Right</th></tr></thead><tbody>${srcRows}</tbody></table></div>` : ''}
      <div class="card" style="margin-top:16px">
        <div class="card-head"><h2>Devices</h2><span class="sub">${fmt(rows.length)} of ${fmt(R.length)}. Select a row for the details.</span><span class="spacer"></span>
          <label class="muted">Show <select id="liveFilter">${opt('all', 'All')}${opt('bad', 'Still vulnerable')}${opt('reboot', 'Restart needed')}${opt('fixed', 'Fixed')}${opt('missed', 'Missed')}${opt('old', 'Inventory is old')}${opt('same', 'Same as the inventory')}${opt('noanswer', 'No answer')}${opt('na', 'Could not compare')}</select></label>
          <label class="muted">Search <input type="search" id="liveQ" value="${esc(st.q)}" placeholder="Name, Windows, product"></label>
          <button class="ghost" id="liveCopy" type="button">Copy computer names</button><span class="muted copymsg" id="liveCopyMsg" aria-live="polite"></span>
          <button class="ghost" id="liveCsv" type="button">Export CSV</button></div>
        ${body ? `<table class="data" id="liveTable"><thead><tr><th>Device</th><th>On the device</th><th>Answer</th><th>Inventory</th><th>Windows build: inventory &rarr; device</th><th>Programs and updates</th><th>Source</th></tr></thead><tbody>${body}</tbody></table>` : `<div class="muted">${running ? 'Waiting for the first answers...' : 'No devices to show.'}</div>`}
        ${rows.length > st.limit ? `<div class="actions"><button class="ghost" id="liveMore" type="button">Show more</button></div>` : ''}
      </div>
      ${sccmOff.length ? `<div class="card" id="liveSccm" style="margin-top:16px"><div class="card-head"><h2>Make SCCM catch up</h2><span class="sub">SCCM differs from the device on ${fmt(sccmOff.length)} ${sccmOff.length === 1 ? 'device' : 'devices'}.</span></div>
        <p>The SCCM client on a device can send its inventory again and scan for updates. The script below asks it to. It installs nothing and restarts nothing.</p>
        <ol class="steps"><li>Select <b>Download the script</b>.</li><li>Select <b>Copy these computer names</b>.</li><li>Run the script once for each name: <code>Ask-SCCM-Client.vbs PC001</code>. Each run saves <code>PC001.txt</code> with the result.</li><li>Wait about an hour. Then select <b>Run now</b>, and check these devices live again.</li></ol>
        <div class="actions"><button class="ghost" id="liveSccmVbs" type="button">Download the script</button> <button class="ghost" id="liveSccmCopy" type="button">Copy these computer names</button><span class="muted copymsg" id="liveSccmMsg" aria-live="polite"></span></div></div>` : ''}`}`;
    const on = (sel, ev, fn) => { const el = $(sel, view); if (el) el.addEventListener(ev, fn); };
    on('#liveStop', 'click', async () => { await api('api/livescan', { action: 'stop' }); });
    on('#liveFilter', 'change', (e) => { st.filter = e.target.value; renderLive(view); });
    on('#liveQ', 'change', (e) => { st.q = e.target.value; renderLive(view); });
    on('#liveMore', 'click', () => { st.limit += 300; renderLive(view); });
    $$('[data-livef]', view).forEach((el) => { const t = () => { st.filter = st.filter === el.dataset.livef ? 'all' : el.dataset.livef; renderLive(view); }; el.addEventListener('click', t); el.addEventListener('keydown', (e) => { if (e.key === 'Enter') t(); }); });
    on('#liveSccmCopy', 'click', () => copyNames(sccmOff, $('#liveSccmMsg', view)));
    on('#liveHungAsk', 'click', () => liveStart(notAsked.concat(stuckNow), 'Devices where WMI hung before', true));
    on('#liveHungCopy', 'click', () => copyNames(notAsked.concat(stuckNow), $('#liveHungMsg', view)));
    on('#liveSccmVbs', 'click', () => saveFile('Ask-SCCM-Client.vbs', new Blob([window.BWS_SCCM_VBS.replace(/\r?\n/g, '\r\n')], { type: 'text/plain' })));
    on('#liveCopy', 'click', () => copyNames(rows.map((r) => r.n), $('#liveCopyMsg', view)));
    on('#liveCsv', 'click', () => {
      const out = [];
      for (const r of rows) {
        const base = [r.n, (LIVE_STATE[r.state] || [''])[0], (r.reboot || []).length ? 'Yes' : '', LIVE_STATUS[r.status] || r.status, (LIVE_RES[r.res] || LIVE_RES.na)[0], (r.src || []).map(srcName).join(' ')];
        if (!(r.items || []).length) out.push([...base, '', '', '', '', '', '', r.why || '']);
        for (const i of r.items || []) out.push([...base, i.what, i.inv, i.live, i.fix || '', i.res === 'na' ? '' : i.done ? 'Fixed' : 'Still vulnerable', liveItemRes(i)[0], i.note || '']);
      }
      csvDownload(`live-check-${today}.csv`, ['Device', 'On the device', 'Restart waiting', 'Answer', 'Inventory', 'Source', 'What', 'Inventory says', 'Device says', 'Fixed in', 'Line on the device', 'Line against the inventory', 'Note'], out);
    });
    $$('.live-row', view).forEach((tr) => { const t = () => { st.open[tr.dataset.live] = !st.open[tr.dataset.live]; renderLive(view); }; tr.addEventListener('click', t); tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') t(); }); });
    $$('[data-livedev]', view).forEach((a) => a.addEventListener('click', () => { state.dq = a.dataset.livedev; }));
    if (running) liveTimer = setTimeout(() => { if (route().tab === 'live') renderLive(view); }, 1500);
  }
  // ---- Custom checks: your own questions to a list of devices. Administrators only.
  let CHK = null, chkTimer = null;
  const CHK_TYPES = [['reg', 'Registry'], ['file', 'File or folder'], ['svc', 'Service'], ['wmi', 'WMI'], ['evt', 'Event log'], ['log', 'Text log file']];
  const CHK_OPS = [['', 'Only show the answer'], ['exists', 'Must exist'], ['missing', 'Must not exist'], ['eq', 'Must be equal to'], ['ne', 'Must not be equal to'], ['has', 'Must contain'], ['ge', 'Must be at least'], ['le', 'Must be at most']];
  const CHK_CMP = { reg: 'the value', file: 'the file version', svc: 'the state, such as Running', wmi: 'the first property of the first row', evt: 'the number of events', log: 'the number of lines found' };
  const CHK_FIELDS = {
    reg: [['hive', 'Hive', 'sel', [['HKLM', 'HKEY_LOCAL_MACHINE'], ['HKU', 'HKEY_USERS']]], ['key', 'Key', 'wide', 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'], ['name', 'Value name', '', 'Leave empty to test the key']],
    file: [['path', 'Full path on the device', 'wide', 'C:\\Windows\\System32\\kernel32.dll']],
    svc: [['name', 'Service name', '', 'wuauserv']],
    wmi: [['ns', 'Namespace', '', 'root\\cimv2'], ['cls', 'Class', '', 'Win32_BIOS'], ['props', 'Properties', '', 'SMBIOSBIOSVersion, ReleaseDate'], ['where', 'Filter', 'wide', "Optional, such as DeviceID='C:'"]],
    evt: [['log', 'Log', '', 'System'], ['src', 'Source', '', 'Optional'], ['ids', 'Event IDs', '', 'Optional, such as 20, 41'], ['level', 'Level', 'sel', [['', 'Any'], ['warn', 'Errors and warnings'], ['error', 'Errors']]], ['days', 'Last days', 'num'], ['max', 'Most events', 'num']],
    log: [['path', 'Full path on the device', 'wide', 'C:\\Windows\\CCM\\Logs\\WUAHandler.log'], ['lines', 'Last lines', 'num'], ['has', 'Only lines with this text', '', 'Optional']],
  };
  const CHK_STATUS = { ok: 'Answered', offline: 'Offline', notfound: 'Not in DNS', noaccess: 'No access', nowmi: 'WMI blocked', error: 'Error', skip: 'Not Windows', stuck: 'WMI hangs', hung: 'Not asked' };
  const chkNames = (text) => Array.from(new Set(String(text || '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)));
  const chkNew = (t) => ({ t, label: '', op: '', v: '', ...({ reg: { hive: 'HKLM', key: '', name: '' }, file: { path: '' }, svc: { name: '' }, wmi: { ns: 'root\\cimv2', cls: '', props: '', where: '' }, evt: { log: 'System', src: '', ids: '', level: '', days: 7, max: 50 }, log: { path: '', lines: 50, has: '' } }[t]) });
  const chkPill = (p) => (p === 'pass' ? '<span class="st st-good">Pass</span>' : p === 'fail' ? '<span class="st st-bad">Fail</span>' : '');
  const chkGroup = (r) => (r.status === 'ok' ? (r.fail ? 'fail' : 'ok') : r.status === 'offline' || r.status === 'notfound' ? 'noans' : 'noread');
  const checksBtn = (id) => (ADMIN ? `<button class="ghost" id="${id}" type="button" title="Puts the devices of this list on the Custom checks tab. There you ask them your own questions: a registry value, a file, a service, WMI, the event log or a log file.">Custom checks</button>` : '');
  function checksOpen(names) {
    state.checks.names = [...new Set(names.filter(Boolean).map(String))].join('\n'); state.checks.err = ''; state.checks.msg = '';
    if (location.hash === '#/checks') render(); else location.hash = '#/checks';
  }
  async function renderChecks(view) {
    if (!SERVER) { view.innerHTML = '<div class="card welcome"><h1>Custom checks need the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder.</p></div>'; return; }
    if (chkTimer) { clearTimeout(chkTimer); chkTimer = null; }
    const st = state.checks;
    const load = async () => { try { CHK = await fetch('api/livechecks' + (st.view ? `?set=${encodeURIComponent(st.view)}` : ''), { cache: 'no-store' }).then((r) => r.json()); } catch (e) { CHK = null; } };
    if (!CHK) view.innerHTML = '<div class="card empty">Loading...</div>';
    await load();
    if (route().tab !== 'checks') return;
    if (!CHK || !CHK.ok) { view.innerHTML = '<div class="card empty">Could not load the custom checks. Reload the page.</div>'; return; }
    const C = CHK, run = C.run, R = (run && run.rows) || [];
    const running = !!(run && run.state === 'running');
    const intro = `<p>Ask a list of devices your own questions, directly from this server. One check reads one thing: a registry value, a file, a service, a WMI class, the event log, or the end of a text log file.</p>
      <p>A check runs nothing on a device and changes nothing. Save your checks as a set, and run the set again when you need it.</p>`;
    if (!C.enabled) {
      view.innerHTML = `<div class="card welcome"><h1>Custom checks</h1>${intro}<ol class="steps"><li>Open <a href="#/settings">Settings</a> and find <b>Live check</b>.</li><li>Tick <b>Switch on the live check</b> and select <b>Save</b>.</li><li>Come back to this tab.</li></ol>
        <p class="muted">The account that runs Bworld Secure needs administrator rights on the devices. Tell your security team before a large run: one server that asks many devices can look like an attack to their tools.</p></div>`;
      return;
    }
    const names = chkNames(st.names);
    const sets = C.sets || [];
    const checks = (run && run.set && run.set.checks) || [];
    const answered = R.filter((r) => r.status === 'ok');
    const grp = (k) => R.filter((r) => chkGroup(r) === k).length;
    const hasRule = checks.some((c) => c.op);
    const isHealth = !!(run && run.set && run.set.id === 'wmihealth');
    const good = isHealth ? answered.filter((r) => !r.fail) : answered;
    const hung = C.hung || [];
    const pct = run && run.total ? Math.round((100 * (run.done || 0)) / run.total) : 0;
    const stateLine = !run ? 'No run yet' : running ? `Running: ${fmt(run.done || 0)} of ${fmt(run.total || 0)} devices` : `${{ done: 'Finished', stopped: 'Stopped', failed: 'Failed' }[run.state] || run.state}: ${fmt(R.length)} of ${fmt(run.total || 0)} devices${run.finished ? `, ${esc(new Date(run.finished).toLocaleString())}` : ''}`;

    // The editor of one check set.
    const E = st.edit;
    const field = (c, ci, f) => {
      const [k, label, kind, extra] = f; const val = c[k] == null ? '' : c[k];
      if (kind === 'sel') return `<label>${label} <select data-ci="${ci}" data-cf="${k}">${extra.map(([v, l]) => `<option value="${v}" ${String(val) === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>`;
      if (kind === 'num') return `<label>${label} <input type="number" min="1" data-ci="${ci}" data-cf="${k}" value="${esc(val)}" style="width:80px"></label>`;
      return `<label${kind === 'wide' ? ' class="wide"' : ''}>${label} <input type="text" data-ci="${ci}" data-cf="${k}" value="${esc(val)}" placeholder="${esc(extra || '')}" spellcheck="false"></label>`;
    };
    const editor = E ? `<div class="ck-edit" id="ckEdit">
        <label class="wide"><b>Name of the set</b> <input type="text" id="ckSetName" value="${esc(E.name)}" maxlength="60" placeholder="Such as Patch health"></label>
        ${E.checks.map((c, ci) => `<fieldset class="ck-check" data-ckrow="${ci}"><legend>Check ${ci + 1}</legend>
          <div class="ck-fields"><label>Type <select data-ci="${ci}" data-cf="t">${CHK_TYPES.map(([v, l]) => `<option value="${v}" ${c.t === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
          ${CHK_FIELDS[c.t].map((f) => field(c, ci, f)).join('')}</div>
          <div class="ck-fields"><label>Result <select data-ci="${ci}" data-cf="op">${CHK_OPS.map(([v, l]) => `<option value="${v}" ${c.op === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
          ${['eq', 'ne', 'has', 'ge', 'le'].includes(c.op) ? `<label>Value <input type="text" data-ci="${ci}" data-cf="v" value="${esc(c.v)}" spellcheck="false"></label><span class="muted">Compared with ${CHK_CMP[c.t]}.</span>` : ''}
          <label>Column name <input type="text" data-ci="${ci}" data-cf="label" value="${esc(c.label)}" maxlength="80" placeholder="Optional"></label>
          <button class="ghost small" type="button" data-ckdel="${ci}">Remove this check</button></div></fieldset>`).join('')}
        <div class="actions"><button class="ghost" id="ckAdd" type="button">Add a check</button> <button class="primary" id="ckSave" type="button">Save the set</button> <button class="ghost" id="ckCancel" type="button">Cancel</button> <span class="bad-text" id="ckEditErr" aria-live="polite">${esc(st.editErr || '')}</span></div>
        <p class="muted">A file path is a full path on the device, such as <code>C:\\Windows\\notepad.exe</code>. Variables such as <code>%windir%</code> do not work. A <code>*</code> works in one place only: <code>C:\\Users\\*\\</code> stands for every user profile, and the answer counts the profiles. A text log file is read over the administrator share of the device, such as <code>C$</code>.</p></div>` : '';
    const setRows = sets.map((s) => `<tr data-ckset="${esc(s.id)}"><td><b>${esc(s.name)}</b></td><td>${(s.checks || []).map((c) => `<span class="chip" title="${esc((CHK_TYPES.find((t) => t[0] === c.t) || ['', ''])[1])}">${esc(c.label)}</span>`).join(' ')}</td>
      <td class="nowrap"><button class="primary small" type="button" data-ckrun="${esc(s.id)}" ${running || C.busy ? 'disabled' : ''}>Run</button> <button class="ghost small" type="button" data-ckedit="${esc(s.id)}">Edit</button> <button class="ghost small" type="button" data-ckcopy="${esc(s.id)}">Copy</button> <button class="ghost small" type="button" data-ckrm="${esc(s.id)}">Delete</button></td></tr>`).join('');

    // The results of one run.
    const q = st.q.trim().toLowerCase();
    const order = ['fail', 'ok', 'noread', 'noans'];
    const rows = R.filter((r) => (st.filter === 'all' || chkGroup(r) === st.filter || (st.filter === 'ok' && r.status === 'ok')) && (!q || `${r.n} ${r.os} ${(r.c || []).map((c) => c.val).join(' ')}`.toLowerCase().includes(q)))
      .sort((a, b) => order.indexOf(chkGroup(a)) - order.indexOf(chkGroup(b)) || a.n.localeCompare(b.n));
    const dkey = (n) => `${C.shown}|${n}`;
    const detail = (r) => {
      const d = st.det[dkey(r.n)];
      let inner = '';
      if (r.status !== 'ok') inner = '';
      else if (!checks.length) inner = '<p>The device answered. This run asked no question.</p>';
      else if (!d) inner = '<p class="muted">Loading the answer...</p>';
      else if (d.error) inner = `<p class="bad-text">${esc(d.error)}</p>`;
      else inner = checks.map((c) => { const x = (d.checks || []).find((y) => y.id === c.id) || {}; return `<div class="ck-ans"><b>${esc(c.label)}</b> ${chkPill(x.pass)} <span class="mono">${esc(x.val || '')}</span>${x.err ? ` <span class="bad-text">Could not read: ${esc(x.err)}</span>` : ''}${(x.rows || []).length ? `<pre class="ck-rows">${esc(x.rows.join('\n'))}</pre>` : ''}</div>`; }).join('');
      return `<tr class="live-detail"><td colspan="${3 + checks.length}">${r.why ? `<p>${esc(r.why)}</p>` : ''}${r.prob ? `<div class="ck-fix"><b>${esc(r.prob)}</b>${r.pstep ? `, at the step "${esc(r.pstep)}"` : ''}${r.code ? ` <span class="mono">${esc(r.code)}</span>` : ''}<div><b>What to try:</b> ${esc(r.fix || '')}</div></div>` : ''}${inner}<p class="muted">${r.ip ? `Address ${esc(r.ip)}. ` : ''}${r.ms ? `Took ${(r.ms / 1000).toFixed(1)} s.` : ''}</p></td></tr>`;
    };
    const cell = (r, c) => { const x = (r.c || []).find((y) => y.id === c.id); if (!x) return '<td></td>'; return `<td>${x.err ? '<span class="muted">Could not read</span>' : `<span class="mono">${esc(x.val)}</span>`} ${chkPill(x.pass)}</td>`; };
    const body = rows.slice(0, st.limit).map((r) => { const g = chkGroup(r); return `<tr class="live-row${g === 'fail' ? ' live-bad' : g === 'ok' && hasRule ? ' live-fixed' : ''}" data-ckdev="${esc(r.n)}" tabindex="0"><td><b>${esc(r.n)}</b></td><td>${esc(r.health || CHK_STATUS[r.status] || r.status)}</td><td>${esc(r.os || '')}</td>${checks.map((c) => cell(r, c)).join('')}</tr>${st.open[r.n] ? detail(r) : ''}`; }).join('');
    const opt = (v, l) => `<option value="${v}" ${st.filter === v ? 'selected' : ''}>${l}</option>`;
    const tile = (k, cls, label, num, sub) => `<div class="tile link ${cls}${st.filter === k ? ' on' : ''}" data-ckf="${k}" tabindex="0" role="button" title="Show only these devices"><div class="label">${label}</div><div class="value">${fmt(num)}</div><div class="delta">${sub}</div></div>`;
    const runPick = (C.runs || []).length > 1 ? `<label class="muted">Saved run <select id="ckRun">${C.runs.map((x) => `<option value="${esc(x.set)}" ${x.set === C.shown ? 'selected' : ''}>${esc(x.name)}, ${esc(new Date(x.started).toLocaleString())}</option>`).join('')}</select></label>` : '';
    const results = !run ? '' : `
      ${run.state === 'failed' ? `<div class="card warn-card" style="margin-top:16px"><b>The run failed.</b> ${esc(run.error || '')}</div>` : ''}
      <div class="tiles" id="ckTiles" style="margin-top:16px">
        ${tile('ok', '', 'Answered', answered.length, `of ${fmt(R.length)} asked`)}
        ${tile('noans', '', 'No answer', grp('noans'), 'Offline, or not in DNS')}
        ${tile('noread', grp('noread') ? 't-warn' : '', 'Could not read', grp('noread'), 'No access, WMI blocked, or an error')}
        ${hasRule ? tile('fail', grp('fail') ? 't-bad' : '', isHealth ? 'WMI problem' : 'Failed a check', grp('fail'), isHealth ? `${fmt(grp('ok'))} healthy, ${fmt(R.filter((r) => r.health === 'WMI hangs').length)} hang` : `${fmt(grp('ok'))} passed every check`) : ''}
      </div>
      <div class="card" id="ckResults" style="margin-top:16px">
        <div class="card-head"><h2>Results</h2><span class="sub">${esc(run.set ? run.set.name : '')}${run.by ? `, started by ${esc(run.by)}` : ''}${run.demo ? '. Demo data: the answers are made up.' : ''}</span><span class="spacer"></span>${runPick}</div>
        <div class="actions" style="margin-bottom:10px">
          <label class="muted">Show <select id="ckFilter">${opt('all', 'All')}${opt('ok', 'Answered')}${hasRule ? opt('fail', isHealth ? 'WMI problem' : 'Failed a check') : ''}${opt('noans', 'No answer')}${opt('noread', 'Could not read')}</select></label>
          <label class="muted">Search <input type="search" id="ckQ" value="${esc(st.q)}" placeholder="Name, Windows, answer"></label>
          <button class="ghost" id="ckCopy" type="button">Copy computer names</button><span class="muted copymsg" id="ckCopyMsg" aria-live="polite"></span>
          <button class="ghost" id="ckCsv" type="button">Export CSV</button>${isHealth && grp('fail') ? ' <button class="ghost" id="ckFix" type="button" title="One row for each device with a WMI problem: the problem, the step, the code and what to try.">Export the fix list</button>' : ''}${checks.length ? ' <button class="ghost" id="ckCsvAll" type="button" title="One row for each line of each answer: every event, every log line, every WMI row.">Export CSV with every line</button>' : ''}</div>
        ${body ? `<div class="table-wrap"><table class="data" id="ckTable"><thead><tr><th>Device</th><th>Answer</th><th>Windows</th>${checks.map((c) => `<th>${esc(c.label)}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>` : `<div class="muted">${running ? 'Waiting for the first answers...' : 'No devices to show.'}</div>`}
        ${rows.length > st.limit ? '<div class="actions"><button class="ghost" id="ckMore" type="button">Show more</button></div>' : ''}
        ${checks.length ? '<p class="muted">Select a row for the full answer.</p>' : ''}
      </div>`;

    view.innerHTML = `
      ${st.err ? `<div class="card warn-card" id="ckErr"><b>The run did not start.</b> ${esc(st.err)}</div>` : ''}
      ${st.msg ? `<div class="card warn-card" id="ckMsg">${esc(st.msg)}</div>` : ''}
      <div class="card">
        <div class="card-head"><h1 style="margin:0">Custom checks</h1><span class="sub" id="ckState">${stateLine}${run && run.set ? `: ${esc(run.set.name)}` : ''}</span><span class="spacer"></span>${running ? '<button class="ghost" id="ckStop" type="button">Stop</button>' : ''}</div>
        ${running ? `<div class="live-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><div style="width:${pct}%"></div></div>` : ''}
        ${intro}
      </div>
      <div class="card" id="ckDevCard" style="margin-top:16px">
        <div class="card-head"><h2>1. Devices</h2><span class="sub" id="ckCount">${fmt(names.length)} ${names.length === 1 ? 'name' : 'names'}</span><span class="spacer"></span>
          ${good.length && !running ? `<button class="ghost" id="ckUseOk" type="button" title="Replaces the list with the ${fmt(good.length)} devices of the run below${isHealth ? ' where WMI is healthy' : ' that answered'}.">${isHealth ? 'Use the healthy devices' : 'Use the devices that answered'}</button>` : ''} <button class="ghost" id="ckClear" type="button">Clear</button></div>
        <div><textarea id="ckNames" rows="5" placeholder="One computer name on each line" aria-label="Computer names" spellcheck="false">${esc(st.names)}</textarea></div>
        <p class="muted">Type or paste the names. Or open <a href="#/devices">Devices</a>, filter the list, and select <b>Custom checks</b>. One run takes ${fmt(C.max || 0)} devices at most.${C.anyName ? '' : ' Only devices that are in the results are asked.'}</p>
      </div>
      <div class="card" id="ckSetCard" style="margin-top:16px">
        <div class="card-head"><h2>2. What to ask</h2><span class="sub">${fmt(sets.length)} ${sets.length === 1 ? 'check set' : 'check sets'}</span><span class="spacer"></span>${E ? '' : '<button class="ghost" id="ckNewSet" type="button">New check set</button>'}</div>
        ${E ? editor : `<div class="actions" style="margin-bottom:10px"><button class="ghost" id="ckOnline" type="button" ${running || C.busy ? 'disabled' : ''} title="Asks no question. It only tests which devices are on and let this server in.">Only test which devices answer</button> <button class="ghost" id="ckHealth" type="button" ${running || C.busy ? 'disabled' : ''} title="Four small reads on each device, each timed: connect, the Windows name, one registry value, one service. A device gets ${fmt(C.healthSeconds || 30)} seconds at most.">Test WMI on these devices</button><span class="muted">Then select <b>Use the devices that answered</b>, and run a check set on those.</span></div>
        <div class="actions" id="ckHung" style="margin-bottom:10px"><label><input type="checkbox" id="ckAgain" ${st.again ? 'checked' : ''}> Ask devices that hung before</label>${hung.length ? `<span class="muted">WMI hung on ${fmt(hung.length)} ${hung.length === 1 ? 'device' : 'devices'} in an earlier run. ${hung.length === 1 ? 'It is' : 'They are'} left out, so ${hung.length === 1 ? 'it does' : 'they do'} not slow a run down.</span> <button class="ghost small" id="ckHungCopy" type="button">Copy their names</button> <button class="ghost small" id="ckHungClear" type="button">Clear this list</button><span class="muted copymsg" id="ckHungMsg" aria-live="polite"></span>` : '<span class="muted">No device hung in an earlier run.</span>'}</div>
        ${setRows ? `<div class="table-wrap"><table class="data" id="ckSets"><thead><tr><th>Check set</th><th>Checks</th><th></th></tr></thead><tbody>${setRows}</tbody></table></div>` : '<p class="muted">No check sets yet. Select <b>New check set</b>.</p>'}`}
      </div>
      ${results}`;

    const on = (sel, ev, fn) => { const el = $(sel, view); if (el) el.addEventListener(ev, fn); };
    const again = () => renderChecks(view);
    on('#ckNames', 'input', (e) => { st.names = e.target.value; const n = chkNames(st.names).length; $('#ckCount', view).textContent = `${fmt(n)} ${n === 1 ? 'name' : 'names'}`; });
    on('#ckClear', 'click', () => { st.names = ''; again(); });
    on('#ckUseOk', 'click', () => { st.names = good.map((r) => r.n).join('\n'); again(); });
    const start = async (setId, label) => {
      const list = chkNames(st.names);
      st.msg = '';
      if (!list.length) { st.err = 'Add at least one computer name under Devices first.'; again(); return; }
      if (!confirm(`Ask ${fmt(list.length)} ${list.length === 1 ? 'device' : 'devices'}?\n\n${label}\n\nBworld Secure asks each device directly from this server. It only reads.`)) return;
      const r = await api('api/livechecks', { action: 'start', names: list, set: setId, again: !!st.again });
      st.err = r && r.ok ? '' : (r && r.error) || 'The run did not start.';
      if (r && r.ok) { st.view = ''; st.open = {}; st.det = {}; st.filter = 'all'; st.q = ''; st.limit = 300; if (r.skipped) st.msg = `${fmt(r.skipped)} ${r.skipped === 1 ? 'name was' : 'names were'} left out. A name must be a computer name${C.anyName ? '' : ' that is in the results'}.`; }
      again();
    };
    on('#ckOnline', 'click', () => start('online', 'This run asks no question. It only tests which devices answer.'));
    on('#ckHealth', 'click', () => start('wmihealth', `WMI health test: four small reads on each device. A device gets ${C.healthSeconds || 30} seconds at most.`));
    on('#ckAgain', 'change', (e) => { st.again = e.target.checked; });
    on('#ckHungCopy', 'click', () => copyNames(hung.map((h) => h.n), $('#ckHungMsg', view)));
    on('#ckHungClear', 'click', async () => { if (!confirm(`Clear the list of ${fmt(hung.length)} ${hung.length === 1 ? 'device' : 'devices'} that hung?\n\nThe next run asks them again.`)) return; await api('api/livechecks', { action: 'clearhung' }); again(); });
    $$('[data-ckrun]', view).forEach((b) => b.addEventListener('click', () => { const s = sets.find((x) => x.id === b.dataset.ckrun); if (s) start(s.id, `Check set: ${s.name} (${s.checks.length} ${s.checks.length === 1 ? 'check' : 'checks'})`); }));
    on('#ckStop', 'click', async () => { await api('api/livechecks', { action: 'stop' }); });
    // The editor.
    const toEdit = (s, copy) => ({ id: copy ? '' : s.id, name: copy ? `${s.name} (copy)`.slice(0, 60) : s.name, checks: (s.checks || []).map((c) => ({ ...c, id: copy ? '' : c.id, props: Array.isArray(c.props) ? c.props.join(', ') : c.props, ids: Array.isArray(c.ids) ? c.ids.join(', ') : c.ids })) });
    on('#ckNewSet', 'click', () => { st.edit = { id: '', name: '', checks: [chkNew('reg')] }; st.editErr = ''; again(); });
    $$('[data-ckedit]', view).forEach((b) => b.addEventListener('click', () => { const s = sets.find((x) => x.id === b.dataset.ckedit); if (s) { st.edit = toEdit(s, false); st.editErr = ''; again(); } }));
    $$('[data-ckcopy]', view).forEach((b) => b.addEventListener('click', () => { const s = sets.find((x) => x.id === b.dataset.ckcopy); if (s) { st.edit = toEdit(s, true); st.editErr = ''; again(); } }));
    $$('[data-ckrm]', view).forEach((b) => b.addEventListener('click', async () => {
      const s = sets.find((x) => x.id === b.dataset.ckrm); if (!s) return;
      if (!confirm(`Delete the check set "${s.name}"?\n\nIts saved run is deleted too.`)) return;
      const r = await api('api/livechecks', { action: 'delete', id: s.id });
      if (!(r && r.ok)) st.msg = (r && r.error) || 'The check set was not deleted.';
      if (st.view === s.id) st.view = '';
      again();
    }));
    if (E) {
      on('#ckSetName', 'input', (e) => { E.name = e.target.value; });
      $$('[data-cf]', view).forEach((el) => {
        const ci = +el.dataset.ci, k = el.dataset.cf;
        el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', () => {
          if (k === 't') { const old = E.checks[ci]; E.checks[ci] = { ...chkNew(el.value), id: '', label: '', op: old.op, v: old.v }; again(); return; }
          E.checks[ci][k] = el.value;
          if (k === 'op') again();
        });
      });
      $$('[data-ckdel]', view).forEach((b) => b.addEventListener('click', () => { E.checks.splice(+b.dataset.ckdel, 1); if (!E.checks.length) E.checks.push(chkNew('reg')); again(); }));
      on('#ckAdd', 'click', () => { if (E.checks.length >= 12) { st.editErr = 'A check set takes 12 checks at most.'; } else { E.checks.push(chkNew('reg')); st.editErr = ''; } again(); });
      on('#ckCancel', 'click', () => { st.edit = null; st.editErr = ''; again(); });
      on('#ckSave', 'click', async () => {
        const r = await api('api/livechecks', { action: 'save', set: E });
        if (r && r.ok) { st.edit = null; st.editErr = ''; } else st.editErr = (r && r.error) || 'The check set was not saved.';
        again();
      });
    }
    // The results.
    on('#ckRun', 'change', (e) => { st.view = e.target.value; st.open = {}; st.filter = 'all'; again(); });
    on('#ckFilter', 'change', (e) => { st.filter = e.target.value; again(); });
    on('#ckQ', 'change', (e) => { st.q = e.target.value; again(); });
    on('#ckMore', 'click', () => { st.limit += 300; again(); });
    $$('[data-ckf]', view).forEach((el) => { const t = () => { st.filter = st.filter === el.dataset.ckf ? 'all' : el.dataset.ckf; again(); }; el.addEventListener('click', t); el.addEventListener('keydown', (e) => { if (e.key === 'Enter') t(); }); });
    on('#ckCopy', 'click', () => copyNames(rows.map((r) => r.n), $('#ckCopyMsg', view)));
    const passText = (p) => ({ pass: 'Pass', fail: 'Fail', na: 'Could not read' }[p] || '');
    on('#ckCsv', 'click', () => {
      const head = ['Device', 'Answer', 'Reason', 'Address', 'Windows', 'Failed checks'];
      if (isHealth) head.push('Problem', 'Code', 'What to try');
      for (const c of checks) { head.push(c.label); if (c.op) head.push(`${c.label}: result`); }
      const out = rows.map((r) => { const line = [r.n, r.health || CHK_STATUS[r.status] || r.status, r.why || '', r.ip || '', r.os || '', r.status === 'ok' && hasRule ? r.fail || 0 : '']; if (isHealth) line.push(r.prob || '', r.code || '', r.fix || ''); for (const c of checks) { const x = (r.c || []).find((y) => y.id === c.id) || {}; line.push(x.err ? 'Could not read' : String(x.val == null ? '' : x.val)); if (c.op) line.push(passText(x.pass)); } return line; });
      csvDownload(`custom-checks-${today}.csv`, head, out);
    });
    on('#ckFix', 'click', () => {
      const out = R.filter((r) => r.status === 'ok' && r.fail).sort((a, b) => (a.prob || '').localeCompare(b.prob || '') || a.n.localeCompare(b.n)).map((r) => [r.n, r.health || '', r.prob || '', r.pstep || '', r.code || '', r.fix || '', r.ip || '']);
      csvDownload(`wmi-fix-list-${today}.csv`, ['Device', 'State', 'Problem', 'Failed step', 'Code', 'What to try', 'Address'], out);
    });
    on('#ckCsvAll', 'click', async () => {
      let all = null; try { all = await fetch(`api/livechecks?set=${encodeURIComponent(C.shown)}&all=1`, { cache: 'no-store' }).then((r) => r.json()); } catch (e) { all = null; }
      if (!all || !all.ok) { st.msg = 'The answers could not be loaded.'; again(); return; }
      const keep = new Set(rows.map((r) => r.n.toLowerCase())); const out = [];
      for (const d of all.details || []) {
        if (!keep.has(String(d.n).toLowerCase())) continue;
        for (const c of checks) { const x = (d.checks || []).find((y) => y.id === c.id); if (!x) continue; const base = [d.n, c.label, String(x.val || ''), passText(x.pass), x.err || '']; if ((x.rows || []).length) for (const l of x.rows) out.push([...base, String(l)]); else out.push([...base, '']); }
      }
      out.sort((a, b) => a[0].localeCompare(b[0]));
      csvDownload(`custom-checks-lines-${today}.csv`, ['Device', 'Check', 'Answer', 'Result', 'Error', 'Line'], out);
    });
    $$('[data-ckdev]', view).forEach((tr) => {
      const t = async () => {
        const n = tr.dataset.ckdev; st.open[n] = !st.open[n];
        const r = R.find((x) => x.n === n);
        if (st.open[n] && r && r.status === 'ok' && checks.length && !st.det[dkey(n)]) {
          again();
          let d = null; try { d = await fetch(`api/livechecks?set=${encodeURIComponent(C.shown)}&device=${encodeURIComponent(n)}`, { cache: 'no-store' }).then((x) => x.json()); } catch (e) { d = null; }
          st.det[dkey(n)] = d && d.ok ? d.detail : { error: (d && d.error) || 'The answer could not be loaded.' };
        }
        again();
      };
      tr.addEventListener('click', t); tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') t(); });
    });
    // While a run is going, refresh. Not while you type, so the cursor stays where it is.
    if (running) {
      const tick = () => {
        if (route().tab !== 'checks') return;
        const a = document.activeElement;
        if (a && view.contains(a) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) { chkTimer = setTimeout(tick, 1500); return; }
        renderChecks(view);
      };
      chkTimer = setTimeout(tick, 1500);
    }
  }
  async function renderApi(view) {
    if (!SERVER) { view.innerHTML = '<div class="card welcome"><h1>The API needs the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder.</p></div>'; return; }
    view.innerHTML = '<div class="card empty">Loading...</div>';
    const load = async () => { try { APIS = await fetch('api/apistatus', { cache: 'no-store' }).then((r) => r.json()); } catch (e) { APIS = null; } };
    await load();
    if (!APIS || !APIS.ok) { view.innerHTML = '<div class="card empty">Could not load the API status. Reload the page.</div>'; return; }
    const st = state.api;
    const draw = () => {
      const A = APIS;
      const base = A.address, mcp = base + '/mcp', key = st.newKey || 'YOUR_KEY';
      const hdr = `Bearer ${key}`, js = (o) => JSON.stringify(o, null, 2), plain = { url: mcp, headers: { Authorization: hdr } };
      const bridge = { command: 'powershell', args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\\Tools\\mcp-bridge.ps1'], env: { BWS_URL: mcp, BWS_KEY: key } };
      // For each AI tool: where the text goes, the text, and whether it needs the bridge file.
      const AI = {
        claude: ['Run this once in a terminal:', `claude mcp add --transport http bworld-secure ${mcp} --header "Authorization: ${hdr}"`],
        desktop: ['Open Settings, then Developer, then Edit Config. Add this, save, and start Claude Desktop again:', js({ mcpServers: { 'bworld-secure': bridge } }), true],
        vscode: ['Put this in the file .vscode/mcp.json, or in your user MCP settings:', js({ servers: { 'bworld-secure': { type: 'http', ...plain } } })],
        cursor: ['Put this in the file .cursor/mcp.json of your project, or of your user folder:', js({ mcpServers: { 'bworld-secure': plain } })],
        windsurf: ['Open the Windsurf settings, find MCP servers, and select the option to edit the file mcp_config.json. Add this:', js({ mcpServers: { 'bworld-secure': { serverUrl: mcp, headers: { Authorization: hdr } } } })],
        cline: ['In Cline, open MCP Servers, then Configure. Add this to the file it opens:', js({ mcpServers: { 'bworld-secure': { type: 'streamableHttp', ...plain } } })],
        gemini: ['Put this in the file settings.json, in the .gemini folder of your user folder:', js({ mcpServers: { 'bworld-secure': { httpUrl: mcp, headers: { Authorization: hdr } } } })],
        lmstudio: ['In LM Studio, open the Program tab, select Install, then Edit mcp.json. Add this:', js({ mcpServers: { 'bworld-secure': plain } })],
        http: ['Look for "add an MCP server" or "custom connector", and fill in:', `Address:  ${mcp}\nHeader:   Authorization: ${hdr}\nKind:     HTTP (also called Streamable HTTP)`],
        stdio: ['Use this where the tool asks for a command, or add it to its MCP settings file:', js({ mcpServers: { 'bworld-secure': bridge } }), true],
        node: ['It needs Node.js on that computer. Add this to the MCP settings file of the tool:', js({ mcpServers: { 'bworld-secure': { command: 'npx', args: ['-y', 'mcp-remote', mcp, '--header', 'Authorization:${AUTH_HEADER}'], env: { AUTH_HEADER: hdr } } } })],
        openapi: ['Add an OpenAPI tool server or a custom connector. In Open WebUI, that is under Settings, then External Tools. Fill in:', `Address:        ${base}\nDescription:    ${base}/openapi.json\nSign-in:        Bearer\nKey:            ${key}`],
      };
      if (!AI[st.tool]) st.tool = 'claude';
      const snips = {
        ai: AI[st.tool][1],
        curl: `curl -H "Authorization: Bearer ${key}" "${base}/v1/summary"`,
        ps: `$key = '${key}'\nInvoke-RestMethod -Uri '${base}/v1/fixfirst?limit=5' -Headers @{ Authorization = "Bearer $key" }`,
        csv: `${base}/v1/devices?format=csv&limit=5000`,
      };
      const snip = (id) => `<div class="snip"><pre class="log" id="snip-${id}">${esc(snips[id])}</pre><button class="ghost small" type="button" data-copy="${id}">Copy</button></div>`;
      const state1 = !A.enabled ? ['Off', 'muted'] : A.running ? [A.network ? 'On, answers on the network' : 'On, answers on this computer only', 'ok-text'] : ['Switched on, but not running', 'bad-text'];
      const keyRows = (A.apiKeys || []).map((k) => `<tr><td><b>${esc(k.name)}</b></td><td><select data-keynames="${esc(k.id)}" data-keyname="${esc(k.name)}" aria-label="Device and user names for ${esc(k.name)}"><option value="1" ${k.mask ? 'selected' : ''}>Masked names</option><option value="0" ${k.mask ? '' : 'selected'}>Real names</option></select></td><td>${esc((k.areas || []).map((a) => (API_AREAS.find((x) => x[0] === a) || [a, a])[1]).join(', '))}</td>
        <td class="nowrap">${esc(String(k.created || '').slice(0, 10))}</td><td class="nowrap">${k.lastUsed ? esc(new Date(k.lastUsed).toLocaleString()) : 'Never'}</td><td><button class="ghost small" type="button" data-keydel="${esc(k.id)}" data-keyname="${esc(k.name)}">Remove</button></td></tr>`).join('');
      const tools = (A.tools || []).map((t) => `<tr><td class="mono">${esc(t.name)}</td><td class="mono">${esc(t.path)}</td><td>${esc(t.desc)}</td><td>${esc((API_AREAS.find((x) => x[0] === t.area) || [0, t.area])[1])}</td></tr>`).join('');
      const recent = (A.recent || []).map((l) => l.split('\t')).filter((p) => p.length >= 5).map((p) => `<tr><td class="nowrap">${esc(new Date(p[0]).toLocaleString())}</td><td>${p[1] === '200' || p[1] === '202' ? 'OK' : `<b class="bad">${esc(p[1])}</b>`}</td><td>${esc(p[2])}</td><td class="mono">${esc(p[3])}</td><td>${esc(p[4])}</td></tr>`).join('');
      view.innerHTML = `
        <div class="card api-hero">
          <h1>API and MCP</h1>
          <p>Lets your other tools and your AI assistant read Bworld Secure data. It is read-only: nothing here can change a setting, a device or a deployment.</p>
          <table class="api-two"><tbody>
            <tr><th>API</th><td>For tools such as Power BI, Excel, a SIEM or your own scripts. They ask for a list and get JSON or CSV.</td></tr>
            <tr><th>MCP</th><td>For AI assistants. You ask a question in plain words, and the assistant gets the answer from here.</td></tr>
          </tbody></table>
          <dl class="kv api-kv">
            <dt>Status</dt><dd id="apiState" class="${state1[1]}">${state1[0]}</dd>
            ${A.enabled ? `<dt>Address</dt><dd><code class="cmd" id="apiAddr">${esc(base)}</code> <button class="ghost small" type="button" data-copytext="${esc(base)}">Copy</button> <a href="${esc(base)}/" target="_blank" rel="noopener">Open the help page</a></dd>
            <dt>MCP address</dt><dd><code class="cmd">${esc(mcp)}</code> <button class="ghost small" type="button" data-copytext="${esc(mcp)}">Copy</button></dd>` : ''}
          </dl>
          ${A.enabled && A.error ? `<div class="warn-card card"><b>The API is not running.</b> ${esc(A.error)}</div>` : ''}
          ${!A.enabled ? `<ol class="steps"><li>Open <a href="#/settings">Settings</a> and find <b>API and MCP</b>.</li><li>Tick <b>Switch on the API and MCP address</b> and select <b>Save</b>. It starts on this computer only.</li><li>Come back here and make a key.</li><li>To let other computers use it, tick <b>Answer on the network</b> and select <b>Set up the network address</b>.</li></ol>` : ''}
          ${A.enabled && A.network && A.hasCert ? '<p>Other computers must trust the certificate of this server. <a href="api/apicert">Download the certificate</a> and add it to their trusted root certificates. A certificate from your own certificate authority needs no such step.</p>' : ''}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Keys</h2><span class="sub">Each tool or person gets its own key. Remove a key to cut off that tool only.</span></div>
          ${st.newKey ? `<div class="card api-newkey"><b>Copy this key now. It is not shown again.</b><div class="snip"><pre class="log" id="apiNewKey">${esc(st.newKey)}</pre><button class="primary" type="button" data-copytext="${esc(st.newKey)}">Copy the key</button></div><div class="muted">The examples below now hold this key, ready to copy.</div></div>` : ''}
          ${keyRows ? `<table class="data" id="apiKeys"><thead><tr><th>Name</th><th>Device and user names</th><th>May read</th><th>Made</th><th>Last used</th><th></th></tr></thead><tbody>${keyRows}</tbody></table>` : '<div class="muted">No keys yet.</div>'}
          <form class="api-form" id="apiKeyForm">
            <label>Name of the tool or person <input id="apiKeyName" type="text" maxlength="60" placeholder="Power BI report" value="${esc(st.keyName)}"></label>
            <label class="check"><input type="checkbox" id="apiKeyMask" ${st.keyMask ? 'checked' : ''}> Mask device and user names</label>
            <span class="api-areas">May read: ${API_AREAS.map(([a, l]) => `<label class="check"><input type="checkbox" data-area="${a}" ${st.keyAreas.includes(a) ? 'checked' : ''}> ${l}</label>`).join(' ')}</span>
            <button class="primary" id="apiKeyGo" type="submit">Make a key</button>
          </form>
          <div class="bad-text" id="apiKeyErr" aria-live="polite">${esc(st.err)}</div>
          <p class="muted">Pick <b>Masked names</b> or <b>Real names</b> for each key, and change it in the list at any time. It works at once. Keep masked names for an AI assistant in the cloud: what the assistant reads goes to its provider. Masked names look like device-1a2b3c4d5e, and you can look up the real name below.</p>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Connect an AI assistant (MCP)</h2><span class="sub">The assistant must run on a computer that can reach the address above.</span></div>
          <div class="actions al-filters"><label>Your AI tool <select id="apiTool">${AI_TOOLS.map(([v, l]) => `<option value="${v}" ${st.tool === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label></div>
          ${AI[st.tool][2] ? '<p id="apiBridge">First <a href="api/apibridge">download the bridge file</a> and save it as <span class="mono">C:\\Tools\\mcp-bridge.ps1</span> on the computer with the AI tool. Use another folder if you like, and change the path below to match.</p>' : ''}
          <p>${esc(AI[st.tool][0])}</p>${snip('ai')}
          <p>Then ask, for example: <i>Which servers still have a known exploited vulnerability?</i> or <i>What should we patch first this week?</i></p>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Use the API</h2><span class="sub">Send the key in the header "Authorization: Bearer". Add format=csv to a list for a CSV file.</span></div>
          <details open><summary>Command line</summary>${snip('curl')}</details>
          <details><summary>PowerShell</summary>${snip('ps')}</details>
          <details><summary>Power BI or Excel</summary><ol class="steps"><li>Select <b>Get Data</b>, then <b>Web</b>, then <b>Advanced</b>.</li><li>Paste this address:${snip('csv')}</li><li>Under <b>HTTP request header parameters</b>, add <span class="mono">Authorization</span> with the value <span class="mono">Bearer ${esc(key)}</span>.</li></ol></details>
          ${tools ? `<table class="data" id="apiTools" style="margin-top:12px"><thead><tr><th>MCP tool</th><th>API path</th><th>What it answers</th><th>The key must allow</th></tr></thead><tbody>${tools}</tbody></table>` : ''}
          ${A.enabled ? `<p><a href="${esc(base)}/openapi.json" target="_blank" rel="noopener">OpenAPI description</a>, for tools that build a connector from it.</p>` : ''}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Find the real name</h2><span class="sub">For a masked name from an answer.</span></div>
          <form class="actions al-filters" id="apiMaskForm"><input id="apiMask" type="search" placeholder="device-1a2b3c4d5e" value="${esc(st.mask)}" aria-label="Masked name"><button class="ghost" type="submit">Find</button><span id="apiMaskRes" aria-live="polite">${st.maskRes}</span></form>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Recent requests</h2><span class="sub">The last 25. Every request is written to the file data\\api-requests.log.</span><span class="spacer"></span><button class="ghost small" type="button" id="apiReload">Refresh</button></div>
          ${recent ? `<table class="data" id="apiRecent"><thead><tr><th>When</th><th>Result</th><th>Who</th><th>From</th><th>What</th></tr></thead><tbody>${recent}</tbody></table>` : '<div class="muted">No requests yet.</div>'}
        </div>`;
      $$('[data-copy]', view).forEach((b) => b.addEventListener('click', () => copyText(snips[b.dataset.copy], b)));
      $$('[data-copytext]', view).forEach((b) => b.addEventListener('click', () => copyText(b.dataset.copytext, b)));
      $('#apiReload', view).addEventListener('click', async () => { await load(); if (APIS && APIS.ok) draw(); });
      $('#apiKeyForm', view).addEventListener('submit', async (ev) => {
        ev.preventDefault();
        st.keyName = $('#apiKeyName', view).value.trim(); st.keyMask = $('#apiKeyMask', view).checked;
        st.keyAreas = $$('[data-area]', view).filter((c) => c.checked).map((c) => c.dataset.area);
        const r = await api('api/apikeys', { action: 'create', name: st.keyName, mask: st.keyMask, areas: st.keyAreas });
        if (r && r.ok) { st.newKey = r.key; st.err = ''; st.keyName = ''; APIS.apiKeys = r.apiKeys; } else { st.err = (r && r.error) || 'The key was not made.'; }
        draw();
      });
      $('#apiTool', view).addEventListener('change', (ev) => { st.tool = ev.target.value; draw(); });
      $$('[data-keynames]', view).forEach((sel) => sel.addEventListener('change', async () => {
        const mask = sel.value === '1';
        if (!mask && !confirm(`Give real device and user names to "${sel.dataset.keyname}"? If this is an AI assistant, those names go to its provider.`)) { draw(); return; }
        const r = await api('api/apikeys', { action: 'names', id: sel.dataset.keynames, mask });
        if (r && r.ok) { APIS.apiKeys = r.apiKeys; st.err = ''; } else { st.err = (r && r.error) || 'The key was not changed.'; }
        draw();
      }));
      $$('[data-keydel]', view).forEach((b) => b.addEventListener('click', async () => {
        if (!confirm(`Remove the key "${b.dataset.keyname}"? The tool that uses it stops working.`)) return;
        const r = await api('api/apikeys', { action: 'remove', id: b.dataset.keydel });
        if (r && r.ok) { APIS.apiKeys = r.apiKeys; st.err = ''; } else { st.err = (r && r.error) || 'The key was not removed.'; }
        draw();
      }));
      $('#apiMaskForm', view).addEventListener('submit', async (ev) => {
        ev.preventDefault();
        st.mask = $('#apiMask', view).value.trim();
        let r = null;
        try { r = await fetch('api/apimask?id=' + encodeURIComponent(st.mask), { cache: 'no-store' }).then((x) => x.json()); } catch (e) { r = null; }
        st.maskRes = r && r.ok ? `<b>${esc(r.name)}</b>` : `<span class="bad-text">${esc((r && r.error) || 'Could not look it up.')}</span>`;
        draw();
      });
    };
    draw();
  }
  async function renderCode(view) {
    if (!SERVER) { view.innerHTML = '<div class="card welcome"><h1>Code scan needs the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder.</p></div>'; return; }
    view.innerHTML = '<div class="card empty">Loading the code scan...</div>';
    try { CODE = await fetch('api/code', { cache: 'no-store' }).then((r) => r.json()); } catch (e) { CODE = null; }
    if (!CODE) { view.innerHTML = '<div class="card empty">Could not load the code scan. Reload the page.</div>'; return; }
    const howto = `<ol class="steps"><li>Open <a href="#/settings">Settings</a> and find <b>Code scan</b>. Switch it on and fill in the kit folder, a shared folder that people can read.</li>
      <li>Select <b>Run now</b>. The run downloads the library advisories and writes the kit.</li>
      <li>People open the kit folder and start <b>Scan my code.cmd</b>. They pick their project folder and get a report with the fixes.</li>
      <li>To check every computer, run ${cmd('powershell -ExecutionPolicy Bypass -File "\\\\server\\share\\CodeScan\\Scan-Code.ps1" -Discover -Quiet')} with your deployment tool. It finds the projects on that computer.</li>
      <li>The results come back with the next run and show on this page.</li></ol>`;
    if (CODE.none) { view.innerHTML = `<div class="card welcome"><h1>Code scan</h1><p>Checks the libraries in your people's own code projects for known vulnerabilities, malicious packages, and passwords left in the code.</p>${howto}</div>`; return; }
    const P = codeModel();
    const st = state.code;
    if (st.libGen !== CODE.generated) { st.libRes = null; st.libErr = ''; }
    const approved = CODE.approved || [];
    const byI = new Map(P.filter((p) => p.i >= 0).map((p) => [p.i, p]));
    const fileSafe = (s) => String(s).replace(/[^A-Za-z0-9._-]+/g, '_');
    const projLibs = async (i) => { const r = await fetch(`api/code/libs?project=${i}`, { cache: 'no-store' }).then((x) => x.json()); if (!r.ok) throw new Error(r.error || 'failed'); return r.items || []; };
    // One row for each library version and project that uses it.
    const libRows = () => {
      const out = [];
      for (const it of (st.libRes || {}).items || []) for (const i of it.p || []) { const p = byI.get(i); if (p) out.push({ it, p }); }
      return out;
    };
    const draw = () => {
      const q = st.q.trim().toLowerCase();
      const rows = P.filter((p) => (!st.only || p.risk > 0) && (st.where === 'all' || (st.where === 'out' ? p.out : !p.host)) && (!q || `${p.name} ${p.computer} ${p.owner} ${p.remote} ${p.libs.map((l) => l.pkg).join(' ')}`.toLowerCase().includes(q)));
      const sum = (f) => P.reduce((n, p) => n + f(p), 0);
      const computers = new Set(P.map((p) => p.computer)).size;
      const hosts = new Map();
      for (const p of P) { const h = p.host || (p.git ? 'Git, not pushed anywhere' : 'No source control'); const e = hosts.get(h) || { n: 0, out: 0 }; e.n++; if (p.out) e.out++; hosts.set(h, e); }
      const hostChips = Array.from(hosts.entries()).sort((a, b) => b[1].n - a[1].n).map(([h, e]) => `<span class="chip${e.out ? ' chip-bad' : ''}">${esc(h)}: <b>${fmt(e.n)}</b>${e.out ? `, ${fmt(e.out)} not approved` : ''}</span>`).join(' ');
      const nOut = P.filter((p) => p.out).length;
      const L = libRows();
      const libItems = (st.libRes || {}).items || [];
      const noList = P.filter((p) => p.deps && !p.ln).length;
      const libBody = L.slice(0, 300).map((r) => `<tr><td><b>${esc(r.it.name)}</b> <span class="muted">${esc(r.it.eco)}</span></td><td>${esc(r.it.ver)}</td><td>${esc(r.p.name)}</td><td>${esc(r.p.computer)}</td><td>${esc(r.p.owner)}</td></tr>`).join('');
      const libSum = !st.libRes ? '' : !libItems.length ? 'No project uses a library with that name.'
        : `${fmt(new Set(L.map((r) => r.p.i)).size)} projects on ${fmt(new Set(L.map((r) => r.p.computer)).size)} computers use it, in ${fmt(libItems.length)} ${libItems.length === 1 ? 'version' : 'versions'}.${st.libRes.more ? ' There are more. Type more of the name.' : ''}${L.length > 300 ? ` The first 300 rows show. The CSV has all ${fmt(L.length)}.` : ''}`;
      const num = (n, bad) => (n ? `<b class="${bad ? 'bad' : ''}">${fmt(n)}</b>` : '0');
      const detail = (p) => {
        const libs = p.libs.slice().sort((a, b) => CODE_SEV.indexOf(a.sev) - CODE_SEV.indexOf(b.sev) || b.kev - a.kev || a.pkg.localeCompare(b.pkg));
        const lrows = libs.map((l) => `<tr><td>${sevHtml(l.sev === 'Malware' ? 'Critical' : l.sev).replace('>Critical<', `>${l.sev === 'Malware' ? 'Malicious' : 'Critical'}<`)}</td><td><b>${esc(l.pkg)}</b> <span class="muted">${esc(l.eco)}</span></td><td>${esc(l.ver)}</td>
          <td>${l.mal ? 'Remove it now. Change every password and key this computer used.' : l.fix ? `Update to <b>${esc(l.fix)}</b> or later${l.nofix ? '. Some advisories list no fix.' : ''}` : 'No fixed version is listed. Look for another library.'}</td>
          <td>${l.mal ? esc(l.ids[0] || '') : `${fmt(l.n)} ${l.n === 1 ? 'advisory' : 'advisories'}${l.kev ? `, <b class="bad">${fmt(l.kev)} known exploited</b>` : ''} <span class="muted">${esc(l.ids.slice(0, 3).join(', '))}${l.ids.length > 3 ? ' ...' : ''}</span>`}</td><td class="muted">${esc(l.file)}</td></tr>`).join('');
        const srows = p.secrets.map((s) => `<tr><td>${sevHtml('High').replace('>High<', '>Secret<')}</td><td><b>${esc(s.sum)}</b></td><td></td><td>Take it out of the code, and change that password or key.</td><td></td><td class="muted">${esc(s.file)} line ${fmt(s.line)}</td></tr>`).join('');
        return `<div class="code-detail"><div class="muted">${esc(p.path)}${p.remote ? ` · pushed to ${esc(p.remote)}` : ''} · scanned as ${esc(p.user)}</div>
          ${p.out ? `<div><b class="bad">Not an approved place:</b> ${esc(p.outAt)}. Move this project to an approved place.</div>` : ''}
          ${p.ln ? `<div class="actions"><button class="ghost small" type="button" data-liblist="${p.i}">Download all ${fmt(p.ln)} libraries (CSV)</button><button class="ghost small" type="button" data-sbom="${p.i}">Download SBOM (CycloneDX)</button></div>` : ''}
          ${lrows || srows ? `<table class="data plan"><thead><tr><th>Severity</th><th>Library</th><th>Version</th><th>What to do</th><th>Why</th><th>Where</th></tr></thead><tbody>${lrows}${srows}</tbody></table>` : '<div class="muted">Nothing found in this project.</div>'}</div>`;
      };
      const body = rows.slice(0, st.limit).map((p, i) => `<tr data-code="${i}" class="code-row"><td><b>${esc(p.name)}</b></td><td>${esc(p.computer)}</td><td>${esc(p.owner)}</td><td>${p.out ? `<b class="bad" title="Not an approved place">${esc(p.host)}</b>` : esc(p.host || (p.git ? 'Not pushed' : 'No source control'))}</td>
        <td class="num">${fmt(p.deps)}</td><td class="num">${num(p.c.mal, true)}</td><td class="num">${num(p.c.kev, true)}</td><td class="num">${num(p.c.Critical)}</td><td class="num">${num(p.c.High)}</td><td class="num">${num(p.c.other)}</td><td class="num">${num(p.c.sec, true)}</td>
        <td class="nowrap">${esc(String(p.at || '').slice(0, 10))}</td></tr>${st.open === p.computer + '|' + p.path ? `<tr class="code-open"><td colspan="12">${detail(p)}</td></tr>` : ''}`).join('');
      const ecoN = Object.values(CODE.ecos || {}).filter((e) => e && e.rows).length;
      view.innerHTML = `
        ${(CODE.notes || []).length ? `<div class="card warn-card">${CODE.notes.map((n) => `<div>${esc(n)}</div>`).join('')}</div>` : ''}
        <div class="tiles">
          <div class="tile"><div class="label">Projects</div><div class="value">${fmt(P.length)}</div><div class="delta">On ${fmt(computers)} ${computers === 1 ? 'computer' : 'computers'}</div></div>
          <div class="tile"><div class="label">Malicious packages</div><div class="value">${fmt(sum((p) => p.c.mal))}</div><div class="delta ${sum((p) => p.c.mal) ? 'bad' : ''}">Remove these first</div></div>
          <div class="tile"><div class="label">Libraries with a known exploited CVE</div><div class="value">${fmt(sum((p) => p.c.kev))}</div><div class="delta">In ${fmt(P.filter((p) => p.c.kev).length)} projects</div></div>
          <div class="tile"><div class="label">Other vulnerable libraries</div><div class="value">${fmt(sum((p) => p.c.vuln - p.c.kev))}</div><div class="delta">${fmt(sum((p) => p.c.Critical))} critical, ${fmt(sum((p) => p.c.High))} high</div></div>
          <div class="tile"><div class="label">Passwords or keys in the code</div><div class="value">${fmt(sum((p) => p.c.sec))}</div><div class="delta">In ${fmt(P.filter((p) => p.c.sec).length)} projects</div></div>
          ${approved.length ? `<div class="tile"><div class="label">Pushed to a place that is not approved</div><div class="value">${fmt(nOut)}</div><div class="delta ${nOut ? 'bad' : ''}">${nOut ? `On ${fmt(new Set(P.filter((p) => p.out).map((p) => p.computer)).size)} ${new Set(P.filter((p) => p.out).map((p) => p.computer)).size === 1 ? 'computer' : 'computers'}` : 'All in approved places'}</div></div>` : ''}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Find a library</h2><span class="sub">Shows every project that uses it. Add a version to narrow it, such as lodash 4.17.</span></div>
          <form class="actions al-filters" id="cdLibForm">
            <input id="cdLib" type="search" placeholder="Library name, such as log4j-core" value="${esc(st.lib)}" aria-label="Library name">
            <button class="primary" id="cdLibGo" type="submit">Find</button>
            <span class="spacer"></span>
            ${L.length ? '<button class="ghost" id="cdLibCopy" type="button">Copy computer names</button><button class="ghost" id="cdLibCsv" type="button">Download CSV</button>' : ''}
          </form>
          <div class="${st.libErr ? 'bad-text' : 'muted'}" id="cdLibMsg">${esc(st.libErr || libSum)}</div>
          ${L.length ? `<table class="data" id="cdLibTable"><thead><tr><th>Library</th><th>Version</th><th>Project</th><th>Computer</th><th>Owner</th></tr></thead><tbody>${libBody}</tbody></table>` : ''}
          ${noList ? `<div class="muted">${fmt(noList)} ${noList === 1 ? 'project has' : 'projects have'} no library list yet. They get one at the next scan with the current kit.</div>` : ''}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Code projects</h2><span class="sub">${fmt(rows.length)} shown of ${fmt(P.length)}.${CODE.packMade ? ` Library advisories from ${esc(String(CODE.packMade).slice(0, 10))}, ${fmt(ecoN)} package systems.` : ''}</span></div>
          <div class="res-sum">Where the code is kept: ${hostChips || 'no projects yet'}${approved.length ? ` <span class="muted">Approved: ${esc(approved.join(', '))}</span>` : ' <a href="#/settings">Name your approved places</a> to flag code that is pushed anywhere else.'}</div>
          <div class="actions al-filters">
            <input id="cdQ" type="search" placeholder="Search project, computer, owner or library" value="${esc(st.q)}" aria-label="Search code projects">
            <label class="check"><input type="checkbox" id="cdOnly" ${st.only ? 'checked' : ''}> Only projects with something to fix</label>
            <select id="cdWhere" aria-label="Where the code is kept"><option value="all">Kept anywhere</option>${approved.length ? `<option value="out" ${st.where === 'out' ? 'selected' : ''}>Not in an approved place</option>` : ''}<option value="none" ${st.where === 'none' ? 'selected' : ''}>Not pushed anywhere</option></select>
            <span class="spacer"></span>
            <button class="ghost" id="cdCsv" type="button" ${P.length ? '' : 'disabled'}>Download CSV</button>
          </div>
          ${rows.length ? `<table class="data" id="cdTable"><thead><tr><th>Project</th><th>Computer</th><th>Owner</th><th>Kept at</th><th class="num">Libraries</th><th class="num">Malicious</th><th class="num">Known exploited</th><th class="num">Critical</th><th class="num">High</th><th class="num">Other</th><th class="num">Secrets</th><th>Scanned</th></tr></thead><tbody>${body}</tbody></table>
            ${rows.length > st.limit ? `<div class="actions"><button class="ghost" id="cdMore" type="button">Show more (${fmt(rows.length - st.limit)} left)</button></div>` : ''}`
            : `<div class="empty">${P.length ? 'No project matches. Clear the search, or untick the box.' : 'No results yet.'}</div>${P.length ? '' : howto}`}
        </div>`;
      $('#cdQ', view).addEventListener('input', (ev) => { st.q = ev.target.value; clearTimeout(st.t); st.t = setTimeout(() => { draw(); const el = $('#cdQ', view); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }, 250); });
      $('#cdOnly', view).addEventListener('change', (ev) => { st.only = ev.target.checked; draw(); });
      $('#cdWhere', view).addEventListener('change', (ev) => { st.where = ev.target.value; draw(); });
      $('#cdLibForm', view).addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const text = $('#cdLib', view).value.trim();
        st.lib = text; st.libErr = ''; st.libRes = null;
        if (text.length < 2) { st.libErr = 'Type at least 2 letters of the library name.'; draw(); return; }
        $('#cdLibMsg', view).textContent = 'Searching...';
        try {
          const r = await fetch('api/code/libs?q=' + encodeURIComponent(text), { cache: 'no-store' }).then((x) => x.json());
          if (r.ok) { st.libRes = r; st.libGen = CODE.generated; } else st.libErr = r.error || 'Could not search.';
        } catch (e) { st.libErr = 'Could not search. Reload the page.'; }
        draw();
      });
      if ($('#cdLibCsv', view)) $('#cdLibCsv', view).addEventListener('click', () => csvDownload(`library-${fileSafe(st.lib)}-${today}.csv`, ['Library', 'Package system', 'Version', 'Project', 'Computer', 'Owner', 'Folder', 'Kept at'], L.map((r) => [r.it.name, r.it.eco, r.it.ver, r.p.name, r.p.computer, r.p.owner, r.p.path, r.p.remote])));
      if ($('#cdLibCopy', view)) $('#cdLibCopy', view).addEventListener('click', () => copyNames(L.map((r) => r.p.computer), $('#cdLibMsg', view)));
      $$('[data-liblist]', view).forEach((b) => b.addEventListener('click', async () => {
        const p = byI.get(+b.dataset.liblist);
        try { const items = await projLibs(p.i); csvDownload(`${fileSafe(p.name)}-libraries.csv`, ['Package system', 'Library', 'Version'], items.map((l) => [l.eco, l.name, l.ver])); } catch (e) { b.textContent = 'Could not load the list'; }
      }));
      $$('[data-sbom]', view).forEach((b) => b.addEventListener('click', async () => {
        const p = byI.get(+b.dataset.sbom);
        try {
          const items = await projLibs(p.i);
          const doc = { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, metadata: { timestamp: p.at, tools: [{ name: 'Bworld Secure code scan' }], component: { type: 'application', name: p.name } },
            components: items.map((l) => { const c = { type: 'library', name: l.name, version: l.ver }; const u = purl(l.eco, l.name, l.ver); if (u) c.purl = u; return c; }) };
          saveFile(`${fileSafe(p.name)}.cdx.json`, new Blob([JSON.stringify(doc, null, 1)], { type: 'application/json' }));
        } catch (e) { b.textContent = 'Could not load the list'; }
      }));
      $$('[data-code]', view).forEach((tr) => tr.addEventListener('click', () => { const p = rows[+tr.dataset.code]; const k = p.computer + '|' + p.path; st.open = st.open === k ? null : k; draw(); }));
      if ($('#cdMore', view)) $('#cdMore', view).addEventListener('click', () => { st.limit += 200; draw(); });
      $('#cdCsv', view).addEventListener('click', () => {
        const out = [];
        for (const p of P) {
          const ok = !approved.length || !p.remote ? '' : p.out ? 'No' : 'Yes';
          for (const l of p.libs) out.push([p.name, p.computer, p.owner, p.path, p.remote, ok, l.mal ? 'Malicious package' : 'Vulnerable library', l.sev, l.eco, l.pkg, l.ver, l.fix, l.kev ? 'Yes' : 'No', l.ids.join(' '), l.file]);
          for (const s of p.secrets) out.push([p.name, p.computer, p.owner, p.path, p.remote, ok, 'Password or key in the code', 'Secret', '', s.sum, '', '', '', '', `${s.file} line ${s.line}`]);
          if (p.out) out.push([p.name, p.computer, p.owner, p.path, p.outAt, 'No', 'Pushed to a place that is not approved', '', '', '', '', '', '', '', '']);
          if (!p.libs.length && !p.secrets.length && !p.out) out.push([p.name, p.computer, p.owner, p.path, p.remote, ok, 'Nothing found', '', '', '', '', '', '', '', '']);
        }
        csvDownload(`code-scan-${today}.csv`, ['Project', 'Computer', 'Owner', 'Folder', 'Kept at', 'Approved place', 'Finding', 'Severity', 'Package system', 'Library', 'Version', 'Update to', 'Known exploited', 'Advisories', 'Where'], out);
      });
    };
    draw();
  }

  // ------------------------------------------------------------------ alerts
  // What changed between runs, kept by the server. Marking an alert as handled changes only that list.
  let EVENTS = null;
  const AL_SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const AL_KIND = { 'kev-new': 'New known exploited', 'kev-added': 'Now known exploited', 'cve-new': 'New vulnerability', 'cve-fixed': 'Fixed', 'past-due': 'Past due', spike: 'Rise in devices', watch: 'Watched device', code: 'Code', source: 'Source not read', run: 'Run failed', start: 'Start', test: 'Test' };
  async function loadEvents() {
    if (!SERVER || !D) return;
    try { const r = await api('api/events' + (D.meta.demo ? '?demo=1' : '')); if (r && r.ok) EVENTS = r.items || []; } catch (e) { /* keep the list already shown */ }
  }
  const alertsOpen = () => (EVENTS || []).filter((e) => !e.ack && (e.sev === 'Critical' || e.sev === 'High')).length;
  // Watched devices: the name patterns of the last run, matched against the devices on the page.
  function watchedDevices() {
    const pats = (D.meta.watch || []).map((p) => new RegExp('^' + String(p).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i'));
    if (!pats.length) return { pats: 0, all: [], kev: [] };
    const gKev = M.groups.map((g) => { for (const c of g.ci) if (M.vulns[c].kev) return true; return false; });
    const all = [], kev = [];
    for (const d of M.devices) {
      if (d.stale || !pats.some((re) => re.test(d.n))) continue;
      all.push(d.i);
      if (d.g.some((g) => gKev[g])) kev.push(d.i);
    }
    return { pats: pats.length, all, kev };
  }
  async function renderAlerts(view) {
    if (!SERVER) { view.innerHTML = '<div class="card welcome"><h1>Alerts need the Bworld Secure window</h1><p>This page was opened as a file. Double-click <b>Start Bworld Secure.cmd</b> in the Bworld Secure folder.</p></div>'; return; }
    if (!EVENTS) { view.innerHTML = '<div class="card empty">Loading alerts...</div>'; await loadEvents(); renderTabs(); }
    if (!EVENTS) { view.innerHTML = '<div class="card empty">Could not load the alerts. Reload the page.</div>'; return; }
    const a = state.al;
    const W = watchedDevices();
    const draw = () => {
      const cut = a.days ? Date.now() - a.days * day : 0;
      const q = a.q.trim().toLowerCase();
      const rows = EVENTS.filter((e) => (a.acked || !e.ack) && (a.sev === 'all' || e.sev === a.sev) && (a.kind === 'all' || e.kind === a.kind)
        && (!cut || Date.parse(e.at) >= cut) && (!q || `${e.title} ${e.cve || ''} ${e.dev || ''}`.toLowerCase().includes(q)));
      const open = (s) => EVENTS.filter((e) => !e.ack && s.includes(e.sev)).length;
      const kinds = Array.from(new Set(EVENTS.map((e) => e.kind))).sort();
      const opt = (v, l, cur) => `<option value="${esc(v)}" ${String(v) === String(cur) ? 'selected' : ''}>${esc(l)}</option>`;
      const body = rows.slice(0, a.limit).map((e) => {
        const t = new Date(e.at);
        const link = e.cve && M.vIdx.has(e.cve) ? ` <a href="#/cve/${encodeURIComponent(e.cve)}">Open ${esc(e.cve)}</a>` : '';
        const who = e.ack ? `<div class="muted">Handled${e.ackBy ? ' by ' + esc(e.ackBy) : ''}${e.ackAt ? ' on ' + esc(new Date(e.ackAt).toLocaleDateString()) : ''}</div>` : '';
        return `<tr class="${e.ack ? 'al-done' : ''}"><td class="nowrap" title="${esc(t.toLocaleString())}">${esc(t.toLocaleDateString())} ${esc(t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }))}</td>
          <td>${sevHtml(e.sev)}</td><td>${esc(AL_KIND[e.kind] || e.kind)}</td><td class="title">${esc(e.title)}${link}${who}</td><td class="num">${e.n != null ? fmt(e.n) : ''}</td>
          <td>${ADMIN ? `<button class="ghost small" type="button" data-alack="${esc(e.id)}" data-un="${e.ack ? 1 : 0}">${e.ack ? 'Open again' : 'Mark as handled'}</button>` : (e.ack ? 'Handled' : '')}</td></tr>`;
      }).join('');
      view.innerHTML = `
        <div class="tiles">
          <div class="tile"><div class="label">Open: critical</div><div class="value">${fmt(open(['Critical']))}</div><div class="delta ${open(['Critical']) ? 'bad' : ''}">Not marked as handled</div></div>
          <div class="tile"><div class="label">Open: high</div><div class="value">${fmt(open(['High']))}</div><div class="delta">Not marked as handled</div></div>
          <div class="tile"><div class="label">Open: other</div><div class="value">${fmt(open(['Medium', 'Low', 'Info']))}</div><div class="delta">Medium, low and info</div></div>
          <div class="tile${W.kev.length ? ' link' : ''}" id="alWatch" ${W.kev.length ? 'tabindex="0" role="button"' : ''}><div class="label">Watched devices with a known exploited CVE</div><div class="value">${W.pats ? fmt(W.kev.length) : '-'}</div>
            <div class="delta">${W.pats ? `Of ${fmt(W.all.length)} watched devices` : 'Name your key servers in Settings > Alerts'}</div></div>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Alerts</h2><span class="sub">${fmt(rows.length)} shown of ${fmt(EVENTS.length)}. Each run adds what changed.</span></div>
          <div class="actions al-filters">
            <label for="alSev">Severity</label><select id="alSev">${opt('all', 'All', a.sev)}${AL_SEV.map((s) => opt(s, s, a.sev)).join('')}</select>
            <label for="alKind">Kind</label><select id="alKind">${opt('all', 'All', a.kind)}${kinds.map((k) => opt(k, AL_KIND[k] || k, a.kind)).join('')}</select>
            <label for="alDays">From</label><select id="alDays">${[[1, 'The last day'], [7, 'The last 7 days'], [30, 'The last 30 days'], [0, 'All']].map(([v, l]) => opt(v, l, a.days)).join('')}</select>
            <input id="alQ" type="search" placeholder="Search CVE, device or text" value="${esc(a.q)}" aria-label="Search alerts">
            <label class="check"><input type="checkbox" id="alAcked" ${a.acked ? 'checked' : ''}> Show handled</label>
            <span class="spacer"></span>
            <button class="ghost" id="alAckAll" type="button" ${rows.some((e) => !e.ack) ? '' : 'disabled'}>Mark all shown as handled</button>
            <button class="ghost" id="alCsv" type="button" ${rows.length ? '' : 'disabled'}>Download CSV</button>
          </div>
          ${rows.length ? `<table class="data plan" id="alTable"><thead><tr><th>Time</th><th>Severity</th><th>Kind</th><th>Alert</th><th class="num">Count</th><th></th></tr></thead><tbody>${body}</tbody></table>
            ${rows.length > a.limit ? `<div class="actions"><button class="ghost" id="alMore" type="button">Show more (${fmt(rows.length - a.limit)} left)</button></div>` : ''}`
            : `<div class="empty">${EVENTS.length ? 'No alert matches these filters.' : 'No alerts yet. The first run sets the starting point. Later runs report what changed.'}</div>`}
        </div>`;
      const set = (id, key, num) => $(id, view).addEventListener('change', (ev) => { a[key] = num ? +ev.target.value : ev.target.value; a.limit = 100; draw(); });
      set('#alSev', 'sev'); set('#alKind', 'kind'); set('#alDays', 'days', true);
      $('#alAcked', view).addEventListener('change', (ev) => { a.acked = ev.target.checked; draw(); });
      $('#alQ', view).addEventListener('input', (ev) => { a.q = ev.target.value; clearTimeout(a.t); a.t = setTimeout(() => { draw(); const el = $('#alQ', view); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }, 250); });
      const ack = async (ids, un) => {
        const r = await api('api/events', { action: un ? 'unack' : 'ack', ids, demo: !!D.meta.demo });
        if (r && r.ok) { EVENTS = r.items || []; renderTabs(); draw(); }
      };
      $$('[data-alack]', view).forEach((b) => b.addEventListener('click', () => ack([b.dataset.alack], b.dataset.un === '1')));
      $('#alAckAll', view).addEventListener('click', () => ack(rows.filter((e) => !e.ack).map((e) => e.id), false));
      $('#alCsv', view).addEventListener('click', () => csvDownload(`alerts-${today}.csv`, ['Time', 'Severity', 'Kind', 'Alert', 'CVE', 'Device', 'Count', 'Handled', 'Handled by'],
        rows.map((e) => [e.at, e.sev, AL_KIND[e.kind] || e.kind, e.title, e.cve || '', e.dev || '', e.n != null ? e.n : '', e.ack ? 'Yes' : 'No', e.ackBy || ''])));
      if ($('#alMore', view)) $('#alMore', view).addEventListener('click', () => { a.limit += 200; draw(); });
      const w = $('#alWatch', view);
      if (W.kev.length) { const go = () => showDevices('Watched devices with a known exploited CVE', W.kev); w.addEventListener('click', go); w.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') go(); }); }
    };
    draw();
  }

  // ------------------------------------------------------------------ help: set up the Azure app
  // A guide for the app registration that Intune and Defender use: what to ask the security team for,
  // the certificate, and where each value in Settings comes from. The request text follows the choices on the page.
  const HELP_CLOUDS = {
    Global: { label: 'Commercial', portal: 'entra.microsoft.com', hosts: ['login.microsoftonline.com', 'graph.microsoft.com'], defender: 'api.securitycenter.microsoft.com', blob: '*.blob.core.windows.net' },
    USGovGCC: { label: 'US Government GCC', portal: 'entra.microsoft.com', hosts: ['login.microsoftonline.com', 'graph.microsoft.com'], defender: 'api-gcc.securitycenter.microsoft.us', blob: '*.blob.core.windows.net' },
    USGov: { label: 'US Government GCC High', portal: 'entra.microsoft.us', hosts: ['login.microsoftonline.us', 'graph.microsoft.us'], defender: 'api-gov.securitycenter.microsoft.us', blob: '*.blob.core.usgovcloudapi.net' },
    USGovDoD: { label: 'US Government DoD', portal: 'entra.microsoft.us', hosts: ['login.microsoftonline.us', 'dod-graph.microsoft.us'], defender: 'api-gov.securitycenter.microsoft.us', blob: '*.blob.core.usgovcloudapi.net' },
  };
  const HELP_CERT_CMD = [
    "$cert = New-SelfSignedCertificate -Subject 'CN=BworldSecure' -CertStoreLocation 'Cert:\\LocalMachine\\My' -KeyExportPolicy NonExportable -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(2)",
    'Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\\BworldSecure.cer" | Out-Null',
    '"Thumbprint: " + $cert.Thumbprint',
    '"File to send: $env:PUBLIC\\BworldSecure.cer"',
  ].join('\n');
  // The permissions that the ticked choices need: [API, permission, why, the setting that uses it].
  function helpPerms(h) {
    const p = [];
    if (h.intune) p.push(['Microsoft Graph', 'DeviceManagementManagedDevices.Read.All', 'Read the Intune device list: name, system version, serial number, last sync, compliance.', 'Read Intune']);
    if (h.intune && h.apps) p.push(['Microsoft Graph', 'DeviceManagementApps.Read.All', 'Read the apps that Intune found on each device.', 'Read installed apps']);
    if (h.intune && h.users) p.push(['Microsoft Graph', 'User.Read.All', 'Read the name, job title, department and office of the user of each device.', 'Read user department and office']);
    if (h.intune && h.rings) p.push(['Microsoft Graph', 'DeviceManagementConfiguration.Read.All', 'Read the Windows update rings and the devices in each ring.', 'Read update rings']);
    if (h.defender) {
      p.push(['WindowsDefenderATP', 'Machine.Read.All', 'Read the Defender device list.', 'Read Defender']);
      p.push(['WindowsDefenderATP', 'Vulnerability.Read.All', 'Read the vulnerabilities Defender found on each device.', 'Read Defender']);
      p.push(['WindowsDefenderATP', 'Software.Read.All', 'Read the software list of Defender.', 'Read Defender']);
    }
    return p;
  }
  function helpHosts(h) {
    const cl = HELP_CLOUDS[h.cloud] || HELP_CLOUDS.Global;
    const out = [cl.hosts[0]];
    if (h.intune) out.push(cl.hosts[1]);
    if (h.defender) out.push(cl.defender);
    out.push(cl.blob);
    return out;
  }
  // The request for the security or Entra team, as plain text.
  function helpRequest(h) {
    const perms = helpPerms(h), cl = HELP_CLOUDS[h.cloud] || HELP_CLOUDS.Global, cert = h.auth === 'Certificate';
    const what = [h.intune ? 'Intune' : '', h.defender ? 'Defender' : ''].filter(Boolean).join(' and ') || 'Intune';
    const L = [];
    L.push('Request: one read-only app registration for Bworld Secure', '');
    L.push('WHAT IT IS');
    L.push(`Bworld Secure is a read-only vulnerability dashboard on our SCCM server. It reads data from ${what} and compares it with the latest vulnerabilities.`);
    L.push('It cannot change a device, a policy or a deployment. It runs without a user, so it needs application permissions.', '');
    L.push('PLEASE DO THIS');
    L.push(`1. Open https://${cl.portal} and go to Applications > App registrations > New registration.`);
    L.push('2. Name: Bworld Secure (read-only).');
    L.push('   Supported account types: Accounts in this organizational directory only.');
    L.push('   Redirect URI: leave empty. Select Register.');
    L.push('3. Go to API permissions > Add a permission. Add each permission below as an Application permission, not Delegated.');
    let lastApi = '';
    for (const [apiName, perm, why] of perms) {
      if (apiName !== lastApi) {
        L.push(apiName === 'Microsoft Graph' ? '   Microsoft Graph:' : '   WindowsDefenderATP (select "APIs my organization uses" and search for WindowsDefenderATP):');
        lastApi = apiName;
      }
      L.push(`     - ${perm}: ${why}`);
    }
    L.push('4. Select "Grant admin consent". Each permission must show "Granted".');
    if (!cert) {
      L.push('5. Go to Certificates & secrets > Client secrets > New client secret. Set an expiry of 12 months or less.');
      L.push('   Copy the secret from the Value column. It is shown once. Do not send the Secret ID.');
    } else if (h.maker === 'ca') {
      L.push('5. Issue a certificate for this app from the company certificate authority:');
      L.push('     - Subject: CN=BworldSecure');
      L.push('     - Key: RSA, 2048 bits or more. Signature: SHA-256.');
      L.push('     - Valid for 1 or 2 years.');
      L.push('     - Install it with its private key on our SCCM server: Local Computer > Personal > Certificates.');
      L.push('     - Mark the private key as not exportable.');
      L.push('     - Give the account that runs Bworld Secure Read on the private key (certlm.msc > All Tasks > Manage Private Keys).');
      L.push('   Then go to Certificates & secrets > Certificates > Upload certificate and upload the public .cer file of that certificate.');
    } else {
      L.push('5. Go to Certificates & secrets > Certificates > Upload certificate.');
      L.push('   Upload the attached file BworldSecure.cer. It holds the public key only. The private key stays on our SCCM server and cannot be exported.');
    }
    L.push('', 'PLEASE SEND BACK');
    L.push('- Directory (tenant) ID, from the Overview page of the app registration');
    L.push('- Application (client) ID, from the same page');
    if (!cert) L.push('- The client secret Value, through a secure channel, and its expiry date');
    else if (h.maker === 'ca') L.push('- The thumbprint and the expiry date of the certificate');
    else L.push('- The thumbprint shown after the upload, so we can compare it with ours');
    L.push('', 'GOOD TO KNOW');
    L.push('- Every permission is read-only. No delegated permission and no user sign-in is used.');
    if (h.intune && h.apps) L.push('- The app list is asked for as an Intune report export. That request makes a report file. It changes nothing in Intune.');
    L.push('- The sign-in comes from one server only. If a Conditional Access policy covers workload identities, allow this app from that server.');
    L.push(`- Our server needs outbound HTTPS (TCP 443) to: ${helpHosts(h).join(', ')}.`);
    L.push(cert ? '- The certificate has an expiry date. Sign-in stops on that day until a new certificate is uploaded.' : '- The secret has an expiry date. Sign-in stops on that day until a new secret is made.');
    L.push('- To remove the access: delete the app registration.');
    return L.join('\n');
  }
  const HELP_FAILS = [
    ['AADSTS700016', 'Microsoft does not know this application in this tenant.', 'Check the Application (client) ID and the Tenant ID. Check the Cloud.', 'You'],
    ['AADSTS90002', 'Microsoft does not know this tenant.', 'Check the Tenant ID and the Cloud.', 'You'],
    ['AADSTS700027', 'The app registration does not hold this certificate.', 'Upload the .cer file of the certificate. The thumbprint there must be the same as in Settings.', 'Security team'],
    ['AADSTS7000215', 'The client secret is wrong.', 'Paste the secret Value, not the Secret ID.', 'You'],
    ['AADSTS7000222', 'The client secret has expired.', 'Make a new secret.', 'Security team'],
    ['AADSTS700024', 'The clock of this server is wrong.', 'Set the time. Sign-in fails when it is more than a few minutes off.', 'You'],
    ['AADSTS53003', 'A Conditional Access policy blocked the sign-in.', 'Allow this app from this server.', 'Security team'],
    ['AADSTS500011', 'The tenant does not have that Microsoft service.', 'Check the Cloud. For Defender, the tenant needs Defender for Endpoint.', 'Security team'],
    ['HTTP 403 or Forbidden', 'The sign-in worked, but a permission is missing.', 'Add the permission and select "Grant admin consent". Wait a few minutes and test again.', 'Security team'],
    ['Certificate ... was not found', 'The certificate is not on this server.', 'In Settings, select "Find certificates on this server" and pick it.', 'You'],
    ['no usable private key', 'This Windows account cannot read the private key.', 'Open certlm.msc. Right-click the certificate, then All Tasks > Manage Private Keys. Give the account Read.', 'You'],
    ['Network error', 'This server could not reach Microsoft.', 'Check the proxy in Settings > General. Check that the firewall allows the hosts in the request.', 'Network team'],
  ];
  // Help: how to use the page, and who can open it. A viewer gets the steps a viewer can do.
  // What each menu group is for. The keys are those of TAB_GROUPS.
  const HELP_GROUP_USE = { find: 'See what is wrong', fix: 'Decide what to do first, and report it', inv: 'Look up devices and products', ask: 'Get an answer from the devices now', setup: 'Set up the tool and get help' };
  // One row for each menu group that this role has, with a link to each of its tabs.
  const helpMenuRows = () => TAB_GROUPS.map(([g, name]) => { const mine = TABS.filter((t) => t[2] === g); return mine.length ? `<tr><td><b>${name}</b></td><td>${HELP_GROUP_USE[g]}</td><td>${mine.map((t) => `<a href="#/${t[0]}">${t[1]}</a>`).join(', ')}</td></tr>` : ''; }).join('');
  const HELP_USE_ADMIN = [
    ['1. Scan', '<a href="#/settings">Settings</a> &gt; Data collection', 'Select <b>Run now</b>, or turn on the scheduled run. Each run reads the feeds and your devices again.'],
    ['2. Look', '<a href="#/vulns">Vulnerabilities</a>', 'Filter by product, severity or known exploited. Select a device count to see the devices.'],
    ['3. Pick', '<a href="#/plan">Fix first</a>', 'Work from the top. Open an action for its fix steps and its devices.'],
    ['4. Get approval', '<a href="#/plan">Fix first</a>, or a vulnerability page', 'Select <b>Write a plan</b>. Copy it into the change request, or select <b>Download the slides</b>.'],
    ['5. Do the work', 'The same place', 'Select <b>Write the runbook</b>. Hand it to the technicians. Each step states the result they should see.'],
    ['6. Check', '<a href="#/live">Live check</a>', 'Select <b>Check live</b> on a device list. It shows which devices are fixed.'],
    ['7. Report', '<a href="#/report">Report</a>', 'Print it or download it for management.'],
  ];
  const HELP_USE_VIEWER = [
    ['1. Look', '<a href="#/vulns">Vulnerabilities</a>', 'Filter by product, severity or known exploited. Select a device count to see the devices.'],
    ['2. See what comes first', '<a href="#/plan">Fix first</a>', 'The actions are ranked from the top. Open one for its fix steps and its devices.'],
    ['3. Find a device or a team', '<a href="#/devices">Devices</a> and <a href="#/groups">Groups</a>', 'Search a device by name or user. Open a department, a site or an office for its devices.'],
    ['4. Take a list with you', 'Every list', 'Select <b>Columns</b> to choose the columns. Select <b>Copy computer names</b> or <b>Export CSV</b> to take the list.'],
    ['5. Report', '<a href="#/report">Report</a>', 'The report follows the filters at the top. Print it or download it.'],
  ];
  const HELP_MORE_ADMIN = [
    ['Hide a vulnerability I cannot fix yet', 'Open the vulnerability or the device. Select <b>Accept the risk</b>, with a reason and an end date.'],
    ['Keep an accepted risk longer', 'Open it, or <a href="#/settings">Settings</a> &gt; Accepted risks. Select <b>Change the end date</b>.'],
    ['Prove why a device is listed', 'Open the device. Under a fix, select <b>Why this device is listed</b>.'],
    ['Give an auditor the evidence', '<a href="#/report">Report</a> &gt; Evidence for one month. For one CVE, open it and select <b>Evidence (HTML)</b>.'],
    ['Ask devices my own question', '<a href="#/checks">Custom checks</a>. Add the computer names, then run a check set. A check reads a registry value, a file, a service, WMI, the event log or a log file.'],
    ['Find devices where WMI is broken', '<a href="#/checks">Custom checks</a>. Add the names and select <b>Test WMI on these devices</b>. Then select <b>Export the fix list</b>.'],
    ['See which devices are online', '<a href="#/checks">Custom checks</a>. Add the names and select <b>Only test which devices answer</b>.'],
    ['See if a fix is reaching the devices', '<a href="#/plan">Fix first</a>. Open the fix and select <b>Follow this fix</b>. Its device count is kept at every run.'],
    ['Know what is due next', '<a href="#/plan">Fix first</a> &gt; Due soon'],
    ['See what the new Microsoft release means for my devices', '<a href="#/plan">Fix first</a> &gt; New from Microsoft'],
    ['Find out why a device does not take an update', 'Open the device and read <b>What can stop an update here</b>. For all devices: <a href="#/plan">Fix first</a> &gt; Devices that cannot get a fix now.'],
    ['Find a failed update that a newer one replaced', '<a href="#/plan">Fix first</a> &gt; Devices that cannot get a fix now. Look for <b>An old update still shows as required</b>.'],
    ['See which Windows version or software loses support soon', '<a href="#/plan">Fix first</a> &gt; End of support'],
    ['See which department or ring falls behind on updates', '<a href="#/groups">Groups</a>. Read <b>Months behind</b>, then sort the table on <b>Average months behind</b>.'],
    ['Find classic Teams that new Teams left behind', '<a href="#/checks">Custom checks</a>. Add the names and run the check set <b>Classic Teams leftovers</b>.'],
    ['Know what changed since the last run', '<a href="#/alerts">Alerts</a>'],
    ['Get an alert for my key servers', '<a href="#/settings">Settings</a> &gt; Alerts &gt; Watched devices'],
    ['Send the alerts to a SIEM', '<a href="#/settings">Settings</a> &gt; Send alerts to a SIEM'],
    ['See the devices a tool missed', '<a href="#/coverage">Coverage</a>'],
    ['Check a vulnerability where no version could be compared', '<a href="#/possible">Possible</a>. These are not counted as vulnerable. Check them by hand.'],
    ['Match an app that the scan does not know', '<a href="#/products">Products</a> &gt; Apps with no match. Then add a line in <a href="#/settings">Settings</a> &gt; General &gt; App name fixes.'],
    ['Find vulnerable libraries in code projects', '<a href="#/settings">Settings</a> &gt; Code scan. Read the results on <a href="#/code">Code</a>.'],
    ['Choose the AI company and the model', '<a href="#/settings">Settings</a> &gt; AI help. Pick the company, then select <b>Show the models</b>.'],
    ['Let another tool or an AI assistant read the data', '<a href="#/settings">Settings</a> &gt; API and MCP. Then open <a href="#/api">API</a> for the key and the examples.'],
    ['Check only the computer that runs Bworld Secure', '<a href="#/settings">Settings</a> &gt; This computer'],
    ['Get a mail after each run', '<a href="#/settings">Settings</a> &gt; Email summary'],
    ['Put my logo and colors on the report', '<a href="#/settings">Settings</a> &gt; Management report'],
    ['Let colleagues see the results', '<a href="#/settings">Settings</a> &gt; This page. The steps are below.'],
    ['Keep Bworld Secure running after a restart', '<a href="#/settings">Settings</a> &gt; Run without a window'],
    ['Get a newer version', '<a href="#/settings">Settings</a> &gt; Updates'],
    ['Send a problem to support', '<a href="#/settings">Settings</a> &gt; Run log for support'],
  ];
  const HELP_MORE_VIEWER = [
    ['Know what changed since the last run', '<a href="#/alerts">Alerts</a>'],
    ['See the devices a tool missed', '<a href="#/coverage">Coverage</a>'],
    ['See every product with a vulnerability', '<a href="#/products">Products</a>'],
    ['Check a vulnerability where no version could be compared', '<a href="#/possible">Possible</a>. These are not counted as vulnerable.'],
    ['See vulnerable libraries in code projects', '<a href="#/code">Code</a>'],
    ['Know what is due next, or what Microsoft just released', '<a href="#/plan">Fix first</a> &gt; Due soon, and New from Microsoft'],
    ['See which software loses support soon, or which group falls behind', '<a href="#/plan">Fix first</a> &gt; End of support, and <a href="#/groups">Groups</a> &gt; Months behind'],
    ['Prove why a device is listed', 'Open the device. Under a fix, select <b>Why this device is listed</b>.'],
    ['Give an auditor the evidence', '<a href="#/report">Report</a> &gt; Evidence for one month. For one CVE, open it and select <b>Evidence (HTML)</b>.'],
    ['Change a setting, start a run or accept a risk', 'Ask an administrator of Bworld Secure.'],
  ];
  const HELP_ROLE_SEES = [
    ['Vulnerabilities, Fix first, Possible, Devices, Products, Groups, Coverage', 'Yes', 'Yes'],
    ['Filters, Columns, Copy computer names and Export CSV', 'Yes', 'Yes'],
    ['Report and evidence: print and download', 'Yes', 'Yes'],
    ['Alerts and Code', 'Yes', 'Yes, to read'],
    ['Plan, runbook and slides', 'Yes', 'No'],
    ['Accept a risk, and mark an alert as handled', 'Yes', 'No'],
    ['Check live', 'Yes', 'No'],
    ['Custom checks', 'Yes', 'No'],
    ['Settings, Run now, API and Updates', 'Yes', 'No'],
  ];
  function helpGuideHtml() {
    const viewer = SERVER && !ADMIN;
    const rows3 = (list) => list.map((r) => `<tr><td class="nowrap"><b>${r[0]}</b></td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('');
    const rows2 = (list) => list.map((r) => `<tr><td>${r[0]}</td><td>${r[1]}</td></tr>`).join('');
    const signIn = !!(WHO && WHO.signIn);
    const me = SERVER && signIn && WHO.name ? `<p id="helpMe">You are signed in as <b>${esc(WHO.name)}</b>. You are ${viewer ? 'a viewer' : 'an administrator'}.</p>` : '';
    const off = SERVER && !signIn ? '<p id="helpSignOff"><b>Sign-in is off.</b> Every Windows account on this server can use this page and change the settings. To turn it on, tick <b>Ask Windows who opens the page</b> in <a href="#/settings">Settings</a> &gt; This page.</p>' : '';
    const setup = viewer ? '' : `<h3 style="margin-top:14px">Let colleagues in</h3>
          <ol class="steps" id="helpRoleSteps">
            <li>Open <a href="#/settings">Settings</a> and select the card <b>This page</b>.</li>
            <li>Type a Windows group in <b>Viewers group</b>, <b>Administrators group</b> or both. For example <span class="mono">CONTOSO\\Vulnerability Readers</span>.</li>
            <li>Select <b>Check the groups</b>. Windows answers if it knows the names.</li>
            <li>Select <b>Save settings</b>.</li>
          </ol>
          <ul class="steps">
            <li>With no group, only the account that runs Bworld Secure gets in.</li>
            <li>Open the page as <span class="mono">http://localhost</span>, not <span class="mono">127.0.0.1</span>. Then the browser asks for no password.</li>
            <li>A new member of a group must sign out of Windows and sign in again.</li>
            <li>Use a normal group. Windows leaves the local Administrators group out for a browser.</li>
            <li>For people who cannot sign in to this server, use <a href="#/settings">Settings</a> &gt; Read-only copy for other people.</li>
          </ul>`;
    return `
        <div class="card" id="helpUse">
          <div class="card-head"><h2>How to use Bworld Secure</h2><span class="sub">${viewer ? 'What you can do here, from the top.' : 'One pass, from the scan to the fix.'}</span></div>
          <div class="table-wrap"><table class="data" id="helpUseSteps"><thead><tr><th>Step</th><th>Where</th><th>What you do</th></tr></thead><tbody>${rows3(viewer ? HELP_USE_VIEWER : HELP_USE_ADMIN)}</tbody></table></div>
          ${viewer ? '' : '<p class="muted">Steps 4 and 5 need <a href="#/settings">Settings</a> &gt; AI help. Step 6 needs <a href="#/settings">Settings</a> &gt; Live check. Both are off until you turn them on.</p>'}
          <h3 style="margin-top:14px">The menu</h3>
          <p class="muted">The tabs at the top stand in groups. The name of the group is above its tabs.</p>
          <div class="table-wrap"><table class="data" id="helpMenu"><thead><tr><th>Group</th><th>Use it to</th><th>Tabs</th></tr></thead><tbody>${helpMenuRows()}</tbody></table></div>
          <h3 style="margin-top:14px">More things to do</h3>
          <div class="table-wrap"><table class="data" id="helpMore"><thead><tr><th>I want to</th><th>Go to</th></tr></thead><tbody>${rows2(viewer ? HELP_MORE_VIEWER : HELP_MORE_ADMIN)}</tbody></table></div>
        </div>
        <div class="card" id="helpRoles" style="margin-top:16px">
          <div class="card-head"><h2>Who can open this page</h2><span class="sub">Windows signs the browser in. Bworld Secure keeps no accounts and no passwords.</span></div>
          ${me}${off}
          <div class="table-wrap"><table class="data"><thead><tr><th>Role</th><th>Who</th><th>What they can do</th></tr></thead><tbody>
            <tr><td><b>Administrator</b></td><td>The account that runs Bworld Secure, and the members of the administrators group</td><td>Everything</td></tr>
            <tr><td><b>Viewer</b></td><td>The members of the viewers group</td><td>Read, filter and export the lists and the report</td></tr>
            <tr><td><b>Everyone else</b></td><td>Every other Windows account</td><td>Nothing</td></tr>
          </tbody></table></div>
          <h3 style="margin-top:14px">What each role sees</h3>
          <div class="table-wrap"><table class="data" id="helpSees"><thead><tr><th>Tab or button</th><th>Administrator</th><th>Viewer</th></tr></thead><tbody>${HELP_ROLE_SEES.map((r) => `<tr><td>${r[0]}</td><td>${r[1]}</td><td>${r[2]}</td></tr>`).join('')}</tbody></table></div>
          ${setup}
        </div>`;
  }

  async function renderHelp(view) {
    const h = state.help;
    // A viewer has no Settings, so the setup of Intune and Defender is left out.
    if (SERVER && !ADMIN) { view.innerHTML = helpGuideHtml(); return; }
    if (SERVER && !h.loaded) {
      h.loaded = true;
      view.innerHTML = '<div class="card empty">Loading...</div>';
      try {
        const s = await api('api/settings');
        if (s && s.config) {
          const c = s.config;
          h.cloud = HELP_CLOUDS[c.Azure.Cloud] ? c.Azure.Cloud : 'Global';
          h.auth = c.Azure.AuthMode === 'Secret' ? 'Secret' : 'Certificate';
          if (c.Intune.Enabled || c.Defender.Enabled) {
            h.intune = !!c.Intune.Enabled; h.apps = !!c.Intune.IncludeApps; h.users = !!c.Intune.IncludeUserDetails; h.rings = !!c.Intune.IncludeUpdateRings; h.defender = !!c.Defender.Enabled;
          }
          h.have = { tenant: !!c.Azure.TenantId, client: !!c.Azure.ClientId, thumb: !!c.Azure.CertThumbprint, secret: !!(s.secretsSet || {})['Azure.ClientSecret'] };
        }
      } catch (e) { h.have = null; }
      if (route().tab !== 'help') return;
    }
    const draw = () => {
      const perms = helpPerms(h), cert = h.auth === 'Certificate', req = helpRequest(h);
      const pick = (k, label, why, off) => `<label class="pick${off ? ' off' : ''}"><input type="checkbox" data-hk="${k}" ${h[k] ? 'checked' : ''} ${off ? 'disabled' : ''}> <b>${label}</b><span>${why}</span></label>`;
      const sel = (id, k, opts) => `<select id="${id}" data-hs="${k}">${opts.map(([v, l]) => `<option value="${v}" ${h[k] === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
      const now = (v) => (h.have ? `<td>${v ? 'Filled in' : '<b class="bad">Empty</b>'}</td>` : '');
      const nowNone = h.have ? '<td></td>' : '';
      const permRows = perms.map(([a, p, why, set]) => `<tr><td>${esc(a)}</td><td class="mono">${esc(p)}</td><td>${esc(why)}</td><td>${esc(set)}</td></tr>`).join('');
      const failRows = HELP_FAILS.map(([m, mean, fix, who]) => `<tr><td class="mono">${esc(m)}</td><td>${esc(mean)}</td><td>${esc(fix)}</td><td class="nowrap">${esc(who)}</td></tr>`).join('');
      let certCard = '';
      if (cert && h.maker === 'self') {
        certCard = `<ol class="steps">
            <li>On this server, open <b>Windows PowerShell</b> with <b>Run as administrator</b>.</li>
            <li>Paste this and press Enter:<div class="snip"><pre class="log" id="helpCertCmd">${esc(HELP_CERT_CMD)}</pre><button class="ghost small" type="button" id="helpCertCopy">Copy</button></div></li>
            <li>Send the file <span class="mono">BworldSecure.cer</span> with the request. It holds the public key only.</li>
            <li>Keep the thumbprint. You pick it in Settings in step 4.</li>
          </ol>
          <p class="muted">The private key stays on this server and cannot be exported. The certificate is valid for 2 years.</p>`;
      } else if (cert) {
        certCard = `<p>The security team makes the certificate and installs it on this server. The request in step 2 lists what it must have.</p>
          <table class="data" id="helpCertNeeds"><thead><tr><th>The certificate must</th><th>Why</th></tr></thead><tbody>
            <tr><td>Have an RSA key of 2048 bits or more</td><td>Microsoft accepts no other key for this sign-in.</td></tr>
            <tr><td>Be on this server with its private key</td><td>Bworld Secure signs each sign-in with the private key.</td></tr>
            <tr><td>Be in <b>Local Computer &gt; Personal</b>, or in the Personal store of the account that runs Bworld Secure</td><td>Bworld Secure looks in these two stores only.</td></tr>
            <tr><td>Let the account that runs Bworld Secure read the private key</td><td>Without it, the test says "no usable private key".</td></tr>
            <tr><td>Have its public <span class="mono">.cer</span> file uploaded to the app registration</td><td>Microsoft checks each sign-in against it.</td></tr>
          </tbody></table>`;
      } else {
        certCard = `<ol class="steps">
            <li>The security team makes the secret and sends you the <b>Value</b> through a secure channel.</li>
            <li>Paste it in <b>Settings &gt; Azure app &gt; Client secret</b>.</li>
            <li>Write down the expiry date. Sign-in stops on that day.</li>
          </ol>
          <p class="muted">Bworld Secure saves the secret encrypted. Only the Windows account that saved it can read it.</p>`;
      }
      view.innerHTML = `${helpGuideHtml()}
        <div class="card api-hero" id="helpTop" style="margin-top:16px">
          <h1>Set up Intune and Defender</h1>
          <p>Bworld Secure reads Intune and Defender through one app registration in Entra ID. Your security or Entra team makes it. This page gives you the request to send, and shows where each value in Settings comes from.</p>
          <ol class="steps"><li>Choose what Bworld Secure reads.</li><li>Send the request to the security team.</li><li>Get the ${cert ? 'certificate' : 'client secret'} in place.</li><li>Fill in Settings.</li><li>Test.</li></ol>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>1. Choose what Bworld Secure reads</h2><span class="sub">Each choice adds a permission. Ask only for what you will use.</span></div>
          <div class="help-pick">
            ${pick('intune', 'Intune devices', 'The device list of Intune. Needed for all Intune choices below.')}
            ${pick('apps', 'Installed apps from Intune', 'Finds vulnerable apps on Intune devices. Without it, only the system version is checked.', !h.intune)}
            ${pick('users', 'User department and office', 'Fills Department and Site, so you can group devices. Leave it off if SCCM already gives these.', !h.intune)}
            ${pick('rings', 'Windows update rings', 'Shows the update ring of each device, and devices in no ring.', !h.intune)}
            ${pick('defender', 'Defender', 'Adds the findings of Defender, to compare with Bworld Secure. The tenant needs Defender for Endpoint.')}
          </div>
          <div class="form help-form">
            <label for="helpCloud">Cloud</label>${sel('helpCloud', 'cloud', Object.keys(HELP_CLOUDS).map((k) => [k, HELP_CLOUDS[k].label]))}
            <div class="help">Pick Commercial, unless your tenant is a US Government tenant. A tenant you manage at portal.azure.us is GCC High or DoD.</div>
            <label for="helpAuth">Sign in with</label>${sel('helpAuth', 'auth', [['Certificate', 'Certificate (recommended)'], ['Secret', 'Client secret']])}
            <div class="help">${cert ? 'With a certificate, nothing secret leaves this server. The security team gets the public key only.' : 'A client secret is a password. Someone must send it to you, and it must be renewed before it expires.'}</div>
            ${cert ? `<label for="helpMaker">The certificate is made by</label>${sel('helpMaker', 'maker', [['self', 'Me, on this server'], ['ca', 'The security team, from the company certificate authority']])}
            <div class="help">${h.maker === 'self' ? 'Quickest. You make it with one command and send the public key file.' : 'Pick this when your company only accepts certificates from its own certificate authority.'}</div>` : ''}
          </div>
          <h3 style="margin-top:14px">Permissions for these choices</h3>
          ${permRows ? `<table class="data" id="helpPerms"><thead><tr><th>API</th><th>Permission</th><th>What it reads</th><th>Used by the setting</th></tr></thead><tbody>${permRows}</tbody></table>
          <p class="muted">All are of the type Application. All are read-only.</p>` : '<div class="muted" id="helpPerms">Tick Intune or Defender above.</div>'}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>2. Send this request to the security team</h2><span class="sub">The text follows your choices in step 1.</span><span class="spacer"></span><button class="primary" type="button" id="helpReqCopy">Copy the request</button><button class="ghost" type="button" id="helpReqSave">Download</button></div>
          <pre class="log help-req" id="helpReq">${esc(req)}</pre>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>3. ${cert ? 'The certificate' : 'The client secret'}</h2></div>
          ${certCard}
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>4. Fill in Settings</h2><span class="sub">All of these are on the Settings tab, under Azure app, Intune and Defender.</span><span class="spacer"></span>${ADMIN ? '<button class="primary" type="button" id="helpGoSettings">Open Settings</button>' : ''}</div>
          <table class="data" id="helpValues"><thead><tr><th>Setting</th><th>Where the value comes from</th><th>It looks like</th>${h.have ? '<th>Now</th>' : ''}</tr></thead><tbody>
            <tr><td><b>Cloud</b></td><td>Your choice in step 1.</td><td>${esc((HELP_CLOUDS[h.cloud] || HELP_CLOUDS.Global).label)}</td>${nowNone}</tr>
            <tr><td><b>Tenant ID</b></td><td>The security team sends it. It is the <b>Directory (tenant) ID</b> on the Overview page of the app registration.</td><td class="mono">8-4-4-4-12 letters and digits</td>${now(h.have && h.have.tenant)}</tr>
            <tr><td><b>Application (client) ID</b></td><td>The security team sends it. It is on the same Overview page. Do not use the Object ID.</td><td class="mono">8-4-4-4-12 letters and digits</td>${now(h.have && h.have.client)}</tr>
            <tr><td><b>Sign in with</b></td><td>Your choice in step 1.</td><td>${cert ? 'Certificate' : 'Client secret'}</td>${nowNone}</tr>
            ${cert ? `<tr><td><b>Certificate thumbprint</b></td><td>In Settings, select <b>Find certificates on this server</b> and pick the certificate. The app registration shows the same thumbprint under Certificates &amp; secrets.</td><td class="mono">40 letters and digits</td>${now(h.have && h.have.thumb)}</tr>`
    : `<tr><td><b>Client secret</b></td><td>The <b>Value</b> column under Certificates &amp; secrets. It is shown once. The Secret ID is not the secret.</td><td class="mono">About 40 characters</td>${now(h.have && h.have.secret)}</tr>`}
            <tr><td><b>Read Intune</b> and the three choices under it</td><td>Tick what you chose in step 1. A choice without its permission gives a warning after the run.</td><td>${h.intune ? ['Read Intune', h.apps ? 'Read installed apps' : '', h.users ? 'Read user department and office' : '', h.rings ? 'Read update rings' : ''].filter(Boolean).join(', ') : 'Off'}</td>${nowNone}</tr>
            <tr><td><b>Read Defender</b></td><td>Tick it only if you asked for the three Defender permissions.</td><td>${h.defender ? 'On' : 'Off'}</td>${nowNone}</tr>
          </tbody></table>
        </div>
        <div class="card" style="margin-top:16px">
          <div class="card-head"><h2>5. Test</h2></div>
          <ol class="steps">
            <li>In Settings, select <b>Test Intune connection</b>. A pass says "Signed in to Microsoft Graph".</li>
            ${h.defender ? '<li>Select <b>Test Defender connection</b>. A pass says "Signed in to the Defender API".</li>' : ''}
            <li>Select <b>Save settings</b>, then <b>Run now</b>.</li>
            <li>Open <b>Coverage</b>. It shows how many devices each source gave.</li>
          </ol>
          <h3 style="margin-top:14px">If a test fails</h3>
          <table class="data" id="helpFails"><thead><tr><th>The message has</th><th>What it means</th><th>What to do</th><th>Who</th></tr></thead><tbody>${failRows}</tbody></table>
        </div>`;
      $$('[data-hk]', view).forEach((el) => el.addEventListener('change', () => { h[el.dataset.hk] = el.checked; draw(); }));
      $$('[data-hs]', view).forEach((el) => el.addEventListener('change', () => { h[el.dataset.hs] = el.value; draw(); }));
      $('#helpReqCopy', view).addEventListener('click', (ev) => copyText(req, ev.target));
      $('#helpReqSave', view).addEventListener('click', () => {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([req.replace(/\n/g, '\r\n')], { type: 'text/plain' })); a.download = 'bworld-secure-app-registration-request.txt';
        document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      });
      if ($('#helpCertCopy', view)) $('#helpCertCopy', view).addEventListener('click', (ev) => copyText(HELP_CERT_CMD, ev.target));
      if ($('#helpGoSettings', view)) $('#helpGoSettings', view).addEventListener('click', () => { location.hash = '#/settings'; });
    };
    draw();
  }

  // ------------------------------------------------------------------ main render
  function render() {
    renderTabs(); renderFilters(); renderBanner();
    const view = $('#view');
    const r = route();
    closeDrawer(); tip.hidden = true;
    if (r.tab === 'settings') { renderSettings(view); return; }
    if (r.tab === 'code') { renderCode(view); return; }
    if (r.tab === 'api') { renderApi(view); return; }
    if (r.tab === 'live') { renderLive(view); return; }
    if (r.tab === 'checks') { renderChecks(view); return; }
    if (r.tab === 'help') { renderHelp(view); return; }
    if (!D) { renderWelcome(view); return; }
    if (r.tab === 'cve') renderCve(view, r.arg);
    else if (r.tab === 'plan') renderPlan(view);
    else if (r.tab === 'possible') renderPossible(view);
    else if (r.tab === 'alerts') renderAlerts(view);
    else if (r.tab === 'devices') renderDevices(view);
    else if (r.tab === 'products') renderProducts(view);
    else if (r.tab === 'groups') renderGroups(view);
    else if (r.tab === 'coverage') renderCoverage(view);
    else if (r.tab === 'report') renderReport(view);
    else renderVulns(view);
  }

  // Theme: follows Windows unless chosen here.
  const savedTheme = localStorage.getItem('vulndash-theme');
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  $('#themeBtn').addEventListener('click', () => {
    const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    const next = dark ? 'light' : 'dark';
    document.documentElement.dataset.theme = next; localStorage.setItem('vulndash-theme', next);
  });

  window.addEventListener('hashchange', () => { render(); window.scrollTo(0, 0); });
  if (D) buildModel();
  if (SNAP) { $('#runstate').textContent = 'Read-only copy'; $('#runstate').title = 'Made ' + new Date(SNAP.at).toLocaleString(); }
  (async () => {
    if (location.protocol.startsWith('http')) {
      try { WHO = await api('api/whoami'); SERVER = !!(WHO && WHO.ok !== false && 'admin' in WHO); } catch (e) { SERVER = false; }
      ADMIN = SERVER && !SNAP && !!WHO.admin;
      // A viewer reads. The tabs that only change or start things are left out.
      if (SERVER && !ADMIN) TABS = TABS.filter((t) => t[0] !== 'settings' && t[0] !== 'api' && t[0] !== 'live' && t[0] !== 'checks');
      if (SERVER && WHO.signIn && WHO.name) { const w = $('#whoTag'); w.textContent = `${WHO.name} \u00b7 ${ADMIN ? 'Administrator' : 'Viewer'}`; w.hidden = false; }
      if (SERVER && D) await loadServerState();
    }
    render();
    pollStatus();
  })();
})();
