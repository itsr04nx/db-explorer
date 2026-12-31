// @ts-nocheck
/**
 * DB Explorer behaviour, moved verbatim from static/index.html inline
 * script during the React+Vite refactor. DOM ids/classes and API calls
 * are unchanged; inline handlers resolve via window assignments at the
 * end. Only adaptation: DOMContentLoaded init also runs immediately when
 * the document is already parsed (React effect timing). New code should
 * land as typed modules and shrink this file.
 */
export function initDbExplorer(): void {
    let snapshot = { databases: [], nodes: [], summary: {} };
    let sortKey = 'total_bytes';
    let sortDir = 'desc';
    let page = 1;
    let activeDb = null;
    let activeWbTab = 'overview';
    let currentObjects = null;
    let currentTable = '';
    let schemaFilter = '';
    let browseState = { page: 1, page_size: 50, sort: '', dir: 'asc', search: '' };
    let savedQueries = [];

    const SVC_ICONS = {
      'paperclip': 'https://ui.rohan.run.place/brand/assets/paperclip/icon-128.png',
      'uptime-kuma': 'https://ui.rohan.run.place/brand/assets/status/icon-128.png',
      'lldap': 'https://ui.rohan.run.place/brand/assets/user/icon-128.png',
      'authelia': 'https://ui.rohan.run.place/brand/assets/internal/icon-128.png',
      'authelia-redis': 'https://ui.rohan.run.place/brand/assets/metrics/icon-128.png',
      'portainer': '/icons/portainer.svg',
      'snappymail': 'https://ui.rohan.run.place/brand/assets/mail/icon-128.png',
      'adguard': 'https://ui.rohan.run.place/brand/assets/firewall/icon-128.png',
      'browser-gateway': 'https://ui.rohan.run.place/brand/assets/browser/icon-128.png',
      'ff-rohan': 'https://ui.rohan.run.place/brand/assets/browser/icon-128.png',
      'ffmob': 'https://ui.rohan.run.place/brand/assets/browser/icon-128.png',
      'homelab-jobs': 'https://ui.rohan.run.place/brand/assets/jobs/icon-128.png',
      'homelab-db-explorer': 'https://ui.rohan.run.place/brand/assets/db/icon-128.png',
      'homelab-agent-mail-bridge': 'https://ui.rohan.run.place/brand/assets/mail/icon-128.png',
      'ai-gateway': 'https://ui.rohan.run.place/brand/assets/ai-gateway/icon-128.png',
      'ai-gateway-ai-gateway': 'https://ui.rohan.run.place/brand/assets/ai-gateway/icon-128.png',
      'mailpit': 'https://ui.rohan.run.place/brand/assets/mailpit/icon-128.png',
      'mailpit-legacy-a1': 'https://ui.rohan.run.place/brand/assets/mailpit/icon-128.png',
      'koel': 'https://ui.rohan.run.place/brand/assets/koel/icon-128.png',
    };

    function getServiceIconUrl(svc) {
      if (SVC_ICONS[svc]) return SVC_ICONS[svc];
      if ((svc || '').startsWith('opencode')) return 'https://ui.rohan.run.place/brand/assets/opencode/icon-128.png';
      if ((svc || '').startsWith('system-')) return '/icons/server-arm.svg';
      return '/favicon.svg';
    }

    function engineIconSvg(eng) {
      if (eng === 'postgres') return '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>';
      if (eng === 'redis') return '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>';
      if (eng === 'boltdb') return '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
      return '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>';
    }

    function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
    function toast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg; el.style.display = 'block';
      clearTimeout(toast._t);
      toast._t = setTimeout(() => el.style.display = 'none', 2800);
    }
    function copyText(t) { navigator.clipboard?.writeText(t); toast('Copied: ' + t); }
    function fmtBytes(b) {
      if (b === null || b === undefined) return '—';
      let v = Number(b); const u = ['B','KiB','MiB','GiB']; let i = 0;
      while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
      return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${u[i]}`;
    }

    async function api(url, opts) {
      const r = await fetch(url, opts);
      const txt = await r.text();
      let data; try { data = JSON.parse(txt); } catch { data = { error: txt }; }
      if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
      return data;
    }

    async function init() {
      try {
        const me = await api('/api/me');
        document.getElementById('hdrUserName').textContent = me.full_name || me.user || '';
        document.getElementById('hdrUserRole').textContent = me.role || (me.groups || []).join(' · ') || '';
        const badge = document.getElementById('userBadge');
        if (badge) badge.title = `${me.email || me.user} · LLDAP groups: ${(me.groups || []).join(', ')}`;
        const av = document.getElementById('hdrAvatar');
        if (av && me.avatar_url) av.src = me.avatar_url;
      } catch {}
      await loadDatabases();
      loadSavedQueries();
      loadBackups(false);
    }

    async function loadDatabases() {
      snapshot = await api('/api/databases');
      renderSummary();
      renderNodes();
      renderCatalog();
    }

    async function rescanCluster() {
      const btn = document.getElementById('scanBtn');
      btn.disabled = true;
      try {
        snapshot = await api('/api/scan', { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
        renderSummary();
        renderNodes();
        renderCatalog();
        toast(`Discovered ${snapshot.summary.total_dbs} databases in ${snapshot.scan_ms} ms`);
      } catch (e) {
        toast('Scan failed: ' + e.message);
      } finally {
        btn.disabled = false;
      }
    }

    function filterByNode(nid) {
      document.getElementById('nodeFilter').value = nid;
      switchTopTab('catalog');
      page = 1;
      renderNodes();
      renderCatalog();
    }

    function renderSummary() {
      const s = snapshot.summary || {};
      const byEng = Object.entries(s.by_engine || {}).map(([k,v]) => `${k}: ${v}`).join(' · ');
      document.getElementById('hdrStatus').textContent = snapshot.scanned_at ? `${s.total_dbs ?? 0} DBs across ${s.nodes_online ?? 0}/${s.nodes_total ?? 0} nodes · scanned ${snapshot.scanned_at.slice(11,19)}Z (${snapshot.scan_ms} ms)` : 'Autodiscovered DBA Control Plane';
      document.getElementById('kpiGrid').setAttribute('aria-busy', 'false');
      document.getElementById('kpiGrid').innerHTML = `
        <div class="dbx-kpi">
          <div><div class="dbx-kpi-lbl">Discovered DBs</div><div class="dbx-kpi-val">${s.total_dbs ?? 0}</div><div class="dbx-kpi-sub">${esc(byEng)}</div></div>
          <img src="https://ui.rohan.run.place/brand/assets/db/icon-128.png" width="28" height="28" alt="" />
        </div>
        <div class="dbx-kpi">
          <div><div class="dbx-kpi-lbl">Servers Online</div><div class="dbx-kpi-val">${s.nodes_online ?? 0} / ${s.nodes_total ?? 0}</div><div class="dbx-kpi-sub">a1 · micro-1 · micro-2</div></div>
          <img src="/icons/server-arm.svg" width="28" height="28" alt="" />
        </div>
        <div class="dbx-kpi">
          <div><div class="dbx-kpi-lbl">Total Footprint</div><div class="dbx-kpi-val">${esc(s.total_human || '0 B')}</div><div class="dbx-kpi-sub">WAL/Sidecars: ${esc(s.wal_human || '0 B')}</div></div>
          <img src="https://ui.rohan.run.place/brand/assets/metrics/icon-128.png" width="28" height="28" alt="" />
        </div>
        <div class="dbx-kpi">
          <div><div class="dbx-kpi-lbl">Tables &amp; Keys</div><div class="dbx-kpi-val">${(s.total_objects ?? 0).toLocaleString()}</div><div class="dbx-kpi-sub">Indexed across live cluster</div></div>
          <img src="https://ui.rohan.run.place/brand/assets/internal/icon-128.png" width="28" height="28" alt="" />
        </div>
      `;
    }

    function renderNodes() {
      const s = snapshot.summary || {};
      const curNode = document.getElementById('nodeFilter').value;
      document.getElementById('nodesBar').setAttribute('aria-busy', 'false');
      document.getElementById('nodesBar').innerHTML = (snapshot.nodes || []).map(n => {
        const h = n.host || {};
        const mem = h.mem_total_bytes ? `${fmtBytes(h.mem_total_bytes - (h.mem_avail_bytes || 0))} / ${fmtBytes(h.mem_total_bytes)} RAM` : '';
        const disk = h.disk_free_bytes ? `${fmtBytes(h.disk_free_bytes)} free` : '';
        const cnt = (s.by_node || {})[n.id] || 0;
        const srvIcon = n.arch === 'aarch64' ? '/icons/server-arm.svg' : '/icons/server-x86.svg';
        const isActive = curNode === n.id ? 'active' : '';
        return `<button class="dbx-srv-card ${isActive}" onclick="filterByNode('${curNode === n.id ? '' : n.id}')">
          <img class="dbx-srv-icon" src="${srvIcon}" alt="${esc(n.id)}" />
          <div class="dbx-srv-meta">
            <div class="dbx-srv-title">
              <span class="dot ${n.status === 'online' ? 'dot-ok' : 'dot-err'}"></span>
              <span>${esc(n.label)}</span>
              <span class="badge b-blue" style="margin-left:auto">${cnt} DBs</span>
            </div>
            <div class="dbx-srv-sub mono">${esc(n.tailscale)} · ${esc(n.arch)} · ${n.containers} containers</div>
            <div class="dbx-srv-sub">${mem ? `${esc(mem)} · ${esc(disk)}` : esc(n.error || 'offline')}</div>
          </div>
        </button>`;
      }).join('');
    }

    function setSort(k) {
      if (sortKey === k) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      else { sortKey = k; sortDir = (k === 'total_bytes' || k === 'wal_bytes' || k === 'objects_count' || k === 'mtime') ? 'desc' : 'asc'; }
      renderCatalog();
    }

    function renderCatalog() {
      const q = document.getElementById('searchBox').value.trim().toLowerCase();
      const nf = document.getElementById('nodeFilter').value;
      const ef = document.getElementById('engineFilter').value;
      const kf = document.getElementById('kindFilter').value;
      const ps = Number(document.getElementById('pageSize').value || 25);

      let list = (snapshot.databases || []).filter(d => {
        if (nf && d.node !== nf) return false;
        if (ef && d.engine_key !== ef) return false;
        if (kf) {
          if (kf === 'os-daemon' && d.service_kind !== 'os-daemon' && d.service_kind !== 'archive' && d.service_kind !== 'host') return false;
          if (kf !== 'os-daemon' && d.service_kind !== kf) return false;
        }
        if (q) {
          const hay = `${d.name} ${d.service} ${d.db_name} ${d.path} ${d.engine} ${d.node}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      list.sort((a, b) => {
        const av = a[sortKey] ?? '';
        const bv = b[sortKey] ?? '';
        let cmp = (typeof av === 'number' || typeof bv === 'number') ? (Number(av || 0) - Number(bv || 0)) : String(av).localeCompare(String(bv));
        return sortDir === 'asc' ? cmp : -cmp;
      });

      const totalPages = Math.max(1, Math.ceil(list.length / ps));
      if (page > totalPages) page = totalPages;
      const slice = list.slice((page - 1) * ps, page * ps);

      const engBadge = e => e === 'postgres' ? 'b-purple' : e === 'redis' ? 'b-red' : e === 'sqlite' ? 'b-blue' : 'b-slate';
      const stBadge = s => s === 'healthy' ? 'b-green' : (s === 'wal-heavy' || s === 'warning') ? 'b-amber' : s === 'locked' ? 'b-red' : 'b-slate';

      document.getElementById('catalogBody').setAttribute('aria-busy', 'false');
      document.getElementById('catalogBody').innerHTML = slice.map(d => {
        const sel = activeDb && activeDb.id === d.id ? 'selected' : '';
        const iconUrl = getServiceIconUrl(d.service);
        const srvIco = d.node === 'a1' ? '/icons/server-arm.svg' : '/icons/server-x86.svg';
        return `<tr class="${sel}" onclick='openDb("${d.id}","overview")'>
          <td>
            <div class="svc-cell">
              <img class="svc-icon" src="${esc(iconUrl)}" alt="" onerror="this.src='/favicon.svg'" />
              <div style="min-width:0">
                <div style="font-weight:600">${esc(d.service)} <span class="dbx-muted" style="font-weight:400">/ ${esc(d.db_name)}</span></div>
                <div style="display:flex;gap:6px;align-items:center;margin-top:2px;flex-wrap:wrap">
                  <span class="badge ${stBadge(d.status)}">${esc(d.status)}</span>
                  <span class="dbx-sub">${esc(d.service_image)}</span>
                  ${d.url ? `<a class="svc-link" href="${esc(d.url)}" target="_blank" onclick="event.stopPropagation()">Open ↗</a>` : ''}
                </div>
              </div>
            </div>
          </td>
          <td><span class="badge b-slate"><img src="${srvIco}" width="13" height="13" alt="" /> ${esc(d.node)}</span></td>
          <td><span class="eng-pill ${engBadge(d.engine_key)}">${engineIconSvg(d.engine_key)} ${esc(d.engine)}</span></td>
          <td class="hide-sm">${d.objects_count !== null && d.objects_count !== undefined ? `<strong>${Number(d.objects_count).toLocaleString()}</strong> <span class="dbx-sub">${esc(d.objects_label)}</span>` : '—'}</td>
          <td><strong>${esc(d.total_human)}</strong><div class="dbx-sub">main ${fmtBytes(d.main_bytes)}</div></td>
          <td class="hide-sm"><span class="mono">${esc(d.wal_human)}</span><div class="dbx-sub">${esc(d.journal_mode)}</div></td>
          <td class="mono path-cell hide-sm" title="${esc(d.path)}" onclick="event.stopPropagation();copyText('${esc(d.path)}')">${esc(d.path)}</td>
          <td class="mono hide-sm" style="white-space:nowrap">${d.mtime ? esc(d.mtime.slice(0,19).replace('T',' ')) : '—'}</td>
          <td onclick="event.stopPropagation()">
            <div class="rui-icon-actions">
              <button class="rui-icon-btn" title="Files &amp; Health" aria-label="Overview" onclick='openDb("${d.id}","overview")'>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
              </button>
              <button class="rui-icon-btn" title="Schema &amp; Data Browser" aria-label="Browse" onclick='openDb("${d.id}","objects")'>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>
              </button>
              ${d.queryable ? `<button class="rui-icon-btn rui-icon-btn-primary" title="Run Commands / SQL" aria-label="Console" onclick='openDb("${d.id}","console")'>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
              </button>` : ''}
            </div>
          </td>
        </tr>`;
      }).join('') || '<tr><td colspan="9" style="text-align:center;padding:24px;color:var(--rui-text-muted)">No databases match current filters</td></tr>';

      document.getElementById('catalogPager').innerHTML = `
        <span>Showing ${slice.length} of ${list.length} databases</span>
        <div style="display:flex;gap:6px;align-items:center">
          <button class="btn-sm" ${page<=1?'disabled':''} onclick="page--;renderCatalog()">Prev</button>
          <span>Page ${page} / ${totalPages}</span>
          <button class="btn-sm" ${page>=totalPages?'disabled':''} onclick="page++;renderCatalog()">Next</button>
        </div>
      `;
    }

    async function openDb(dbId, tab) {
      activeDb = (snapshot.databases || []).find(x => x.id === dbId);
      if (!activeDb) return;
      renderCatalog();
      document.getElementById('wbIcon').src = getServiceIconUrl(activeDb.service);
      document.getElementById('wbTitle').textContent = activeDb.name;
      document.getElementById('wbBadges').innerHTML = `<span class="badge b-slate">${esc(activeDb.node)}</span> <span class="badge b-blue">${esc(activeDb.engine)}</span> <span class="badge b-green">${esc(activeDb.total_human)}</span>`;
      document.getElementById('wbPath').textContent = activeDb.path + (activeDb.container_mount ? `  (mount: ${activeDb.container_mount})` : '');
      document.getElementById('dbModalBackdrop').classList.add('open');
      currentObjects = null;
      currentTable = '';
      schemaFilter = '';
      await switchWbTab(tab || 'overview');
    }

    function closeWorkbench() {
      activeDb = null;
      document.getElementById('dbModalBackdrop').classList.remove('open');
      renderCatalog();
    }

    async function switchWbTab(tab) {
      activeWbTab = tab;
      ['overview', 'objects', 'console'].forEach(t => {
        const b = document.getElementById('tabBtn-' + t);
        if (b) b.classList.toggle('btn-primary', t === tab);
      });
      const body = document.getElementById('wbBody');
      body.innerHTML = '<div style="padding:24px;color:var(--rui-text-muted)">Loading...</div>';
      try {
        if (tab === 'overview') await renderOverview(body);
        else if (tab === 'objects') await renderObjects(body);
        else if (tab === 'console') renderConsole(body);
      } catch (e) {
        body.innerHTML = `<div class="badge b-red">Error: ${esc(e.message)}</div>`;
      }
    }

    async function renderOverview(body) {
      const data = await api(`/api/db/${activeDb.id}/overview`);
      const filesRows = (data.files || []).map(f => `
        <tr>
          <td><strong>${esc(f.file)}</strong></td>
          <td class="mono" style="word-break:break-all">${esc(f.path)}</td>
          <td style="white-space:nowrap"><strong>${esc(f.human)}</strong> <span class="dbx-sub">(${Number(f.bytes).toLocaleString()} B)</span></td>
        </tr>`).join('');
      const diagCards = Object.entries(data.diagnostics || {}).map(([k, v]) => `
        <div class="diag-kv"><div class="diag-k">${esc(k)}</div><div class="diag-v mono">${esc(v)}</div></div>
      `).join('');

      let maintBtns = '';
      if (activeDb.engine_key === 'sqlite') {
        maintBtns = `
          <button class="btn-sm" onclick="runMaint('quick_check', false)">quick_check</button>
          <button class="btn-sm" onclick="runMaint('integrity_check', false)">integrity_check</button>
          <button class="btn-sm" onclick="runMaint('analyze', true)">ANALYZE</button>
          <button class="btn-sm" onclick="runMaint('wal_checkpoint', true)">WAL Checkpoint</button>
          <button class="btn-sm btn-danger" onclick="runMaint('vacuum', true)">VACUUM</button>`;
      } else if (activeDb.engine_key === 'postgres') {
        maintBtns = `
          <button class="btn-sm" onclick="runMaint('stat_activity', false)">Connections</button>
          <button class="btn-sm" onclick="runMaint('analyze', true)">ANALYZE</button>`;
      } else if (activeDb.engine_key === 'redis') {
        maintBtns = `
          <button class="btn-sm" onclick="runMaint('dbsize', false)">DBSIZE</button>
          <button class="btn-sm" onclick="runMaint('bgsave', true)">BGSAVE</button>`;
      }

      body.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
          <strong>Storage Files &amp; Sidecars</strong>
          <div style="display:flex;gap:6px;flex-wrap:wrap">${maintBtns}</div>
        </div>
        <div id="maintOut" style="margin-bottom:10px"></div>
        <div style="overflow-x:auto">
          <table class="dbx-tbl" style="border:1px solid var(--rui-border);border-radius:8px">
            <thead><tr><th>Component</th><th>Location</th><th>Size</th></tr></thead>
            <tbody>${filesRows}</tbody>
          </table>
        </div>
        <div style="margin-top:16px"><strong>Engine Diagnostics</strong></div>
        <div class="diag-grid">${diagCards}</div>
      `;
    }

    async function runMaint(op, confirmNeeded) {
      if (confirmNeeded && !confirm(`Execute maintenance operation '${op}' on ${activeDb.name}?`)) return;
      const outEl = document.getElementById('maintOut');
      outEl.innerHTML = '<span class="dbx-sub">Running maintenance...</span>';
      try {
        const res = await api(`/api/db/${activeDb.id}/maintenance`, {
          method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ op })
        });
        outEl.innerHTML = `<div class="badge b-green">${esc(op)}: ${esc(res.message)} (${res.duration_ms} ms)</div>`;
        if (confirmNeeded) await loadDatabases();
      } catch (e) {
        outEl.innerHTML = `<div class="badge b-red">${esc(op)} failed: ${esc(e.message)}</div>`;
      }
    }

    async function renderObjects(body) {
      if (activeDb.engine_key === 'redis') {
        body.innerHTML = `
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
            <input class="dbx-input" style="max-width:340px;padding-left:10px" id="redisPat" value="*" placeholder="SCAN pattern (e.g. *session*, user:*)" />
            <button class="btn-sm btn-primary" onclick="scanRedisKeys()">SCAN Keys</button>
          </div>
          <div id="redisKeysBox">Loading keys...</div>`;
        await scanRedisKeys();
        return;
      }

      if (!currentObjects) currentObjects = await api(`/api/db/${activeDb.id}/objects`);
      if (currentObjects.note) {
        body.innerHTML = `<div class="badge b-slate">${esc(currentObjects.note)}</div>`;
        return;
      }
      const allObjs = (currentObjects.tables || []).concat(currentObjects.views || []);
      const filtered = schemaFilter ? allObjs.filter(t => t.name.toLowerCase().includes(schemaFilter.toLowerCase())) : allObjs;
      if (!currentTable && allObjs.length) currentTable = allObjs[0].name;

      body.innerHTML = `
        <div class="dbx-split">
          <div>
            <div style="font-weight:600;margin-bottom:6px">Tables (${(currentObjects.tables||[]).length}) &amp; Views (${(currentObjects.views||[]).length})</div>
            <input class="dbx-input" style="padding-left:9px;margin-bottom:8px;height:28px" value="${esc(schemaFilter)}" placeholder="Filter table name..." oninput="schemaFilter=this.value;renderObjects(document.getElementById('wbBody'))" />
            <div class="dbx-schema-list">
              ${filtered.map(t => `
                <div class="dbx-schema-item ${t.name === currentTable ? 'active' : ''}" onclick="selectTable('${esc(t.name)}')">
                  <span class="mono" style="overflow:hidden;text-overflow:ellipsis">${esc(t.name)}</span>
                  <span class="dbx-sub" style="white-space:nowrap">${t.rows !== null && t.rows !== undefined ? Number(t.rows).toLocaleString() : ''}${t.bytes ? ' · ' + fmtBytes(t.bytes) : ''}</span>
                </div>`).join('') || '<div style="padding:10px;color:var(--rui-text-muted)">No matching tables</div>'}
            </div>
          </div>
          <div id="tableDetailPane">Select a table to inspect schema and browse rows.</div>
        </div>
      `;
      if (currentTable) await loadTablePane();
    }

    async function scanRedisKeys() {
      const pat = (document.getElementById('redisPat')?.value || '*').trim();
      const box = document.getElementById('redisKeysBox');
      box.innerHTML = 'Scanning...';
      const data = await api(`/api/db/${activeDb.id}/objects?pattern=${encodeURIComponent(pat)}&limit=100`);
      box.innerHTML = `
        <div class="dbx-grid-scroll">
          <table class="dbx-tbl">
            <thead><tr><th>Key</th><th>Type</th><th>TTL (s)</th><th>Memory</th><th>Preview</th></tr></thead>
            <tbody>${(data.keys || []).map(k => `
              <tr>
                <td class="mono">${esc(k.key)}</td>
                <td><span class="badge b-blue">${esc(k.type)}</span></td>
                <td class="mono">${esc(k.ttl)}</td>
                <td>${k.bytes !== null ? fmtBytes(k.bytes) : '—'}</td>
                <td class="mono" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(k.preview)}</td>
              </tr>`).join('') || '<tr><td colspan="5" style="text-align:center;padding:16px">No matching keys</td></tr>'}
            </tbody>
          </table>
        </div>`;
    }

    function selectTable(t) {
      currentTable = t;
      browseState = { page: 1, page_size: 50, sort: '', dir: 'asc', search: '' };
      renderObjects(document.getElementById('wbBody'));
    }

    async function loadTablePane() {
      const pane = document.getElementById('tableDetailPane');
      if (!pane || !currentTable) return;
      const meta = (currentObjects.tables || []).concat(currentObjects.views || []).find(t => t.name === currentTable);
      const idxs = (currentObjects.indexes || []).filter(i => i.table === currentTable);
      const url = `/api/db/${activeDb.id}/browse?table=${encodeURIComponent(currentTable)}&page=${browseState.page}&page_size=${browseState.page_size}&sort=${encodeURIComponent(browseState.sort)}&dir=${browseState.dir}&search=${encodeURIComponent(browseState.search)}`;
      const res = await api(url);

      const colsMeta = (meta?.columns || []).map(c => `<span class="badge ${c.pk?'b-blue':'b-slate'} mono">${esc(c.name)}: ${esc(c.type)}${c.pk?' PK':''}</span>`).join(' ');
      const idxTxt = idxs.length ? `<div class="dbx-sub" style="margin-top:4px">Indexes: ${idxs.map(i=>esc(i.name)).join(', ')}</div>` : '';
      const totalPages = Math.max(1, Math.ceil((res.total || 0) / res.page_size));

      pane.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
          <div>
            <strong class="mono" style="font-size:13.5px">${esc(currentTable)}</strong>
            <span class="badge b-green">${Number(res.total).toLocaleString()} rows</span>
            ${meta?.bytes ? `<span class="badge b-slate">${fmtBytes(meta.bytes)}</span>` : ''}
            <span class="dbx-sub">${res.duration_ms} ms</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
            <input class="dbx-input" style="width:170px;padding-left:9px;height:28px" value="${esc(browseState.search)}" placeholder="Search rows..." onkeydown="if(event.key==='Enter'){browseState.search=this.value;browseState.page=1;loadTablePane();}" />
            <a class="btn-sm" href="/api/export?db_id=${encodeURIComponent(activeDb.id)}&table=${encodeURIComponent(currentTable)}&format=csv">CSV</a>
            <a class="btn-sm" href="/api/export?db_id=${encodeURIComponent(activeDb.id)}&table=${encodeURIComponent(currentTable)}&format=json">JSON</a>
            <button class="btn-sm btn-primary" onclick="openSqlForTable('${esc(currentTable)}')">SQL</button>
          </div>
        </div>
        <div style="margin-bottom:8px;display:flex;gap:4px;flex-wrap:wrap">${colsMeta}</div>
        ${idxTxt}
        <div class="dbx-grid-scroll" style="margin-top:8px">
          <table class="dbx-tbl">
            <thead><tr>${(res.columns||[]).map(c => `<th class="sortable mono" onclick="sortTable('${esc(c)}')">${esc(c)}${browseState.sort===c?(browseState.dir==='asc'?' ▲':' ▼'):''}</th>`).join('')}</tr></thead>
            <tbody>${(res.rows||[]).map(r => `<tr>${r.map(v => `<td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(v)}">${v === null ? '<span style="color:var(--rui-text-subtle)">NULL</span>' : esc(v)}</td>`).join('')}</tr>`).join('') || '<tr><td colspan="99" style="text-align:center;padding:16px">No rows</td></tr>'}</tbody>
          </table>
        </div>
        <div class="dbx-pager">
          <span>Page ${res.page} / ${totalPages} (${res.total} total)</span>
          <div style="display:flex;gap:6px">
            <button class="btn-sm" ${browseState.page<=1?'disabled':''} onclick="browseState.page--;loadTablePane()">Prev</button>
            <button class="btn-sm" ${browseState.page>=totalPages?'disabled':''} onclick="browseState.page++;loadTablePane()">Next</button>
          </div>
        </div>
      `;
    }

    function sortTable(col) {
      if (browseState.sort === col) browseState.dir = browseState.dir === 'asc' ? 'desc' : 'asc';
      else { browseState.sort = col; browseState.dir = 'asc'; }
      loadTablePane();
    }

    function openSqlForTable(tbl) {
      const q = activeDb.engine_key === 'redis' ? 'SCAN 0 COUNT 50' : `SELECT * FROM "${tbl}" LIMIT 100;`;
      switchWbTab('console');
      setTimeout(() => { const el = document.getElementById('sqlBox'); if (el) el.value = q; }, 40);
    }

    function quickSnippets(eng) {
      if (eng === 'postgres') return [
        ['All Public Tables & Sizes', "SELECT c.relname AS table_name, GREATEST(c.reltuples::bigint,0) AS est_rows, pg_size_pretty(pg_total_relation_size(c.oid)) AS size FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' ORDER BY pg_total_relation_size(c.oid) DESC;"],
        ['Active Connections', 'SELECT pid, usename, state, wait_event, left(query,120) AS query FROM pg_stat_activity ORDER BY state, pid;'],
        ['Database Hit Ratio', "SELECT datname, numbackends, xact_commit, blks_hit, blks_read, CASE WHEN blks_hit+blks_read>0 THEN round(100.0*blks_hit/(blks_hit+blks_read),2) ELSE 100 END AS cache_hit_pct FROM pg_stat_database WHERE NOT datistemplate;"],
      ];
      if (eng === 'redis') return [
        ['INFO keyspace', 'INFO keyspace'],
        ['INFO memory', 'INFO memory'],
        ['DBSIZE', 'DBSIZE'],
        ['SCAN first 50', 'SCAN 0 MATCH * COUNT 50'],
        ['Connected Clients', 'INFO clients'],
      ];
      return [
        ['List All Tables', "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name;"],
        ['PRAGMA Page & Freelist', 'PRAGMA page_count;'],
        ['Database Indexes', "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' ORDER BY tbl_name;"],
      ];
    }

    function renderConsole(body) {
      const snips = quickSnippets(activeDb.engine_key);
      window._quickSnips = snips;
      const savedHtml = savedQueries.filter(q => !q.engine || q.engine === activeDb.engine_key).slice(0, 8)
        .map(q => `<button class="dbx-chip" onclick="loadSaved(${q.id})">★ ${esc(q.title)}</button>`).join('');
      const defCmd = snips[0] ? snips[0][1] : '';

      body.innerHTML = `
        <div class="dbx-snippets">
          ${snips.map(([lbl], idx) => `<button class="dbx-chip" onclick="setCmd(window._quickSnips[${idx}][1])">${esc(lbl)}</button>`).join('')}
          ${savedHtml}
        </div>
        <textarea id="sqlBox" class="dbx-sql" onkeydown="if((event.ctrlKey||event.metaKey)&&event.key==='Enter'){event.preventDefault();runQuery();}">${esc(defCmd)}</textarea>
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin:8px 0">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            <button class="btn-sm btn-primary" onclick="runQuery()">Run Command (Ctrl+Enter)</button>
            <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer">
              <input type="checkbox" id="writeModeChk" />
              <span class="badge b-amber">Allow Write / Admin Mode</span>
            </label>
            <button class="btn-sm" onclick="saveSnippet()">Save Snippet</button>
          </div>
          <div id="queryStatus" class="dbx-sub"></div>
        </div>
        <div id="queryResult"></div>
      `;
    }

    function setCmd(c) { const el = document.getElementById('sqlBox'); if (el) el.value = c; }
    function loadSaved(id) { const q = savedQueries.find(x => x.id === id); if (q) setCmd(q.command); }

    async function runQuery() {
      const cmd = document.getElementById('sqlBox').value;
      const allowWrite = document.getElementById('writeModeChk').checked;
      if (allowWrite && !confirm(`Write Mode is ENABLED. Execute against ${activeDb.name}?\n\n${cmd.slice(0, 300)}`)) return;
      const st = document.getElementById('queryStatus');
      const out = document.getElementById('queryResult');
      st.textContent = 'Executing...';
      try {
        const res = await api(`/api/db/${activeDb.id}/query`, {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ command: cmd, allow_write: allowWrite })
        });
        st.innerHTML = `<span class="badge b-green">${res.row_count} rows · ${res.duration_ms} ms${res.truncated?' (capped at 500)':''}</span>`;
        out.innerHTML = `
          <div class="dbx-grid-scroll">
            <table class="dbx-tbl">
              <thead><tr>${(res.columns||[]).map(c=>`<th class="mono">${esc(c)}</th>`).join('')}</tr></thead>
              <tbody>${(res.rows||[]).map(r=>`<tr>${r.map(v=>`<td class="mono" style="max-width:340px;word-break:break-word">${v===null?'<span style="color:var(--rui-text-subtle)">NULL</span>':esc(v)}</td>`).join('')}</tr>`).join('') || '<tr><td colspan="99" style="text-align:center;padding:14px">0 rows returned</td></tr>'}</tbody>
            </table>
          </div>`;
      } catch (e) {
        st.innerHTML = `<span class="badge b-red">Error</span>`;
        out.innerHTML = `<div class="badge b-red" style="padding:8px 10px">${esc(e.message)}</div>`;
      }
    }

    async function loadSavedQueries() {
      try { const d = await api('/api/saved-queries'); savedQueries = d.items || []; } catch {}
    }

    async function saveSnippet() {
      const cmd = document.getElementById('sqlBox').value.trim();
      if (!cmd) return;
      const title = prompt('Snippet title:');
      if (!title) return;
      await api('/api/saved-queries', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ title, engine: activeDb.engine_key, db_id: activeDb.id, command: cmd })
      });
      await loadSavedQueries();
      toast('Snippet saved');
    }

    let backupSnap = { backups: [], jobs: [], summary: {} };
    let backupPage = 1;

    function switchTopTab(v) {
      ['catalog', 'backups', 'audit'].forEach(t => {
        document.getElementById('nav-' + t)?.classList.toggle('active', v === t);
        document.getElementById('hdrNav-' + t)?.classList.toggle('active', v === t);
        const viewEl = document.getElementById('view-' + t);
        if (viewEl) viewEl.style.display = v === t ? 'block' : 'none';
      });
      if (v === 'audit') loadAudit();
      if (v === 'backups' && (!backupSnap.backups || !backupSnap.backups.length)) loadBackups(false);
    }

    async function loadBackups(refresh) {
      try {
        backupSnap = await api('/api/backups' + (refresh ? '?refresh=1' : ''));
        renderBackups();
      } catch (e) {
        const el = document.getElementById('backupSummaryLine');
        if (el) el.textContent = 'Backup scan error: ' + e.message;
      }
    }

    async function rescanBackups() {
      const btn = document.getElementById('backupScanBtn');
      if (btn) btn.disabled = true;
      try {
        backupSnap = await api('/api/backups/scan', { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
        renderBackups();
        toast(`Discovered ${(backupSnap.summary||{}).total_backups || 0} backups in ${backupSnap.scan_ms} ms`);
      } catch (e) {
        toast('Backup scan failed: ' + e.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    function catBadge(cat) {
      const m = {
        workspace: ['b-blue', 'Workspace'],
        secrets: ['b-red', 'Secrets Vault'],
        snapshot: ['b-green', 'DB Snapshot'],
        archive: ['b-slate', 'Frozen Archive'],
        config: ['b-amber', 'Config'],
        system: ['b-slate', 'System OS'],
      };
      const [cls, lbl] = m[cat] || ['b-slate', cat || 'Other'];
      return `<span class="badge ${cls}">${esc(lbl)}</span>`;
    }

    function renderBackups() {
      const s = backupSnap.summary || {};
      const all = backupSnap.backups || [];
      const jobs = backupSnap.jobs || [];
      const cntEl = document.getElementById('hdrBackupCount');
      if (cntEl) cntEl.textContent = s.total_backups ?? all.length;
      const sumEl = document.getElementById('backupSummaryLine');
      if (sumEl) {
        sumEl.textContent = `${s.total_backups || 0} backup artifacts (${s.total_human || '0 B'}) · ${s.active_jobs || 0}/${s.total_jobs || 0} active backup schedules · scanned ${(backupSnap.scanned_at||'').slice(11,19)}Z`;
      }

      const byCat = s.by_category || {};
      const kpiEl = document.getElementById('backupKpiGrid');
      if (kpiEl) {
        kpiEl.innerHTML = `
          <div class="dbx-kpi"><div><div class="dbx-kpi-lbl">Total Artifacts</div><div class="dbx-kpi-val">${s.total_backups || 0}</div><div class="dbx-kpi-sub">${esc(s.total_human || '0 B')}</div></div></div>
          <div class="dbx-kpi"><div><div class="dbx-kpi-lbl">User Workspaces</div><div class="dbx-kpi-val">${byCat.workspace || 0}</div><div class="dbx-kpi-sub">Daily .tar.zst on a1</div></div></div>
          <div class="dbx-kpi"><div><div class="dbx-kpi-lbl">Secrets &amp; Snapshots</div><div class="dbx-kpi-val">${(byCat.secrets || 0) + (byCat.snapshot || 0)}</div><div class="dbx-kpi-sub">age vault + PG/SQLite</div></div></div>
          <div class="dbx-kpi"><div><div class="dbx-kpi-lbl">Cold Archives &amp; Jobs</div><div class="dbx-kpi-val">${byCat.archive || 0} / ${s.active_jobs || 0}</div><div class="dbx-kpi-sub">micro-2 cold + live timers</div></div></div>
        `;
      }

      const jobsEl = document.getElementById('backupJobsGrid');
      if (jobsEl) {
        jobsEl.innerHTML = jobs.map(j => {
          const ok = j.active_state === 'active' || j.active_state === 'ready';
          return `<div class="dbx-job-card">
            <div class="dbx-job-head">
              <div class="dbx-job-title"><span class="dot ${ok?'dot-ok':'dot-err'}" style="margin-right:6px"></span>${esc(j.title)}</div>
              <span class="badge b-slate">${esc(j.node)}</span>
            </div>
            <div class="dbx-job-meta">${esc(j.description)}</div>
            <div class="dbx-job-meta mono">Last: ${esc(j.last_run || '—')}<br>Next: ${esc(j.next_run || '—')}<br>Result: <strong>${esc(j.last_result || j.active_state)}</strong> · ${esc(j.script)}</div>
            <div class="dbx-job-actions">
              ${j.service_unit ? `<button class="btn-sm" onclick="runBackupJobAction('logs', ${esc(JSON.stringify(j.service_unit))}, ${esc(JSON.stringify(j.title))})">View Logs</button>` : ''}
              ${j.triggerable && j.service_unit ? `<button class="btn-sm btn-primary" onclick="runBackupJobAction('trigger', ${esc(JSON.stringify(j.service_unit))}, ${esc(JSON.stringify(j.title))})">Run Backup Now</button>` : ''}
            </div>
          </div>`;
        }).join('');
      }

      // Populate owner filter dynamically
      const ownSel = document.getElementById('backupOwnerFilter');
      if (ownSel) {
        const curOwn = ownSel.value;
        const ownersMap = new Map();
        all.forEach(b => {
          const o = b.owner || {};
          if (o.user_id) ownersMap.set(o.user_id, `${o.full_name || o.user_id} (${o.user_id})`);
        });
        ownSel.innerHTML = '<option value="">All Owners</option>' + Array.from(ownersMap.entries()).sort((a,b)=>a[1].localeCompare(b[1])).map(([id,lbl])=>`<option value="${esc(id)}">${esc(lbl)}</option>`).join('');
        ownSel.value = curOwn;
      }

      const q = (document.getElementById('backupSearchBox')?.value || '').toLowerCase().trim();
      const catF = document.getElementById('backupCatFilter')?.value || '';
      const nodeF = document.getElementById('backupNodeFilter')?.value || '';
      const ownF = document.getElementById('backupOwnerFilter')?.value || '';

      const filtered = all.filter(b => {
        if (catF && b.category !== catF) return false;
        if (nodeF && b.node !== nodeF) return false;
        if (ownF && (b.owner?.user_id || '') !== ownF) return false;
        if (q) {
          const hay = `${b.name} ${b.path} ${b.service} ${b.format} ${b.owner?.full_name || ''} ${b.owner?.user_id || ''} ${b.owner?.role || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const ps = 20;
      const pages = Math.max(1, Math.ceil(filtered.length / ps));
      if (backupPage > pages) backupPage = pages;
      const slice = filtered.slice((backupPage - 1) * ps, backupPage * ps);

      const tbody = document.getElementById('backupsBody');
      if (tbody) {
        tbody.innerHTML = slice.map(b => {
          const o = b.owner || {};
          const mtime = (b.mtime || '').slice(0, 19).replace('T', ' ');
          const extraMeta = b.meta?.summary ? `<div class="dbx-sub">${esc(b.meta.summary)}</div>` : (b.meta?.has_sha256 ? '<div class="dbx-sub">SHA256 verified sidecar</div>' : '');
          return `<tr>
            <td><strong>${esc(b.name)}</strong><div class="dbx-sub mono">${esc(b.format)} · ${esc(b.service)}</div>${extraMeta}</td>
            <td>${catBadge(b.category)}</td>
            <td>
              <div class="dbx-owner-cell">
                <img class="dbx-owner-ava" src="${esc(o.avatar_url || '/api/avatar/admin')}" alt="" />
                <div>
                  <div class="dbx-owner-name">${esc(o.full_name || b.owner_hint)}</div>
                  <div class="dbx-owner-role">${esc(o.role || o.email || '')}</div>
                </div>
              </div>
            </td>
            <td class="hide-sm"><span class="badge b-slate">${esc(b.node)}</span> <span class="mono" style="font-size:11.5px;word-break:break-all">${esc(b.path)}</span></td>
            <td class="mono" style="white-space:nowrap">${esc(b.size_human)}</td>
            <td class="hide-sm"><div class="mono" style="font-size:11.5px">${esc(mtime || '—')}</div><div class="dbx-sub">${esc(b.retention || '')}</div></td>
            <td style="white-space:nowrap">
              <button class="btn-sm" onclick="runBackupArtifactAction('inspect', ${esc(JSON.stringify(b.id))})">Inspect</button>
              <button class="btn-sm btn-primary" onclick="runBackupArtifactAction('verify', ${esc(JSON.stringify(b.id))})">Verify</button>
            </td>
          </tr>`;
        }).join('') || '<tr><td colspan="7" style="text-align:center;padding:24px;color:var(--rui-text-muted)">No backups matched filters</td></tr>';
      }

      const pager = document.getElementById('backupsPager');
      if (pager) {
        pager.innerHTML = `<span>Showing ${slice.length} of ${filtered.length} backups</span><div style="display:flex;gap:6px"><button class="btn-sm" ${backupPage<=1?'disabled':''} onclick="backupPage--;renderBackups()">Prev</button><span>Page ${backupPage} / ${pages}</span><button class="btn-sm" ${backupPage>=pages?'disabled':''} onclick="backupPage++;renderBackups()">Next</button></div>`;
      }
    }

    function openBackupModal(title, sub, htmlBody, verifyId) {
      document.getElementById('bkModalTitle').textContent = title;
      document.getElementById('bkModalSub').textContent = sub;
      document.getElementById('bkModalBody').innerHTML = htmlBody;
      const vbtn = document.getElementById('bkVerifyModalBtn');
      if (verifyId) {
        vbtn.style.display = 'inline-flex';
        vbtn.onclick = () => runBackupArtifactAction('verify', verifyId);
      } else {
        vbtn.style.display = 'none';
      }
      document.getElementById('backupModalBackdrop').classList.add('open');
    }

    function closeBackupModal() {
      document.getElementById('backupModalBackdrop').classList.remove('open');
    }

    async function runBackupArtifactAction(action, id) {
      openBackupModal(`${action.toUpperCase()} Backup…`, id, '<div style="padding:20px;color:var(--rui-text-muted)">Running ' + esc(action) + ' on cluster node…</div>', null);
      try {
        const res = await api('/api/backups/action', {
          method: 'POST',
          headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ id, action })
        });
        const b = res.backup || {};
        const o = b.owner || {};
        const header = `<div class="dbx-backup-meta-bar">
          <div class="dbx-owner-cell">
            <img class="dbx-owner-ava" src="${esc(o.avatar_url || '/api/avatar/admin')}" alt="" />
            <div><div class="dbx-owner-name">Owner: ${esc(o.full_name || 'System')}</div><div class="dbx-owner-role">${esc(o.role || '')} · ${esc(o.email || '')}</div></div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            ${catBadge(b.category)}
            <span class="badge b-slate">${esc(b.node)}</span>
            <span class="badge b-green">${esc(b.size_human)}</span>
            <span class="badge b-blue">${res.duration_ms} ms</span>
          </div>
        </div>`;
        openBackupModal(`${action === 'verify' ? 'Verified' : 'Inspected'}: ${b.name || id}`, b.path || '', header + `<pre class="dbx-pre">${esc(res.output || '')}</pre>`, action === 'inspect' ? id : null);
      } catch (e) {
        openBackupModal(`Backup ${action} error`, id, `<div class="badge b-red" style="padding:10px">${esc(e.message)}</div>`, null);
      }
    }

    async function runBackupJobAction(action, unit, title) {
      if (action === 'trigger' && !confirm(`Run backup job "${title}" (${unit}) right now?`)) return;
      openBackupModal(`${action === 'trigger' ? 'Running' : 'Journal Logs'}: ${title}`, unit, '<div style="padding:20px;color:var(--rui-text-muted)">Communicating with systemd on a1…</div>', null);
      try {
        const res = await api('/api/backups/action', {
          method: 'POST',
          headers: {'Content-Type':'application/json'},
          body: JSON.stringify({ action, unit })
        });
        openBackupModal(`${action === 'trigger' ? 'Completed' : 'Logs'}: ${title}`, `${unit} · ${res.duration_ms} ms`, `<pre class="dbx-pre">${esc(res.output || '')}</pre>`, null);
        if (action === 'trigger') loadBackups(true);
      } catch (e) {
        openBackupModal(`Job ${action} error`, unit, `<div class="badge b-red" style="padding:10px">${esc(e.message)}</div>`, null);
      }
    }

    async function loadAudit() {
      const data = await api('/api/audit?limit=150');
      document.getElementById('auditBody').innerHTML = (data.items || []).map(a => `
        <tr>
          <td class="mono" style="white-space:nowrap">${esc((a.ts||'').slice(0,19).replace('T',' '))}</td>
          <td><strong>${esc(a.actor)}</strong></td>
          <td><span class="badge b-slate">${esc(a.node)}</span> ${esc(a.db_name)}</td>
          <td><span class="badge ${a.mode==='write'?'b-amber':'b-blue'}">${esc(a.mode)}</span></td>
          <td class="mono" style="max-width:420px;word-break:break-word">${esc(a.command)}</td>
          <td><span class="badge ${a.status==='ok'?'b-green':'b-red'}">${esc(a.status)}</span>${a.error?`<div class="dbx-sub" style="color:var(--rui-danger,#ef4444)">${esc(a.error)}</div>`:''}</td>
          <td>${a.rows_affected}</td>
          <td class="mono">${a.duration_ms} ms</td>
        </tr>`).join('') || '<tr><td colspan="8" style="text-align:center;padding:20px">No commands recorded yet</td></tr>';
    }

    window.addEventListener('keydown', e => { if (e.key === 'Escape') { closeWorkbench(); closeBackupModal(); } });
    Object.assign(window, { closeBackupModal, closeWorkbench, copyText, esc, filterByNode, loadAudit, loadSaved, loadTablePane, openBackupModal, openDb, openSqlForTable, renderBackups, renderCatalog, renderNodes, renderObjects, rescanBackups, rescanCluster, runBackupArtifactAction, runBackupJobAction, runMaint, runQuery, saveSnippet, scanRedisKeys, selectTable, setCmd, setSort, sortTable, switchTopTab, switchWbTab });
    // Inline handlers assign these module-scope lets (page=1, schemaFilter=..., browseState.x=...).
    for (const [name, get, set] of [
      ['page', () => page, (v) => { page = v; }],
      ['backupPage', () => backupPage, (v) => { backupPage = v; }],
      ['schemaFilter', () => schemaFilter, (v) => { schemaFilter = v; }],
      ['browseState', () => browseState, (v) => { browseState = v; }],
    ]) Object.defineProperty(window, name, { configurable: true, get, set });
    // React effect runs after the document is parsed, so DOMContentLoaded may
    // already have fired; call init() immediately unless still loading.
    if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', init);
    else void init();
  }
