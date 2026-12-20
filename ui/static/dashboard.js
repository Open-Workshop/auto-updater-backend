(() => {
  const root = document.getElementById('instance-table-body');
  const inspector = document.getElementById('fleet-inspector');
  const search = document.getElementById('instance-search');
  const state = document.getElementById('dashboard-sync-state');
  const config = JSON.parse(document.getElementById('dashboard-config').textContent);
  let payload = JSON.parse(document.getElementById('dashboard-payload').textContent);
  const query = new URLSearchParams(location.search);
  const initialView = query.get('view');
  let selected = query.get('instance') || '';
  let filter = 'All';
  let fetching = false;
  let refreshQueued = false;
  const esc = window.autoUpdater.escapeHtml;
  const label = (value) => esc(value ?? 'n/a');
  const tone = (value) => ({Healthy:'healthy', Ready:'healthy', Succeeded:'healthy', Running:'info', Error:'error', Failed:'error', Degraded:'warning'}[value] || 'muted');
  const pill = (value) => `<span class="pill tone-${tone(value)}">${esc(value === 'Disabled' ? 'Paused' : value)}</span>`;
  const metric = (name, value, kind, note = '') => `<section class="metric-card"><div class="metric-label">${esc(name)}</div><div class="metric-value metric-${kind}">${label(value)}</div><small>${esc(note)}</small></section>`;
  function progress(value, capacity, kind) {
    if (value == null || !capacity) return '';
    return `<progress class="${kind}" value="${Math.min(value, capacity)}" max="${capacity}"></progress>`;
  }
  function usage(resource = {}) {
    const cpu = resource.cpuMilliCores == null ? 'n/a' : `${resource.cpuMilliCores}m`;
    const ram = resource.memoryBytes == null ? 'n/a' : `${Math.round(resource.memoryBytes / 1048576)} MiB`;
    return `<div class="fleet-usage"><span>CPU ${cpu}</span>${progress(resource.cpuMilliCores, resource.cpuCapacityMilliCores, 'cpu')}<span>RAM ${ram}</span>${progress(resource.memoryBytes, resource.memoryCapacityBytes, 'memory')}</div>`;
  }
  function action(item, key, title, icon, kind = 'secondary') {
    const confirm = key === 'delete' ? `Delete ${item.name}? Its stored data and credentials will be removed.` : '';
    return `<form class="inline-form" method="post" action="${esc(item.urls[key])}" data-async="true" data-confirm="${esc(confirm)}"><input type="hidden" name="return_path" value="/"><input type="hidden" name="parser_type" value="${esc(item.parserType)}"><button type="submit" class="button ${kind}" title="${esc(title)}" aria-label="${esc(title)}" ${key === 'sync' && !item.enabled ? 'disabled' : ''}>${esc(icon || title)}</button></form>`;
  }
  function menu(item) {
    return `<details class="action-menu"><summary class="button secondary" aria-label="More actions">⋯</summary><div class="menu-content"><a href="${esc(item.urls.detail)}">Open instance</a><a href="${esc(item.urls.logs)}">Logs</a><a href="${esc(item.urls.settings)}">Settings</a>${action(item, 'delete', 'Delete instance', '', 'warn')}</div></details>`;
  }
  function row(item) {
    const picked = item.name === selected;
    return `<tr class="${picked ? 'selected' : ''}" data-instance="${esc(item.name)}"><td><button class="instance-select" type="button" data-select="${esc(item.name)}" aria-pressed="${picked}">${esc(item.name)}</button><div class="cell-subtle">${esc(item.sourceSubtitle)}</div></td><td>${pill(item.health)}</td><td>${pill(item.syncState)}</td><td title="${esc(item.lastSyncLabel)}">${esc(item.syncState === 'Running' ? 'In progress' : item.lastSyncFinishedAt ? new Date(item.lastSyncFinishedAt).toLocaleString() : item.lastSyncLabel)}</td><td>${usage(item.resources)}</td><td><div class="row-actions">${action(item, 'sync', 'Sync now', '▷')}${action(item, 'toggle', item.enabled ? 'Pause' : 'Resume', item.enabled ? 'Ⅱ' : '▷')}${menu(item)}</div></td></tr>`;
  }
  function renderMetrics() {
    const counts = payload.counts || {};
    const totals = payload.resources || {};
    const diskPercent = totals.diskUsedBytes != null && totals.diskCapacityBytes ? `${Math.round(100*totals.diskUsedBytes/totals.diskCapacityBytes)}%` : 'n/a';
    document.getElementById('dashboard-metrics').innerHTML = [metric('Instances', counts.All, 'muted', `${(payload.items || []).filter(i=>i.enabled).length} enabled`),metric('Healthy',counts.Healthy,'healthy',`${counts.Degraded || 0} degraded · ${counts.Error || 0} error`),metric('Sync running',counts.Running,'info',`${(payload.items || []).filter(i=>i.syncState==='Failed').length} failed`),metric('Paused',counts.Disabled,'muted'),metric('CPU / Memory',`${totals.cpuLabel || 'n/a'} / ${totals.memoryLabel || 'n/a'}`,'muted','Live bot usage'),metric('Disk',diskPercent,'warning',totals.diskLabel)].join('');
  }
  function renderInspector(item) {
    if (!item) { inspector.innerHTML = '<div class="empty-state">Select an instance to inspect its status and actions.</div>'; return; }
    const resources = item.resources || {};
    const pairs = [['Last sync',item.lastSyncLabel],['Phase',item.phase],...(item.overviewPairs || [])];
    const tabs = [['Overview','detail'],['Logs','logs'],['Resources','resources'],['Settings','settings']];
    inspector.innerHTML = `<h2><a href="${esc(item.urls.detail)}">${esc(item.name)}</a></h2><p class="cell-subtle">${esc(item.parserLabel)} · ${esc(item.sourceSubtitle)}</p><div class="inspector-status">${pill(item.health)} ${pill(item.syncState)}</div><nav class="tabs inspector-tabs">${tabs.map(([title,key])=>`<a class="tab-link ${key==='detail'?'active':''}" href="${esc(item.urls[key])}">${title}</a>`).join('')}</nav><div class="row-actions">${action(item,'sync','Sync now','', '')}${action(item,'toggle',item.enabled?'Pause':'Resume')}${menu(item)}</div><div class="inspector-pairs">${pairs.map(([name,value])=>`<div><span class="meta-label">${esc(name)}</span><strong>${label(value)}</strong></div>`).join('')}</div><h3>Workloads</h3>${(item.workloads || []).map(w=>`<div class="workload-card"><div class="workload-heading"><strong>◇ ${esc(w.label)}</strong>${pill(w.state)}</div><div class="cell-subtle">${esc(w.podName || 'n/a')}</div>${usage(w.resources)}</div>`).join('')}<div class="inspector-pairs"><div><span class="meta-label">Disk usage</span><strong>${label(resources.diskLabel)}</strong>${progress(resources.diskUsedBytes, resources.diskCapacityBytes,'cpu')}</div></div>${item.lastError ? `<p class="notice notice-error">${esc(item.lastError)}</p>` : ''}`;
  }
  function renderTable() {
    const all = payload.items || [];
    const term = search.value.trim().toLowerCase();
    const visible = all.filter(i => (filter === 'All' || (filter === 'Running' ? i.syncState === 'Running' : i.health === filter)) && [i.name,i.parserLabel,i.sourceSubtitle,i.errorSummary].join(' ').toLowerCase().includes(term));
    if (!visible.some(i=>i.name === selected)) selected = visible[0]?.name || '';
    const groups = new Map();
    for (const item of visible) {
      const key = item.parserType;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    root.innerHTML = [...groups.values()].map(group => `<tr class="fleet-group"><th colspan="6" scope="rowgroup">${esc(group[0].parserLabel)} <small>${group.length}</small></th></tr>${group.map(row).join('')}`).join('') || '<tr><td colspan="6"><div class="empty-state">No instances match the current filters.</div></td></tr>';
    document.getElementById('instance-count').textContent = `${visible.length} instances · ${filter === 'All' ? 'all states' : filter}`;
    const issue = all.filter(i=>i.lastError).sort((a,b)=>String(b.lastSyncFinishedAt).localeCompare(String(a.lastSyncFinishedAt)))[0];
    document.getElementById('fleet-footer').innerHTML = `<p class="cell-subtle">Showing ${visible.length} of ${all.length} instances</p>${issue ? `<div class="fleet-issue"><div><strong>${esc(issue.name)}</strong><p>${esc(issue.errorSummary)}</p></div><a class="button secondary" href="${esc(issue.urls.detail)}">Inspect</a></div>` : ''}`;
    renderInspector(visible.find(i=>i.name===selected));
    window.autoUpdater.bindActionForms(root, refresh);
    window.autoUpdater.bindActionForms(inspector, refresh);
  }
  async function refresh() {
    if (fetching) { refreshQueued = true; return; }
    fetching = true;
    state.textContent = 'Refreshing…';
    try {
      const response = await fetch(config.apiUrl, {cache:'no-store', headers:{Accept:'application/json'}});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      payload = await response.json();
      renderMetrics();
      if (!document.querySelector('.action-menu[open], form[data-working=true]')) renderTable();
      state.textContent = `Updated ${new Date().toLocaleTimeString()}`;
    } catch (error) { state.textContent = `Refresh failed · ${error.message}`; }
    finally { fetching = false; if (refreshQueued) {refreshQueued=false; refresh();} }
  }
  root.addEventListener('click', event => {
    if (event.target.closest('form, details, a')) return;
    const tr = event.target.closest('tr[data-instance]');
    if (!tr) return;
    selected = tr.dataset.instance;
    if (initialView === 'logs' || initialView === 'resources') { location.href = payload.items.find(i=>i.name===selected).urls[initialView]; return; }
    const url = new URL(location.href); url.searchParams.set('instance', selected); history.replaceState(null,'',url);
    renderTable();
  });
  document.getElementById('instance-filters').addEventListener('click',event=>{
    const button = event.target.closest('[data-filter]'); if(!button) return;
    filter = button.dataset.filter;
    document.querySelectorAll('#instance-filters [data-filter]').forEach(b=>b.classList.toggle('active', b===button));
    renderTable();
  });
  search.addEventListener('input',renderTable);
  document.getElementById('workspace-refresh').addEventListener('click',refresh);
  if(initialView === 'logs' || initialView === 'resources') state.textContent = `Select an instance to open ${initialView}`;
  renderMetrics(); renderTable();
  setInterval(refresh,10000);
})();
