/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024–present
 Licensed under GNU GPL v3.0
 See LICENSE for details.
*/
(() => {
  const $ = (id) => document.getElementById(id);
  let csrf = null, data = null, charts = {};
  const SEVS = ['critical', 'high', 'mid', 'low'];
  const SEV_LABEL = { critical: 'Critical', high: 'High', mid: 'Medium', low: 'Low' };
  const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];

  async function GET(path) {
    const r = await fetch(path, { cache: 'no-store' }); const t = await r.text();
    try { return JSON.parse(t); } catch { return { ok: false, error: 'Bad response from server' }; }
  }
  async function POST(path, body) {
    const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body) });
    const t = await r.text();
    try { return JSON.parse(t); } catch { return { ok: false, error: 'Bad response from server' }; }
  }

  // ── tiny DOM helpers: everything from the API goes in as text, never as HTML ──
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  // ── formatting ──
  const fmtInt = (n) => (n == null ? '—' : Number(n).toLocaleString('en-US'));
  function fmtCompact(n) {
    if (n == null) return '—'; n = Number(n);
    if (n >= 1e9) return (n / 1e9).toFixed(1) + 'B'; if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(0) + 'K'; return n.toLocaleString('en-US');
  }
  function fmtMin(m) {
    if (m == null) return '—'; m = Number(m);
    if (m < 60) return Math.round(m) + ' min'; if (m < 1440) return (m / 60).toFixed(1) + ' h'; return (m / 1440).toFixed(1) + ' days';
  }
  function parts(s) { const m = String(s || '').match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?/); return m ? m.slice(1).map(Number) : null; }
  function fmtDate(s) { const p = parts(s); return p ? `${p[2]} ${MONTHS[p[1] - 1]} ${p[0]}` : String(s || ''); }
  function fmtDateTime(s) { const p = parts(s); return p ? `${fmtDate(s)} ${String(p[3] || 0).padStart(2, '0')}:${String(p[4] || 0).padStart(2, '0')}` : String(s || ''); }
  function displayEnd(to) {            // periods are [from, to): a period ending at midnight is shown as the day before
    const p = parts(to); if (!p) return to;
    if ((p[3] || 0) === 0 && (p[4] || 0) === 0) { const d = new Date(Date.UTC(p[0], p[1] - 1, p[2] - 1)); return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`; }
    return to;
  }
  const pctClass = (p) => (p == null ? '' : p >= 90 ? 'pct-good' : p >= 70 ? 'pct-mid' : 'pct-bad');

  // ── period controls / URL ──
  function readPeriod() {
    const r = $('rangeSel').value;
    return r === 'custom' ? `range=custom&from=${encodeURIComponent($('fromD').value)}&to=${encodeURIComponent($('toD').value)}` : `range=${r}`;
  }
  function onRange() { $('customRange').style.display = $('rangeSel').value === 'custom' ? 'inline-flex' : 'none'; }
  function applyUrl() {
    const p = new URLSearchParams(location.search), r = p.get('range');
    if (r && [...$('rangeSel').options].some(o => o.value === r)) $('rangeSel').value = r;
    if (r === 'custom') { $('fromD').value = p.get('from') || ''; $('toD').value = p.get('to') || ''; }
    onRange();
  }

  // ── key figures ──
  function delta(k, good) {                 // good: 'down' = a rise is bad; 'up' = a rise is good
    const s = el('span', 'delta neutral');
    if (!k || k.change_pct == null) { s.textContent = k && k.prev === 0 && k.v > 0 ? 'new' : '—'; return s; }
    const up = k.change_pct > 0, flat = Math.abs(k.change_pct) < 1;
    s.textContent = `${flat ? '■' : up ? '▲' : '▼'} ${Math.abs(k.change_pct)}%`;
    if (!flat && good !== 'neutral') s.className = 'delta ' + ((up && good === 'up') || (!up && good === 'down') ? 'good' : 'bad');
    return s;
  }
  function card(label, valueNode, sub) {
    const c = el('div', 'kpi'); c.appendChild(el('div', 'k-label', label));
    const v = el('div', 'k-val'); v.appendChild(valueNode); c.appendChild(v);
    const s = el('div', 'k-sub'); if (sub instanceof Node) s.appendChild(sub); else if (sub) s.textContent = sub; c.appendChild(s);
    return c;
  }
  const text = (t, unit) => { const f = document.createDocumentFragment(); f.appendChild(document.createTextNode(t)); if (unit) f.appendChild(el('small', null, unit)); return f; };
  function withDelta(k, good, prevText) { const w = document.createDocumentFragment(); w.appendChild(delta(k, good)); w.appendChild(document.createTextNode(`  vs ${prevText}`)); return w; }

  function renderKpis(d) {
    const g = clear($('kpiGrid')), K = d.kpis, N = d.now, R = d.response;
    const sevChips = el('span'); SEVS.forEach(s => { if (N.open_by_severity[s]) sevChips.appendChild(el('span', 'sevchip ' + s, `${N.open_by_severity[s]} ${SEV_LABEL[s].toLowerCase()}`)); });
    const cards = [
      card('Alerts raised', text(fmtInt(K.alerts_raised.v)), withDelta(K.alerts_raised, 'down', fmtInt(K.alerts_raised.prev))),
      card('Critical + high', text(fmtInt(K.critical_high.v)), withDelta(K.critical_high, 'down', fmtInt(K.critical_high.prev))),
      card('Alerts closed', text(fmtInt(K.closed_in_period.v)), withDelta(K.closed_in_period, 'up', fmtInt(K.closed_in_period.prev))),
      card('False-positive rate', text(K.false_positive_rate_pct.v == null ? '—' : K.false_positive_rate_pct.v, K.false_positive_rate_pct.v == null ? '' : '%'), withDelta(K.false_positive_rate_pct, 'down', K.false_positive_rate_pct.prev == null ? '—' : K.false_positive_rate_pct.prev + '%')),
      card('Average time to acknowledge', text(fmtMin(K.mtta_min.v)), withDelta(K.mtta_min, 'down', fmtMin(K.mtta_min.prev) + `  ·  median ${fmtMin(K.mtta_median_min.v)}`)),
      card('Average time to close', text(fmtMin(K.mttc_min.v)), withDelta(K.mttc_min, 'down', fmtMin(K.mttc_min.prev) + `  ·  median ${fmtMin(K.mttc_median_min.v)}`)),
      card('Acknowledged within target', text(R.sla_ack_pct == null ? '—' : R.sla_ack_pct, R.sla_ack_pct == null ? '' : '%'), R.sla_resolve_pct == null ? 'alerts whose deadline has passed' : `closed within target: ${R.sla_resolve_pct}%`),
      card('Log events processed', text(fmtCompact(K.events.v)), d.data.events_available ? withDelta(K.events, 'neutral', fmtCompact(K.events.prev)) : 'not available yet'),
      card('Open right now', text(fmtInt(N.open_total)), sevChips),
      card('Waiting for acknowledgement', text(fmtInt(N.unacknowledged)), N.unacknowledged ? `oldest has waited ${fmtMin(N.oldest_unacknowledged_min)}` : 'nothing waiting'),
      card('Systems offline now', text(`${N.systems_offline.length}`, `of ${N.systems_monitored}`), N.systems_offline.length ? N.systems_offline.slice(0, 3).map(s => s.name || s.ip).join(', ') : 'all reporting'),
      card('System outages in period', text(fmtInt(K.offline_incidents.v)), withDelta(K.offline_incidents, 'down', fmtInt(K.offline_incidents.prev))),
    ];
    cards.forEach(c => g.appendChild(c));
  }

  function renderObservations(d) {
    const ul = clear($('obsList')), icon = { good: '✔', info: 'i', warn: '!', bad: '✖' };
    (d.observations || []).forEach(o => { const li = el('li', o.level); li.appendChild(el('span', 'ico', icon[o.level] || 'i')); li.appendChild(document.createTextNode(o.text)); ul.appendChild(li); });
  }

  // ── charts ──
  function chart(id, cfg) { if (typeof Chart === 'undefined') return; if (charts[id]) charts[id].destroy(); charts[id] = new Chart($(id), cfg); }
  function renderCharts(d) {
    const labels = d.trend.map(x => { const p = parts(x.day); return `${p[2]} ${MONTHS[p[1] - 1]}`; });
    const common = { responsive: true, maintainAspectRatio: false, animation: false, plugins: { legend: { labels: { color: '#8a94a6', boxWidth: 12 } } } };
    const grid = { color: 'rgba(138,148,166,.18)' }, tick = { color: '#8a94a6', maxTicksLimit: 12 };
    chart('chAlerts', { type: 'bar', data: { labels, datasets: [
      { label: 'Critical', data: d.trend.map(x => x.critical), backgroundColor: '#ff5b5b' }, { label: 'High', data: d.trend.map(x => x.high), backgroundColor: '#ff9060' },
      { label: 'Medium', data: d.trend.map(x => x.mid), backgroundColor: '#ffc040' }, { label: 'Low', data: d.trend.map(x => x.low), backgroundColor: '#6ea8fe' }] },
      options: { ...common, scales: { x: { stacked: true, ticks: tick, grid }, y: { stacked: true, beginAtZero: true, ticks: { ...tick, precision: 0 }, grid } } } });
    const note = $('evNote'), canvas = $('chEvents');
    if (d.data.events_available) {
      note.style.display = 'none'; canvas.style.display = '';
      chart('chEvents', { type: 'line', data: { labels, datasets: [{ label: 'Log events', data: d.trend.map(x => x.events), borderColor: '#4a8abf', backgroundColor: 'rgba(74,138,191,.2)', fill: true, tension: .25, pointRadius: 0 }] },
        options: { ...common, scales: { x: { ticks: tick, grid }, y: { beginAtZero: true, ticks: tick, grid } } } });
    } else {
      if (charts.chEvents) { charts.chEvents.destroy(); delete charts.chEvents; }
      canvas.style.display = 'none'; note.style.display = ''; note.textContent = 'Log volume is not available yet: the report aggregation job has not run for this period.';
    }
  }

  // ── tables ──
  function table(host, cols, rows, empty) {
    clear(host);
    if (!rows.length) { host.appendChild(el('div', 'empty', empty || 'Nothing to show for this period.')); return; }
    const t = el('table', 'rp'), hr = el('tr');
    cols.forEach(c => hr.appendChild(el('th', c.n ? 'n' : '', c.h))); t.appendChild(el('thead')).appendChild(hr);
    const tb = el('tbody');
    rows.forEach(r => { const tr = el('tr'); cols.forEach(c => { const td = el('td', c.n ? 'n' : ''); const v = c.v(r); if (v instanceof Node) td.appendChild(v); else td.textContent = v == null ? '—' : v; tr.appendChild(td); }); tb.appendChild(tr); });
    t.appendChild(tb); host.appendChild(t);
  }
  const sevTxt = (s) => el('span', 'sevtxt ' + s, SEV_LABEL[s] || s);
  const pctTxt = (p) => { const s = el('span', pctClass(p), p == null ? '—' : p + '%'); return s; };

  function renderTables(d) {
    table($('tblRules'), [{ h: 'Detection', v: r => r.name }, { h: 'Highest severity', v: r => sevTxt(r.severity) }, { h: 'Alerts', n: 1, v: r => fmtInt(r.alerts) }, { h: 'Hits in period', n: 1, v: r => fmtInt(r.hits) }], d.top_rules);
    table($('tblSystems'), [
      { h: 'System', v: r => { const w = el('span'); w.appendChild(el('b', null, r.host || r.ip)); if (r.host) w.appendChild(el('span', 'rp-meta', '  ' + r.ip)); return w; } },
      { h: 'Alerts', n: 1, v: r => fmtInt(r.alerts) }, { h: 'Critical', n: 1, v: r => fmtInt(r.critical) }, { h: 'High', n: 1, v: r => fmtInt(r.high) },
      { h: 'Medium', n: 1, v: r => fmtInt(r.mid) }, { h: 'Low', n: 1, v: r => fmtInt(r.low) }, { h: 'Log events', n: 1, v: r => d.data.events_available ? fmtCompact(r.events) : '—' }], d.top_systems);
    $('unattr').textContent = d.unattributed_alerts ? `${fmtInt(d.unattributed_alerts)} further alert(s) came from distributed-attack rules and cannot be tied to one system.` : '';
    table($('tblSev'), [
      { h: 'Severity', v: r => sevTxt(r.severity) }, { h: 'Alerts', n: 1, v: r => fmtInt(r.alerts) }, { h: 'Acknowledged', n: 1, v: r => fmtInt(r.acked) },
      { h: 'Avg to acknowledge', n: 1, v: r => fmtMin(r.mtta_min) }, { h: 'Target', n: 1, v: r => fmtMin(r.ack_target_min) }, { h: 'Met target', n: 1, v: r => pctTxt(r.ack_sla_pct) },
      { h: 'Avg to close', n: 1, v: r => fmtMin(r.mttc_min) }, { h: 'Target', n: 1, v: r => fmtMin(r.resolve_target_min) }, { h: 'Met target', n: 1, v: r => pctTxt(r.resolve_sla_pct) }],
      d.response.by_severity.filter(r => r.alerts > 0));
    table($('tblAnalyst'), [{ h: 'Analyst', v: r => r.username }, { h: 'Assigned', n: 1, v: r => fmtInt(r.assigned) }, { h: 'Closed', n: 1, v: r => fmtInt(r.closed) },
      { h: 'Still open', n: 1, v: r => fmtInt(r.open) }, { h: 'Avg to acknowledge*', n: 1, v: r => fmtMin(r.mtta_min) }, { h: 'Avg to close*', n: 1, v: r => fmtMin(r.mttc_min) }],
      d.response.by_analyst, 'No alerts were assigned to an analyst in this period.');
    if (d.response.by_analyst.length) $('tblAnalyst').appendChild(el('div', 'rp-meta', '* measured from the moment the alert was assigned to the analyst.'));
    table($('tblNotable'), [
      { h: '#', v: r => { const a = el('a', null, '#' + r.id); a.href = '/alerts.html?id=' + encodeURIComponent(r.id); return a; } }, { h: 'Severity', v: r => sevTxt(r.severity) },
      { h: 'Detection', v: r => r.name }, { h: 'System', v: r => r.ip }, { h: 'Raised', v: r => fmtDateTime(r.created_at) },
      { h: 'Status', v: r => (r.open ? 'Open · ' : '') + String(r.status || '').replace('_', ' ') }, { h: 'Assigned to', v: r => r.assignee },
      { h: 'Time to close', n: 1, v: r => fmtMin(r.minutes_to_close) }], d.notable, 'No critical or high-severity alerts in this period.');
  }

  function render(d) {
    data = d; $('rpBanner').textContent = '';
    $('rpOrg').textContent = d.org;
    $('rpPeriod').textContent = `${d.period.label}:  ${fmtDate(d.period.from)} – ${fmtDate(displayEnd(d.period.to))}`;
    $('rpMeta').textContent = `Compared with ${fmtDate(d.period.prev_from)} – ${fmtDate(displayEnd(d.period.prev_to))}   ·   generated ${fmtDateTime(d.generated_at)}`;
    document.title = `Executive Security Summary – ${d.org} – ${String(d.generated_at).slice(0, 10)}`;
    renderKpis(d); renderObservations(d); renderCharts(d); renderTables(d);
  }
  function showError(msg) { const b = clear($('rpBanner')); b.appendChild(el('div', 'banner', msg)); $('rpPeriod').textContent = ''; }

  async function load() {
    $('rpPeriod').textContent = 'Loading…';
    const d = await GET('/api/reports/executive.php?' + readPeriod());
    if (!d.ok) { showError(d.error || 'The report could not be built'); return; }
    history.replaceState(null, '', '?' + readPeriod()); render(d);
  }

  // ── CSV of every table (one file) ──
  function csvCell(v) { let s = v == null ? '' : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }
  function exportCsv() {
    if (!data) return; const d = data, out = [];
    const sec = (title, head, rows) => { out.push(csvCell(title)); out.push(head.map(csvCell).join(',')); rows.forEach(r => out.push(r.map(csvCell).join(','))); out.push(''); };
    sec(`${d.org} - Executive Security Summary`, ['Period', 'From', 'To (exclusive)'], [[d.period.label, d.period.from, d.period.to]]);
    sec('Key figures', ['Measure', 'This period', 'Previous period', 'Change %'], Object.entries(d.kpis).map(([k, v]) => [k, v.v, v.prev, v.change_pct]));
    sec('Most frequent detections', ['Detection', 'Highest severity', 'Alerts', 'Hits'], d.top_rules.map(r => [r.name, r.severity, r.alerts, r.hits]));
    sec('Most affected systems', ['IP', 'Host', 'Alerts', 'Critical', 'High', 'Medium', 'Low', 'Log events'], d.top_systems.map(r => [r.ip, r.host, r.alerts, r.critical, r.high, r.mid, r.low, r.events]));
    sec('Response by severity', ['Severity', 'Alerts', 'Acknowledged', 'Avg minutes to acknowledge', 'Acknowledge target (min)', 'Met acknowledge target %', 'Avg minutes to close', 'Resolve target (min)', 'Met resolve target %'],
        d.response.by_severity.map(r => [r.severity, r.alerts, r.acked, r.mtta_min, r.ack_target_min, r.ack_sla_pct, r.mttc_min, r.resolve_target_min, r.resolve_sla_pct]));
    sec('By analyst', ['Analyst', 'Assigned', 'Closed', 'Open', 'Avg minutes to acknowledge', 'Avg minutes to close'], d.response.by_analyst.map(r => [r.username, r.assigned, r.closed, r.open, r.mtta_min, r.mttc_min]));
    sec('Notable incidents', ['Alert', 'Severity', 'Detection', 'System', 'Raised', 'Status', 'Assigned to', 'Minutes to close'], d.notable.map(r => [r.id, r.severity, r.name, r.ip, r.created_at, r.status, r.assignee, r.minutes_to_close]));
    sec('Daily trend', ['Day', 'Critical', 'High', 'Medium', 'Low', 'Log events'], d.trend.map(x => [x.day, x.critical, x.high, x.mid, x.low, x.events]));
    const a = el('a'); a.href = URL.createObjectURL(new Blob([out.join('\n')], { type: 'text/csv' }));
    a.download = `executive-summary-${String(d.generated_at).slice(0, 10)}.csv`; document.body.appendChild(a); a.click(); a.remove();
  }

  // ── settings (admin) ──
  async function openSettings() {
    const s = await GET('/api/reports/settings.php'); if (!s.ok) return;
    $('setOrg').value = s.org_name;
    SEVS.forEach(k => { $('sa_' + k).value = s.sla.ack[k]; $('sr_' + k).value = s.sla.resolve[k]; });
    SEVS.forEach(k => { $('sw_' + k).value = s.workload_weights[k]; });
    $('setMsg').textContent = ''; $('setModal').style.display = 'flex';
  }
  async function saveSettings() {
    const sla = { ack: {}, resolve: {} }, workload_weights = {};
    SEVS.forEach(k => {
      sla.ack[k] = Number($('sa_' + k).value); sla.resolve[k] = Number($('sr_' + k).value);
      workload_weights[k] = Number($('sw_' + k).value);
    });
    const r = await POST('/api/reports/settings.php', { org_name: $('setOrg').value, sla, workload_weights });
    $('setMsg').textContent = r.ok ? 'Saved.' : (r.error || 'Could not save');
    if (r.ok) { $('setModal').style.display = 'none'; load(); }
  }

  (async function init() {
    const me = await GET('/api/auth/me.php');
    if (!me.ok) { location.href = '/login.html'; return; }
    csrf = me.csrf;
    $('rangeSel').addEventListener('change', onRange);
    $('goBtn').addEventListener('click', load);
    $('csvBtn').addEventListener('click', exportCsv);
    $('printBtn').addEventListener('click', () => window.print());
    $('setBtn').addEventListener('click', openSettings);
    $('setCancel').addEventListener('click', () => { $('setModal').style.display = 'none'; });
    $('setSave').addEventListener('click', saveSettings);
    const s = await GET('/api/reports/settings.php');
    if (s.ok && s.can_edit) $('setBtn').style.display = '';
    applyUrl(); load();
  })();
})();
