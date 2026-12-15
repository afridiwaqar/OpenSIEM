(() => {
  const $ = id => document.getElementById(id);
  let isAdmin = false;
  const fmt = n => n == null ? '—' : Number(n).toLocaleString('en-US');
  const pct = n => n == null ? '—' : `${n}%`;
  const minutes = n => {
    if (n == null) return '—';
    n = Number(n);
    if (n < 60) return `${n} min`;
    if (n < 1440) return `${(n / 60).toFixed(1)} h`;
    return `${(n / 1440).toFixed(1)} d`;
  };
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const clear = node => { node.replaceChildren(); return node; };
  async function get(url) {
    const response = await fetch(url, { cache: 'no-store' });
    try { return await response.json(); } catch { return { ok: false, error: 'Bad response from server' }; }
  }
  function periodQuery() {
    const range = $('range').value;
    if (range === 'custom') return `range=custom&from=${encodeURIComponent($('fromDate').value)}&to=${encodeURIComponent($('toDate').value)}`;
    return `range=${encodeURIComponent(range)}`;
  }
  function clearTable(host, columns, rows, empty) {
    clear(host);
    if (!rows.length) { host.appendChild(el('div', empty || 'No activity in this period.', 'empty')); return; }
    const table = el('table'), head = el('thead'), tr = el('tr');
    columns.forEach(c => tr.appendChild(el('th', c.title, c.num ? 'num' : '')));
    head.appendChild(tr); table.appendChild(head);
    const body = el('tbody');
    rows.forEach(row => {
      const tr = el('tr');
      columns.forEach(c => {
        const td = el('td', null, c.num ? 'num' : '');
        const value = c.value(row);
        if (value instanceof Node) td.appendChild(value); else td.textContent = value == null ? '—' : String(value);
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    table.appendChild(body);
    const wrap = el('div', null, 'table-wrap'); wrap.appendChild(table); host.appendChild(wrap);
  }
  function metricCards(host, metrics) {
    clear(host);
    const labels = {
      alerts_handled: 'Alerts handled', share_inside_target_pct: 'Inside target',
      median_ack_minutes: 'Team median to acknowledge', median_close_minutes: 'Team median to close',
      backlog: 'Backlog at period end',
    };
    Object.entries(metrics).filter(([, m]) => m && typeof m === 'object' && Object.prototype.hasOwnProperty.call(m, 'value')).forEach(([key, m]) => {
      const card = el('div', null, 'card');
      const value = key === 'share_inside_target_pct' ? pct(m.value) : key.includes('minutes') ? minutes(m.value) : fmt(m.value);
      card.append(el('div', labels[key] || key, 'label'), el('div', value, 'value'));
      const previous = key === 'share_inside_target_pct' ? pct(m.previous)
        : key.includes('minutes') ? minutes(m.previous) : fmt(m.previous);
      const change = m.change == null ? '—' : `${m.change > 0 ? '+' : ''}${fmt(m.change)}${key === 'share_inside_target_pct' ? ' pp' : ''}`;
      const sub = m.previous == null ? `n=${fmt(m.n)}` : `previous ${previous} · change ${change}`;
      card.appendChild(el('div', sub, 'sub')); host.appendChild(card);
    });
  }
  function renderAnalysts(d) {
    const rows = d.analysts;
    const sev = r => ['critical', 'high', 'mid', 'low'].map(s => {
      const x = r.severity_mix[s];
      return `${s}: ${fmt(x.n)}${x.pct == null ? '' : ` (${x.pct}%)`}`;
    }).join(' · ');
    clearTable($('analystTable'), [
      { title: 'Analyst', value: r => r.analyst },
      { title: 'Assigned', num: true, value: r => r.assigned },
      { title: 'Closed', num: true, value: r => r.closed },
      { title: 'Still open', num: true, value: r => r.still_open },
      { title: 'False positives', num: true, value: r => r.false_positives },
      { title: 'Severity mix (n / %)', value: sev },
      { title: 'Ack p50 / p90 (n)', num: true, value: r => `${minutes(r.acknowledgement.p50_minutes)} / ${minutes(r.acknowledgement.p90_minutes)} (n=${r.acknowledgement.n})` },
      { title: 'Close p50 / p90 (n)', num: true, value: r => `${minutes(r.closure.p50_minutes)} / ${minutes(r.closure.p90_minutes)} (n=${r.closure.n})` },
      { title: 'Ack target (n)', num: true, value: r => `${pct(r.target_compliance.ack_pct)} (n=${r.target_compliance.ack_n})` },
      { title: 'Close target (n)', num: true, value: r => `${pct(r.target_compliance.close_pct)} (n=${r.target_compliance.close_n})` },
      { title: 'Notes / closed', num: true, value: r => r.notes_per_closed_alert == null ? '—' : `${r.notes_per_closed_alert} (${r.analyst_notes} notes)` },
      { title: 'Handoffs', num: true, value: r => r.handoffs_received },
      { title: 'Reopens', num: true, value: r => r.reopens },
      { title: 'Workload points', num: true, value: r => {
        const out = el('span', `${fmt(r.workload_points)}${r.workload_flag ? ' · above 2× median' : ''}`, r.workload_flag ? 'flag' : '');
        return out;
      } },
    ], rows, 'No analyst activity recorded for this period.');
  }
  function renderBacklog(d) {
    clearTable($('backlogTable'), [
      { title: 'Analyst', value: r => r.analyst }, { title: 'Open', num: true, value: r => r.open },
      { title: '<1 h', num: true, value: r => r.age_buckets.under_1h },
      { title: '1–4 h', num: true, value: r => r.age_buckets['1_4h'] },
      { title: '4–24 h', num: true, value: r => r.age_buckets['4_24h'] },
      { title: '1–3 d', num: true, value: r => r.age_buckets['1_3d'] },
      { title: '>3 d', num: true, value: r => r.age_buckets.over_3d },
      { title: 'Oldest assigned alert', value: r => r.oldest ? `#${r.oldest.alert_id} · ${r.oldest.severity} · ${Number(r.oldest.age_hours).toLocaleString()} h` : '—' },
    ], d.backlog, 'No currently assigned open alerts.');
  }
  function renderCoverage(d) {
    const host = clear($('coverage')), c = d.coverage;
    host.appendChild(el('div', `After-hours acknowledgements: ${fmt(c.after_hours.count)} of ${fmt(c.after_hours.n)} (${pct(c.after_hours.share_pct)}); ${c.after_hours.window}.`, 'sub'));
    const byHour = c.by_hour.map(x => `${String(x.hour).padStart(2, '0')}:00 (${x.n})`).join(' · ') || 'No acknowledgement events';
    const weekdays = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const byDay = c.by_weekday.map(x => `${weekdays[x.weekday]} (${x.n})`).join(' · ') || 'No acknowledgement events';
    host.append(el('h3', 'Acknowledgements by hour', 'label'), el('p', byHour, 'sub'));
    host.append(el('h3', 'Acknowledgements by weekday', 'label'), el('p', byDay, 'sub'));
    host.appendChild(el('h3', 'Raised hours with no on-time acknowledgement', 'label'));
    const gaps = c.hours_with_missed_targets;
    host.appendChild(el('p', gaps.length ? gaps.map(x => `${x.hour}: ${x.not_acknowledged_in_time}/${x.alerts_raised}`).join(' · ') : 'None recorded.', 'sub'));
  }
  function renderDrilldown(d) {
    const host = clear($('drilldown'));
    if (!d.scope.user_id) { host.appendChild(el('div', 'Choose one analyst above to see alert timelines.', 'empty')); return; }
    const alerts = d.alert_drilldown;
    if (!alerts.length) { host.appendChild(el('div', 'No assignment activity in this period.', 'empty')); return; }
    alerts.forEach(a => {
      const details = el('details', null, 'box');
      const summary = el('summary', `Alert #${a.alert_id} · ${a.severity} · ${a.status} · assigned ${a.assigned_at}`);
      details.appendChild(summary);
      const timeline = el('ol');
      a.timeline.forEach(event => {
        let text = `${event.happened_at} · ${event.kind} · ${event.actor || 'unknown'}`;
        if (event.kind === 'assigned') text += ` · ${event.from_username || 'unassigned'} → ${event.to_username || 'unassigned'}`;
        if (event.note) text += ` · ${event.note}`;
        timeline.appendChild(el('li', text));
      });
      details.appendChild(timeline); host.appendChild(details);
    });
    if (alerts.length === 100) host.appendChild(el('div', 'Showing the latest 100 alerts in this period.', 'note'));
  }
  function render(d) {
    const p = d.period;
    $('periodLabel').textContent = `${p.label}: ${p.from} – ${p.to} · compared with ${p.prev_from} – ${p.prev_to}`;
    $('teamSection').hidden = !d.team_summary;
    if (d.team_summary) metricCards($('teamCards'), d.team_summary);
    renderAnalysts(d); renderBacklog(d); renderCoverage(d);
    $('workload').replaceChildren(
      el('div', d.scope.admin ? `Team median workload: ${fmt(d.workload.median_points)} points` : 'Workload comparison is shown only in administrator team view.', 'value'),
      el('div', `Severity weights — critical ${d.workload.weights.critical}, high ${d.workload.weights.high}, medium ${d.workload.weights.mid}, low ${d.workload.weights.low}. Assignments are counted as activity in the selected period.`, 'sub'),
      el('div', 'An administrator flag means points exceed twice the team median; review alert volume and severity mix rather than interpreting it as an individual score.', 'note'));
    const triage = clear($('triage'));
    if (d.triage_latency) {
      triage.append(el('div', `Raised → assigned p50: ${minutes(d.triage_latency.raised_to_assigned.p50_minutes)}`, 'sub'),
        el('div', `p90: ${minutes(d.triage_latency.raised_to_assigned.p90_minutes)} · n=${fmt(d.triage_latency.raised_to_assigned.n)}`, 'sub'),
        el('div', `Still unassigned: ${fmt(d.triage_latency.still_unassigned)}`, 'sub'));
    } else triage.appendChild(el('div', 'Team triage metrics are available to administrators in team view.', 'empty'));
    renderDrilldown(d);
    const obs = clear($('observations'));
    if (!d.observations.length) obs.appendChild(el('div', 'No configured observations were triggered.', 'empty'));
    d.observations.forEach(o => obs.appendChild(el('div', `${o.analyst}: ${o.text}`, 'obs')));
    $('limitations').replaceChildren(...d.limitations.map(x => el('p', x)));
    $('status').textContent = `Generated ${d.generated_at}`;
  }
  async function load() {
    $('error').replaceChildren(); $('periodLabel').textContent = 'Loading report…';
    const user = isAdmin ? $('analyst').value : 'me';
    const d = await get(`/api/reports/analysts.php?${periodQuery()}&user=${encodeURIComponent(user)}`);
    if (!d.ok) { $('error').appendChild(el('div', d.error || 'Report could not be built.', 'banner')); $('periodLabel').textContent = ''; return; }
    history.replaceState(null, '', `?${periodQuery()}&user=${encodeURIComponent(user)}`);
    render(d);
  }
  function changeRange() { $('customRange').hidden = $('range').value !== 'custom'; }
  async function init() {
    const me = await get('/api/auth/me.php');
    if (!me.ok) { location.href = '/login.html'; return; }
    isAdmin = me.user?.role === 'admin';
    $('analystFilter').hidden = !isAdmin;
    $('drillSection').hidden = isAdmin && $('analyst').value === 'all';
    const url = new URLSearchParams(location.search);
    if ([...$('range').options].some(o => o.value === url.get('range'))) $('range').value = url.get('range');
    if (url.get('range') === 'custom') { $('fromDate').value = url.get('from') || ''; $('toDate').value = url.get('to') || ''; }
    changeRange();
    $('range').addEventListener('change', changeRange);
    $('refresh').addEventListener('click', load);
    $('print').addEventListener('click', () => window.print());
    $('analyst').addEventListener('change', () => { $('drillSection').hidden = $('analyst').value === 'all'; load(); });
    await load();
    if (isAdmin) {
      const report = await get(`/api/reports/analysts.php?${periodQuery()}&user=all`);
      if (report.ok) report.analysts.forEach(a => {
        const option = el('option', a.analyst); option.value = a.user_id; $('analyst').appendChild(option);
      });
      const wanted = url.get('user');
      if (wanted && wanted !== 'all') $('analyst').value = wanted;
      if ($('analyst').value !== 'all') { $('drillSection').hidden = false; await load(); }
    }
  }
  init();
})();
