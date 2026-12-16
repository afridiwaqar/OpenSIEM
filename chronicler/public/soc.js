/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024-present
 Licensed under GNU GPL v3.0
*/
(() => {
  const $ = id => document.getElementById(id);
  const SEVS = ['critical', 'high', 'mid', 'low'];
  const LABEL = { critical: 'Critical', high: 'High', mid: 'Medium', low: 'Low' };
  const COLORS = { critical: '#ff5b5b', high: '#ff9060', mid: '#ffc040', low: '#6ea8fe' };
  const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  let chart = null;

  const el = (tag, cls, value) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (value != null) node.textContent = value;
    return node;
  };
  const clear = node => { while (node.firstChild) node.removeChild(node.firstChild); return node; };
  const int = n => n == null ? '—' : Number(n).toLocaleString('en-US');
  const num = n => n == null ? '—' : Number(n).toLocaleString('en-US', { maximumFractionDigits: 1 });
  const pct = n => n == null ? '—' : `${Number(n).toFixed(1)}%`;
  const date = value => value ? String(value).slice(0, 10) : '—';
  const dateTime = value => value ? String(value).replace('T', ' ').slice(0, 16) : '—';
  const link = (href, label, external = false) => {
    const a = el('a', null, label);
    a.href = href;
    if (external) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
    return a;
  };
  const logs = (system, query) => {
    const p = new URLSearchParams();
    if (system) p.set('system', system);
    if (query) p.set('q', query);
    return '/logs.html?' + p.toString();
  };

  async function getReport() {
    const r = await fetch('/api/reports/soc.php?' + readPeriod(), { cache: 'no-store' });
    const t = await r.text();
    try { return JSON.parse(t); } catch { return { ok: false, error: 'Bad response from server' }; }
  }

  function readPeriod() {
    const range = $('rangeSel').value;
    return range === 'custom'
      ? `range=custom&from=${encodeURIComponent($('fromD').value)}&to=${encodeURIComponent($('toD').value)}`
      : `range=${encodeURIComponent(range)}`;
  }
  function updateCustom() { $('customRange').style.display = $('rangeSel').value === 'custom' ? 'inline-flex' : 'none'; }
  function applyUrl() {
    const p = new URLSearchParams(location.search);
    const range = p.get('range');
    if (range && [...$('rangeSel').options].some(o => o.value === range)) $('rangeSel').value = range;
    if (range === 'custom') { $('fromD').value = p.get('from') || ''; $('toD').value = p.get('to') || ''; }
    updateCustom();
  }

  function table(host, cols, rows, empty) {
    clear(host);
    if (!rows.length) { host.appendChild(el('div', 'empty', empty || 'No data for this period.')); return; }
    const t = el('table', 'rp'), head = el('tr');
    cols.forEach(c => head.appendChild(el('th', c.n ? 'n' : '', c.h)));
    t.appendChild(el('thead')).appendChild(head);
    const body = el('tbody');
    rows.forEach(row => {
      const tr = el('tr');
      cols.forEach(c => {
        const td = el('td', c.n ? 'n' : '');
        const value = c.v(row);
        if (value instanceof Node) td.appendChild(value);
        else td.textContent = value == null ? '—' : String(value);
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    t.appendChild(body); host.appendChild(t);
  }

  function renderHead(d) {
    $('org').textContent = d.org || '';
    $('period').textContent = `${d.period.label}: ${date(d.period.from)} – ${date(d.period.to)}`;
    $('generated').textContent = `Generated ${dateTime(d.generated_at)}`;
    const cards = clear($('headline'));
    [
      ['Alerts raised', d.landscape.alerts],
      ['New detections', d.landscape.new_detections],
      ['Recurring detections', d.landscape.recurring_detections],
      ['Rules with detections', d.rules.filter(r => r.alerts > 0).length],
    ].forEach(([label, value]) => {
      const c = el('div', 'card'); c.appendChild(el('label', null, label)); c.appendChild(el('strong', null, int(value))); cards.appendChild(c);
    });
    const banner = clear($('banner'));
    if (d.category_coverage.partial) {
      banner.appendChild(el('div', 'banner',
        `Log-derived categories may be incomplete: roll-up coverage is ${dateTime(d.category_coverage.covers_from)} through ${dateTime(d.category_coverage.covers_until)}. An off-hours category backfill is documented below.`));
    }
  }

  function renderTrend(d) {
    if (typeof Chart === 'undefined') {
      $('trend').style.display = 'none';
      if (!$('trendNote')) {
        const note = el('div', 'empty', 'Chart library unavailable.');
        note.id = 'trendNote'; $('trend').parentElement.appendChild(note);
      }
      return;
    }
    if (chart) chart.destroy();
    chart = new Chart($('trend'), {
      type: 'bar',
      data: {
        labels: d.landscape.trend.map(r => date(r.day)),
        datasets: SEVS.map(s => ({ label: LABEL[s], data: d.landscape.trend.map(r => r[s]), backgroundColor: COLORS[s] })),
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        plugins: { legend: { labels: { color: '#8a94a6', boxWidth: 12 } } },
        scales: {
          x: { stacked: true, ticks: { color: '#8a94a6', maxTicksLimit: 12 }, grid: { color: 'rgba(138,148,166,.18)' } },
          y: { stacked: true, beginAtZero: true, ticks: { color: '#8a94a6', precision: 0 }, grid: { color: 'rgba(138,148,166,.18)' } },
        },
      },
    });
  }

  function renderLandscape(d) {
    table($('types'), [
      { h: 'Alert type', v: r => r.type }, { h: 'Alerts', n: 1, v: r => int(r.n) },
    ], d.landscape.by_type);
    table($('severity'), [
      { h: 'Severity', v: r => LABEL[r.severity] || r.severity },
      { h: 'Alerts', n: 1, v: r => int(r.n) },
    ], d.landscape.by_severity);
    const grid = clear($('heatmap')), wrap = el('div');
    wrap.style.overflowX = 'auto';
    const t = el('table', 'rp heat'), head = el('tr');
    head.appendChild(el('th', null, 'Day'));
    for (let h = 0; h < 24; h++) head.appendChild(el('th', null, String(h).padStart(2, '0')));
    t.appendChild(el('thead')).appendChild(head);
    const max = Math.max(1, ...d.landscape.heatmap.flatMap(row => row.map(c => c.alerts)));
    const body = el('tbody');
    d.landscape.heatmap.forEach((row, day) => {
      const tr = el('tr'); tr.appendChild(el('th', null, DAYS[day]));
      row.forEach((cell, hour) => {
        const td = el('td', null, cell.alerts ? String(cell.alerts) : '');
        const opacity = cell.alerts ? Math.max(.12, cell.alerts / max) : 0;
        td.style.backgroundColor = cell.late_ack
          ? `rgba(255,123,123,${Math.max(.18, opacity)})`
          : `rgba(74,138,191,${opacity})`;
        td.title = `${DAYS[day]} ${String(hour).padStart(2, '0')}:00 · ${cell.alerts} alerts · ${cell.late_ack} late/unacknowledged beyond target`;
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    t.appendChild(body);
    wrap.appendChild(t); grid.appendChild(wrap);
  }

  function renderRules(d) {
    const noisy = d.rules.filter(r => r.noisy_candidate);
    $('ruleThreshold').textContent =
      `Noisy candidate definition: at least ${d.definitions.noisy_rule_min_alerts} alerts, at least ${d.definitions.noisy_rule_min_closed} closed, and false-positive share ≥ ${d.definitions.noisy_rule_min_false_positive_pct}% (only shown when n ≥ 5).`;
    table($('rules'), [
      { h: 'Rule', v: r => r.name },
      { h: 'Alerts', n: 1, v: r => int(r.alerts) },
      { h: 'Hits', n: 1, v: r => int(r.hits) },
      { h: 'Closed · FP', n: 1, v: r => `${int(r.closed_n)} · ${int(r.false_positive_n)}` },
      { h: 'FP rate', n: 1, v: r => r.closed_n < 5 ? `Suppressed (n=${r.closed_n})` : pct(r.false_positive_pct) },
      { h: 'Median close', n: 1, v: r => r.close_median_min == null ? '—' : `${num(r.close_median_min)} min` },
      { h: 'Window', n: 1, v: r => r.time_window_seconds == null ? '—' : `${int(r.time_window_seconds)}s` },
      { h: 'Cooldown', n: 1, v: r => r.cooldown_seconds == null ? '—' : `${int(r.cooldown_seconds)}s` },
      { h: 'Threshold', n: 1, v: r => r.threshold_count == null ? '—' : `${int(r.threshold_count)} / ${int(r.threshold_window_seconds || r.time_window_seconds)}s` },
      { h: 'Review', v: r => r.noisy_candidate ? el('span', 'tag warn', 'Tune candidate') : '' },
    ], d.rules);
    const silentRows = d.rules.filter(r => r.silent_90d);
    table($('silent'), [
      { h: 'Rule', v: r => r.name }, { h: 'Alerts in period', n: 1, v: r => int(r.alerts) },
      { h: 'Action', v: r => link(logs('', r.name), 'Search related logs') },
    ], silentRows, 'No silent rules. Zero detections in 90 days is a review signal, not a removal recommendation.');
    if (noisy.length) {
      const note = el('div', 'note', `Tuning candidates: ${noisy.map(r => r.name).join(', ')}. Compare severity mix and rule complexity before changing thresholds.`);
      $('rules').appendChild(note);
    }
  }

  function renderSystems(d) {
    table($('systems'), [
      { h: 'System', v: r => link(logs(r.system), r.system) },
      { h: 'Alerts', n: 1, v: r => int(r.alerts) },
      { h: 'Rules', n: 1, v: r => int(r.rules) },
      { h: 'Recurrence sum', n: 1, v: r => int(r.recurrence) },
      { h: 'Period hits', n: 1, v: r => int(r.hits) },
      { h: 'Critical / high', n: 1, v: r => `${int(r.critical)} / ${int(r.high)}` },
    ], d.affected_systems);
    table($('recurrence'), [
      { h: 'Alert', v: r => link('/alerts.html?id=' + encodeURIComponent(r.id), `#${r.id} · ${r.name}`) },
      { h: 'System', v: r => r.system ? link(logs(r.system), r.system) : '—' },
      { h: 'Count', n: 1, v: r => int(r.recurrence) },
      { h: 'Hits in period', n: 1, v: r => int(r.period_hits) },
      { h: 'All occurrences', n: 1, v: r => int(r.lifetime_hits) },
    ], d.recurring_alerts);
  }

  function renderLogTables(d) {
    table($('auth'), [
      { h: 'System', v: r => link(logs(r.system), r.system) },
      { h: 'Failed', n: 1, v: r => int(r.failed) }, { h: 'Successful', n: 1, v: r => int(r.successful) },
      { h: 'Sudo', n: 1, v: r => int(r.sudo) }, { h: 'Privileged logons', n: 1, v: r => int(r.privileged) },
    ], d.auth.by_system, 'No categorized authentication activity in the available roll-up.');
    table($('windows'), [
      { h: 'Event', v: r => r.event },
      { h: 'System', v: r => link(logs(r.system, r.code), r.system) },
      { h: 'Count', n: 1, v: r => int(r.n) },
    ], d.windows_events, 'No categorized Windows security events in the available roll-up.');
    table($('logCategories'), [
      { h: 'Category', v: r => r.label }, { h: 'Regex pattern', v: r => r.pattern },
      { h: 'Events', n: 1, v: r => int(r.events) }, { h: 'Systems', n: 1, v: r => int(r.systems) },
    ], d.log_categories);
    table($('indicators'), [
      { h: 'Indicator', v: r => link(logs('', r.indicator), r.indicator) },
      { h: 'Severity', v: r => r.severity }, { h: 'Feed', v: r => r.feed || '—' },
      { h: 'Hits', n: 1, v: r => int(r.hits) }, { h: 'Alerts', n: 1, v: r => int(r.alerts) },
      { h: 'Systems', n: 1, v: r => int(r.systems) },
    ], d.indicators.top);
    table($('newIndicators'), [
      { h: 'Indicator', v: r => link(logs('', r.indicator), r.indicator) },
      { h: 'Severity', v: r => r.severity }, { h: 'Feed', v: r => r.feed || '—' }, { h: 'Added', v: r => dateTime(r.added_at) },
    ], d.indicators.new);
    table($('feeds'), [
      { h: 'Feed URL', v: r => r.feed || '—' }, { h: 'Hits', n: 1, v: r => int(r.hits) },
      { h: 'Indicators', n: 1, v: r => int(r.indicators) },
    ], d.indicators.by_feed);
  }

  function renderAttack(d) {
    $('attackSummary').textContent = `${d.attack.mapped_rules} of ${d.attack.total_rules} configured rules have at least one ATT&CK mapping. Unmapped rules are coverage-review candidates; mappings are suggestions, not proof of detection.`;
    table($('coverage'), [
      { h: 'Tactic', v: r => r.tactic }, { h: 'Mapped rules', n: 1, v: r => int(r.rules) },
      { h: 'Alerts in period', n: 1, v: r => int(r.alerts) }, { h: 'Hits in period', n: 1, v: r => int(r.hits) },
    ], Object.entries(d.attack.coverage).map(([tactic, values]) => ({ tactic, ...values })), 'No ATT&CK mappings are configured yet.');
    table($('attackMap'), [
      { h: 'Rule', v: r => r.rule },
      { h: 'Tactic', v: r => r.tactic || el('span', 'tag warn', 'Unmapped') },
      { h: 'Technique', v: r => r.technique_url ? link(r.technique_url, r.technique, true) : '—' },
      { h: 'Alerts', n: 1, v: r => int(r.alerts) }, { h: 'Hits', n: 1, v: r => int(r.hits) },
    ], d.attack.rules);
  }

  function renderRemaining(d) {
    table($('anomalies'), [
      { h: 'System', v: r => link(logs(r.system), r.system) }, { h: 'Day', v: r => date(r.day) },
      { h: 'Events', n: 1, v: r => int(r.events) }, { h: '7-day baseline', n: 1, v: r => num(r.baseline) },
      { h: 'Standard deviation', n: 1, v: r => num(r.deviation) },
    ], d.volume_anomalies, 'No completed-day volumes crossed the candidate threshold.');
    table($('investigations'), [
      { h: '#', n: 1, v: r => int(r.index + 1) },
      { h: 'Investigate', v: r => link(r.href, r.title) }, { h: 'Why it is listed', v: r => r.detail },
    ], d.investigations.map((r, i) => ({ ...r, index: i })), 'No candidate items were generated for this period.');
  }

  function render(d) {
    history.replaceState(null, '', '?' + readPeriod());
    $('banner').textContent = '';
    renderHead(d); renderTrend(d); renderLandscape(d); renderRules(d);
    renderSystems(d); renderLogTables(d); renderAttack(d); renderRemaining(d);
  }
  function showError(message) {
    const b = clear($('banner')); b.appendChild(el('div', 'banner', message));
    $('period').textContent = '';
  }
  async function load() {
    $('period').textContent = 'Loading…';
    const d = await getReport();
    if (!d.ok) { showError(d.error || 'The report could not be built'); return; }
    render(d);
  }

  $('rangeSel').addEventListener('change', updateCustom);
  $('goBtn').addEventListener('click', load);
  $('printBtn').addEventListener('click', () => window.print());
  applyUrl(); load();
})();
