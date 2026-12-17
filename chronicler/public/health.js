/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024-present
 Licensed under GNU GPL v3.0
*/
(() => {
  const $ = id => document.getElementById(id);
  let chart = null;
  const el = (tag, cls, value) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (value != null) node.textContent = String(value);
    return node;
  };
  const clear = node => { while (node.firstChild) node.removeChild(node.firstChild); return node; };
  const fmt = n => n == null ? '—' : Number(n).toLocaleString('en-US', { maximumFractionDigits: 1 });
  const pct = n => n == null ? 'Not evaluated' : `${Number(n).toFixed(1)}%`;
  const stamp = s => s ? String(s).replace('T', ' ').slice(0, 16) : '—';
  const periodDate = s => s ? String(s).slice(0, 10) : '—';
  const duration = seconds => {
    if (seconds == null || !Number.isFinite(Number(seconds))) return '—';
    const n = Math.max(0, Number(seconds));
    if (n < 3600) return `${Math.round(n / 60)} min`;
    if (n < 86400) return `${(n / 3600).toFixed(1)} h`;
    return `${(n / 86400).toFixed(1)} d`;
  };
  const safeJson = value => value == null ? '—' : JSON.stringify(value);
  const status = value => el('span', `status ${String(value || 'unknown')}`, value || 'unknown');
  const link = (href, text) => {
    const a = el('a', null, text); a.href = href; return a;
  };

  function table(host, columns, rows, empty) {
    clear(host);
    if (!rows.length) { host.appendChild(el('div', 'empty', empty || 'No data for this period.')); return; }
    const t = el('table', 'rp'), head = el('tr');
    columns.forEach(c => head.appendChild(el('th', c.n ? 'n' : '', c.h)));
    t.appendChild(el('thead')).appendChild(head);
    const body = el('tbody');
    rows.forEach(row => {
      const tr = el('tr');
      columns.forEach(c => {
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

  function periodQuery() {
    const range = $('rangeSel').value;
    const params = new URLSearchParams({ range });
    if (range === 'custom') {
      params.set('from', $('fromD').value);
      params.set('to', $('toD').value);
    }
    if ($('entitySel').value) params.set('entity_id', $('entitySel').value);
    return params.toString();
  }

  function updateCustom() {
    $('customRange').style.display = $('rangeSel').value === 'custom' ? 'inline-flex' : 'none';
  }

  function renderSummary(d) {
    const s = d.summary, cards = clear($('summary'));
    [
      ['Expected', s.expected], ['Monitored in period', `${s.monitored} / ${s.expected}`],
      ['Healthy', `${s.healthy} · ${pct(s.healthy_pct)}`], ['Degraded / down', `${s.degraded} / ${s.down}`],
      ['Unknown', `${s.unknown} · ${pct(s.unknown_pct)}`], ['Open incidents', s.open_incidents],
    ].forEach(([label, value]) => {
      const c = el('div', 'card'); c.appendChild(el('label', null, label)); c.appendChild(el('strong', null, value)); cards.appendChild(c);
    });
    const groups = s.healthy_by_group.map(g => `${g.healthy} of ${g.total} healthy · ${g.group}`);
    $('healthyGroups').textContent = groups.length ? groups.join('  |  ') : 'Not evaluated: no expected entities.';
    if (typeof Chart !== 'undefined') {
      if (chart) chart.destroy();
      chart = new Chart($('statusChart'), {
        type: 'doughnut',
        data: { labels: ['Healthy','Degraded','Down','Unknown'], datasets: [{
          data: [s.healthy,s.degraded,s.down,s.unknown],
          backgroundColor: ['#7ecb7e','#ffd66e','#ff7b7b','#526174'],
        }] },
        options: { responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { position: 'bottom', labels: { color: '#8a94a6' } } } },
      });
    }
  }

  function renderExceptions(d) {
    table($('exceptions'), [
      { h: 'Entity', v: r => link(`?range=${encodeURIComponent($('rangeSel').value)}&entity_id=${r.entity_id}`,
        `${r.kind} / ${r.name}${r.host ? ' @ ' + r.host : ''}`) },
      { h: 'Metric', v: r => r.label }, { h: 'State', v: r => status(r.state) },
      { h: 'Value', v: r => r.value }, { h: 'Last sample', v: r => stamp(r.last_sample_at) },
      { h: 'Signal', v: r => r.silent ? 'Silent' : r.transitions >= 6 ? `Flapping · ${r.transitions} changes` : r.recovered_at ? `Recovered ${stamp(r.recovered_at)}` : '' },
    ], d.exceptions, d.summary.evaluated ? 'No exceptions in the selected sample.' : 'Not evaluated: no expected, applicable entities exist.');
  }

  function renderAvailability(d) {
    table($('availability'), [
      { h: 'Group', v: r => r.group }, { h: 'Entities', n: 1, v: r => fmt(r.entities) },
      { h: 'Uptime', n: 1, v: r => pct(r.uptime_pct) }, { h: 'Measured share', n: 1, v: r => pct(r.measured_pct) },
      { h: 'Incidents', n: 1, v: r => fmt(r.incidents) },
      { h: 'Longest outage', n: 1, v: r => duration(r.longest_outage_seconds) },
      { h: 'Mean recovery', n: 1, v: r => duration(r.mttr_seconds) },
    ], d.availability, 'Not evaluated: no availability metrics have measured samples in this period.');
  }

  function renderCapacity(d) {
    table($('capacity'), [
      { h: 'Entity / metric', v: r => link(`?entity_id=${r.entity_id}`, `${r.kind} / ${r.name} · ${r.label}`) },
      { h: 'Current', n: 1, v: r => `${fmt(r.value)} ${r.unit}` },
      { h: 'Warning / critical', n: 1, v: r => `${fmt(r.warning)} / ${fmt(r.critical)} ${r.unit}` },
      { h: 'Time to limit (estimate)', n: 1, v: r => r.hours >= 336 ? duration(r.seconds_to_limit) : 'Insufficient history (<14 days)' },
      { h: 'History (hours)', n: 1, v: r => fmt(r.hours) },
    ], d.capacity, 'Not evaluated: no gauges with configured critical limits and samples.');
  }

  function renderBlindSpots(d) {
    table($('blindEntities'), [
      { h: 'Entity', v: r => link(`?entity_id=${r.entity_id}`, `${r.kind} / ${r.name}`) },
      { h: 'Host', v: r => r.host }, { h: 'Issue', v: r => r.state }, { h: 'Last seen', v: r => stamp(r.last_seen_at) },
    ], d.blind_spots.entities, 'No stale expected entities.');
    table($('blindLogs'), [
      { h: 'Log source', v: r => r.name || r.host }, { h: 'Host', v: r => r.host },
      { h: 'Last message', v: r => stamp(r.last_message_at) }, { h: 'Last roll-up', v: r => stamp(r.last_rollup_at) },
      { h: 'Silent', n: 1, v: r => duration(r.silent_seconds) },
    ], d.blind_spots.log_sources, 'No known log sources have been silent for five minutes.');
  }

  function renderInventoryAndDelivery(d) {
    table($('inventory'), [
      { h: 'Change', v: r => r.change }, { h: 'Entity', v: r => `${r.kind} / ${r.name} @ ${r.host}` },
      { h: 'When', v: r => stamp(r.at) }, { h: 'Old tags', v: r => safeJson(r.old_tags) },
      { h: 'New tags', v: r => safeJson(r.new_tags) },
    ], d.inventory_changes, 'No inventory changes recorded.');
    table($('delivery'), [
      { h: 'Channel', v: r => r.channel }, { h: 'Total', n: 1, v: r => fmt(r.total) },
      { h: 'Sent', n: 1, v: r => fmt(r.sent) }, { h: 'Failed', n: 1, v: r => fmt(r.failed) },
      { h: 'Read', n: 1, v: r => fmt(r.read) }, { h: 'Queued', n: 1, v: r => fmt(r.queued) },
      { h: 'Median delivery', n: 1, v: r => duration(r.median_delivery_seconds) },
      { h: 'Median time to read', n: 1, v: r => duration(r.median_time_to_read_seconds) },
    ], d.delivery, 'Not evaluated: no notification delivery records in this period.');
  }

  function renderDrilldown(d) {
    const area = $('drillSection'), drill = d.drilldown;
    if (!drill) { area.style.display = 'none'; return; }
    area.style.display = '';
    const e = drill.entity;
    $('entityMeta').textContent = `${e.kind} / ${e.name} @ ${e.host || '(no host)'} · tags ${safeJson(e.tags)} · ${e.applicable ? 'applicable' : 'not applicable'} · ${e.expected ? 'expected' : 'not expected'} · first seen ${stamp(e.first_seen_at)} · last seen ${stamp(e.last_seen_at)}`;
    table($('timeline'), [
      { h: 'Metric', v: r => r.metric_code }, { h: 'State', v: r => status(r.state) },
      { h: 'Started', v: r => stamp(r.started_at) }, { h: 'Ended', v: r => stamp(r.ended_at) },
      { h: 'Reason', v: r => r.reason }, { h: 'Value', v: r => r.value_num ?? r.value_text },
    ], drill.timeline, 'No state transitions recorded in this period.');
    table($('metricHistory'), [
      { h: 'Hour', v: r => stamp(r.hour) }, { h: 'Metric', v: r => r.label },
      { h: 'Samples', n: 1, v: r => fmt(r.sample_count) },
      { h: 'Healthy / degraded / down / unknown', n: 1, v: r => `${r.healthy_n} / ${r.degraded_n} / ${r.down_n} / ${r.unknown_n}` },
      { h: 'Min / avg / max', n: 1, v: r => [r.min_value,r.avg_value,r.max_value].map(fmt).join(' / ') },
      { h: 'Last', n: 1, v: r => r.last_value_num ?? r.last_value_text },
    ], drill.metrics, 'No hourly metric samples in this period.');
    const series = [...new Set(drill.metrics.filter(r => r.avg_value != null).map(r => r.metric_code))];
    if (typeof Chart !== 'undefined' && series.length) {
      const sorted = drill.metrics.filter(r => r.avg_value != null).slice().reverse();
      const labels = [...new Set(sorted.map(r => stamp(r.hour)))];
      if (window.entityChartInstance) window.entityChartInstance.destroy();
      window.entityChartInstance = new Chart($('entityChart'), {
        type: 'line',
        data: { labels, datasets: series.map((code, i) => ({
          label: code, data: labels.map(label => {
            const point = sorted.find(r => stamp(r.hour) === label && r.metric_code === code);
            return point ? point.avg_value : null;
          }),
          borderColor: ['#6ea8fe','#7ecb7e','#ffd66e','#ff7b7b','#b58cff'][i % 5],
          tension: .2, pointRadius: 1, spanGaps: true,
        })) },
        options: { responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { labels: { color: '#8a94a6' } } },
          scales: { x: { ticks: { color: '#8a94a6', maxTicksLimit: 12 } },
                    y: { ticks: { color: '#8a94a6' } } } },
      });
    }
  }

  function populateEntityOptions(d) {
    const select = $('entitySel'), selected = new URLSearchParams(location.search).get('entity_id') || '';
    const previous = select.value;
    clear(select);
    select.appendChild(new Option('Select an entity…', ''));
    d.entity_options.forEach(item => select.appendChild(new Option(item.label, item.entity_id)));
    if (d.drilldown && ![...select.options].some(o => o.value === String(d.drilldown.entity.entity_id))) {
      const e = d.drilldown.entity;
      select.appendChild(new Option(`${e.kind} / ${e.name}${e.host ? ' @ ' + e.host : ''}`, e.entity_id));
    }
    const target = selected || previous;
    if (target && [...select.options].some(o => o.value === target)) select.value = target;
  }

  function render(d) {
    const p = new URLSearchParams(location.search);
    $('period').textContent = `${d.period.label}: ${periodDate(d.period.from)} – ${periodDate(d.period.to)}`;
    $('generated').textContent = `Generated ${stamp(d.generated_at)}`;
    populateEntityOptions(d);
    renderSummary(d); renderExceptions(d); renderAvailability(d); renderCapacity(d);
    renderBlindSpots(d); renderInventoryAndDelivery(d);
    table($('anomalies'), [
      { h: 'Entity / metric', v: r => link(`?entity_id=${r.entity_id}`, `${r.kind} / ${r.name} · ${r.label}`) },
      { h: 'Hour', v: r => stamp(r.hour) }, { h: 'Value', n: 1, v: r => fmt(r.value) },
      { h: '7-day baseline', n: 1, v: r => fmt(r.baseline) }, { h: 'Std deviation', n: 1, v: r => fmt(r.deviation) },
    ], d.anomalies, 'Not evaluated: 168 hours of baseline history are required.');
    table($('pipeline'), [
      { h: 'Metric', v: r => r.label }, { h: 'State', v: r => status(r.state) },
      { h: 'Value', n: 1, v: r => r.value == null ? '—' : `${fmt(r.value)} ${r.unit}` },
      { h: 'Last sample', v: r => stamp(r.last_sample_at) },
    ], d.pipeline, 'Not evaluated: pipeline metrics are not configured.');
    renderDrilldown(d);
    $('banner').textContent = '';
    if (!d.summary.evaluated) $('banner').appendChild(el('div', 'banner', 'Health report is not evaluated: no expected, applicable entities are configured.'));
  }

  async function load() {
    $('period').textContent = 'Loading…';
    const query = periodQuery();
    const response = await fetch('/api/reports/health.php?' + query, { cache: 'no-store' });
    const text = await response.text();
    let data;
    try { data = JSON.parse(text); } catch { data = { ok: false, error: 'Bad response from server' }; }
    if (!data.ok) {
      const banner = clear($('banner')); banner.appendChild(el('div', 'banner', data.error || 'The report could not be built.'));
      $('period').textContent = '';
      return;
    }
    history.replaceState(null, '', '?' + query);
    render(data);
  }

  const params = new URLSearchParams(location.search), range = params.get('range');
  if (range && [...$('rangeSel').options].some(o => o.value === range)) $('rangeSel').value = range;
  if (range === 'custom') { $('fromD').value = params.get('from') || ''; $('toD').value = params.get('to') || ''; }
  updateCustom();
  $('rangeSel').addEventListener('change', updateCustom);
  $('goBtn').addEventListener('click', load);
  $('entitySel').addEventListener('change', load);
  $('printBtn').addEventListener('click', () => window.print());
  load();
})();
