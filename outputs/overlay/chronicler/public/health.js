(() => {
  const $ = id => document.getElementById(id);
  const states = ['healthy', 'degraded', 'down', 'unknown', 'not_applicable'];
  const labels = {
    healthy: 'Healthy',
    degraded: 'Degraded',
    down: 'Down',
    unknown: 'Unknown · no recent data',
    not_applicable: 'Not applicable · does not exist here',
  };
  let report = null;
  let hostChart = null;

  const node = (tag, text, className) => {
    const item = document.createElement(tag);
    if (text !== null && text !== undefined) item.textContent = String(text);
    if (className) item.className = className;
    return item;
  };
  const clear = element => {
    while (element.firstChild) element.removeChild(element.firstChild);
    return element;
  };
  const fmt = value => value == null ? '—' : Number(value).toLocaleString(undefined, { maximumFractionDigits: 1 });
  const pct = value => value == null ? 'Not evaluated' : `${fmt(value)}%`;
  const stamp = value => value ? String(value).replace('T', ' ').slice(0, 16) : '—';
  const duration = seconds => {
    if (seconds == null || !Number.isFinite(Number(seconds))) return '—';
    const n = Math.max(0, Number(seconds));
    if (n < 3600) return `${Math.round(n / 60)} min`;
    if (n < 86400) return `${(n / 3600).toFixed(1)} h`;
    return `${(n / 86400).toFixed(1)} d`;
  };
  function showState(state, title = labels[state] || state, entities = null) {
    const items = entities || report.state_entities?.[state] || [];
    $('stateDialogTitle').textContent = `${title} · ${fmt(report.summary[state])} entities`;
    const body = clear($('stateDialogBody'));
    if (!items.length) {
      body.appendChild(node('p', 'No entity details are available for this state.', 'empty'));
    } else {
      renderCompactTable(body, [
        ['Host', item => item.host_name || item.host || 'Shared / platform'],
        ['Entity', item => item.name || item.entity || '—'],
        ['Reason', item => item.reason || item.label || item.metric || labels[state]],
        ['Since', item => stamp(item.since || item.state_since || item.last_sample_at)],
      ], items, 'No matching entities.');
    }
    $('stateDialog').showModal();
  }

  function renderCompactTable(container, columns, rows, empty) {
    clear(container);
    if (!rows || !rows.length) {
      container.appendChild(node('div', empty || 'No data for this period.', 'empty'));
      return;
    }
    const wrap = node('div', null, 'table-wrap');
    const table = document.createElement('table');
    const head = document.createElement('tr');
    columns.forEach(([label]) => head.appendChild(node('th', label)));
    table.appendChild(document.createElement('thead')).appendChild(head);
    const body = document.createElement('tbody');
    const limit = 10;
    let expanded = false;
    const renderRows = () => {
      clear(body);
      rows.slice(0, expanded ? rows.length : limit).forEach(item => {
        const tr = document.createElement('tr');
        columns.forEach(([, value], index) => {
          const cell = document.createElement('td');
          const valueNode = value(item);
          cell.textContent = valueNode == null ? '—' : String(valueNode);
          if (index === columns.length - 1) {
            const details = document.createElement('details');
            details.className = 'row-detail';
            details.appendChild(node('summary', 'Details'));
            details.appendChild(node('pre', JSON.stringify(item, null, 2)));
            cell.appendChild(details);
          }
          tr.appendChild(cell);
        });
        body.appendChild(tr);
      });
    };
    renderRows();
    table.appendChild(body);
    wrap.appendChild(table);
    container.appendChild(wrap);
    if (rows.length > limit) {
      const more = node('div', null, 'show-more');
      const button = node('button', `Show ${rows.length - limit} more`);
      button.type = 'button';
      button.addEventListener('click', () => {
        expanded = !expanded;
        renderRows();
        button.textContent = expanded ? 'Show fewer' : `Show ${rows.length - limit} more`;
      });
      more.appendChild(button);
      container.appendChild(more);
    }
  }

  function renderSummary(data) {
    const s = data.summary;
    const issueHosts = (data.host_cards || []).filter(host => host.state !== 'healthy').length;
    $('verdict').textContent = s.evaluated
      ? `${fmt(data.attention_count ?? (s.degraded + s.down + s.unknown))} entities need attention on ${fmt(issueHosts)} hosts`
      : 'Not evaluated: no health samples were rolled up in this period.';
    $('topIssues').textContent = (data.top_issues || []).slice(0, 5)
      .map(issue => `${issue.host_name || issue.host || 'Shared'}: ${issue.reason || issue.label || issue.state}`)
      .join(' · ') || (s.evaluated
        ? 'No current exceptions in the selected report.'
        : 'An empty roll-up is not evidence that the fleet is healthy.');

    const tileHost = clear($('stateTiles'));
    states.forEach(state => {
      const count = Number(s[state] || 0);
      const denominator = state === 'not_applicable' ? Number(s.total_entities || s.expected) : Number(s.expected);
      const percent = denominator ? (100 * count / denominator).toFixed(1) : null;
      const button = node('button', null, `tile ${state}`);
      button.type = 'button';
      button.title = state === 'unknown'
        ? 'Unknown means this expected entity has no recent data; it is not healthy.'
        : state === 'not_applicable'
          ? 'Not applicable means this entity or metric does not exist on this system.'
          : labels[state];
      button.setAttribute('aria-label', `${labels[state]} ${count}${percent == null ? '' : `, ${percent}%`}. Show entities.`);
      button.appendChild(node('strong', `${fmt(count)}${percent == null ? '' : ` (${percent}%)`}`));
      button.appendChild(node('span', labels[state]));
      button.addEventListener('click', () => showState(state));
      tileHost.appendChild(button);
    });

    const facts = clear($('summaryFacts'));
    [
      ['Reporting', `${fmt(s.monitored)} / ${fmt(s.expected)}`],
      ['Availability', `${pct(s.availability_pct)} · ${pct(s.measured_pct)} measured`],
      ['Fleet health score', `${pct(s.healthy_pct)} · healthy / expected entities`],
      ['Open incidents', fmt(s.open_incidents)],
      ['Previous period', data.previous_period?.summary || 'Comparison unavailable'],
    ].forEach(([label, value]) => {
      const card = node('div', null, 'fact');
      card.appendChild(node('span', label, 'muted'));
      card.appendChild(node('strong', value));
      facts.appendChild(card);
    });
    renderGroups(data.group_states || []);
  }

  function renderGroups(groups) {
    const root = clear($('groupBars'));
    if (!groups.length) {
      root.appendChild(node('div', 'Not evaluated: no group data.', 'empty'));
      return;
    }
    groups.slice(0, 30).forEach(group => {
      const row = node('div', null, 'group-row');
      row.appendChild(node('span', group.label || group.group || 'Unspecified'));
      const bar = node('div', null, 'stack');
      bar.setAttribute('role', 'group');
      bar.setAttribute('aria-label', `${group.label || group.group}: ${states.map(s => `${labels[s]} ${group[s] || 0}`).join(', ')}`);
      states.forEach(state => {
        const count = Number(group[state] || 0);
        if (!count) return;
        const segment = node('button', null, state);
        segment.type = 'button';
        segment.style.flexGrow = String(count);
        segment.title = `${labels[state]}: ${count} in ${group.label || group.group}`;
        segment.setAttribute('aria-label', segment.title);
        segment.addEventListener('click', () => showState(state, `${group.label || group.group} · ${labels[state]}`, group.entities?.[state]));
        bar.appendChild(segment);
      });
      row.appendChild(bar);
      row.appendChild(node('span', states.map(s => `${s}: ${fmt(group[s] || 0)}`).join(' · ')));
      root.appendChild(row);
    });
  }

  function statusBadge(state, text) {
    return node('span', text || labels[state] || state || 'Unknown', `badge ${state || 'unknown'}`);
  }

  function renderExceptionTable(host, exceptions) {
    const tableHost = node('div');
    renderCompactTable(tableHost, [
      ['Entity / kind', row => `${row.entity_name || row.name || row.entity || '—'} / ${row.kind || '—'}`],
      ['What is wrong', row => row.reason || row.label || row.metric || 'Exception'],
      ['Value / limit', row => `${row.value ?? '—'}${row.threshold == null ? '' : ` / ${row.threshold}`}`],
      ['Since / duration', row => `${stamp(row.since || row.state_since)} · ${duration(row.duration_seconds)}`],
      ['State', row => row.state || 'unknown'],
      ['Trend', row => row.trend || (row.transitions >= 6 ? `Flapping (${row.transitions})` : '—')],
    ], exceptions, 'No exceptions for this host.');
    host.appendChild(tableHost);
  }

  function matchesFilters(host, exceptions) {
    const state = $('stateFilter').value;
    const hostFilter = $('hostFilter').value;
    const kind = $('kindFilter').value;
    const search = $('textFilter').value.trim().toLowerCase();
    const tagSearch = $('tagFilter').value.trim().toLowerCase();
    const changed = $('changedFilter').checked;
    if (hostFilter && host.name !== hostFilter && host.ip !== hostFilter) return false;
    const hostExceptions = exceptions.filter(item => {
      if (state && item.state !== state) return false;
      if (kind && item.kind !== kind) return false;
      if (changed && !item.changed_24h) return false;
      const text = `${item.entity_name || item.name || ''} ${item.kind || ''} ${item.metric || ''} ${item.label || ''} ${item.reason || ''} ${host.name || ''} ${host.ip || ''}`.toLowerCase();
      if (search && !text.includes(search)) return false;
      if (tagSearch) {
        const [tagKey, ...tagParts] = tagSearch.split('=');
        const expectedValue = tagParts.join('=').trim();
        const actualValue = String((host.tags || {})[tagKey.trim()] || '').toLowerCase();
        if (!expectedValue || actualValue !== expectedValue) return false;
      }
      return true;
    });
    return { hostExceptions, visible: !state || hostExceptions.length > 0 };
  }

  function renderHostCards(data) {
    const hostRoot = clear($('hostCards'));
    const sharedRoot = clear($('sharedCards'));
    const hosts = data.host_cards || [];
    const allExceptions = data.exceptions || [];
    let healthy = 0;
    const kinds = new Set();
    hosts.forEach(host => (host.exceptions || []).forEach(item => kinds.add(item.kind)));
    const hostSelect = $('hostFilter');
    const selectedHost = hostSelect.value;
    clear(hostSelect);
    hostSelect.appendChild(new Option('All hosts', ''));
    hosts.forEach(host => hostSelect.appendChild(new Option(`${host.name}${host.ip ? ` · ${host.ip}` : ''}`, host.name)));
    if ([...hostSelect.options].some(option => option.value === selectedHost)) hostSelect.value = selectedHost;
    const kindSelect = $('kindFilter');
    const selectedKind = kindSelect.value;
    clear(kindSelect);
    kindSelect.appendChild(new Option('All kinds', ''));
    [...kinds].sort().forEach(kind => kindSelect.appendChild(new Option(kind, kind)));
    if ([...kindSelect.options].some(option => option.value === selectedKind)) kindSelect.value = selectedKind;

    hosts.forEach(host => {
      const exceptions = host.exceptions || allExceptions.filter(item =>
        item.host_name === host.name || item.host === host.name || item.host === host.ip);
      const matched = matchesFilters(host, exceptions);
      if (!matched.visible) return;
      if (!matched.hostExceptions.length) { healthy++; return; }
      const card = document.createElement('details');
      card.className = 'host-card';
      card.open = host.state === 'down' || (host.counts?.down || 0) > 0;
      const summary = document.createElement('summary');
      const line = node('div', null, 'host-summary');
      const identity = node('div');
      identity.appendChild(node('h3', `${host.name || 'Unnamed host'}${host.ip ? ` · ${host.ip}` : ''}`));
      identity.appendChild(node('div', `${host.os || host.os_name || 'OS unknown'} · ${host.agent_version || 'Agent version unknown'}`, 'muted'));
      identity.appendChild(node('div', JSON.stringify(host.tags || {}), 'host-tags'));
      line.appendChild(identity);
      line.appendChild(statusBadge(host.state, `${host.state || 'unknown'} · ${(host.counts?.down || 0)} down, ${(host.counts?.degraded || 0)} degraded, ${(host.counts?.unknown || 0)} unknown`));
      line.appendChild(node('div', `Last seen ${stamp(host.last_seen_at)} · score ${pct(host.health_score_pct)} (${host.healthy_entities || 0}/${host.expected_entities || 0} entities healthy)`, 'host-tags'));
      line.appendChild(node('div', 'Expand for exceptions and host detail', 'muted'));
      summary.appendChild(line);
      card.appendChild(summary);
      renderExceptionTable(card, matched.hostExceptions);
      const detailButton = node('button', 'Open host detail');
      detailButton.type = 'button';
      detailButton.addEventListener('click', event => {
        event.preventDefault();
        loadHostDetail(host);
      });
      card.appendChild(detailButton);
      hostRoot.appendChild(card);
    });
    $('healthyHosts').textContent = healthy ? `${healthy} hosts have no matching exceptions.` : 'No healthy hosts to summarize for the current filters.';

    (data.shared_cards || []).forEach(group => {
      const card = document.createElement('details');
      card.className = 'host-card';
      const summary = document.createElement('summary');
      summary.appendChild(node('h3', `Shared / platform · ${group.kind} · ${group.exceptions?.length || 0} exceptions`));
      card.appendChild(summary);
      renderExceptionTable(card, group.exceptions || []);
      sharedRoot.appendChild(card);
    });
  }

  async function loadHostDetail(host) {
    try {
      const params = new URLSearchParams({ range: $('rangeSel').value, entity_id: String(host.entity_id) });
      const response = await fetch(`/api/reports/health.php?${params}`, { cache: 'no-store' });
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || `Host detail request failed (${response.status})`);
      renderHostDetail(host, data.drilldown);
    } catch (error) {
      $('verdict').textContent = `Unable to load host detail: ${error.message || error}`;
    }
  }

  function renderHostDetail(host, drill) {
    const section = $('hostDetail');
    section.hidden = false;
    const body = clear($('hostDetailBody'));
    body.appendChild(node('p', `${host.name} · ${host.ip || 'IP unknown'} · ${host.os || 'OS unknown'} · tags ${JSON.stringify(host.tags || {})}`));
    const inventory = drill?.host_inventory;
    if (inventory) {
      const fields = ['fqdn','os_name','os_version','os_build','kernel','architecture','virtualization',
        'cpu_model','cpu_cores','ram_total_bytes','timezone_name','boot_time','domain_name','agent_version','config_version'];
      const details = document.createElement('details');
      details.appendChild(node('summary', 'Identity and inventory'));
      const list = document.createElement('dl');
      fields.forEach(key => {
        if (inventory[key] == null) return;
        list.appendChild(node('dt', key));
        list.appendChild(node('dd', inventory[key]));
      });
      details.appendChild(list);
      if (inventory.sensitive_inventory && Object.keys(inventory.sensitive_inventory).length) {
        const sensitive = document.createElement('details');
        sensitive.appendChild(node('summary', 'Sensitive admin-approved inventory'));
        sensitive.appendChild(node('pre', JSON.stringify(inventory.sensitive_inventory, null, 2)));
        details.appendChild(sensitive);
      }
      body.appendChild(details);
    }
    drill = drill || {};
    renderCompactTable(body, [
      ['Metric / event', row => row.label || row.metric_code || row.name],
      ['State / value', row => `${row.state || '—'} · ${row.value_num ?? row.value_text ?? row.value ?? '—'}`],
      ['When', row => stamp(row.started_at || row.hour || row.at)],
      ['Details', row => row.reason || row.details || '—'],
    ], [...(drill.timeline || []), ...(drill.metrics || []), ...(host.recent_events || [])], 'No host history is available.');
    const values = (drill.metrics || []).filter(row => row.avg_value != null);
    if (hostChart) hostChart.destroy();
    if (typeof Chart !== 'undefined' && values.length) {
      const hours = [...new Set(values.map(row => stamp(row.hour)))].reverse();
      const codes = [...new Set(values.map(row => row.metric_code))];
      hostChart = new Chart($('hostChart'), {
        type: 'line',
        data: { labels: hours, datasets: codes.map((code, index) => ({
          label: code, data: hours.map(hour => {
            const point = values.find(row => stamp(row.hour) === hour && row.metric_code === code);
            return point ? Number(point.avg_value) : null;
          }),
          borderColor: ['#84baff','#91d59b','#ffd078','#ff9292'][index % 4],
          tension: .2, pointRadius: 1, spanGaps: true,
        })) },
        options: { responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { labels: { color: '#a8b4c6' } } } },
      });
    }
    section.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderSectionTable(id, rows, fields, empty) {
    const columns = fields.slice(0, 5).map(([label, key]) => [
      label, row => typeof key === 'function' ? key(row) : row[key],
    ]);
    renderCompactTable($(id), columns, rows || [], empty);
  }

  function renderSections(data) {
    renderSectionTable('availability', data.availability, [
      ['Group', 'group'], ['Uptime', row => `${pct(row.uptime_pct)} · ${pct(row.measured_pct)} measured`],
      ['Incidents', row => fmt(row.incidents)], ['Longest / MTTR', row => `${duration(row.longest_outage_seconds)} / ${duration(row.mttr_seconds)}`],
    ], 'Not evaluated: no measured availability samples.');
    renderSectionTable('capacity', data.capacity, [
      ['Entity / metric', row => `${row.kind} / ${row.name} · ${row.label}`],
      ['Current / limit', row => `${fmt(row.value)} ${row.unit} / ${fmt(row.critical)} ${row.unit}`],
      ['Time to threshold (estimate)', row => row.hours >= 336 ? duration(row.seconds_to_limit) : 'Insufficient history'],
      ['History', row => `${fmt(row.hours)} hourly points`],
    ], 'No configured gauge thresholds.');
    renderSectionTable('blindSpots', [...(data.blind_spots?.entities || []), ...(data.blind_spots?.log_sources || [])], [
      ['Source', row => `${row.kind || 'Log source'} / ${row.name || row.client_name || '—'}`],
      ['Host', row => row.host || row.source_ip],
      ['Issue / last seen', row => `${row.state || 'Silent'} · ${stamp(row.last_seen_at || row.last_message_at)}`],
    ], 'No known blind spots.');
    renderSectionTable('anomalies', data.anomalies, [
      ['Entity / metric', row => `${row.kind} / ${row.name} · ${row.label}`],
      ['Observed / baseline', row => `${fmt(row.value)} / ${fmt(row.baseline)}`],
      ['When / baseline n', row => `${stamp(row.hour)} / ${fmt(row.baseline_hours)}`],
    ], 'Not evaluated: seven full days of baseline history are required.');
    renderSectionTable('inventory', data.inventory_changes, [
      ['Change', 'change'], ['Entity', row => `${row.kind} / ${row.name}`],
      ['When', row => stamp(row.at)], ['Tags', row => `${JSON.stringify(row.old_tags || {})} → ${JSON.stringify(row.new_tags || {})}`],
    ], 'No inventory changes recorded.');
    renderSectionTable('delivery', data.delivery, [
      ['Channel', 'channel'], ['Sent / failed / queued', row => `${fmt(row.sent)} / ${fmt(row.failed)} / ${fmt(row.queued)}`],
      ['Read', 'read'], ['Median delivery / read', row => `${duration(row.median_delivery_seconds)} / ${duration(row.median_time_to_read_seconds)}`],
    ], 'Not evaluated: no delivery records.');
    renderSectionTable('pipeline', data.pipeline, [
      ['Metric', 'label'], ['State', row => row.state || 'unknown'],
      ['Value', row => row.value == null ? '—' : `${fmt(row.value)} ${row.unit || ''}`],
      ['Last sample', row => stamp(row.last_sample_at)],
    ], 'Pipeline metrics not configured; missing data is unknown.');
  }

  function render(data) {
    report = data;
    $('periodLabel').textContent = `${data.period.label}: ${String(data.period.from).slice(0, 10)} – ${String(data.period.to).slice(0, 10)}`;
    $('generated').textContent = `Generated ${stamp(data.generated_at)}`;
    renderSummary(data);
    renderHostCards(data);
    renderSections(data);
  }

  async function load() {
    const range = $('rangeSel').value;
    const params = new URLSearchParams({ range });
    $('verdict').textContent = 'Loading health summary…';
    try {
      const response = await fetch(`/api/reports/health.php?${params}`, { cache: 'no-store' });
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || `Report request failed (${response.status})`);
      render(data);
    } catch (error) {
      $('verdict').textContent = 'Health report unavailable.';
      $('topIssues').textContent = String(error.message || error);
    }
  }

  ['stateFilter', 'hostFilter', 'kindFilter', 'tagFilter', 'textFilter', 'changedFilter'].forEach(id => {
    $(id).addEventListener('input', () => report && renderHostCards(report));
    $(id).addEventListener('change', () => report && renderHostCards(report));
  });
  $('refreshBtn').addEventListener('click', load);
  $('rangeSel').addEventListener('change', load);
  $('printBtn').addEventListener('click', () => window.print());
  $('closeDialog').addEventListener('click', () => $('stateDialog').close());
  load();
})();
