/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024–present
 Licensed under GNU GPL v3.0
 See LICENSE for details.
*/
(() => {
  const $ = (id) => document.getElementById(id);
  let data = null;
  const STATUS = { ok: 'No issue found', attention: 'Needs attention', gap: 'Gap', not_evidenced: 'Not evidenced', info: 'Info' };
  const STATUS_ORDER = ['ok', 'attention', 'gap', 'not_evidenced', 'info'];
  const FW_SHORT = { iso27001: 'ISO', soc2: 'SOC 2', nist80053: '800-53', nistcsf: 'CSF' };
  const FW_GROUPS = { all: ['iso27001', 'soc2', 'nist80053', 'nistcsf'], iso27001: ['iso27001'], soc2: ['soc2'], nist: ['nist80053', 'nistcsf'] };
  const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];

  async function GET(path) {
    const r = await fetch(path, { cache: 'no-store' }); const t = await r.text();
    try { return JSON.parse(t); } catch { return { ok: false, error: 'Bad response from server' }; }
  }
  // everything from the API goes in as text, never as HTML
  function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  function parts(s) { const m = String(s || '').match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}))?/); return m ? m.slice(1).map(Number) : null; }
  function fmtDate(s) { const p = parts(s); return p ? `${p[2]} ${MONTHS[p[1] - 1]} ${p[0]}` : String(s || ''); }
  function fmtDateTime(s) { const p = parts(s); return p ? `${fmtDate(s)} ${String(p[3] || 0).padStart(2, '0')}:${String(p[4] || 0).padStart(2, '0')}` : String(s || ''); }
  function displayEnd(to) {
    const p = parts(to); if (!p) return to;
    if ((p[3] || 0) === 0 && (p[4] || 0) === 0) { const d = new Date(Date.UTC(p[0], p[1] - 1, p[2] - 1)); return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`; }
    return to;
  }
  function fmtVal(v) { return v === null || v === undefined || v === '' ? '—' : (typeof v === 'number' ? v.toLocaleString('en-US') : String(v)); }
  const pill = (status) => el('span', 'pill ' + status, STATUS[status] || status);
  const selected = () => FW_GROUPS[$('fwSel').value] || FW_GROUPS.all;

  // ── period / framework controls and URL ──
  function readQuery() {
    const r = $('rangeSel').value;
    return r === 'custom' ? `range=custom&from=${encodeURIComponent($('fromD').value)}&to=${encodeURIComponent($('toD').value)}` : `range=${r}`;
  }
  function onRange() { $('customRange').style.display = $('rangeSel').value === 'custom' ? 'inline-flex' : 'none'; }
  function applyUrl() {
    const p = new URLSearchParams(location.search), r = p.get('range'), fw = p.get('fw');
    if (r && [...$('rangeSel').options].some(o => o.value === r)) $('rangeSel').value = r;
    if (r === 'custom') { $('fromD').value = p.get('from') || ''; $('toD').value = p.get('to') || ''; }
    if (fw && FW_GROUPS[fw]) $('fwSel').value = fw;
    onRange();
  }

  // ── overview and control matrix (these follow the framework filter, without reloading) ──
  function shownControls() { const fws = selected(); return data.controls.filter(c => fws.includes(c.framework)); }

  function renderSummary() {
    const g = clear($('sumGrid')), cs = shownControls(), count = {};
    cs.forEach(c => { count[c.status] = (count[c.status] || 0) + 1; });
    STATUS_ORDER.forEach(s => { const c = el('div', 'sumcard ' + s); c.appendChild(el('div', 'n', String(count[s] || 0))); c.appendChild(el('div', 'l', STATUS[s])); g.appendChild(c); });
    $('sumNote').textContent = `${cs.length} controls shown across ${selected().length} framework list(s). These indicators are prompts for review, not conclusions: see "Scope and method".`;
  }

  function areaChip(a) {
    const c = el('a', 'chip' + (a.strength === 'direct' ? ' direct' : ''), a.id + ' ' + a.title); c.href = '#area-' + a.id;
    c.title = (a.strength === 'direct' ? 'Direct evidence' : 'Supporting evidence') + ' · ' + (STATUS[a.status] || a.status);
    return c;
  }
  function renderMatrix() {
    const host = clear($('matrix')), fws = selected();
    fws.forEach(fw => {
      const meta = data.frameworks[fw], cs = data.controls.filter(c => c.framework === fw);
      const h = el('div', 'fwhead', meta.name); h.appendChild(el('small', null, meta.detail)); host.appendChild(h);
      const t = el('table', 'rp'), hr = el('tr');
      ['Control', 'Evidence', 'Evidence areas', 'Indicator'].forEach(x => hr.appendChild(el('th', '', x))); t.appendChild(el('thead')).appendChild(hr);
      const tb = el('tbody');
      cs.forEach(c => {
        const tr = el('tr'), a = el('td'); a.appendChild(el('b', null, c.id)); a.appendChild(document.createTextNode('  ' + c.title));
        if (c.note) { a.appendChild(el('br')); a.appendChild(el('span', 'muted', c.note)); }
        tr.appendChild(a);
        tr.appendChild(el('td', '', c.strength === 'direct' ? 'Direct' : c.strength === 'supporting' ? 'Supporting' : '—'));
        const ar = el('td'); if (c.areas.length) c.areas.forEach(x => ar.appendChild(areaChip(x))); else ar.appendChild(el('span', 'muted', 'none'));
        tr.appendChild(ar); const st = el('td'); st.appendChild(pill(c.status)); tr.appendChild(st); tb.appendChild(tr);
      });
      t.appendChild(tb); host.appendChild(t);
    });
  }

  // ── evidence areas ──
  function renderTable(t) {
    const w = el('div'); w.appendChild(el('div', 'tblt', t.title));
    const tab = el('table', 'rp'), hr = el('tr');
    t.columns.forEach(c => hr.appendChild(el('th', c.n ? 'n' : '', c.h))); tab.appendChild(el('thead')).appendChild(hr);
    const tb = el('tbody'); t.rows.forEach(r => { const tr = el('tr'); t.columns.forEach(c => tr.appendChild(el('td', c.n ? 'n' : '', fmtVal(r[c.k])))); tb.appendChild(tr); });
    tab.appendChild(tb); w.appendChild(tab); if (t.note) w.appendChild(el('div', 'muted', t.note)); return w;
  }
  function renderAreas() {
    const host = clear($('areas')), fws = selected();
    data.areas.forEach(a => {
      const box = el('section', 'area'); box.id = 'area-' + a.id;
      const h = el('h3'); h.appendChild(document.createTextNode(`${a.id} · ${a.title}`)); h.appendChild(pill(a.status)); box.appendChild(h);
      box.appendChild(el('div', 'purpose', a.purpose));
      const mg = el('div', 'mgrid');
      a.metrics.forEach(m => { const d = el('div', 'metric'); d.appendChild(el('div', 'ml', m.label)); const v = el('div', 'mv', fmtVal(m.value)); if (m.unit && m.value !== null) v.appendChild(el('small', null, m.unit)); d.appendChild(v); if (m.note) d.appendChild(el('div', 'mn', m.note)); mg.appendChild(d); });
      box.appendChild(mg);
      const ul = el('ul', 'finds'); a.findings.forEach(f => ul.appendChild(el('li', f.level, f.text))); box.appendChild(ul);
      a.tables.forEach(t => box.appendChild(renderTable(t)));
      const sup = data.controls.filter(c => fws.includes(c.framework) && c.areas.some(x => x.id === a.id));
      if (sup.length) { const p = el('div', 'muted'); p.appendChild(document.createTextNode('Supports: ')); sup.forEach(c => { const s = el('span', 'chip' + (c.areas.find(x => x.id === a.id).strength === 'direct' ? ' direct' : ''), `${FW_SHORT[c.framework]} ${c.id}`); s.title = c.title; p.appendChild(s); }); box.appendChild(p); }
      host.appendChild(box);
    });
  }

  function render() {
    const d = data; $('rpBanner').textContent = '';
    $('rpOrg').textContent = d.org;
    $('rpPeriod').textContent = `${d.period.label}:  ${fmtDate(d.period.from)} – ${fmtDate(displayEnd(d.period.to))}`;
    $('rpMeta').textContent = `Generated ${fmtDateTime(d.generated_at)}   ·   Report ID ${d.report_id}`;
    document.title = `Compliance Evidence Report – ${d.org} – ${String(d.generated_at).slice(0, 10)}`;
    const sc = clear($('scope')); sc.appendChild(el('b', null, 'Evidence, not an assessment. ')); sc.appendChild(document.createTextNode(d.limitations[0] + ' ' + d.limitations[1]));
    const ul = clear($('limits')); d.limitations.forEach(x => ul.appendChild(el('li', '', x)));
    renderSummary(); renderMatrix(); renderAreas();
  }
  function showError(msg) { clear($('rpBanner')).appendChild(el('div', 'banner', msg)); $('rpPeriod').textContent = ''; }
  async function load() {
    $('rpPeriod').textContent = 'Loading…';
    const d = await GET('/api/reports/compliance.php?' + readQuery());
    if (!d.ok) { showError(d.error || 'The report could not be built'); return; }
    data = d; history.replaceState(null, '', '?' + readQuery() + '&fw=' + $('fwSel').value); render();
  }

  // ── downloads ──
  function download(name, text, type) { const a = el('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; document.body.appendChild(a); a.click(); a.remove(); }
  function csvCell(v) { let s = v == null ? '' : String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }
  function exportJson() { if (data) download(`compliance-evidence-${String(data.generated_at).slice(0, 10)}-${data.report_id.slice(0, 8)}.json`, JSON.stringify(data, null, 2), 'application/json'); }
  function exportCsv() {
    if (!data) return; const rows = [[`${data.org} - Compliance Evidence Report`], ['Period', data.period.from, 'to (exclusive)', data.period.to], ['Report ID', data.report_id], [],
      ['Framework', 'Control', 'Title', 'Evidence', 'Indicator', 'Evidence areas', 'Note']];
    shownControls().forEach(c => rows.push([data.frameworks[c.framework].name, c.id, c.title, c.strength, STATUS[c.status] || c.status, c.areas.map(a => `${a.id} (${a.strength})`).join('; '), c.note || '']));
    download(`compliance-controls-${String(data.generated_at).slice(0, 10)}.csv`, rows.map(r => r.map(csvCell).join(',')).join('\n'), 'text/csv');
  }

  (async function init() {
    const me = await GET('/api/auth/me.php'); if (!me.ok) { location.href = '/login.html'; return; }
    $('rangeSel').addEventListener('change', onRange);
    $('goBtn').addEventListener('click', load);
    $('fwSel').addEventListener('change', () => { if (data) { render(); history.replaceState(null, '', '?' + readQuery() + '&fw=' + $('fwSel').value); } });
    $('jsonBtn').addEventListener('click', exportJson); $('csvBtn').addEventListener('click', exportCsv);
    $('printBtn').addEventListener('click', () => window.print());
    applyUrl(); load();
  })();
})();
