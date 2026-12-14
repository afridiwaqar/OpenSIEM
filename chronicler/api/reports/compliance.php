<?php
// /var/www/chronicler/api/reports/compliance.php
// Compliance EVIDENCE report. GET ?range=30d|90d|180d|365d|custom [&from=&to=] [&sample=10]
//
// This report shows what OpenSIEM's own records say about activities that security frameworks ask for.
// It is evidence, not an assessment: it does not say whether a control is adequately designed or whether
// the organisation is compliant. Where OpenSIEM cannot evidence a control, the report says so.
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';
require_once __DIR__ . '/_catalog.php';

require_login();
require_perm('read');
header('Content-Type: application/json');

$db = pdo();

const COMP_SILENT_HOURS_FLAG  = 6;     // a system silent for this many hours in a row is flagged
const COMP_STALE_ACCOUNT_DAYS = 90;    // an active account unused for this long is flagged
const COMP_IOC_STALE_DAYS     = 30;    // threat indicators older than this are flagged
const COMP_SYSTEM_NOTE        = "^(Status changed to|Alert assigned to|Alert unassigned)";   // notes OpenSIEM writes itself

function m(string $label, $value, ?string $unit = null, ?string $note = null): array { return ['label' => $label, 'value' => $value, 'unit' => $unit, 'note' => $note]; }
function f(string $level, string $text): array { return ['level' => $level, 'text' => $text]; }
function pct($num, $den): ?float { return $den > 0 ? round(100 * $num / $den, 1) : null; }
// One rule for "closed alerts that carry an analyst note", used wherever that figure is judged.
function note_level(float $pct): string { return $pct >= 80 ? 'ok' : ($pct >= 50 ? 'attention' : 'gap'); }

function comp_area(string $id, array $metrics, array $findings, array $tables = [], ?string $force = null): array {
    $lv = array_column($findings, 'level');
    $status = $force ?? (in_array('gap', $lv, true) ? 'gap' : (in_array('attention', $lv, true) ? 'attention' : (in_array('ok', $lv, true) ? 'ok' : 'info')));
    return ['id' => $id, 'title' => COMP_AREAS[$id]['title'], 'purpose' => COMP_AREAS[$id]['purpose'], 'status' => $status,
            'metrics' => $metrics, 'findings' => $findings, 'tables' => $tables];
}
function names_list(array $rows, int $max = 3): string {
    $n = array_map(fn($r) => $r['name'] !== '' ? $r['name'] : $r['ip'], array_slice($rows, 0, $max));
    return implode(', ', $n) . (count($rows) > $max ? ' and ' . (count($rows) - $max) . ' more' : '');
}

// ===== E1  Log collection and coverage ================================================================
function comp_e1(PDO $db, array $p): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $w = $db->query("SELECT source_ip, client_name, is_online, last_message_at FROM watcher_health ORDER BY source_ip")->fetchAll(PDO::FETCH_ASSOC);
    $monitored = count($w); $online = count(array_filter($w, fn($r) => $r['is_online'])); $offline = $monitored - $online;
    $cov = pct($online, $monitored);
    $nameOf = []; foreach ($w as $r) $nameOf[$r['source_ip']] = (string)$r['client_name'];

    $events = []; foreach ($db->query("SELECT device_ip, sum(events) AS n FROM report_hourly WHERE hour >= date_trunc('hour', $F) AND hour < $T GROUP BY 1")->fetchAll(PDO::FETCH_ASSOC) as $r) $events[$r['device_ip']] = (int)$r['n'];

    $st = []; foreach ($db->query("SELECT key, value FROM report_state")->fetchAll(PDO::FETCH_ASSOC) as $r) $st[$r['key']] = $r['value'];
    $cont = []; $win = null; $evaluated = false;
    // No roll-up rows means NO evidence about continuity. (GREATEST() ignores NULL, so without this check an empty
    // roll-up would quietly be treated as "no gaps found".)
    $minh = $db->query("SELECT min(hour) FROM report_hourly")->fetchColumn();
    if (isset($st['hourly_data_to']) && $minh !== null) {
        $rt = rpt_ts(substr($st['hourly_data_to'], 0, 19));
        $win = $db->query("SELECT GREATEST(date_trunc('hour', $F), (SELECT min(hour) FROM report_hourly)) AS lo,
                                  LEAST(date_trunc('hour', $T), date_trunc('hour', $rt)) - interval '1 hour' AS hi")->fetch(PDO::FETCH_ASSOC);
        if ($win['lo'] !== null && $win['lo'] <= $win['hi']) {
            $evaluated = true;
            $lo = rpt_ts(substr($win['lo'], 0, 19)); $hi = rpt_ts(substr($win['hi'], 0, 19));
            // For each system: every hour from its first appearance to the end of the window, minus the hours it sent logs.
            foreach ($db->query("WITH s AS (SELECT device_ip, min(hour) AS first_h FROM report_hourly GROUP BY device_ip),
                  h AS (SELECT s.device_ip, g AS hour FROM s CROSS JOIN LATERAL generate_series(GREATEST($lo, s.first_h), $hi, interval '1 hour') g),
                  mi AS (SELECT h.device_ip, h.hour FROM h WHERE NOT EXISTS (SELECT 1 FROM report_hourly r WHERE r.device_ip = h.device_ip AND r.hour = h.hour)),
                  gr AS (SELECT device_ip, hour - (row_number() OVER (PARTITION BY device_ip ORDER BY hour)) * interval '1 hour' AS grp FROM mi),
                  runs AS (SELECT device_ip, count(*) AS len FROM gr GROUP BY device_ip, grp)
                SELECT s.device_ip, (SELECT count(*) FROM h WHERE h.device_ip = s.device_ip) AS expected,
                       (SELECT count(*) FROM mi WHERE mi.device_ip = s.device_ip) AS silent,
                       COALESCE((SELECT max(len) FROM runs WHERE runs.device_ip = s.device_ip), 0) AS longest FROM s")->fetchAll(PDO::FETCH_ASSOC) as $r)
                $cont[$r['device_ip']] = ['expected' => (int)$r['expected'], 'silent' => (int)$r['silent'], 'longest' => (int)$r['longest']];
        }
    }
    $outages = (int)$db->query("SELECT count(*) FROM alerts WHERE alert_type = 'watcher_health' AND created_at >= $F AND created_at < $T AND admin_note LIKE '%Watcher offline%'")->fetchColumn();

    $ips = array_values(array_unique(array_merge(array_keys($nameOf), array_keys($events), array_keys($cont)))); sort($ips);
    $rows = []; $flagged = [];
    foreach ($ips as $ip) {
        $reg = isset($nameOf[$ip]); $wr = null; foreach ($w as $x) if ($x['source_ip'] === $ip) $wr = $x;
        $c = $cont[$ip] ?? null;
        $rows[] = ['ip' => $ip, 'name' => $nameOf[$ip] ?? '', 'state' => !$reg ? 'not registered' : ($wr['is_online'] ? 'online' : 'offline'),
                   'events' => $events[$ip] ?? 0, 'silent_hours' => $c ? $c['silent'] : null, 'longest_silent_hours' => $c ? $c['longest'] : null,
                   'last_message' => $wr['last_message_at'] ?? null];
        if ($c && $c['longest'] >= COMP_SILENT_HOURS_FLAG) $flagged[] = ['ip' => $ip, 'name' => $nameOf[$ip] ?? '', 'hours' => $c['longest']];
    }
    usort($rows, fn($a, $b) => [-(int)$a['longest_silent_hours'], $a['ip']] <=> [-(int)$b['longest_silent_hours'], $b['ip']]);

    $fi = [];
    if ($monitored === 0) $fi[] = f('gap', 'No systems are registered as monitored, so log coverage cannot be shown.');
    elseif ($offline === 0) $fi[] = f('ok', "All $monitored monitored systems are reporting now.");
    else {
        $off = array_values(array_filter(array_map(fn($r) => ['ip' => $r['source_ip'], 'name' => (string)$r['client_name'], 'on' => $r['is_online']], $w), fn($r) => !$r['on']));
        $fi[] = f($cov >= 80 ? 'attention' : 'gap', "$offline of $monitored monitored systems are not reporting now: " . names_list($off) . '.');
    }
    if ($evaluated) {
        $fi[] = $flagged ? f('attention', count($flagged) . ' system(s) had a silent stretch of ' . COMP_SILENT_HOURS_FLAG . ' hours or more: ' .
                       implode(', ', array_map(fn($x) => ($x['name'] ?: $x['ip']) . ' (' . $x['hours'] . ' h)', array_slice($flagged, 0, 3))) . '.')
                        : f('ok', 'No monitored system was silent for ' . COMP_SILENT_HOURS_FLAG . ' hours or more in the evaluated window.');
        if ($win['lo'] > $p['from']) $fi[] = f('info', 'Continuity is evaluated from ' . substr($win['lo'], 0, 16) . ' only, because the hourly roll-up history starts there.');
    } else $fi[] = f('attention', 'Log continuity could not be evaluated: the hourly roll-up has no data for this period. Run report_aggregate.py.');
    if ($outages > 0) $fi[] = f('info', "$outages system outage" . ($outages == 1 ? '' : 's') . ' were detected in the period.');

    $tbl = [['title' => 'Systems', 'columns' => [['h' => 'System', 'k' => 'ip'], ['h' => 'Name', 'k' => 'name'], ['h' => 'State', 'k' => 'state'], ['h' => 'Log events', 'k' => 'events', 'n' => 1],
              ['h' => 'Silent hours', 'k' => 'silent_hours', 'n' => 1], ['h' => 'Longest silence (h)', 'k' => 'longest_silent_hours', 'n' => 1]], 'rows' => array_slice($rows, 0, 40),
              'note' => count($rows) > 40 ? 'The first 40 of ' . count($rows) . ' systems are shown, longest silence first.' : null]];
    return comp_area('E1', [m('Systems monitored', $monitored), m('Reporting now', $online), m('Coverage now', $cov, '%'), m('Systems that sent logs in the period', count(array_filter($events))),
        m('Log events in the period', array_sum($events)), m('Systems with a silence of ' . COMP_SILENT_HOURS_FLAG . ' h or more', $evaluated ? count($flagged) : null), m('Outages detected', $outages)], $fi, $tbl);
}

// ===== E3  Log retention and protection ===============================================================
function comp_e3(PDO $db, array $p): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $pol = $db->query("SELECT * FROM archive_policy ORDER BY id LIMIT 1")->fetch(PDO::FETCH_ASSOC);
    $man = $db->query("SELECT count(*) AS total,
          count(*) FILTER (WHERE state IN ('verified','deleted_from_hot')) AS verified,
          count(*) FILTER (WHERE state IN ('failed','verify_failed')) AS failed,
          count(*) FILTER (WHERE state IN ('pending','exporting','exported')) AS in_progress,
          count(*) FILTER (WHERE frozen) AS frozen, count(*) FILTER (WHERE encrypted) AS encrypted,
          count(*) FILTER (WHERE length(trim(sha256_hash)) = 64) AS hashed,
          COALESCE(sum(row_count) FILTER (WHERE state IN ('verified','deleted_from_hot')), 0) AS rows,
          COALESCE(sum(file_size_bytes), 0) AS bytes, min(partition_date) AS oldest, max(partition_date) AS newest, max(verified_at) AS last_verified,
          count(*) FILTER (WHERE created_at::timestamp >= $F AND created_at::timestamp < $T) AS in_period
        FROM archive_manifest")->fetch(PDO::FETCH_ASSOC);
    $oldestOnline = $db->query('SELECT (date + "time")::timestamp(0) FROM calendar WHERE data_id > 0 ORDER BY (date + "time") ASC LIMIT 1')->fetchColumn();
    $onlineDays = $oldestOnline ? (int)$db->query("SELECT EXTRACT(DAY FROM (now()::timestamp - CAST('$oldestOnline' AS timestamp)))")->fetchColumn() : null;
    $sc = $db->query("SELECT name, backend_type, last_tested_at, last_test_ok FROM archive_storage_config WHERE is_active LIMIT 1")->fetch(PDO::FETCH_ASSOC);

    $total = (int)$man['total']; $fi = [];
    if (!$pol) $fi[] = f('gap', 'No archive policy is configured.');
    elseif (!$pol['enabled']) $fi[] = f('gap', 'Archiving is switched off: logs are not being moved to long-term storage.');
    if ($pol && $pol['enabled'] && $total === 0) $fi[] = f('attention', 'Archiving is on but nothing has been archived yet.');
    if ((int)$man['failed'] > 0) $fi[] = f('attention', (int)$man['failed'] . ' archive partition(s) are in a failed state (export or verification).');
    if ($total > 0 && (int)$man['hashed'] < $total) $fi[] = f('attention', ($total - (int)$man['hashed']) . ' archive partition(s) have no recorded SHA-256 hash.');
    if ($pol && $pol['encrypt_at_rest'] && $total > 0 && (int)$man['encrypted'] < $total) $fi[] = f('attention', 'Encryption is required by the policy but ' . ($total - (int)$man['encrypted']) . ' partition(s) are not marked encrypted.');
    if ($sc && $sc['last_test_ok'] === false) $fi[] = f('attention', 'The last test of the active storage backend failed.');
    if ($pol && $pol['enabled'] && (int)$man['verified'] > 0 && !array_filter($fi, fn($x) => $x['level'] !== 'info'))
        $fi[] = f('ok', (int)$man['verified'] . ' archive partitions (' . number_format((int)$man['rows']) . ' rows) are archived and verified, back to ' . $man['oldest'] . '.');
    $fi[] = f('info', 'Online logs reach back ' . ($onlineDays === null ? 'n/a' : "$onlineDays days") . '; the archive reaches back to ' . ($man['oldest'] ?: 'n/a') . '. Compare this with your documented retention requirement: OpenSIEM does not judge whether the period is long enough.');

    $kv = [];
    if ($pol) foreach ([['Archiving enabled', $pol['enabled'] ? 'Yes' : 'No'], ['Online (hot) retention', $pol['hot_retention_days'] . ' days'], ['Archive (cold) retention', $pol['cold_retention_days'] . ' days'],
        ['Encrypted at rest', $pol['encrypt_at_rest'] ? 'Yes' : 'No'], ['Verified after export', $pol['verify_after_export'] ? 'Yes' : 'No'], ['Removed from online storage only after verification', $pol['delete_after_verify'] ? 'Yes' : 'No'],
        ['Storage alert threshold', $pol['storage_alert_threshold_gb'] . ' GB'], ['Policy last changed', substr((string)$pol['updated_at'], 0, 16) . ' by ' . ($pol['updated_by'] ?: 'unknown')]] as $r) $kv[] = ['setting' => $r[0], 'value' => $r[1]];
    $tbl = $kv ? [['title' => 'Archive policy', 'columns' => [['h' => 'Setting', 'k' => 'setting'], ['h' => 'Value', 'k' => 'value']], 'rows' => $kv]] : [];
    return comp_area('E3', [m('Archive partitions', $total), m('Verified', (int)$man['verified']), m('Failed', (int)$man['failed']), m('With SHA-256 hash', pct($man['hashed'], $total), '%'),
        m('Encrypted', pct($man['encrypted'], $total), '%'), m('Held (frozen)', (int)$man['frozen']), m('Rows archived', (int)$man['rows']), m('Archive size', round($man['bytes'] / 1073741824, 2), 'GB'),
        m('Newest archive date', $man['newest']), m('Last verification', $man['last_verified'] ? substr($man['last_verified'], 0, 16) : null), m('Storage backend', $sc ? $sc['name'] . ' (' . $sc['backend_type'] . ')' : null),
        m('Partitions added in the period', (int)$man['in_period'])], $fi, $tbl);
}

// ===== E4  Monitoring and detection ===================================================================
function comp_e4(PDO $db, array $p): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $uc = $db->query("SELECT count(*) AS n, count(*) FILTER (WHERE threshold_count IS NOT NULL) AS thr, count(*) FILTER (WHERE entity_field = 'user') AS usr,
                             count(*) FILTER (WHERE entity_field = 'global') AS glob FROM use_cases")->fetch(PDO::FETCH_ASSOC);
    $patterns = (int)$db->query("SELECT count(*) FROM special_messages")->fetchColumn();
    $ioc = $db->query("SELECT count(*) AS n, max(added_at) AS newest, count(DISTINCT source_url) AS sources FROM malicious_artifacts")->fetch(PDO::FETCH_ASSOC);
    $iocAge = $ioc['newest'] ? (int)$db->query("SELECT EXTRACT(DAY FROM (now()::timestamp - CAST('" . substr($ioc['newest'], 0, 19) . "' AS timestamp)))")->fetchColumn() : null;
    $al = $db->query("SELECT count(*) FILTER (WHERE alert_type = 'correlation') AS corr, count(*) FILTER (WHERE alert_type = 'artifact') AS art
                        FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION)->fetch(PDO::FETCH_ASSOC);
    $fired = (int)$db->query("SELECT count(DISTINCT u.case_id) FROM use_cases u JOIN (SELECT " . rpt_case_sql('admin_note') . " AS n FROM alerts
                               WHERE created_at >= $F AND created_at < $T AND alert_type = 'correlation') x ON x.n = u.case_name")->fetchColumn();
    $top = $db->query("SELECT " . rpt_case_sql('admin_note') . " AS name, count(*) AS n FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . " GROUP BY 1 ORDER BY n DESC, name LIMIT 8")->fetchAll(PDO::FETCH_ASSOC);

    $fi = [];
    if ((int)$uc['n'] === 0) $fi[] = f('gap', 'No correlation rules are loaded.');
    else $fi[] = f('ok', (int)$uc['n'] . ' correlation rules are loaded (' . $patterns . ' patterns).');
    if ((int)$ioc['n'] === 0) $fi[] = f('gap', 'No threat indicators (IOCs) are loaded.');
    elseif ($iocAge !== null && $iocAge > COMP_IOC_STALE_DAYS) $fi[] = f('attention', "The newest threat indicator was added $iocAge days ago: the feed may have stopped updating.");
    else $fi[] = f('ok', number_format((int)$ioc['n']) . ' threat indicators are loaded from ' . (int)$ioc['sources'] . ' source(s); the newest was added ' . ($iocAge === null ? 'on an unknown date' : ($iocAge == 0 ? 'today' : "$iocAge days ago")) . '.');
    $fi[] = f('info', ((int)$al['corr'] + (int)$al['art']) . ' detections were raised in the period (' . (int)$al['corr'] . ' by rules, ' . (int)$al['art'] . ' by threat indicators); ' . $fired . ' of ' . (int)$uc['n'] . ' rules fired at least once.');
    $tbl = [['title' => 'Most frequent detections in the period', 'columns' => [['h' => 'Detection', 'k' => 'name'], ['h' => 'Alerts', 'k' => 'n', 'n' => 1]], 'rows' => array_map(fn($r) => ['name' => $r['name'], 'n' => (int)$r['n']], $top)]];
    return comp_area('E4', [m('Correlation rules', (int)$uc['n']), m('Rule patterns', $patterns), m('Threshold rules', (int)$uc['thr']), m('Rules grouped by user', (int)$uc['usr']), m('Distributed (global) rules', (int)$uc['glob']),
        m('Threat indicators', (int)$ioc['n']), m('Indicator sources', (int)$ioc['sources']), m('Newest indicator', $ioc['newest'] ? substr($ioc['newest'], 0, 10) : null),
        m('Detections in the period', (int)$al['corr'] + (int)$al['art']), m('Rules that fired', $fired, null, 'matched to alerts by rule name')], $fi, $tbl);
}

// ===== E5  Event assessment and incident response =====================================================
function comp_e5(PDO $db, array $p, array $set): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $tgt = function (string $kind) use ($set) { $c = ''; foreach (RPT_SEVERITIES as $s) $c .= " WHEN '$s' THEN " . (int)$set['sla'][$kind][$s]; return "(CASE severity $c END) * interval '1 minute'"; };
    $ackT = $tgt('ack');
    $base = "FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION;
    $r = $db->query("WITH x AS (SELECT a.id, a.severity, a.status, a.created_at, a.assigned_to, " . RPT_ACK_TS . " AS ack_ts, " . RPT_CLOSE_TS . " AS close_ts,
                              EXISTS (SELECT 1 FROM alert_notes n WHERE n.alert_id = a.id AND n.note !~ '" . COMP_SYSTEM_NOTE . "') AS has_note
                         FROM alerts a WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . ")
        SELECT count(*) AS raised, count(ack_ts) AS acked, count(close_ts) AS closed, count(*) FILTER (WHERE assigned_to IS NOT NULL) AS assigned,
               count(*) FILTER (WHERE status = 'false_positive') AS fp, count(*) FILTER (WHERE close_ts IS NOT NULL AND has_note) AS closed_noted,
               avg(" . rpt_min('ack_ts', 'created_at') . ") AS mtta, avg(" . rpt_min('close_ts', 'created_at') . ") AS mttc,
               count(*) FILTER (WHERE ack_ts IS NOT NULL OR created_at + $ackT <= now()::timestamp) AS ack_e,
               count(*) FILTER (WHERE ack_ts IS NOT NULL AND ack_ts <= created_at + $ackT) AS ack_m FROM x")->fetch(PDO::FETCH_ASSOC);
    $bySev = $db->query("WITH x AS (SELECT severity, created_at, " . RPT_ACK_TS . " AS ack_ts, " . RPT_CLOSE_TS . " AS close_ts $base)
        SELECT severity, count(*) AS n, count(ack_ts) AS acked, count(close_ts) AS closed,
               count(*) FILTER (WHERE ack_ts IS NOT NULL OR created_at + $ackT <= now()::timestamp) AS e,
               count(*) FILTER (WHERE ack_ts IS NOT NULL AND ack_ts <= created_at + $ackT) AS mt FROM x GROUP BY severity")->fetchAll(PDO::FETCH_ASSOC);
    $idx = []; foreach ($bySev as $x) $idx[$x['severity']] = $x; $rows = [];
    foreach (RPT_SEVERITIES as $s) if (isset($idx[$s])) $rows[] = ['severity' => $s, 'alerts' => (int)$idx[$s]['n'], 'acked' => (int)$idx[$s]['acked'], 'closed' => (int)$idx[$s]['closed'],
        'target' => $set['sla']['ack'][$s] . ' min', 'met' => pct($idx[$s]['mt'], $idx[$s]['e'])];
    $overdue = (int)$db->query("SELECT count(*) FROM alerts WHERE " . RPT_DETECTION . " AND is_active AND first_ack_at IS NULL AND acknowledged_time IS NULL
                                 AND severity IN ('critical','high') AND created_at + $ackT < now()::timestamp")->fetchColumn();
    $raised = (int)$r['raised']; $slaPct = pct($r['ack_m'], $r['ack_e']); $fi = [];
    if ($raised === 0) $fi[] = f('info', 'No alerts were raised in this period, so response could not be assessed.');
    else {
        $fi[] = f($slaPct === null ? 'info' : ($slaPct >= 90 ? 'ok' : ($slaPct >= 70 ? 'attention' : 'gap')),
                  $slaPct === null ? 'No alert has reached its acknowledgement deadline yet.' : "$slaPct% of alerts whose deadline has passed were acknowledged within their target.");
        if ($overdue > 0) $fi[] = f('attention', "$overdue critical or high-severity alert(s) are unacknowledged and past their target right now.");
        $np = pct($r['closed_noted'], $r['closed']);
        if ($np !== null) $fi[] = f(note_level($np), "$np% of closed alerts have an analyst note recording the investigation.");
        $fi[] = f('info', pct($r['assigned'], $raised) . '% of alerts were assigned to an analyst (the escalation workflow).');
    }
    return comp_area('E5', [m('Alerts raised', $raised), m('Acknowledged', pct($r['acked'], $raised), '%'), m('Met acknowledgement target', $slaPct, '%'), m('Closed', pct($r['closed'], $raised), '%'),
        m('False positives', (int)$r['fp']), m('Assigned to an analyst', pct($r['assigned'], $raised), '%'), m('Closed with an analyst note', pct($r['closed_noted'], $r['closed']), '%'),
        m('Average time to acknowledge', rpt_round($r['mtta']), 'min'), m('Average time to close', rpt_round($r['mttc']), 'min'), m('Overdue and unacknowledged now', $overdue)], $fi,
        $rows ? [['title' => 'Prioritisation and acknowledgement by severity', 'columns' => [['h' => 'Severity', 'k' => 'severity'], ['h' => 'Alerts', 'k' => 'alerts', 'n' => 1], ['h' => 'Acknowledged', 'k' => 'acked', 'n' => 1],
              ['h' => 'Closed', 'k' => 'closed', 'n' => 1], ['h' => 'Target', 'k' => 'target', 'n' => 1], ['h' => 'Met target %', 'k' => 'met', 'n' => 1]], 'rows' => $rows]] : []);
}

// ===== E6  Incident records and evidence ==============================================================
function comp_e6(PDO $db, array $p, int $sample): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $r = $db->query("SELECT count(*) AS raised,
          count(*) FILTER (WHERE EXISTS (SELECT 1 FROM alert_occurrences o WHERE o.alert_id_fk = a.id)) AS with_lines,
          count(*) FILTER (WHERE status IN ('resolved','false_positive')) AS closed,
          count(*) FILTER (WHERE status IN ('resolved','false_positive') AND EXISTS (SELECT 1 FROM alert_notes n WHERE n.alert_id = a.id AND n.note !~ '" . COMP_SYSTEM_NOTE . "')) AS closed_noted
        FROM alerts a WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION)->fetch(PDO::FETCH_ASSOC);
    $n = $db->query("SELECT count(*) AS notes, count(DISTINCT n.author_id) AS authors FROM alert_notes n JOIN alerts a ON a.id = n.alert_id
                      WHERE n.created_at::timestamp >= $F AND n.created_at::timestamp < $T AND n.note !~ '" . COMP_SYSTEM_NOTE . "'")->fetch(PDO::FETCH_ASSOC);
    $tl = []; foreach ($db->query("SELECT a.id, a.severity, " . rpt_case_sql('a.admin_note') . " AS name, host(a.source_ip) AS ip, a.created_at::timestamp(0) AS raised,
              (" . RPT_ACK_TS . ")::timestamp(0) AS acked, (" . RPT_CLOSE_TS . ")::timestamp(0) AS closed, l.username,
              (SELECT count(*) FROM alert_notes x WHERE x.alert_id = a.id AND x.note !~ '" . COMP_SYSTEM_NOTE . "') AS notes,
              (SELECT count(*) FROM alert_occurrences o WHERE o.alert_id_fk = a.id) AS lines
         FROM alerts a LEFT JOIN login l ON l.user_id = a.assigned_to
        WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . " AND a.status IN ('resolved','false_positive') AND a.severity IN ('critical','high')
        ORDER BY a.created_at DESC, a.id DESC LIMIT $sample")->fetchAll(PDO::FETCH_ASSOC) as $x)
        $tl[] = ['id' => '#' . $x['id'], 'severity' => $x['severity'], 'name' => $x['name'], 'ip' => $x['ip'], 'raised' => $x['raised'], 'acked' => $x['acked'], 'closed' => $x['closed'],
                 'assignee' => $x['username'], 'notes' => (int)$x['notes'], 'lines' => (int)$x['lines']];
    $raised = (int)$r['raised']; $fi = [];
    if ($raised === 0) $fi[] = f('info', 'No alerts were raised in this period.');
    else {
        $lp = pct($r['with_lines'], $raised);
        $fi[] = f($lp >= 95 ? 'ok' : ($lp >= 70 ? 'attention' : 'gap'), "$lp% of alerts keep the log lines that triggered them.");
        $cn = pct($r['closed_noted'], $r['closed']);
        if ($cn !== null) $fi[] = f(note_level($cn), "$cn% of closed alerts carry a recorded analyst note.");
    }
    $fi[] = f('attention', 'Alerts can be deleted by accounts with delete permission, and deleting an alert removes its notes and trigger lines. See "Access to the SIEM" for how many accounts can do this.');
    return comp_area('E6', [m('Alerts raised', $raised), m('Alerts with trigger lines kept', pct($r['with_lines'], $raised), '%'), m('Analyst notes recorded', (int)$n['notes']), m('People who recorded notes', (int)$n['authors']),
        m('Closed alerts', (int)$r['closed']), m('Closed with an analyst note', pct($r['closed_noted'], $r['closed']), '%')], $fi,
        $tl ? [['title' => 'Closed critical and high alerts: the most recent ' . count($tl) . ', for sampling', 'columns' => [['h' => 'Alert', 'k' => 'id'], ['h' => 'Severity', 'k' => 'severity'], ['h' => 'Detection', 'k' => 'name'],
              ['h' => 'System', 'k' => 'ip'], ['h' => 'Raised', 'k' => 'raised'], ['h' => 'Acknowledged', 'k' => 'acked'], ['h' => 'Closed', 'k' => 'closed'], ['h' => 'Assigned to', 'k' => 'assignee'],
              ['h' => 'Notes', 'k' => 'notes', 'n' => 1], ['h' => 'Trigger lines', 'k' => 'lines', 'n' => 1]], 'rows' => $tl]] : []);
}

// ===== E7  Access to the SIEM =========================================================================
function comp_e7(PDO $db): array {
    $d = COMP_STALE_ACCOUNT_DAYS;
    $r = $db->query("SELECT count(*) AS total, count(*) FILTER (WHERE is_active) AS active,
          count(*) FILTER (WHERE is_active AND role = 'admin') AS admins,
          count(*) FILTER (WHERE is_active AND last_login IS NULL) AS never,
          count(*) FILTER (WHERE is_active AND last_login < now()::timestamp - interval '$d days') AS stale,
          count(*) FILTER (WHERE locked_until > now()::timestamp) AS locked,
          count(*) FILTER (WHERE failed_attempts > 0) AS failing,
          count(*) FILTER (WHERE NOT is_active) AS disabled FROM login")->fetch(PDO::FETCH_ASSOC);
    $del = (int)$db->query("SELECT count(*) FROM login l LEFT JOIN user_permissions p ON p.user_id = l.user_id WHERE l.is_active AND (l.role = 'admin' OR COALESCE(p.can_delete, false))")->fetchColumn();
    $roles = $db->query("SELECT role, count(*) AS n, count(*) FILTER (WHERE is_active) AS act FROM login GROUP BY role ORDER BY n DESC, role")->fetchAll(PDO::FETCH_ASSOC);
    $perm = $db->query("SELECT count(*) FILTER (WHERE can_create) AS c, count(*) FILTER (WHERE can_read) AS r, count(*) FILTER (WHERE can_update) AS u, count(*) FILTER (WHERE can_delete) AS d FROM user_permissions")->fetch(PDO::FETCH_ASSOC);
    $fi = [];
    if ((int)$r['total'] === 0) $fi[] = f('info', 'No accounts were found.');
    else {
        $fi[] = f('info', (int)$r['active'] . ' of ' . (int)$r['total'] . ' accounts are active, of which ' . (int)$r['admins'] . ' are administrators.');
        $fi[] = ((int)$r['stale'] + (int)$r['never']) > 0
            ? f('attention', (int)$r['stale'] . ' active account(s) have not logged in for ' . $d . ' days or more and ' . (int)$r['never'] . ' have never logged in.')
            : f('ok', "Every active account has logged in within the last $d days.");
        if ((int)$r['locked'] > 0) $fi[] = f('info', (int)$r['locked'] . ' account(s) are locked after failed logins right now.');
        $fi[] = f('info', "$del active account(s) can delete data (administrators and accounts with delete permission).");
    }
    $fi[] = f('attention', 'Multi-factor authentication is not available in this version of OpenSIEM.');
    return comp_area('E7', [m('Accounts', (int)$r['total']), m('Active', (int)$r['active']), m('Administrators', (int)$r['admins']), m('Disabled', (int)$r['disabled']),
        m('Active, unused for ' . $d . '+ days', (int)$r['stale']), m('Active, never logged in', (int)$r['never']), m('Locked now', (int)$r['locked']), m('With failed login attempts', (int)$r['failing']),
        m('Can delete data', $del), m('Multi-factor authentication', 'Not available')], $fi,
        [['title' => 'Accounts by role', 'columns' => [['h' => 'Role', 'k' => 'role'], ['h' => 'Accounts', 'k' => 'n', 'n' => 1], ['h' => 'Active', 'k' => 'act', 'n' => 1]], 'rows' => array_map(fn($x) => ['role' => $x['role'], 'n' => (int)$x['n'], 'act' => (int)$x['act']], $roles)],
         ['title' => 'Permissions granted', 'columns' => [['h' => 'Permission', 'k' => 'p'], ['h' => 'Accounts', 'k' => 'n', 'n' => 1]], 'rows' => [['p' => 'Create', 'n' => (int)$perm['c']], ['p' => 'Read', 'n' => (int)$perm['r']], ['p' => 'Update', 'n' => (int)$perm['u']], ['p' => 'Delete', 'n' => (int)$perm['d']]]]]);
}

// ===== E8  Audit trail of administrative actions ======================================================
function comp_e8(PDO $db, array $p): array {
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $acts = $db->query("SELECT action, count(*) AS n, count(*) FILTER (WHERE NOT success) AS failed FROM archive_audit_log
                         WHERE occurred_at::timestamp >= $F AND occurred_at::timestamp < $T GROUP BY action ORDER BY n DESC, action")->fetchAll(PDO::FETCH_ASSOC);
    $tot = array_sum(array_column($acts, 'n')); $fail = array_sum(array_column($acts, 'failed'));
    $who = (int)$db->query("SELECT count(DISTINCT performed_by) FROM archive_audit_log WHERE occurred_at::timestamp >= $F AND occurred_at::timestamp < $T")->fetchColumn();
    $fi = [$tot > 0 ? f('ok', "$tot archive actions were recorded with who, when, from which address and whether they succeeded.") : f('info', 'No archive actions were recorded in this period.'),
           f('attention', 'Changes to user accounts, detection rules and settings, and the deletion of alerts, are not recorded in an audit log in this version. Alert status changes and assignments are recorded in each alert\'s note trail.')];
    return comp_area('E8', [m('Archive actions recorded', $tot), m('Of which failed', (int)$fail), m('People who performed them', $who)], $fi,
        $acts ? [['title' => 'Archive actions in the period', 'columns' => [['h' => 'Action', 'k' => 'action'], ['h' => 'Count', 'k' => 'n', 'n' => 1], ['h' => 'Failed', 'k' => 'failed', 'n' => 1]], 'rows' => array_map(fn($a) => ['action' => $a['action'], 'n' => (int)$a['n'], 'failed' => (int)$a['failed']], $acts)]] : []);
}

// ===== E9  Time synchronisation =======================================================================
function comp_e9(): array {
    return comp_area('E9', [m('Clock synchronisation status', 'Not recorded')], [f('info', 'OpenSIEM stamps each log line with the time it arrives and keeps the hostname and time the source system wrote, but it does not record whether the clocks of the source systems or of the OpenSIEM server are synchronised. Evidence for this has to come from the time service itself (for example NTP or chrony monitoring).')], [], 'not_evidenced');
}

try {
    $db->exec("SET statement_timeout = 30000");
    $q = $_GET; if (empty($q['range'])) $q['range'] = '90d';
    $p = rpt_period($db, $q); $set = rpt_settings($db);
    $sample = max(1, min(50, (int)($_GET['sample'] ?? 10)));

    $areas = ['E1' => comp_e1($db, $p), 'E3' => comp_e3($db, $p), 'E4' => comp_e4($db, $p), 'E5' => comp_e5($db, $p, $set), 'E6' => comp_e6($db, $p, $sample),
              'E7' => comp_e7($db), 'E8' => comp_e8($db, $p), 'E9' => comp_e9()];

    // ---- each control gets an indicator drawn from the areas that support it ----
    $rank = ['gap' => 3, 'attention' => 2, 'ok' => 1];
    $controls = [];
    foreach (COMP_CONTROLS as $c) {
        [$fw, $id, $title, $map] = $c; $note = $c[4] ?? null; $linked = []; $direct = []; $supp = [];
        foreach ($map as $a => $strength) {
            $linked[] = ['id' => $a, 'title' => COMP_AREAS[$a]['title'], 'strength' => $strength, 'status' => $areas[$a]['status']];
            if ($strength === 'direct') $direct[] = $areas[$a]['status']; else $supp[] = $areas[$a]['status'];
        }
        $pool = array_filter($direct ?: $supp, fn($s) => isset($rank[$s]));
        if (!$linked || !array_filter(array_column($linked, 'status'), fn($s) => $s !== 'not_evidenced')) $status = 'not_evidenced';
        elseif (!$pool) $status = 'info';
        else { usort($pool, fn($a, $b) => $rank[$b] <=> $rank[$a]); $status = $pool[0]; }
        $controls[] = ['framework' => $fw, 'id' => $id, 'title' => $title, 'strength' => $direct ? 'direct' : ($supp ? 'supporting' : 'none'),
                       'status' => $status, 'areas' => $linked, 'note' => $note];
    }
    $summary = []; foreach ($controls as $c) { $summary[$c['framework']][$c['status']] = ($summary[$c['framework']][$c['status']] ?? 0) + 1; }

    $out = [
        'ok' => true, 'org' => $set['org_name'], 'generated_at' => $p['now'],
        'period' => ['range' => $p['range'], 'label' => $p['label'], 'from' => $p['from'], 'to' => $p['to'], 'days' => $p['days']],
        'frameworks' => COMP_FRAMEWORKS, 'areas' => array_values($areas), 'controls' => $controls, 'summary' => $summary,
        'limitations' => [
            'This report is evidence drawn from OpenSIEM\'s own records for the period shown. It does not assess whether any control is adequately designed or operating effectively, and it is not a statement of compliance.',
            'The mapping of controls to evidence is OpenSIEM\'s own judgement. Control identifiers were checked against the published frameworks, but titles are shortened; the standards themselves are the authority. Have your compliance lead or auditor review the mapping.',
            'Status indicators (ok, attention, gap) apply simple thresholds stated beside each finding. They are prompts for review, not conclusions.',
            'Controls marked "not evidenced" need evidence from outside OpenSIEM.',
            'Log volume and continuity come from an hourly roll-up that may trail live data by a few minutes. Severity of log lines, where mentioned, is estimated from keywords.',
        ],
    ];
    $out['report_id'] = hash('sha256', json_encode([$out['period'], $out['areas'], $out['controls']]));
    echo json_encode($out);

} catch (PDOException $e) {
    if ($e->getCode() === '57014') rpt_fail(408, 'The report took too long to build. Try a shorter period.');
    if ($e->getCode() === '42P01' || $e->getCode() === '42703') rpt_fail(500, 'Reporting is not set up yet. Run reports_migration.sql and start report_aggregate.py.');
    rpt_fail(500, $e->getMessage());
}
