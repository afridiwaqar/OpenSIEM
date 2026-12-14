<?php
// /var/www/chronicler/api/reports/executive.php
// Executive security summary. GET ?range=7d|30d|90d|this_month|last_month|custom [&from=YYYY-MM-DD&to=YYYY-MM-DD]
// Every figure is computed from alerts / alert_occurrences / watcher_health / report_hourly:
// the message table is never touched, so this stays fast however large it grows.
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';

require_login();
require_perm('read');
header('Content-Type: application/json');

$db = pdo();

// ---- one period's headline numbers (cohort = alerts RAISED in the period) ---------------------------
function rpt_block(PDO $db, string $from, string $to): array {
    $F = rpt_ts($from); $T = rpt_ts($to);
    $x = "SELECT severity, status, is_active, created_at, " . RPT_ACK_TS . " AS ack_ts, " . RPT_CLOSE_TS . " AS close_ts
            FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION;
    $r = $db->query("WITH x AS ($x), m AS (SELECT *, " . rpt_min('ack_ts', 'created_at') . " AS mtta,
                                                      " . rpt_min('close_ts', 'created_at') . " AS mttc FROM x)
        SELECT count(*) AS raised,
               count(*) FILTER (WHERE severity = 'critical') AS critical,
               count(*) FILTER (WHERE severity = 'high')     AS high,
               count(*) FILTER (WHERE severity = 'mid')      AS mid,
               count(*) FILTER (WHERE severity = 'low')      AS low,
               count(ack_ts)   AS acked,
               avg(mtta)       AS mtta_mean,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY mtta) AS mtta_median,
               count(close_ts) AS closed,
               count(*) FILTER (WHERE status = 'resolved')       AS resolved,
               count(*) FILTER (WHERE status = 'false_positive') AS false_positive,
               avg(mttc)       AS mttc_mean,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY mttc) AS mttc_median
          FROM m")->fetch(PDO::FETCH_ASSOC);

    $closedInPeriod = (int)$db->query("SELECT count(*) FROM alerts WHERE " . RPT_DETECTION . "
        AND status IN ('resolved','false_positive') AND resolved_at::timestamp >= $F AND resolved_at::timestamp < $T")->fetchColumn();
    $hits = (int)$db->query("SELECT count(*) FROM alert_occurrences o JOIN alerts a ON a.id = o.alert_id_fk
        WHERE o.occurred_at >= $F AND o.occurred_at < $T AND a." . RPT_DETECTION)->fetchColumn();
    $events = (int)$db->query("SELECT COALESCE(sum(events), 0) FROM report_hourly
        WHERE hour >= date_trunc('hour', $F) AND hour < $T")->fetchColumn();
    $offline = (int)$db->query("SELECT count(*) FROM alerts WHERE alert_type = 'watcher_health'
        AND created_at >= $F AND created_at < $T AND admin_note LIKE '%Watcher offline%'")->fetchColumn();
    $r['closed_in_period'] = $closedInPeriod; $r['hits'] = $hits; $r['events'] = $events; $r['offline_incidents'] = $offline;
    return array_map(fn($v) => $v === null ? null : (is_numeric($v) ? $v + 0 : $v), $r);
}

function rpt_kpi($now, $prev, int $dec = 0): array {
    $v = $now === null ? null : round((float)$now, $dec);
    $p = $prev === null ? null : round((float)$prev, $dec);
    return ['v' => $v, 'prev' => $p, 'change_pct' => rpt_pct_change($now, $prev)];
}

try {
    $db->exec("SET statement_timeout = 30000");
    $p   = rpt_period($db, $_GET);
    $set = rpt_settings($db);
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $cur = rpt_block($db, $p['from'], $p['to']);
    $prv = rpt_block($db, $p['prev_from'], $p['prev_to']);

    // ---- state right now (not period-bound) ----------------------------------------------------
    $open = array_fill_keys(RPT_SEVERITIES, 0); $unacked = 0; $oldest = null;
    foreach ($db->query("SELECT severity, count(*) FILTER (WHERE is_active) AS open_n,
                                count(*) FILTER (WHERE is_active AND first_ack_at IS NULL AND acknowledged_time IS NULL) AS unacked,
                                min(created_at) FILTER (WHERE is_active AND first_ack_at IS NULL AND acknowledged_time IS NULL) AS oldest
                           FROM alerts WHERE " . RPT_DETECTION . " GROUP BY severity")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        if (isset($open[$r['severity']])) $open[$r['severity']] = (int)$r['open_n'];
        $unacked += (int)$r['unacked'];
        if ($r['oldest'] !== null && ($oldest === null || $r['oldest'] < $oldest)) $oldest = $r['oldest'];
    }
    $oldestMin = $oldest ? (int)$db->query("SELECT EXTRACT(EPOCH FROM (now()::timestamp - CAST('$oldest' AS timestamp))) / 60")->fetchColumn() : null;

    $w = $db->query("SELECT source_ip, client_name, is_online FROM watcher_health ORDER BY source_ip")->fetchAll(PDO::FETCH_ASSOC);
    $offlineNow = array_values(array_map(fn($r) => ['ip' => $r['source_ip'], 'name' => $r['client_name'] ?: ''],
                                         array_filter($w, fn($r) => !$r['is_online'])));

    // ---- trend: alerts and log volume per day (or week) -----------------------------------------
    $u = $p['bucket'];                                         // 'day' | 'week' (constant, never user input)
    $trend = [];
    foreach ($db->query("WITH b AS (SELECT generate_series(date_trunc('$u', $F), date_trunc('$u', $T - interval '1 second'), interval '1 $u') AS d),
              a AS (SELECT date_trunc('$u', created_at) AS d,
                           count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high,
                           count(*) FILTER (WHERE severity = 'mid') AS mid, count(*) FILTER (WHERE severity = 'low') AS low
                      FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . " GROUP BY 1),
              e AS (SELECT date_trunc('$u', hour) AS d, sum(events) AS events FROM report_hourly
                     WHERE hour >= date_trunc('hour', $F) AND hour < $T GROUP BY 1)
         SELECT b.d::date AS day, COALESCE(a.critical,0) AS critical, COALESCE(a.high,0) AS high, COALESCE(a.mid,0) AS mid,
                COALESCE(a.low,0) AS low, COALESCE(e.events,0) AS events
           FROM b LEFT JOIN a ON a.d = b.d LEFT JOIN e ON e.d = b.d ORDER BY b.d")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $trend[] = ['day' => $r['day'], 'critical' => (int)$r['critical'], 'high' => (int)$r['high'], 'mid' => (int)$r['mid'],
                    'low' => (int)$r['low'], 'events' => (int)$r['events']];
    }

    // ---- most frequent detections ---------------------------------------------------------------
    $topRules = [];
    foreach ($db->query("SELECT " . rpt_case_sql('a.admin_note') . " AS name, count(DISTINCT a.id) AS alerts, count(o.id) AS hits,
              min(CASE a.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'mid' THEN 3 ELSE 4 END) AS sev_rank
         FROM alerts a LEFT JOIN alert_occurrences o ON o.alert_id_fk = a.id AND o.occurred_at >= $F AND o.occurred_at < $T
        WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
        GROUP BY 1 ORDER BY alerts DESC, hits DESC, name ASC LIMIT 10")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $topRules[] = ['name' => $r['name'], 'alerts' => (int)$r['alerts'], 'hits' => (int)$r['hits'],
                       'severity' => RPT_SEVERITIES[(int)$r['sev_rank'] - 1] ?? 'low'];
    }

    // ---- most affected systems ------------------------------------------------------------------
    $evByIp = [];
    foreach ($db->query("SELECT device_ip, sum(events) AS n FROM report_hourly
                          WHERE hour >= date_trunc('hour', $F) AND hour < $T GROUP BY 1")->fetchAll(PDO::FETCH_ASSOC) as $r) $evByIp[$r['device_ip']] = (int)$r['n'];
    $nameByIp = []; foreach ($w as $r) if ($r['client_name']) $nameByIp[$r['source_ip']] = $r['client_name'];
    $hasIdx = rpt_has_device_index($db);
    $hostStmt = $hasIdx ? $db->prepare("SELECT NULLIF(NULLIF(device_name, ''), 'Unknown') FROM device
                                         WHERE device_ip = :ip AND device_id > 0 ORDER BY device_id DESC LIMIT 1") : null;
    $topSystems = [];
    foreach ($db->query("SELECT host(source_ip) AS ip, count(*) AS alerts,
              count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high,
              count(*) FILTER (WHERE severity = 'mid') AS mid, count(*) FILTER (WHERE severity = 'low') AS low
         FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . " AND source_ip IS NOT NULL
        GROUP BY host(source_ip) ORDER BY alerts DESC, critical DESC, host(source_ip) ASC LIMIT 10")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $host = $nameByIp[$r['ip']] ?? '';
        if ($host === '' && $hostStmt) { $hostStmt->execute([':ip' => $r['ip']]); $host = (string)($hostStmt->fetchColumn() ?: ''); }
        $topSystems[] = ['ip' => $r['ip'], 'host' => $host, 'alerts' => (int)$r['alerts'], 'critical' => (int)$r['critical'],
                         'high' => (int)$r['high'], 'mid' => (int)$r['mid'], 'low' => (int)$r['low'], 'events' => $evByIp[$r['ip']] ?? 0];
    }
    $unattributed = (int)$db->query("SELECT count(*) FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . " AND source_ip IS NULL")->fetchColumn();

    // ---- response performance: by severity, against the SLA targets ------------------------------
    $tgt = function (string $kind) use ($set) {
        $c = ''; foreach (RPT_SEVERITIES as $s) $c .= " WHEN '$s' THEN " . (int)$set['sla'][$kind][$s];
        return "(CASE severity $c END) * interval '1 minute'";
    };
    $ackT = $tgt('ack'); $resT = $tgt('resolve');
    $bySev = []; $tot = ['ack_e' => 0, 'ack_m' => 0, 'res_e' => 0, 'res_m' => 0];
    $rowsSev = $db->query("WITH x AS (SELECT severity, created_at, " . RPT_ACK_TS . " AS ack_ts, " . RPT_CLOSE_TS . " AS close_ts
                                        FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . ")
        SELECT severity, count(*) AS n, count(ack_ts) AS acked, count(close_ts) AS closed,
               avg(" . rpt_min('ack_ts', 'created_at') . ") AS mtta, avg(" . rpt_min('close_ts', 'created_at') . ") AS mttc,
               count(*) FILTER (WHERE ack_ts IS NOT NULL OR created_at + $ackT <= now()::timestamp) AS ack_e,
               count(*) FILTER (WHERE ack_ts IS NOT NULL AND ack_ts <= created_at + $ackT)           AS ack_m,
               count(*) FILTER (WHERE close_ts IS NOT NULL OR created_at + $resT <= now()::timestamp) AS res_e,
               count(*) FILTER (WHERE close_ts IS NOT NULL AND close_ts <= created_at + $resT)        AS res_m
          FROM x GROUP BY severity")->fetchAll(PDO::FETCH_ASSOC);
    $idx = []; foreach ($rowsSev as $r) $idx[$r['severity']] = $r;
    foreach (RPT_SEVERITIES as $s) {
        $r = $idx[$s] ?? null;
        $bySev[] = ['severity' => $s, 'alerts' => (int)($r['n'] ?? 0), 'acked' => (int)($r['acked'] ?? 0), 'closed' => (int)($r['closed'] ?? 0),
                    'mtta_min' => rpt_round($r['mtta'] ?? null), 'mttc_min' => rpt_round($r['mttc'] ?? null),
                    'ack_target_min' => $set['sla']['ack'][$s], 'resolve_target_min' => $set['sla']['resolve'][$s],
                    'ack_sla_pct' => ($r && (int)$r['ack_e'] > 0) ? round(100 * $r['ack_m'] / $r['ack_e'], 1) : null,
                    'resolve_sla_pct' => ($r && (int)$r['res_e'] > 0) ? round(100 * $r['res_m'] / $r['res_e'], 1) : null];
        if ($r) { $tot['ack_e'] += (int)$r['ack_e']; $tot['ack_m'] += (int)$r['ack_m']; $tot['res_e'] += (int)$r['res_e']; $tot['res_m'] += (int)$r['res_m']; }
    }
    $slaAck = $tot['ack_e'] > 0 ? round(100 * $tot['ack_m'] / $tot['ack_e'], 1) : null;
    $slaRes = $tot['res_e'] > 0 ? round(100 * $tot['res_m'] / $tot['res_e'], 1) : null;

    $byAnalyst = [];
    foreach ($db->query("SELECT l.username, count(*) AS assigned,
              count(*) FILTER (WHERE a.status IN ('resolved','false_positive')) AS closed, count(*) FILTER (WHERE a.is_active) AS open_n,
              avg(" . rpt_min('a.first_ack_at::timestamp', 'a.assigned_at::timestamp') . ") AS mtta,
              avg(" . rpt_min('(CASE WHEN a.status IN (\'resolved\',\'false_positive\') THEN a.resolved_at::timestamp END)', 'a.assigned_at::timestamp') . ") AS mttc
         FROM alerts a JOIN login l ON l.user_id = a.assigned_to
        WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
        GROUP BY l.username ORDER BY assigned DESC, l.username ASC")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $byAnalyst[] = ['username' => $r['username'], 'assigned' => (int)$r['assigned'], 'closed' => (int)$r['closed'], 'open' => (int)$r['open_n'],
                        'mtta_min' => rpt_round($r['mtta']), 'mttc_min' => rpt_round($r['mttc'])];
    }

    // ---- notable incidents -----------------------------------------------------------------------
    $notable = [];
    foreach ($db->query("SELECT a.id, a.severity, " . rpt_case_sql('a.admin_note') . " AS name, host(a.source_ip) AS ip, a.created_at, a.status, a.is_active,
              l.username, " . rpt_min(RPT_CLOSE_TS, 'a.created_at') . " AS mttc
         FROM alerts a LEFT JOIN login l ON l.user_id = a.assigned_to
        WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . " AND a.severity IN ('critical','high')
        ORDER BY CASE a.severity WHEN 'critical' THEN 0 ELSE 1 END, a.is_active DESC, a.created_at DESC, a.id DESC LIMIT 10")->fetchAll(PDO::FETCH_ASSOC) as $r) {
        $notable[] = ['id' => (int)$r['id'], 'severity' => $r['severity'], 'name' => $r['name'], 'ip' => $r['ip'], 'created_at' => $r['created_at'],
                      'status' => $r['status'], 'open' => (bool)$r['is_active'], 'assignee' => $r['username'], 'minutes_to_close' => rpt_round($r['mttc'])];
    }

    // ---- freshness of the log-volume roll-up -----------------------------------------------------
    $st = []; foreach ($db->query("SELECT key, value FROM report_state")->fetchAll(PDO::FETCH_ASSOC) as $r) $st[$r['key']] = $r['value'];
    $stale = isset($st['hourly_data_to']) ? (int)$db->query("SELECT EXTRACT(EPOCH FROM (now()::timestamp - CAST('" . substr($st['hourly_data_to'], 0, 19) . "' AS timestamp))) / 60")->fetchColumn() : null;

    $kpis = [
        'alerts_raised'     => rpt_kpi($cur['raised'], $prv['raised']),
        'critical_high'     => rpt_kpi($cur['critical'] + $cur['high'], $prv['critical'] + $prv['high']),
        'closed_in_period'  => rpt_kpi($cur['closed_in_period'], $prv['closed_in_period']),
        'false_positives'   => rpt_kpi($cur['false_positive'], $prv['false_positive']),
        'false_positive_rate_pct' => rpt_kpi($cur['closed'] > 0 ? 100 * $cur['false_positive'] / $cur['closed'] : null,
                                            $prv['closed'] > 0 ? 100 * $prv['false_positive'] / $prv['closed'] : null, 1),
        'mtta_min'          => rpt_kpi($cur['mtta_mean'], $prv['mtta_mean'], 1),
        'mtta_median_min'   => rpt_kpi($cur['mtta_median'], $prv['mtta_median'], 1),
        'mttc_min'          => rpt_kpi($cur['mttc_mean'], $prv['mttc_mean'], 1),
        'mttc_median_min'   => rpt_kpi($cur['mttc_median'], $prv['mttc_median'], 1),
        'alert_hits'        => rpt_kpi($cur['hits'], $prv['hits']),
        'events'            => rpt_kpi($cur['events'], $prv['events']),
        'offline_incidents' => rpt_kpi($cur['offline_incidents'], $prv['offline_incidents']),
    ];
    $now = [
        'open_by_severity' => $open, 'open_total' => array_sum($open), 'unacknowledged' => $unacked, 'oldest_unacknowledged_min' => $oldestMin,
        'systems_monitored' => count($w), 'systems_offline' => $offlineNow,
    ];
    $sev = ['critical' => (int)$cur['critical'], 'high' => (int)$cur['high'], 'mid' => (int)$cur['mid'], 'low' => (int)$cur['low']];
    $out = [
        'ok' => true, 'org' => $set['org_name'], 'generated_at' => $p['now'],
        'period' => ['range' => $p['range'], 'label' => $p['label'], 'from' => $p['from'], 'to' => $p['to'],
                     'prev_from' => $p['prev_from'], 'prev_to' => $p['prev_to'], 'days' => $p['days'], 'bucket' => $p['bucket']],
        'kpis' => $kpis, 'by_severity' => $sev, 'now' => $now, 'trend' => $trend, 'top_rules' => $topRules,
        'top_systems' => $topSystems, 'unattributed_alerts' => $unattributed,
        'response' => ['sla_ack_pct' => $slaAck, 'sla_resolve_pct' => $slaRes, 'by_severity' => $bySev, 'by_analyst' => $byAnalyst],
        'notable' => $notable,
        'data' => ['events_available' => ($cur['events'] > 0 || $prv['events'] > 0), 'rollup_updated_at' => $st['hourly_updated_at'] ?? null,
                   'rollup_covers_until' => $st['hourly_data_to'] ?? null, 'rollup_minutes_behind' => $stale],
    ];
    $out['observations'] = rpt_observations($out);
    echo json_encode($out);

} catch (PDOException $e) {
    if ($e->getCode() === '57014') rpt_fail(408, 'The report took too long to build. Try a shorter period.');
    if ($e->getCode() === '42P01' || $e->getCode() === '42703') rpt_fail(500, 'Reporting is not set up yet. Run reports_migration.sql and start report_aggregate.py.');
    rpt_fail(500, $e->getMessage());
}

// ---- plain-language findings, generated from the numbers above (rules, not guesswork) ---------------
function rpt_fmt_min($m): string {
    if ($m === null) return 'n/a';
    $m = (float)$m;
    if ($m < 60) return round($m) . ' min';
    if ($m < 1440) return round($m / 60, 1) . ' h';
    return round($m / 1440, 1) . ' days';
}
function rpt_observations(array $d): array {
    $o = []; $k = $d['kpis']; $add = function (string $level, string $text) use (&$o) { $o[] = ['level' => $level, 'text' => $text]; };

    $r = $k['alerts_raised'];
    if ($r['v'] == 0) $add('good', 'No security alerts were raised in this period.');
    elseif ($r['prev'] !== null && $r['change_pct'] !== null && abs($r['change_pct']) >= 10)
        $add($r['change_pct'] > 0 ? 'warn' : 'good', sprintf('Alerts raised %s %s%% compared with the previous period (%d vs %d).',
             $r['change_pct'] > 0 ? 'increased by' : 'decreased by', abs($r['change_pct']), $r['v'], $r['prev']));
    else $add('info', sprintf('%d alerts were raised, in line with the previous period (%d).', $r['v'], (int)$r['prev']));

    $s = $d['by_severity'];
    if ($s['critical'] + $s['high'] > 0)
        $add($s['critical'] > 0 ? 'warn' : 'info', sprintf('%d critical and %d high-severity alerts were raised.', $s['critical'], $s['high']));

    $n = $d['now'];
    $openCH = $n['open_by_severity']['critical'] + $n['open_by_severity']['high'];
    if ($openCH > 0) $add('bad', sprintf('%d critical or high-severity alert%s still open right now.', $openCH, $openCH == 1 ? ' is' : 's are'));
    if ($n['unacknowledged'] > 0)
        $add('warn', sprintf('%d alert%s not yet acknowledged; the oldest has waited %s.', $n['unacknowledged'], $n['unacknowledged'] == 1 ? ' is' : 's are', rpt_fmt_min($n['oldest_unacknowledged_min'])));

    $sla = $d['response']['sla_ack_pct'];
    if ($sla !== null) $add($sla >= 90 ? 'good' : ($sla >= 70 ? 'info' : 'bad'), sprintf('%s%% of alerts met their acknowledgement target.', $sla));
    foreach ($d['response']['by_severity'] as $b) if ($b['severity'] === 'critical' && $b['ack_sla_pct'] !== null && $b['alerts'] > 0)
        $add($b['ack_sla_pct'] >= 90 ? 'good' : 'warn', sprintf('%s%% of critical alerts were acknowledged within %d minutes.', $b['ack_sla_pct'], $b['ack_target_min']));

    $m = $k['mtta_min'];
    if ($m['v'] !== null && $m['prev'] !== null && $m['change_pct'] !== null && abs($m['change_pct']) >= 20)
        $add($m['change_pct'] > 0 ? 'warn' : 'good', sprintf('Average time to acknowledge %s to %s (was %s).', $m['change_pct'] > 0 ? 'rose' : 'fell', rpt_fmt_min($m['v']), rpt_fmt_min($m['prev'])));

    $fp = $k['false_positive_rate_pct'];
    if ($fp['v'] !== null && $fp['v'] >= 25) $add('warn', sprintf('%s%% of closed alerts were false positives, which suggests some rules need tuning.', $fp['v']));

    if (count($n['systems_offline']) > 0) {
        $names = array_map(fn($x) => $x['name'] ?: $x['ip'], array_slice($n['systems_offline'], 0, 5));
        $add('bad', sprintf('%d of %d monitored systems are offline: %s%s.', count($n['systems_offline']), $n['systems_monitored'], implode(', ', $names), count($n['systems_offline']) > 5 ? ' and others' : ''));
    }
    if ($k['offline_incidents']['v'] > 0) $add('info', sprintf('%d system outage%s detected in the period.', $k['offline_incidents']['v'], $k['offline_incidents']['v'] == 1 ? ' was' : 's were'));
    if ($d['top_rules']) $add('info', sprintf('The most frequent detection was "%s" (%d alerts).', $d['top_rules'][0]['name'], $d['top_rules'][0]['alerts']));
    if ($d['unattributed_alerts'] > 0) $add('info', sprintf('%d alert%s from distributed-attack rules cannot be tied to a single system.', $d['unattributed_alerts'], $d['unattributed_alerts'] == 1 ? '' : 's'));

    $dt = $d['data'];
    if (!$dt['events_available']) $add('warn', 'Log volume statistics are not available yet: the report aggregation job has not run for this period.');
    elseif ($dt['rollup_minutes_behind'] !== null && $dt['rollup_minutes_behind'] > 120) $add('warn', sprintf('Log volume statistics are %s behind: check that the aggregation job is running.', rpt_fmt_min($dt['rollup_minutes_behind'])));
    return $o;
}
