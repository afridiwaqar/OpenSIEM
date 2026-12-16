<?php
// SOC operations report. Log-derived categories come only from report_hourly_cat;
// this endpoint never scans the raw message table.
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';

require_login();
require_perm('read');
header('Content-Type: application/json');

function soc_detail_case_sql(string $alias = 'a'): string {
    return "substring($alias.admin_note FROM '\"details\": *[{][^}]*\"case_name\": *\"([^\"]*)\"')";
}

function soc_rule_join(string $alias = 'a'): string {
    return "LEFT JOIN use_cases u ON u.case_id = $alias.use_case_id
             OR ($alias.use_case_id IS NULL AND u.case_name = " . soc_detail_case_sql($alias) . ")";
}

function soc_rows(PDO $db, string $sql): array {
    return $db->query($sql)->fetchAll(PDO::FETCH_ASSOC);
}

function soc_int($value): int { return (int)($value ?? 0); }
function soc_float($value): ?float { return $value === null ? null : (float)$value; }

$db = pdo();
try {
    $db->exec("SET statement_timeout = 30000");
    $period = rpt_period($db, $_GET);
    $settings = rpt_settings($db);
    $F = rpt_ts($period['from']);
    $T = rpt_ts($period['to']);
    $dayBucket = $period['bucket'];

    $headline = $db->query("SELECT count(*) AS alerts,
            count(*) FILTER (WHERE severity = 'critical') AS critical,
            count(*) FILTER (WHERE severity = 'high') AS high,
            count(*) FILTER (WHERE severity = 'mid') AS mid,
            count(*) FILTER (WHERE severity = 'low') AS low,
            count(*) FILTER (WHERE count > 1) AS recurring,
            count(*) FILTER (WHERE count <= 1) AS new_detections
        FROM alerts
        WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION)->fetch(PDO::FETCH_ASSOC);

    $byType = [];
    foreach (soc_rows($db, "SELECT alert_type, count(*) AS n FROM alerts
        WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . "
        GROUP BY alert_type ORDER BY n DESC, alert_type") as $row) {
        $byType[] = ['type' => $row['alert_type'], 'n' => soc_int($row['n'])];
    }

    $bySeverity = [];
    foreach (soc_rows($db, "SELECT severity, count(*) AS n FROM alerts
        WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . "
        GROUP BY severity ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'mid' THEN 2 ELSE 3 END") as $row) {
        $bySeverity[] = ['severity' => $row['severity'], 'n' => soc_int($row['n'])];
    }

    $trend = [];
    $trendSql = "WITH b AS (
            SELECT generate_series(date_trunc('$dayBucket', $F),
                date_trunc('$dayBucket', $T - interval '1 second'), interval '1 $dayBucket') AS bucket
        ), a AS (
            SELECT date_trunc('$dayBucket', created_at) AS bucket,
                   count(*) FILTER (WHERE severity = 'critical') AS critical,
                   count(*) FILTER (WHERE severity = 'high') AS high,
                   count(*) FILTER (WHERE severity = 'mid') AS mid,
                   count(*) FILTER (WHERE severity = 'low') AS low
            FROM alerts WHERE created_at >= $F AND created_at < $T AND " . RPT_DETECTION . "
            GROUP BY 1
        )
        SELECT b.bucket::date AS day, COALESCE(a.critical,0) AS critical, COALESCE(a.high,0) AS high,
               COALESCE(a.mid,0) AS mid, COALESCE(a.low,0) AS low
          FROM b LEFT JOIN a ON a.bucket = b.bucket ORDER BY b.bucket";
    foreach (soc_rows($db, $trendSql) as $row) {
        $trend[] = ['day' => $row['day'], 'critical' => soc_int($row['critical']), 'high' => soc_int($row['high']),
                    'mid' => soc_int($row['mid']), 'low' => soc_int($row['low'])];
    }

    $ackTarget = "(CASE a.severity" .
        implode('', array_map(fn($s) => " WHEN '$s' THEN " . (int)$settings['sla']['ack'][$s], RPT_SEVERITIES)) .
        " END) * interval '1 minute'";
    $heat = [];
    for ($dow = 0; $dow < 7; $dow++) for ($hour = 0; $hour < 24; $hour++)
        $heat[$dow][$hour] = ['alerts' => 0, 'late_ack' => 0];
    $heatSql = "SELECT EXTRACT(DOW FROM a.created_at)::int AS dow,
                       EXTRACT(HOUR FROM a.created_at)::int AS hour,
                       count(*) AS alerts,
                       count(*) FILTER (WHERE a.created_at + $ackTarget <= now()::timestamp
                           AND (COALESCE(a.first_ack_at::timestamp, a.acknowledged_time) IS NULL
                                OR COALESCE(a.first_ack_at::timestamp, a.acknowledged_time) > a.created_at + $ackTarget)) AS late_ack
                  FROM alerts a
                 WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
                 GROUP BY 1, 2";
    foreach (soc_rows($db, $heatSql) as $row) {
        $heat[(int)$row['dow']][(int)$row['hour']] = ['alerts' => soc_int($row['alerts']), 'late_ack' => soc_int($row['late_ack'])];
    }

    $ruleJoin = soc_rule_join('a');
    $ruleCte = "WITH rule_alerts AS (
            SELECT a.id, u.case_id AS rule_id, a.created_at, a.resolved_at, a.status, a.severity, a.count
              FROM alerts a $ruleJoin
             WHERE a.alert_type = 'correlation'
               AND (a.created_at >= $F AND a.created_at < $T
                    OR a.resolved_at >= $F AND a.resolved_at < $T
                    OR a.created_at >= now()::timestamp - interval '90 days'
                    OR EXISTS (SELECT 1 FROM alert_occurrences o
                                WHERE o.alert_id_fk = a.id AND o.occurred_at >= $F AND o.occurred_at < $T))
        )";
    $ruleSql = "$ruleCte,
        raised AS (
            SELECT rule_id, count(*) AS alert_n FROM rule_alerts
             WHERE created_at >= $F AND created_at < $T GROUP BY rule_id
        ),
        hits AS (
            SELECT r.rule_id, count(o.id) AS hit_n
              FROM alert_occurrences o JOIN rule_alerts r ON r.id = o.alert_id_fk
             WHERE o.occurred_at >= $F AND o.occurred_at < $T GROUP BY r.rule_id
        ),
        closed AS (
            SELECT rule_id, count(*) AS closed_n,
                   count(*) FILTER (WHERE status = 'false_positive') AS false_positive_n,
                   percentile_cont(0.5) WITHIN GROUP
                       (ORDER BY GREATEST(0, EXTRACT(EPOCH FROM (resolved_at - created_at)) / 60.0)) AS close_median
              FROM rule_alerts
             WHERE status IN ('resolved','false_positive') AND resolved_at >= $F AND resolved_at < $T
             GROUP BY rule_id
        ),
        recent AS (
            SELECT rule_id, count(*) AS alert_n FROM rule_alerts
             WHERE created_at >= now()::timestamp - interval '90 days' GROUP BY rule_id
        )
        SELECT u.case_id, u.case_name, u.time_window_seconds, u.cooldown_seconds,
               u.threshold_count, u.threshold_window_seconds,
               COALESCE(r.alert_n,0) AS alerts, COALESCE(h.hit_n,0) AS hits,
               COALESCE(c.closed_n,0) AS closed_n, COALESCE(c.false_positive_n,0) AS false_positive_n,
               CASE WHEN COALESCE(c.closed_n,0) >= 5
                    THEN round(100.0 * c.false_positive_n / c.closed_n, 1) END AS false_positive_pct,
               c.close_median, COALESCE(z.alert_n,0) AS alerts_90d
          FROM use_cases u
          LEFT JOIN raised r ON r.rule_id = u.case_id
          LEFT JOIN hits h ON h.rule_id = u.case_id
          LEFT JOIN closed c ON c.rule_id = u.case_id
          LEFT JOIN recent z ON z.rule_id = u.case_id
         ORDER BY alerts DESC, hits DESC, u.case_name";
    $rules = [];
    $volumeCounts = [];
    foreach (soc_rows($db, $ruleSql) as $row) {
        $alerts = soc_int($row['alerts']);
        if ($alerts > 0) $volumeCounts[] = $alerts;
        $rules[] = [
            'case_id' => soc_int($row['case_id']), 'name' => $row['case_name'],
            'alerts' => $alerts, 'hits' => soc_int($row['hits']),
            'closed_n' => soc_int($row['closed_n']), 'false_positive_n' => soc_int($row['false_positive_n']),
            'false_positive_pct' => soc_float($row['false_positive_pct']),
            'close_median_min' => soc_float($row['close_median']),
            'alerts_90d' => soc_int($row['alerts_90d']),
            'silent_90d' => soc_int($row['alerts_90d']) === 0,
            'time_window_seconds' => $row['time_window_seconds'] === null ? null : soc_int($row['time_window_seconds']),
            'cooldown_seconds' => $row['cooldown_seconds'] === null ? null : soc_int($row['cooldown_seconds']),
            'threshold_count' => $row['threshold_count'] === null ? null : soc_int($row['threshold_count']),
            'threshold_window_seconds' => $row['threshold_window_seconds'] === null ? null : soc_int($row['threshold_window_seconds']),
        ];
    }
    sort($volumeCounts, SORT_NUMERIC);
    $q75 = count($volumeCounts) ? $volumeCounts[(int)floor((count($volumeCounts) - 1) * 0.75)] : 0;
    foreach ($rules as &$rule) {
        $rule['noisy_candidate'] = $rule['alerts'] >= max(10, $q75)
            && $rule['closed_n'] >= 5 && $rule['false_positive_pct'] !== null && $rule['false_positive_pct'] >= 50;
    }
    unset($rule);

    $systemsSql = "WITH a AS (
            SELECT DISTINCT a.id, host(COALESCE(o.source_ip, a.source_ip)) AS ip, a.severity, a.count,
                   COALESCE(a.use_case_id::text, " . soc_detail_case_sql('a') . ", 'Unmapped') AS rule_key
              FROM alerts a LEFT JOIN alert_occurrences o ON o.alert_id_fk = a.id
                   AND o.occurred_at >= $F AND o.occurred_at < $T
             WHERE (a.created_at >= $F AND a.created_at < $T OR o.id IS NOT NULL)
               AND a." . RPT_DETECTION . " AND COALESCE(o.source_ip, a.source_ip) IS NOT NULL
        ), hits AS (
            SELECT host(COALESCE(o.source_ip, a.source_ip)) AS ip, count(*) AS hits
              FROM alert_occurrences o JOIN alerts a ON a.id = o.alert_id_fk
             WHERE o.occurred_at >= $F AND o.occurred_at < $T
               AND COALESCE(o.source_ip, a.source_ip) IS NOT NULL AND a." . RPT_DETECTION . "
             GROUP BY host(COALESCE(o.source_ip, a.source_ip))
        )
        SELECT a.ip, count(*) AS alerts, count(DISTINCT a.rule_key) AS rules,
               sum(a.count) AS recurrence, count(*) FILTER (WHERE a.severity = 'critical') AS critical,
               count(*) FILTER (WHERE a.severity = 'high') AS high, COALESCE(max(h.hits),0) AS hits
          FROM a LEFT JOIN hits h ON h.ip = a.ip
         GROUP BY a.ip ORDER BY alerts DESC, rules DESC, a.ip LIMIT 20";
    $affectedSystems = [];
    foreach (soc_rows($db, $systemsSql) as $row) {
        $affectedSystems[] = ['system' => $row['ip'], 'alerts' => soc_int($row['alerts']), 'rules' => soc_int($row['rules']),
            'recurrence' => soc_int($row['recurrence']), 'critical' => soc_int($row['critical']),
            'high' => soc_int($row['high']), 'hits' => soc_int($row['hits'])];
    }
    $repeatTargets = array_values(array_filter($affectedSystems, fn($r) => $r['alerts'] > 1));
    $multiRuleSystems = array_values(array_filter($affectedSystems, fn($r) => $r['rules'] > 1));

    $recurrenceSql = "SELECT a.id, a.severity, " . rpt_case_sql('a.admin_note') . " AS name,
                   host(a.source_ip) AS system, a.count AS recurrence, a.status, a.created_at,
                   count(o.id) FILTER (WHERE o.occurred_at >= $F AND o.occurred_at < $T) AS period_hits,
                   count(o.id) AS lifetime_hits
              FROM alerts a LEFT JOIN alert_occurrences o ON o.alert_id_fk = a.id
             WHERE (a.created_at >= $F AND a.created_at < $T
                    OR EXISTS (SELECT 1 FROM alert_occurrences x
                                WHERE x.alert_id_fk = a.id AND x.occurred_at >= $F AND x.occurred_at < $T))
               AND a." . RPT_DETECTION . "
             GROUP BY a.id ORDER BY a.count DESC, lifetime_hits DESC, a.id DESC LIMIT 20";
    $recurringAlerts = [];
    foreach (soc_rows($db, $recurrenceSql) as $row) {
        $recurringAlerts[] = ['id' => soc_int($row['id']), 'severity' => $row['severity'], 'name' => $row['name'],
            'system' => $row['system'], 'recurrence' => soc_int($row['recurrence']), 'status' => $row['status'],
            'created_at' => $row['created_at'], 'period_hits' => soc_int($row['period_hits']),
            'lifetime_hits' => soc_int($row['lifetime_hits'])];
    }

    $catF = "date_trunc('hour', $F)";
    $catT = $T;
    $authSql = "SELECT c.device_ip,
            sum(c.n) FILTER (WHERE c.category IN ('auth_failed','win_4625')) AS failed,
            sum(c.n) FILTER (WHERE c.category IN ('auth_success','win_4624')) AS successful,
            sum(c.n) FILTER (WHERE c.category = 'sudo') AS sudo,
            sum(c.n) FILTER (WHERE c.category IN ('privileged_logon','win_4672')) AS privileged
          FROM report_hourly_cat c
         WHERE c.hour >= $catF AND c.hour < $catT
         GROUP BY c.device_ip
        HAVING sum(c.n) FILTER (WHERE c.category IN ('auth_failed','auth_success','win_4625','win_4624','sudo','privileged_logon','win_4672')) > 0
         ORDER BY (COALESCE(sum(c.n) FILTER (WHERE c.category IN ('auth_failed','win_4625')),0)
                  + COALESCE(sum(c.n) FILTER (WHERE c.category IN ('auth_success','win_4624')),0)
                  + COALESCE(sum(c.n) FILTER (WHERE c.category = 'sudo'),0)
                  + COALESCE(sum(c.n) FILTER (WHERE c.category IN ('privileged_logon','win_4672')),0)) DESC
         LIMIT 30";
    $authSystems = [];
    foreach (soc_rows($db, $authSql) as $row) {
        $authSystems[] = ['system' => $row['device_ip'], 'failed' => soc_int($row['failed']),
            'successful' => soc_int($row['successful']), 'sudo' => soc_int($row['sudo']),
            'privileged' => soc_int($row['privileged'])];
    }

    $windowsCodes = ['win_4625','win_4624','win_4672','win_4720','win_4698','win_7045','win_1102'];
    $codeSql = "'" . implode("','", $windowsCodes) . "'";
    $windowsEvents = [];
    foreach (soc_rows($db, "SELECT c.category, rc.label, c.device_ip, sum(c.n) AS n
          FROM report_hourly_cat c JOIN report_categories rc ON rc.code = c.category
         WHERE c.hour >= $catF AND c.hour < $catT AND c.category IN ($codeSql)
         GROUP BY c.category, rc.label, c.device_ip
         ORDER BY n DESC, rc.label, c.device_ip LIMIT 100") as $row) {
        $windowsEvents[] = ['code' => $row['category'], 'event' => $row['label'], 'system' => $row['device_ip'], 'n' => soc_int($row['n'])];
    }
    $logCategories = [];
    foreach (soc_rows($db, "SELECT rc.code, rc.label, rc.pattern, sum(c.n) AS events,
                   count(DISTINCT c.device_ip) AS systems
              FROM report_categories rc LEFT JOIN report_hourly_cat c ON c.category = rc.code
                   AND c.hour >= $catF AND c.hour < $catT
             GROUP BY rc.code, rc.label, rc.pattern, rc.priority
             ORDER BY rc.priority, rc.label LIMIT 100") as $row) {
        $logCategories[] = ['code' => $row['code'], 'label' => $row['label'], 'pattern' => $row['pattern'],
            'events' => soc_int($row['events']), 'systems' => soc_int($row['systems'])];
    }

    $indicatorExpr = "substring(a.admin_note FROM '\"artifact\": *\"([^\"]*)\"')";
    $indicatorHitsSql = "WITH ih AS (
            SELECT a.id, " . $indicatorExpr . " AS indicator, host(COALESCE(o.source_ip, a.source_ip)) AS system
              FROM alert_occurrences o JOIN alerts a ON a.id = o.alert_id_fk
             WHERE a.alert_type = 'artifact' AND o.occurred_at >= $F AND o.occurred_at < $T
        )
        SELECT m.artifacts, m.severity, m.source_url, count(DISTINCT ih.id) AS alerts,
               count(*) AS hits, count(DISTINCT ih.system) FILTER (WHERE ih.system IS NOT NULL) AS systems
          FROM ih JOIN malicious_artifacts m ON lower(m.artifacts) = lower(ih.indicator)
         GROUP BY m.artifacts, m.severity, m.source_url
         ORDER BY hits DESC, alerts DESC, m.artifacts LIMIT 20";
    $indicators = [];
    foreach (soc_rows($db, $indicatorHitsSql) as $row) {
        $indicators[] = ['indicator' => $row['artifacts'], 'severity' => $row['severity'], 'feed' => $row['source_url'],
            'alerts' => soc_int($row['alerts']), 'hits' => soc_int($row['hits']), 'systems' => soc_int($row['systems'])];
    }
    $newIndicators = [];
    foreach (soc_rows($db, "SELECT artifacts, severity, source_url, added_at FROM malicious_artifacts
         WHERE added_at >= $F AND added_at < $T ORDER BY added_at DESC, artifacts LIMIT 100") as $row) {
        $newIndicators[] = ['indicator' => $row['artifacts'], 'severity' => $row['severity'],
            'feed' => $row['source_url'], 'added_at' => $row['added_at']];
    }
    $feedHits = [];
    foreach (soc_rows($db, "WITH ih AS (
            SELECT " . $indicatorExpr . " AS indicator
              FROM alert_occurrences o JOIN alerts a ON a.id = o.alert_id_fk
             WHERE a.alert_type = 'artifact' AND o.occurred_at >= $F AND o.occurred_at < $T
        )
        SELECT m.source_url AS feed, count(*) AS hits, count(DISTINCT ih.indicator) AS indicators
          FROM ih JOIN malicious_artifacts m ON lower(m.artifacts) = lower(ih.indicator)
         GROUP BY m.source_url ORDER BY hits DESC, m.source_url LIMIT 20") as $row) {
        $feedHits[] = ['feed' => $row['feed'], 'hits' => soc_int($row['hits']), 'indicators' => soc_int($row['indicators'])];
    }

    $tacticRows = [];
    foreach (soc_rows($db, "$ruleCte, activity AS (
            SELECT r.rule_id, count(DISTINCT r.id) FILTER (WHERE r.created_at >= $F AND r.created_at < $T) AS alerts,
                   count(o.id) AS hits
              FROM rule_alerts r LEFT JOIN alert_occurrences o ON o.alert_id_fk = r.id
                 AND o.occurred_at >= $F AND o.occurred_at < $T
             GROUP BY r.rule_id
        )
        SELECT u.case_id, u.case_name, m.tactic, m.technique,
               COALESCE(x.alerts,0) AS alerts, COALESCE(x.hits,0) AS hits
          FROM use_cases u LEFT JOIN rule_tactic_map m ON m.case_id = u.case_id
          LEFT JOIN activity x ON x.rule_id = u.case_id
         ORDER BY m.tactic NULLS LAST, u.case_name, m.technique") as $row) {
        $technique = $row['technique'];
        $techPath = $technique ? preg_replace('/\.(\d{3})$/', '/$1/', $technique) : '';
        $tacticRows[] = ['case_id' => soc_int($row['case_id']), 'rule' => $row['case_name'],
            'tactic' => $row['tactic'], 'technique' => $technique,
            'technique_url' => $technique ? 'https://attack.mitre.org/techniques/' . $techPath : null,
            'alerts' => soc_int($row['alerts']), 'hits' => soc_int($row['hits'])];
    }
    $mappedCases = [];
    $tacticCoverage = [];
    foreach ($tacticRows as $row) {
        if ($row['technique'] !== null) {
            $mappedCases[$row['case_id']] = true;
            if (!isset($tacticCoverage[$row['tactic']]['seen'][$row['case_id']])) {
                $tacticCoverage[$row['tactic']]['seen'][$row['case_id']] = true;
                $tacticCoverage[$row['tactic']]['rules'] = ($tacticCoverage[$row['tactic']]['rules'] ?? 0) + 1;
                $tacticCoverage[$row['tactic']]['alerts'] = ($tacticCoverage[$row['tactic']]['alerts'] ?? 0) + $row['alerts'];
                $tacticCoverage[$row['tactic']]['hits'] = ($tacticCoverage[$row['tactic']]['hits'] ?? 0) + $row['hits'];
            }
        }
    }
    foreach ($tacticCoverage as &$coverage) unset($coverage['seen']);
    unset($coverage);
    $mappedRuleCount = count($mappedCases);
    $ruleCount = count($rules);

    $anomalySql = "WITH systems AS (
            SELECT DISTINCT device_ip FROM report_hourly
             WHERE hour >= date_trunc('day', $F) - interval '7 days' AND hour < $T AND device_ip <> 'unknown'
        ), days AS (
            SELECT generate_series(date_trunc('day', $F) - interval '7 days',
                    date_trunc('day', $T - interval '1 second'), interval '1 day')::date AS day
        ), daily AS (
            SELECT h.device_ip, h.hour::date AS day, sum(h.events) AS events
              FROM report_hourly h
             WHERE h.hour >= date_trunc('day', $F) - interval '7 days' AND h.hour < $T
             GROUP BY h.device_ip, h.hour::date
        ), grid AS (
            SELECT s.device_ip, d.day, COALESCE(x.events,0) AS events
              FROM systems s CROSS JOIN days d
              LEFT JOIN daily x ON x.device_ip = s.device_ip AND x.day = d.day
        ), scored AS (
            SELECT device_ip, day, events,
                   avg(events) OVER (PARTITION BY device_ip ORDER BY day ROWS BETWEEN 7 PRECEDING AND 1 PRECEDING) AS baseline,
                   stddev_samp(events) OVER (PARTITION BY device_ip ORDER BY day ROWS BETWEEN 7 PRECEDING AND 1 PRECEDING) AS deviation,
                   count(*) OVER (PARTITION BY device_ip ORDER BY day ROWS BETWEEN 7 PRECEDING AND 1 PRECEDING) AS baseline_days
              FROM grid
        )
        SELECT device_ip, day, events, baseline, deviation, baseline_days
          FROM scored
         WHERE day >= $F::date AND day < date_trunc('day', now())::date AND baseline_days = 7
           AND (events >= baseline * 2 OR events <= baseline * 0.5)
           AND abs(events - baseline) >= GREATEST(3 * COALESCE(deviation,0), 20)
         ORDER BY abs(events - baseline) DESC LIMIT 30";
    $volumeAnomalies = [];
    foreach (soc_rows($db, $anomalySql) as $row) {
        $volumeAnomalies[] = ['system' => $row['device_ip'], 'day' => $row['day'], 'events' => soc_int($row['events']),
            'baseline' => round((float)$row['baseline'], 1), 'deviation' => $row['deviation'] === null ? null : round((float)$row['deviation'], 1),
            'baseline_days' => soc_int($row['baseline_days'])];
    }

    $notableAlerts = [];
    foreach (soc_rows($db, "SELECT a.id, a.severity, " . rpt_case_sql('a.admin_note') . " AS name,
                   host(a.source_ip) AS system, a.status, a.created_at
              FROM alerts a
             WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
             ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'mid' THEN 2 ELSE 3 END,
                      a.is_active DESC, a.created_at DESC, a.id DESC LIMIT 30") as $row) {
        $notableAlerts[] = ['id' => soc_int($row['id']), 'severity' => $row['severity'], 'name' => $row['name'],
            'system' => $row['system'], 'status' => $row['status'], 'created_at' => $row['created_at']];
    }

    $investigations = [];
    $seenInvestigationLinks = [];
    $addInvestigation = function (string $title, string $detail, string $href, string $kind) use (&$investigations, &$seenInvestigationLinks): void {
        if (count($investigations) < 10 && !isset($seenInvestigationLinks[$href])) {
            $seenInvestigationLinks[$href] = true;
            $investigations[] = ['title' => $title, 'detail' => $detail, 'href' => $href, 'kind' => $kind];
        }
    };
    foreach ($volumeAnomalies as $row) {
        $addInvestigation('Daily volume anomaly: ' . $row['system'],
            $row['day'] . ': ' . $row['events'] . ' events vs 7-day baseline ' . $row['baseline'],
            '/logs.html?system=' . rawurlencode($row['system']), 'volume');
    }
    foreach ($rules as $row) if ($row['noisy_candidate']) {
        $addInvestigation('Tuning candidate: ' . $row['name'],
            $row['alerts'] . ' alerts; ' . $row['false_positive_pct'] . '% false positives (' . $row['closed_n'] . ' closed)',
            '/logs.html?q=' . rawurlencode($row['name']), 'rule');
    }
    foreach ($repeatTargets as $row) {
        $addInvestigation('Repeat target: ' . $row['system'],
            $row['alerts'] . ' alerts across ' . $row['rules'] . ' rules',
            '/logs.html?system=' . rawurlencode($row['system']), 'system');
    }
    foreach ($indicators as $row) {
        $addInvestigation('Threat indicator: ' . $row['indicator'],
            $row['hits'] . ' hits on ' . $row['systems'] . ' system(s)',
            '/logs.html?q=' . rawurlencode($row['indicator']), 'indicator');
    }
    foreach ($recurringAlerts as $row) {
        if ($row['recurrence'] < 2) continue;
        $addInvestigation('Recurring alert: ' . $row['name'],
            'Alert #' . $row['id'] . ' has recurrence count ' . $row['recurrence'] . ' (' . $row['period_hits'] . ' period hits)',
            '/alerts.html?id=' . rawurlencode((string)$row['id']), 'alert');
    }
    foreach ($notableAlerts as $row) {
        $addInvestigation(ucfirst($row['severity']) . ' alert: ' . $row['name'],
            'Alert #' . $row['id'] . ($row['system'] ? ' on ' . $row['system'] : '') . ' · ' . $row['status'],
            '/alerts.html?id=' . rawurlencode((string)$row['id']), 'alert');
    }
    foreach ($rules as $row) if ($row['silent_90d']) {
        $addInvestigation('Silent rule review: ' . $row['name'],
            'No alerts recorded in the last 90 days; review whether the rule remains applicable.',
            '/logs.html?q=' . rawurlencode($row['name']), 'silent');
    }

    $state = [];
    foreach (soc_rows($db, "SELECT key,value FROM report_state
                              WHERE key IN ('hourly_cat_data_from','hourly_cat_data_to','hourly_updated_at')") as $row)
        $state[$row['key']] = $row['value'];
    $categoryCoverage = $state['hourly_cat_data_from'] ?? null;
    $categoryUntil = $state['hourly_cat_data_to'] ?? null;
    $categoryStartMissing = !$categoryCoverage || $categoryCoverage > $period['from'];
    $categoryBehind = !$categoryUntil || strtotime($categoryUntil) < strtotime($period['to']) - 900;
    $categoryState = [
        'covers_from' => $categoryCoverage ?: null,
        'covers_until' => $categoryUntil,
        'updated_at' => $state['hourly_updated_at'] ?? null,
        'partial' => $categoryStartMissing || $categoryBehind,
    ];

    $out = [
        'ok' => true, 'org' => $settings['org_name'], 'generated_at' => $period['now'],
        'period' => ['range' => $period['range'], 'label' => $period['label'], 'from' => $period['from'],
            'to' => $period['to'], 'prev_from' => $period['prev_from'], 'prev_to' => $period['prev_to'],
            'days' => $period['days']],
        'landscape' => [
            'alerts' => soc_int($headline['alerts']), 'new_detections' => soc_int($headline['new_detections']),
            'recurring_detections' => soc_int($headline['recurring']),
            'by_type' => $byType, 'by_severity' => $bySeverity, 'trend' => $trend,
            'heatmap' => array_values($heat),
        ],
        'rules' => $rules, 'affected_systems' => $affectedSystems, 'repeat_targets' => $repeatTargets,
        'multi_rule_systems' => $multiRuleSystems, 'recurring_alerts' => $recurringAlerts,
        'auth' => ['by_system' => $authSystems], 'windows_events' => $windowsEvents, 'log_categories' => $logCategories,
        'indicators' => ['top' => $indicators, 'new' => $newIndicators, 'by_feed' => $feedHits],
        'attack' => ['rules' => $tacticRows, 'coverage' => $tacticCoverage,
            'mapped_rules' => $mappedRuleCount, 'total_rules' => $ruleCount],
        'volume_anomalies' => $volumeAnomalies, 'investigations' => $investigations,
        'category_coverage' => $categoryState,
        'definitions' => ['noisy_rule_min_alerts' => max(10, $q75), 'noisy_rule_min_closed' => 5,
            'noisy_rule_min_false_positive_pct' => 50, 'volume_anomaly_min_deviation' => 3,
            'volume_anomaly_min_delta' => 20, 'category_percentages_min_n' => 5],
    ];
    echo json_encode($out);
} catch (PDOException $e) {
    if ($e->getCode() === '57014') rpt_fail(408, 'The SOC report took too long to build. Try a shorter period.');
    if ($e->getCode() === '42P01' || $e->getCode() === '42703')
        rpt_fail(500, 'SOC reporting is not set up yet. Run reports_migration.sql and rebuild report categories as needed.');
    rpt_fail(500, $e->getMessage());
}
