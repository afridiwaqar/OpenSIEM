<?php
// Analyst performance and workload report. Workload counts assignment activity in [from, to).
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';

require_login();
require_perm('read');
header('Content-Type: application/json');

const AN_SYSTEM_NOTE = "^(Status changed to|Alert assigned to|Alert unassigned)";

function an_pct($num, $den): ?float {
    return (int)$den >= 5 ? round(100 * (float)$num / (int)$den, 1) : null;
}

function an_period_summary(PDO $db, string $from, string $to, array $set): array {
    $F = rpt_ts($from); $T = rpt_ts($to);
    $ackTarget = "(CASE severity WHEN 'critical' THEN " . (int)$set['sla']['ack']['critical'] .
        " WHEN 'high' THEN " . (int)$set['sla']['ack']['high'] . " WHEN 'mid' THEN " . (int)$set['sla']['ack']['mid'] .
        " WHEN 'low' THEN " . (int)$set['sla']['ack']['low'] . " END) * interval '1 minute'";
    $r = $db->query("WITH x AS (
            SELECT a.id, a.severity, a.created_at, " . RPT_ACK_TS . " AS ack_ts, " . RPT_CLOSE_TS . " AS close_ts
              FROM alerts a WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
        ), m AS (
            SELECT *, " . rpt_min('ack_ts', 'created_at') . " AS ack_min,
                         " . rpt_min('close_ts', 'created_at') . " AS close_min
              FROM x
        ), handled AS (
            SELECT count(DISTINCT e.alert_id) AS n FROM alert_events e JOIN alerts a ON a.id = e.alert_id
             WHERE e.happened_at >= $F AND e.happened_at < $T
               AND e.kind IN ('assigned','acknowledged','resolved','false_positive','reopened')
               AND a." . RPT_DETECTION . "
        )
        SELECT (SELECT count(*) FROM m) AS raised,
               (SELECT n FROM handled) AS handled,
               count(ack_min) AS ack_n,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_min) AS ack_median,
               count(close_min) AS close_n,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY close_min) AS close_median,
               count(*) FILTER (WHERE ack_ts IS NOT NULL OR created_at + $ackTarget <= $T) AS target_n,
               count(*) FILTER (WHERE ack_ts IS NOT NULL AND ack_ts <= created_at + $ackTarget) AS target_met
          FROM m")->fetch(PDO::FETCH_ASSOC);
    $backlog = (int)$db->query("WITH first_change AS (
            SELECT DISTINCT ON (alert_id) alert_id, kind FROM alert_events
             WHERE happened_at >= $T AND kind IN ('resolved','false_positive','reopened')
             ORDER BY alert_id, happened_at
        )
        SELECT count(*) FROM alerts a LEFT JOIN first_change e ON e.alert_id = a.id
         WHERE a.created_at < $T AND a." . RPT_DETECTION . "
           AND CASE WHEN e.kind IN ('resolved','false_positive') THEN true
                    WHEN e.kind = 'reopened' THEN false ELSE a.is_active END")->fetchColumn();
    return [
        'alerts_handled' => ['value' => (int)$r['handled'], 'n' => (int)$r['handled']],
        'share_inside_target_pct' => ['value' => an_pct($r['target_met'], $r['target_n']), 'n' => (int)$r['target_n']],
        'median_ack_minutes' => ['value' => rpt_round($r['ack_median']), 'n' => (int)$r['ack_n']],
        'median_close_minutes' => ['value' => rpt_round($r['close_median']), 'n' => (int)$r['close_n']],
        'backlog' => ['value' => $backlog, 'n' => $backlog],
    ];
}

try {
    $db = pdo();
    $db->exec('SET statement_timeout = 30000');
    $me = current_user();
    $userId = (int)($me['user_id'] ?? 0);
    $isAdmin = ($me['role'] ?? '') === 'admin';
    if (!$isAdmin && ($me['role'] ?? '') !== 'analyst') rpt_fail(403, 'Only analysts and administrators can access this report');

    $q = $_GET;
    if (!$isAdmin) {
        if (($q['user'] ?? '') !== 'me') rpt_fail(403, 'Analysts may view only their own report (?user=me)');
        $focusId = $userId;
    } elseif (isset($q['user']) && $q['user'] !== '' && $q['user'] !== 'all') {
        $focusId = $q['user'] === 'me' ? $userId : filter_var($q['user'], FILTER_VALIDATE_INT);
        if (!$focusId || $focusId < 1) rpt_fail(400, 'Invalid user');
    } else {
        $focusId = null;
    }

    $p = rpt_period($db, $q);
    $set = rpt_settings($db);
    $F = rpt_ts($p['from']); $T = rpt_ts($p['to']);
    $ackTarget = "(CASE x.severity WHEN 'critical' THEN " . (int)$set['sla']['ack']['critical'] .
        " WHEN 'high' THEN " . (int)$set['sla']['ack']['high'] . " WHEN 'mid' THEN " . (int)$set['sla']['ack']['mid'] .
        " WHEN 'low' THEN " . (int)$set['sla']['ack']['low'] . " END) * interval '1 minute'";
    $resolveTarget = "(CASE x.severity WHEN 'critical' THEN " . (int)$set['sla']['resolve']['critical'] .
        " WHEN 'high' THEN " . (int)$set['sla']['resolve']['high'] . " WHEN 'mid' THEN " . (int)$set['sla']['resolve']['mid'] .
        " WHEN 'low' THEN " . (int)$set['sla']['resolve']['low'] . " END) * interval '1 minute'";

    $team = null;
    if ($isAdmin && $focusId === null) {
        $cur = an_period_summary($db, $p['from'], $p['to'], $set);
        $prev = an_period_summary($db, $p['prev_from'], $p['prev_to'], $set);
        $team = [];
        foreach ($cur as $key => $metric) {
            $metric['previous'] = $prev[$key]['value'];
            $metric['change'] = $metric['value'] !== null && $metric['previous'] !== null
                ? ($metric['value'] - $metric['previous']) : null;
            $team[$key] = $metric;
        }
    }

    $params = [];
    $userClause = '';
    if ($focusId !== null) { $userClause = ' AND e.to_user_id = :uid'; $params[':uid'] = $focusId; }
    $memberClause = $focusId === null ? '' : ' AND l.user_id = :focused_uid';
    $rowsStmt = $db->prepare("WITH assignments AS (
            SELECT e.alert_id, e.to_user_id AS user_id, e.happened_at AS assigned_at,
                   next_assignment.next_assigned_at,
                   a.severity, a.status, a.is_active, a.assigned_to, a.created_at,
                   a.first_ack_at, a.acknowledged_time, a.resolved_at
              FROM alert_events e JOIN alerts a ON a.id = e.alert_id
              LEFT JOIN LATERAL (
                  SELECT min(e2.happened_at) AS next_assigned_at FROM alert_events e2
                   WHERE e2.alert_id = e.alert_id AND e2.kind = 'assigned' AND e2.to_user_id IS NOT NULL
                     AND e2.happened_at > e.happened_at
              ) next_assignment ON true
             WHERE e.kind = 'assigned' AND e.to_user_id IS NOT NULL
               AND e.happened_at >= $F AND e.happened_at < $T AND a." . RPT_DETECTION . " $userClause
        ), x AS (
            SELECT s.*,
                   COALESCE(ack.ack_at, CASE WHEN s.assigned_to = s.user_id AND " . RPT_ACK_TS . " >= s.assigned_at
                                             THEN " . RPT_ACK_TS . " END) AS ack_at,
                   COALESCE(closed.close_at, CASE WHEN s.assigned_to = s.user_id AND " . RPT_CLOSE_TS . " >= s.assigned_at
                                                  THEN " . RPT_CLOSE_TS . " END) AS close_at
              FROM assignments s
              LEFT JOIN LATERAL (
                  SELECT min(e.happened_at) AS ack_at FROM alert_events e
                   WHERE e.alert_id = s.alert_id AND e.kind = 'acknowledged' AND e.happened_at >= s.assigned_at
                     AND (s.next_assigned_at IS NULL OR e.happened_at < s.next_assigned_at)
              ) ack ON true
              LEFT JOIN LATERAL (
                  SELECT min(e.happened_at) AS close_at FROM alert_events e
                   WHERE e.alert_id = s.alert_id AND e.kind IN ('resolved','false_positive') AND e.happened_at >= s.assigned_at
                     AND (s.next_assigned_at IS NULL OR e.happened_at < s.next_assigned_at)
              ) closed ON true
        ), ag AS (
            SELECT user_id, count(*) AS assigned,
                   count(DISTINCT alert_id) FILTER (WHERE is_active AND assigned_to = user_id) AS still_open,
                   count(*) FILTER (WHERE severity = 'critical') AS critical,
                   count(*) FILTER (WHERE severity = 'high') AS high,
                   count(*) FILTER (WHERE severity = 'mid') AS mid,
                   count(*) FILTER (WHERE severity = 'low') AS low,
                   count(ack_at) AS ack_n,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY " . rpt_min('ack_at::timestamp', 'assigned_at::timestamp') . ") AS ack_p50,
                   percentile_cont(0.9) WITHIN GROUP (ORDER BY " . rpt_min('ack_at::timestamp', 'assigned_at::timestamp') . ") AS ack_p90,
                   count(close_at) AS close_n,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY " . rpt_min('close_at::timestamp', 'assigned_at::timestamp') . ") AS close_p50,
                   percentile_cont(0.9) WITHIN GROUP (ORDER BY " . rpt_min('close_at::timestamp', 'assigned_at::timestamp') . ") AS close_p90,
                   count(*) FILTER (WHERE ack_at IS NOT NULL OR assigned_at + $ackTarget <= now()::timestamp) AS ack_eligible,
                   count(*) FILTER (WHERE ack_at IS NOT NULL AND ack_at <= assigned_at + $ackTarget) AS ack_met,
                   count(*) FILTER (WHERE close_at IS NOT NULL OR assigned_at + $resolveTarget <= now()::timestamp) AS close_eligible,
                   count(*) FILTER (WHERE close_at IS NOT NULL AND close_at <= assigned_at + $resolveTarget) AS close_met,
                   sum(CASE severity WHEN 'critical' THEN " . (int)$set['workload_weights']['critical'] .
                   " WHEN 'high' THEN " . (int)$set['workload_weights']['high'] .
                   " WHEN 'mid' THEN " . (int)$set['workload_weights']['mid'] .
                   " WHEN 'low' THEN " . (int)$set['workload_weights']['low'] . " ELSE 0 END) AS workload_points
              FROM x GROUP BY user_id
        )
        SELECT l.user_id, l.username, COALESCE(ag.assigned,0) AS assigned,
               COALESCE(ag.still_open,0) AS still_open, COALESCE(ag.critical,0) AS critical,
               COALESCE(ag.high,0) AS high, COALESCE(ag.mid,0) AS mid, COALESCE(ag.low,0) AS low,
               COALESCE(ag.ack_n,0) AS ack_n, ag.ack_p50, ag.ack_p90,
               COALESCE(ag.close_n,0) AS close_n, ag.close_p50, ag.close_p90,
               COALESCE(ag.ack_eligible,0) AS ack_eligible, COALESCE(ag.ack_met,0) AS ack_met,
               COALESCE(ag.close_eligible,0) AS close_eligible, COALESCE(ag.close_met,0) AS close_met,
               COALESCE(ag.workload_points,0) AS workload_points
          FROM login l LEFT JOIN ag ON ag.user_id = l.user_id
         WHERE l.role IN ('analyst','admin') AND (l.is_active = true OR ag.user_id IS NOT NULL)
           $memberClause
         ORDER BY l.username");
    $rowsStmt->execute($params + ($focusId === null ? [] : [':focused_uid' => $focusId]));
    $rawRows = $rowsStmt->fetchAll(PDO::FETCH_ASSOC);

    $rows = [];
    foreach ($rawRows as $r) {
        $uid = (int)$r['user_id'];
        $eventStats = $db->prepare("SELECT
                count(*) FILTER (WHERE e.kind IN ('resolved','false_positive') AND e.happened_at >= $F AND e.happened_at < $T) AS closed,
                count(*) FILTER (WHERE e.kind = 'false_positive' AND e.happened_at >= $F AND e.happened_at < $T) AS false_positives,
                count(*) FILTER (WHERE e.kind = 'reopened' AND e.happened_at >= $F AND e.happened_at < $T) AS reopens,
                count(*) FILTER (WHERE e.kind = 'assigned' AND e.to_user_id = :handoff_uid
                                  AND e.from_user_id IS NOT NULL AND e.from_user_id <> e.to_user_id
                                  AND e.happened_at >= $F AND e.happened_at < $T) AS handoffs_received
            FROM alert_events e JOIN alerts a ON a.id = e.alert_id
            WHERE (e.actor_id = :actor_uid OR e.to_user_id = :to_uid) AND a." . RPT_DETECTION);
        $eventStats->execute([':actor_uid' => $uid, ':to_uid' => $uid, ':handoff_uid' => $uid]);
        $ev = $eventStats->fetch(PDO::FETCH_ASSOC);
        $notesStmt = $db->prepare("SELECT count(*) FROM alert_notes n
            WHERE n.author_id = :uid AND n.created_at >= $F AND n.created_at < $T
              AND n.note !~ '" . AN_SYSTEM_NOTE . "'
              AND EXISTS (SELECT 1 FROM alert_events e WHERE e.alert_id = n.alert_id AND e.actor_id = :closer_uid
                    AND e.kind IN ('resolved','false_positive') AND e.happened_at >= $F AND e.happened_at < $T)");
        $notesStmt->execute([':uid' => $uid, ':closer_uid' => $uid]);
        $notes = (int)$notesStmt->fetchColumn();
        $sevN = (int)$r['assigned'];
        $rows[] = [
            'user_id' => $uid, 'analyst' => $r['username'],
            'assigned' => $sevN, 'closed' => (int)$ev['closed'], 'still_open' => (int)$r['still_open'],
            'false_positives' => (int)$ev['false_positives'],
            'severity_mix' => [
                'critical' => ['n' => (int)$r['critical'], 'pct' => an_pct($r['critical'], $sevN)],
                'high' => ['n' => (int)$r['high'], 'pct' => an_pct($r['high'], $sevN)],
                'mid' => ['n' => (int)$r['mid'], 'pct' => an_pct($r['mid'], $sevN)],
                'low' => ['n' => (int)$r['low'], 'pct' => an_pct($r['low'], $sevN)],
            ],
            'acknowledgement' => ['p50_minutes' => rpt_round($r['ack_p50']), 'p90_minutes' => rpt_round($r['ack_p90']), 'n' => (int)$r['ack_n']],
            'closure' => ['p50_minutes' => rpt_round($r['close_p50']), 'p90_minutes' => rpt_round($r['close_p90']), 'n' => (int)$r['close_n']],
            'target_compliance' => [
                'ack_pct' => an_pct($r['ack_met'], $r['ack_eligible']), 'ack_n' => (int)$r['ack_eligible'],
                'close_pct' => an_pct($r['close_met'], $r['close_eligible']), 'close_n' => (int)$r['close_eligible'],
            ],
            'notes_per_closed_alert' => (int)$ev['closed'] > 0 ? round($notes / (int)$ev['closed'], 2) : null,
            'analyst_notes' => $notes, 'handoffs_received' => (int)$ev['handoffs_received'],
            'reopens' => (int)$ev['reopens'], 'workload_points' => (int)$r['workload_points'],
        ];
    }

    $weights = array_values(array_map(fn($r) => (int)$r['workload_points'], $rows));
    if ($isAdmin && $focusId !== null) {
        $weightExpr = "(CASE a.severity WHEN 'critical' THEN " . (int)$set['workload_weights']['critical'] .
            " WHEN 'high' THEN " . (int)$set['workload_weights']['high'] .
            " WHEN 'mid' THEN " . (int)$set['workload_weights']['mid'] .
            " WHEN 'low' THEN " . (int)$set['workload_weights']['low'] . " ELSE 0 END)";
        $weights = array_map('intval', $db->query("SELECT COALESCE(p.points,0) FROM login l
            LEFT JOIN (
                SELECT e.to_user_id, sum($weightExpr) AS points FROM alert_events e
                JOIN alerts a ON a.id = e.alert_id
                WHERE e.kind = 'assigned' AND e.happened_at >= $F AND e.happened_at < $T AND a." . RPT_DETECTION . "
                GROUP BY e.to_user_id
            ) p ON p.to_user_id = l.user_id
            WHERE l.role IN ('analyst','admin') AND (l.is_active = true OR p.points IS NOT NULL)")->fetchAll(PDO::FETCH_COLUMN));
    }
    sort($weights);
    $medianPoints = $isAdmin && count($weights)
        ? ($weights[(int)floor((count($weights)-1)/2)] + $weights[(int)ceil((count($weights)-1)/2)]) / 2
        : null;
    $backlogRows = $db->query("SELECT l.user_id, l.username, a.id, a.severity, a.created_at,
              round(extract(epoch FROM (now() - a.created_at)) / 3600.0, 1) AS age_hours,
              CASE WHEN now() - a.created_at < interval '1 hour' THEN 'under_1h'
                   WHEN now() - a.created_at < interval '4 hours' THEN '1_4h'
                   WHEN now() - a.created_at < interval '24 hours' THEN '4_24h'
                   WHEN now() - a.created_at < interval '3 days' THEN '1_3d'
                   ELSE 'over_3d' END AS age_bucket
         FROM alerts a JOIN login l ON l.user_id = a.assigned_to
        WHERE a.is_active AND a." . RPT_DETECTION . "
          AND l.role IN ('analyst','admin')
        ORDER BY a.created_at ASC")->fetchAll(PDO::FETCH_ASSOC);
    $backlog = [];
    foreach ($backlogRows as $r) {
        $uid = (int)$r['user_id'];
        if ($focusId !== null && $focusId !== $uid) continue;
        if (!isset($backlog[$uid])) $backlog[$uid] = [
            'user_id' => $uid, 'analyst' => $r['username'], 'open' => 0,
            'age_buckets' => ['under_1h' => 0, '1_4h' => 0, '4_24h' => 0, '1_3d' => 0, 'over_3d' => 0],
            'oldest' => null,
        ];
        $age = (float)$r['age_hours']; $backlog[$uid]['open']++;
        $backlog[$uid]['age_buckets'][$r['age_bucket']]++;
        if ($backlog[$uid]['oldest'] === null) $backlog[$uid]['oldest'] = [
            'alert_id' => (int)$r['id'], 'severity' => $r['severity'],
            'created_at' => $r['created_at'], 'age_hours' => $age,
        ];
    }
    foreach ($rows as &$r) {
        $r['workload_flag'] = $medianPoints === null ? null : ($medianPoints > 0
            ? $r['workload_points'] > 2 * $medianPoints
            : $r['workload_points'] > 0);
        $r['backlog'] = $backlog[$r['user_id']] ?? [
            'user_id' => $r['user_id'], 'analyst' => $r['analyst'], 'open' => 0,
            'age_buckets' => ['under_1h' => 0, '1_4h' => 0, '4_24h' => 0, '1_3d' => 0, 'over_3d' => 0],
            'oldest' => null,
        ];
    }
    unset($r);

    $ackActor = $focusId === null ? '' : ' AND acknowledged_by = ' . (int)$focusId;
    $ackTs = '(' . RPT_ACK_TS . ')';
    $coverage = ['by_hour' => [], 'by_weekday' => []];
    foreach ($db->query("SELECT EXTRACT(hour FROM $ackTs::timestamp)::int AS hour, count(*) AS n
          FROM alerts WHERE $ackTs >= $F AND $ackTs < $T AND " . RPT_DETECTION . " $ackActor
          GROUP BY 1 ORDER BY 1")->fetchAll(PDO::FETCH_ASSOC) as $r)
        $coverage['by_hour'][] = ['hour' => (int)$r['hour'], 'n' => (int)$r['n']];
    foreach ($db->query("SELECT EXTRACT(dow FROM $ackTs::timestamp)::int AS weekday, count(*) AS n
          FROM alerts WHERE $ackTs >= $F AND $ackTs < $T AND " . RPT_DETECTION . " $ackActor
          GROUP BY 1 ORDER BY 1")->fetchAll(PDO::FETCH_ASSOC) as $r)
        $coverage['by_weekday'][] = ['weekday' => (int)$r['weekday'], 'n' => (int)$r['n']];
    $afterHours = (int)$db->query("SELECT count(*) FROM alerts
          WHERE $ackTs >= $F AND $ackTs < $T AND " . RPT_DETECTION . " $ackActor
            AND (EXTRACT(isodow FROM $ackTs::timestamp) IN (6,7)
                 OR EXTRACT(hour FROM $ackTs::timestamp) < 8 OR EXTRACT(hour FROM $ackTs::timestamp) >= 18)")->fetchColumn();
    $ackTotal = array_sum(array_column($coverage['by_hour'] ?? [], 'n'));
    $coverage['after_hours'] = ['n' => $ackTotal, 'count' => $afterHours, 'share_pct' => an_pct($afterHours, $ackTotal)];
    $coverage['after_hours']['window'] = 'Weekends or outside 08:00–18:00 server-local time';
    $gaps = [];
    if ($focusId === null) {
        $ackDeadline = "(CASE a.severity WHEN 'critical' THEN " . (int)$set['sla']['ack']['critical'] .
            " WHEN 'high' THEN " . (int)$set['sla']['ack']['high'] . " WHEN 'mid' THEN " . (int)$set['sla']['ack']['mid'] .
            " WHEN 'low' THEN " . (int)$set['sla']['ack']['low'] . " END) * interval '1 minute'";
        foreach ($db->query("WITH raised AS (
                SELECT a.id, date_trunc('hour', a.created_at) AS hour,
                       (EXISTS (SELECT 1 FROM alert_events e WHERE e.alert_id = a.id AND e.kind = 'acknowledged'
                           AND e.happened_at >= a.created_at AND e.happened_at <= a.created_at + $ackDeadline)
                        OR ((" . RPT_ACK_TS . ") IS NOT NULL AND (" . RPT_ACK_TS . ") <= a.created_at + $ackDeadline)) AS timely,
                       ((" . RPT_ACK_TS . ") IS NOT NULL OR a.created_at + $ackDeadline <= $T) AS eligible
                  FROM alerts a WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION . "
            )
            SELECT hour, count(*) AS raised, count(*) FILTER (WHERE eligible AND NOT timely) AS missed
              FROM raised GROUP BY hour
             HAVING count(*) FILTER (WHERE eligible) > 0
                AND count(*) FILTER (WHERE eligible AND timely) = 0
             ORDER BY hour")->fetchAll(PDO::FETCH_ASSOC) as $r)
            $gaps[] = ['hour' => $r['hour'], 'alerts_raised' => (int)$r['raised'], 'not_acknowledged_in_time' => (int)$r['missed']];
    }
    $coverage['hours_with_missed_targets'] = $gaps;

    $triage = null;
    if ($isAdmin && $focusId === null) {
        $triage = $db->query("WITH first_assignment AS (
                SELECT alert_id, min(happened_at) AS assigned_at FROM alert_events
                 WHERE kind = 'assigned' AND happened_at < $T GROUP BY alert_id
                HAVING min(happened_at) >= $F
            )
            SELECT count(*) AS assigned_n,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM (fa.assigned_at - a.created_at)) / 60.0) AS p50_minutes,
                   percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM (fa.assigned_at - a.created_at)) / 60.0) AS p90_minutes
              FROM first_assignment fa JOIN alerts a ON a.id = fa.alert_id
             WHERE a.created_at >= $F AND a.created_at < $T AND a." . RPT_DETECTION)->fetch(PDO::FETCH_ASSOC);
        $unassigned = (int)$db->query("SELECT count(*) FROM alerts a
            WHERE a." . RPT_DETECTION . "
              AND a.assigned_to IS NULL AND a.is_active")->fetchColumn();
        $triage = ['raised_to_assigned' => [
            'p50_minutes' => rpt_round($triage['p50_minutes']), 'p90_minutes' => rpt_round($triage['p90_minutes']),
            'n' => (int)$triage['assigned_n'],
        ], 'still_unassigned' => $unassigned];
    }

    $details = [];
    if ($focusId !== null) {
        $dStmt = $db->prepare("SELECT e.alert_id, e.happened_at AS assigned_at, a.severity, a.status,
                    a.created_at, a.is_active, a.admin_note
               FROM alert_events e JOIN alerts a ON a.id = e.alert_id
              WHERE e.kind = 'assigned' AND e.to_user_id = :uid
                AND e.happened_at >= $F AND e.happened_at < $T AND a." . RPT_DETECTION . "
              ORDER BY e.happened_at DESC LIMIT 100");
        $dStmt->execute([':uid' => $focusId]);
        $details = $dStmt->fetchAll(PDO::FETCH_ASSOC);
        $alertIds = array_values(array_unique(array_map(fn($r) => (int)$r['alert_id'], $details)));
        if ($alertIds) {
            $in = implode(',', $alertIds);
            $timeline = $db->query("SELECT e.alert_id, e.happened_at, e.kind, e.from_user_id, e.to_user_id,
                           actor.username AS actor, f.username AS from_username, t.username AS to_username,
                           NULL::text AS note
                      FROM alert_events e LEFT JOIN login actor ON actor.user_id = e.actor_id
                      LEFT JOIN login f ON f.user_id = e.from_user_id LEFT JOIN login t ON t.user_id = e.to_user_id
                     WHERE e.alert_id IN ($in)
                    UNION ALL
                    SELECT n.alert_id, n.created_at AS happened_at, 'note' AS kind, NULL::integer AS from_user_id,
                           NULL::integer AS to_user_id, l.username AS actor, NULL::varchar AS from_username,
                           NULL::varchar AS to_username, n.note
                      FROM alert_notes n JOIN login l ON l.user_id = n.author_id WHERE n.alert_id IN ($in)
                    ORDER BY alert_id, happened_at")->fetchAll(PDO::FETCH_ASSOC);
            $byAlert = [];
            foreach ($timeline as $event) {
                $aid = (int)$event['alert_id']; unset($event['alert_id']);
                $byAlert[$aid][] = $event;
            }
            foreach ($details as &$detail) {
                $detail['alert_id'] = (int)$detail['alert_id'];
                $detail['timeline'] = $byAlert[$detail['alert_id']] ?? [];
                unset($detail['admin_note']);
            }
            unset($detail);
        }
    }

    $observations = [];
    foreach ($rows as $r) {
        if ($r['workload_flag']) $observations[] = ['type' => 'workload', 'user_id' => $r['user_id'], 'analyst' => $r['analyst'],
            'text' => 'Workload points are above twice the team median; review severity mix and assignment volume.'];
        $p50 = $r['acknowledgement']['p50_minutes']; $p90 = $r['acknowledgement']['p90_minutes'];
        if ($p50 !== null && $p50 > 0 && $p90 > 4 * $p50) $observations[] = ['type' => 'latency_spread', 'user_id' => $r['user_id'],
            'analyst' => $r['analyst'], 'text' => 'The 90th-percentile acknowledgement time is more than four times the median.'];
        if (($r['backlog']['age_buckets']['over_3d'] ?? 0) > 0) $observations[] = ['type' => 'stale_backlog', 'user_id' => $r['user_id'],
            'analyst' => $r['analyst'], 'text' => 'Assigned alerts remain open for more than three days.'];
    }

    $teamSummary = $team;
    if ($teamSummary !== null) $teamSummary['data_note'] = 'Handled counts are distinct alerts with tracked assignment, acknowledgement, close, or reopen activity in the period. Target compliance and response times use alerts raised in the period and run from created_at.';
    echo json_encode([
        'ok' => true,
        'generated_at' => $p['now'],
        'period' => ['range' => $p['range'], 'label' => $p['label'], 'from' => $p['from'], 'to' => $p['to'],
                     'prev_from' => $p['prev_from'], 'prev_to' => $p['prev_to']],
        'scope' => ['admin' => $isAdmin, 'user_id' => $focusId, 'team' => $focusId === null],
        'team_summary' => $teamSummary,
        'analysts' => $rows,
        'workload' => ['median_points' => $medianPoints, 'weights' => $set['workload_weights']],
        'backlog' => array_map(fn($r) => $r['backlog'], $rows),
        'coverage' => $coverage,
        'triage_latency' => $triage,
        'alert_drilldown' => $details,
        'observations' => $observations,
        'limitations' => [
            'Assignment, acknowledgement, close, and reopen timelines are exact only from the alert_events migration onward; earlier handoffs cannot be reconstructed reliably from note text.',
            'Open backlog at a historical period end is reconstructed from tracked status transitions. Alerts changed before event tracking began may not have a complete historical state.',
            'Coverage shows recorded acknowledgement times, not analyst shifts; login or session history is not available.',
            'Small-sample percentages are suppressed when the denominator is below five. This is a workload and process view, not an individual ranking.',
        ],
    ]);
} catch (PDOException $e) {
    if ($e->getCode() === '57014') rpt_fail(408, 'The report took too long to build. Try a shorter period.');
    if ($e->getCode() === '42P01' || $e->getCode() === '42703') rpt_fail(500, 'Reporting is not set up yet. Run reports_migration.sql.');
    rpt_fail(500, $e->getMessage());
}
