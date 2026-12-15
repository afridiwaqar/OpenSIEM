<?php
// /var/www/chronicler/api/reports/_lib.php
// Shared helpers for /api/reports/*.  Include only: not an endpoint.
//
// Metric definitions (they are repeated in the report itself so numbers can be defended):
//   Alerts raised   alerts created in the period, security detections only (correlation + artifact).
//                   Watcher-offline alerts are operational incidents and are counted separately.
//   Raised time     alerts.created_at (see reports_migration.sql).
//   MTTA            raised -> first acknowledgement  (first_ack_at, or acknowledged_time for old-style acks)
//   Time to close   raised -> resolved_at, for alerts closed as resolved or false positive
//   SLA             an alert counts only once its deadline has passed or it was handled in time; an alert
//                   still inside its window is neither a hit nor a miss.
//   Periods         half-open [from, to), compared with the equal-length period immediately before.

function rpt_fail(int $code, string $msg): void {
    http_response_code($code);
    echo json_encode(['ok' => false, 'error' => $msg]);
    exit;
}

function rpt_ts(string $s): string {              // strictly validated before it is inlined into SQL
    if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $s)) rpt_fail(400, 'Invalid timestamp');
    return "CAST('$s' AS timestamp)";
}

// Character count without needing the mbstring extension (which not every PHP install has).
function rpt_strlen(string $s): int { return (int)preg_match_all('/./su', $s); }

const RPT_SEVERITIES = ['critical', 'high', 'mid', 'low'];
const RPT_DETECTION  = "alert_type <> 'watcher_health'";

function rpt_period(PDO $db, array $q): array {
    $range = (string)($q['range'] ?? '30d');
    // The period ends at the NEXT whole second, never a rounded-down one: now()::timestamp(0) rounds to the
    // nearest second, which left an alert raised in the last half second out of the very next report.
    $now   = $db->query("SELECT (date_trunc('second', now()) + interval '1 second')::timestamp")->fetchColumn();
    $one = fn(string $sql) => $db->query($sql)->fetchColumn();

    if (in_array($range, ['7d', '30d', '90d', '180d', '365d'], true)) {
        $d = (int)$range;
        $from = $one("SELECT (CAST('$now' AS timestamp) - interval '$d days')"); $to = $now;
        $pf   = $one("SELECT (CAST('$now' AS timestamp) - interval '" . ($d * 2) . " days')"); $pt = $from;
        $label = "Last $d days";
    } elseif ($range === 'this_month') {
        $from = $one("SELECT date_trunc('month', now())::timestamp(0)"); $to = $now;
        $pf   = $one("SELECT (date_trunc('month', now()) - interval '1 month')::timestamp(0)");
        $pt   = $one("SELECT ((date_trunc('month', now()) - interval '1 month') + (CAST('$now' AS timestamp) - date_trunc('month', now())::timestamp))::timestamp(0)");
        $label = 'This month so far';
    } elseif ($range === 'last_month') {
        $from = $one("SELECT (date_trunc('month', now()) - interval '1 month')::timestamp(0)");
        $to   = $one("SELECT date_trunc('month', now())::timestamp(0)");
        $pf   = $one("SELECT (date_trunc('month', now()) - interval '2 months')::timestamp(0)"); $pt = $from;
        $label = 'Last month';
    } elseif ($range === 'custom') {
        $f = (string)($q['from'] ?? ''); $t = (string)($q['to'] ?? '');
        foreach ([$f, $t] as $x) if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $x) || !checkdate((int)substr($x, 5, 2), (int)substr($x, 8, 2), (int)substr($x, 0, 4)))
            rpt_fail(400, 'Custom range needs from and to dates as YYYY-MM-DD');
        if ($f > $t) rpt_fail(400, 'Start date is after end date');
        $from = "$f 00:00:00";
        $to   = $one("SELECT (CAST('$t' AS date) + 1)::timestamp(0)");                // end date is inclusive
        $span = $db->query("SELECT CAST('$to' AS timestamp) - CAST('$from' AS timestamp)")->fetchColumn();
        $pf   = $one("SELECT (CAST('$from' AS timestamp) - CAST('$span' AS interval))::timestamp(0)"); $pt = $from;
        $label = 'Custom period';
    } else {
        rpt_fail(400, 'Unknown range');
    }
    $days = (int)ceil((strtotime($to) - strtotime($from)) / 86400);
    if ($days < 1 || $days > 366) rpt_fail(400, 'Period must be between 1 and 366 days');
    return ['range' => $range, 'label' => $label, 'from' => $from, 'to' => $to, 'prev_from' => $pf, 'prev_to' => $pt,
            'days' => $days, 'now' => $now, 'bucket' => $days <= 92 ? 'day' : 'week'];
}

function rpt_settings(PDO $db): array {
    $r = $db->query("SELECT org_name, sla, workload_weights FROM report_settings WHERE id = 1")->fetch(PDO::FETCH_ASSOC);
    $sla = $r ? json_decode($r['sla'], true) : null;
    $weights = $r ? json_decode($r['workload_weights'], true) : null;
    $def = ['ack' => ['critical' => 15, 'high' => 60, 'mid' => 240, 'low' => 1440],
            'resolve' => ['critical' => 240, 'high' => 1440, 'mid' => 4320, 'low' => 10080],
            'workload_weights' => ['critical' => 8, 'high' => 4, 'mid' => 2, 'low' => 1]];
    foreach (['ack', 'resolve'] as $k) foreach (RPT_SEVERITIES as $s)
        $def[$k][$s] = (int)($sla[$k][$s] ?? $def[$k][$s]);
    foreach (RPT_SEVERITIES as $s) $def['workload_weights'][$s] = (int)($weights[$s] ?? $def['workload_weights'][$s]);
    return ['org_name' => $r['org_name'] ?? 'Your organization', 'sla' => ['ack' => $def['ack'], 'resolve' => $def['resolve']],
            'workload_weights' => $def['workload_weights']];
}

// "SSH Brute Force to Successful Login on 10.0.0.5" -> "SSH Brute Force to Successful Login"
// Pulled with a regex rather than a JSON cast, so one malformed admin_note can never break a report.
function rpt_case_sql(string $col = 'admin_note'): string {
    return "regexp_replace(COALESCE(substring($col from '\"case_name\": *\"([^\"]*)\"'), 'Unnamed alert'), ' on [0-9a-fA-F.:]+\$', '')";
}

// Minutes between two SQL timestamp expressions, never negative, and NULL when either end is missing.
// The CASE matters: GREATEST(0, NULL) is 0 in PostgreSQL, so without it every alert that was never
// acknowledged (or never closed) would count as a 0-minute response and drag the averages down.
function rpt_min(string $later, string $earlier): string {
    return "(CASE WHEN ($later) IS NULL OR ($earlier) IS NULL THEN NULL
                  ELSE GREATEST(0, EXTRACT(EPOCH FROM (($later) - ($earlier))) / 60.0) END)";
}

// first acknowledgement time, including alerts acknowledged the old way (acknowledged_time only)
const RPT_ACK_TS   = "COALESCE(first_ack_at::timestamp, acknowledged_time)";
const RPT_CLOSE_TS = "(CASE WHEN status IN ('resolved','false_positive') THEN resolved_at::timestamp END)";

function rpt_has_device_index(PDO $db): bool {
    return (bool)$db->query("SELECT to_regclass('public.idx_device_ip_id') IS NOT NULL")->fetchColumn();
}

function rpt_round($v, int $d = 1) { return $v === null ? null : round((float)$v, $d); }
function rpt_pct_change($now, $prev): ?float {
    if ($prev === null || (float)$prev == 0.0) return null;
    return round(((float)$now - (float)$prev) / (float)$prev * 100, 1);
}
