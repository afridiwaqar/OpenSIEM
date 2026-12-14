<?php
/*
 OpenSIEM - Security Information & Event Management
 Copyright (c) 2024–present
 Licensed under GNU GPL v3.0
 See LICENSE for details.
*/
require_once __DIR__ . '/../../config/auth.php';
require_login();
require_perm('read');

$db = pdo();

function safe_query($db, $sql, $params = []) {
  try {
    $st = $db->prepare($sql);
    $st->execute($params);
    return $st->fetchAll(PDO::FETCH_ASSOC);
  } catch (Throwable $e) {
    // Log server-side and return empty
    error_log("dashboard/stats query failed: ".$e->getMessage());
    return [];
  }
}

// Alerts by severity (24h) via occurrences (preferred)
$alertsBySeverity = [];
$rows = safe_query($db, "
  SELECT a.severity, COUNT(*)::int AS c
  FROM alert_occurrences ao
  JOIN alerts a ON a.id = ao.alert_id_fk
  WHERE ao.occurred_at >= NOW() - INTERVAL '24 hours'
  GROUP BY a.severity
");
foreach ($rows as $r) $alertsBySeverity[$r['severity']] = (int)$r['c'];

// Fallback: if occurrences empty, use alerts table (approximate, active only)
if (!$alertsBySeverity) {
  $rows = safe_query($db, "
    SELECT severity, COUNT(*)::int AS c
    FROM alerts
    WHERE is_active = true
    GROUP BY severity
  ");
  foreach ($rows as $r) $alertsBySeverity[$r['severity']] = (int)$r['c'];
}

// Alerts per hour (24h) via occurrences
$alertsPerHour = safe_query($db, "
  SELECT to_char(date_trunc('hour', ao.occurred_at), 'YYYY-MM-DD HH24:00') AS h, COUNT(*)::int AS c
  FROM alert_occurrences ao
  WHERE ao.occurred_at >= NOW() - INTERVAL '24 hours'
  GROUP BY 1 ORDER BY 1
");

// Messages per hour (24h) from message + calendar
$since = (new DateTimeImmutable('now', new DateTimeZone('Asia/Karachi')))
  ->modify('-24 hours')
  ->format('Y-m-d H:i:s.u');

try {
  // Bound message.date index scans by matching calendar IDs; retain timestamp filters for exact results.
  $db->beginTransaction();
  $db->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');

  $boundsStmt = $db->prepare("
    SELECT min(data_id) FILTER (WHERE data_id > 0) AS lo,
           max(data_id) FILTER (WHERE data_id > 0) AS hi,
           min(data_id) FILTER (WHERE data_id < 0) AS restored_lo,
           max(data_id) FILTER (WHERE data_id < 0) AS restored_hi
    FROM calendar
    WHERE (date + \"time\") >= CAST(:since AS timestamp)
  ");
  $boundsStmt->execute([':since' => $since]);
  $bounds = $boundsStmt->fetch(PDO::FETCH_ASSOC);

  $lo = $bounds['lo'] !== null ? (int)$bounds['lo'] : 1;
  $hi = $bounds['hi'] !== null ? (int)$bounds['hi'] : 0;
  $restoredLo = $bounds['restored_lo'] !== null ? (int)$bounds['restored_lo'] : 0;
  $restoredHi = $bounds['restored_hi'] !== null ? (int)$bounds['restored_hi'] : -1;

  $messagesStmt = $db->prepare("
    SELECT to_char(date_trunc('hour', recent.event_time), 'YYYY-MM-DD HH24:00') AS h,
           COUNT(*)::int AS c
    FROM (
      SELECT c.date + c.\"time\" AS event_time
      FROM message m
      JOIN calendar c ON c.data_id = m.date
      WHERE m.date BETWEEN CAST(:lo AS integer) AND CAST(:hi AS integer)
        AND c.data_id > 0
        AND (c.date + c.\"time\") >= CAST(:since_live AS timestamp)

      UNION ALL

      SELECT c.date + c.\"time\" AS event_time
      FROM message m
      JOIN calendar c ON c.data_id = m.date
      WHERE m.date BETWEEN CAST(:restored_lo AS integer) AND CAST(:restored_hi AS integer)
        AND m.date < 0
        AND (c.date + c.\"time\") >= CAST(:since_restored AS timestamp)
    ) recent
    GROUP BY 1
    ORDER BY 1
  ");
  $messagesStmt->execute([
    ':lo' => $lo,
    ':hi' => $hi,
    ':restored_lo' => $restoredLo,
    ':restored_hi' => $restoredHi,
    ':since_live' => $since,
    ':since_restored' => $since,
  ]);
  $messagesPerHour = $messagesStmt->fetchAll(PDO::FETCH_ASSOC);
  $db->commit();
} catch (PDOException $e) {
  if ($db->inTransaction()) {
    $db->rollBack();
  }
  error_log("dashboard/stats message counts failed: " . $e->getMessage());
  http_response_code(500);
  json_out(['ok' => false, 'error' => 'Unable to load message statistics']);
}

// Correlation hits by case (7d)
$correlationByCase = safe_query($db, "
  SELECT COALESCE(NULLIF(regexp_replace(a.admin_note, '.*\"case_name\":\"([^\"]+)\".*', '\\1'), a.admin_note), 'UNKNOWN') AS case_name,
         COUNT(*)::int AS c
  FROM alert_occurrences ao
  JOIN alerts a ON a.id = ao.alert_id_fk
  WHERE a.alert_type = 'correlation'
    AND ao.occurred_at >= NOW() - INTERVAL '7 days'
  GROUP BY 1
  ORDER BY c DESC
  LIMIT 12
");

// Top attacked systems by IP (7d)
$topIPs = safe_query($db, "
  SELECT COALESCE(a.source_ip::text, 'unknown') AS ip, COUNT(*)::int AS c
  FROM alert_occurrences ao
  JOIN alerts a ON a.id = ao.alert_id_fk
  WHERE ao.occurred_at >= NOW() - INTERVAL '7 days'
  GROUP BY ip
  ORDER BY c DESC
  LIMIT 12
");

// Artifact alerts by severity (7d)
$artifactBySeverity = [];
$rows = safe_query($db, "
  SELECT a.severity, COUNT(*)::int AS c
  FROM alert_occurrences ao
  JOIN alerts a ON a.id = ao.alert_id_fk
  WHERE a.alert_type = 'artifact'
    AND ao.occurred_at >= NOW() - INTERVAL '7 days'
  GROUP BY a.severity
");
foreach ($rows as $r) $artifactBySeverity[$r['severity']] = (int)$r['c'];

json_out([
  'ok' => true,
  'alertsBySeverity24h' => $alertsBySeverity,
  'alertsPerHour24h'    => $alertsPerHour,
  'messagesPerHour24h'  => $messagesPerHour,
  'correlationByCase7d' => $correlationByCase,
  'topIPs7d'            => $topIPs,
  'artifactBySeverity7d'=> $artifactBySeverity
]);
