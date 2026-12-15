<?php
// /var/www/chronicler/api/reports/settings.php
//   GET   -> organisation name and SLA targets (any user who can read)
//   POST  {org_name, sla:{...}, workload_weights:{critical,high,mid,low}}   admin only, CSRF required
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';

require_login();
require_perm('read');
header('Content-Type: application/json');

$db = pdo();
$me = current_user();
try {
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        echo json_encode(['ok' => true] + rpt_settings($db) + ['can_edit' => (($me['role'] ?? '') === 'admin')]);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') rpt_fail(405, 'Method not allowed');
    if (($me['role'] ?? '') !== 'admin') rpt_fail(403, 'Only an administrator can change report settings');
    require_csrf();

    $in   = json_decode(file_get_contents('php://input'), true) ?: [];
    $name = trim((string)($in['org_name'] ?? ''));
    if ($name === '' || rpt_strlen($name) > 120) rpt_fail(400, 'Organisation name must be 1 to 120 characters');

    $sla = [];
    foreach (['ack', 'resolve'] as $kind) foreach (RPT_SEVERITIES as $s) {
        $v = $in['sla'][$kind][$s] ?? null;
        if (!is_numeric($v) || (int)$v != $v || $v < 1 || $v > 525600) rpt_fail(400, "SLA $kind/$s must be a whole number of minutes between 1 and 525600");
        $sla[$kind][$s] = (int)$v;
    }
    foreach (RPT_SEVERITIES as $s)
        if ($sla['resolve'][$s] < $sla['ack'][$s]) rpt_fail(400, "Resolve target for $s cannot be shorter than its acknowledge target");

    $current = rpt_settings($db);
    $weights = $current['workload_weights'];
    if (isset($in['workload_weights'])) {
        if (!is_array($in['workload_weights'])) rpt_fail(400, 'Workload weights must be an object');
        foreach (RPT_SEVERITIES as $s) {
            $v = $in['workload_weights'][$s] ?? null;
            if (!is_numeric($v) || (int)$v != $v || $v < 1 || $v > 1000)
                rpt_fail(400, "Workload weight for $s must be a whole number between 1 and 1000");
            $weights[$s] = (int)$v;
        }
    }
    $st = $db->prepare("UPDATE report_settings SET org_name = :n, sla = CAST(:s AS jsonb),
                        workload_weights = CAST(:w AS jsonb), updated_at = now() WHERE id = 1");
    $st->execute([':n' => $name, ':s' => json_encode($sla), ':w' => json_encode($weights)]);
    echo json_encode(['ok' => true] + rpt_settings($db));
} catch (PDOException $e) {
    rpt_fail(500, $e->getCode() === '42P01' ? 'Reporting is not set up yet. Run reports_migration.sql.' : $e->getMessage());
}
