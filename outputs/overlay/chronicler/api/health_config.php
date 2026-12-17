<?php
require_once __DIR__ . '/../config/db.php';

header('Content-Type: application/json');
header('Cache-Control: no-store');

function health_config_fail(int $status, string $message): void {
    http_response_code($status);
    echo json_encode(['ok' => false, 'error' => $message]);
    exit;
}
function health_config_is_list(array $value): bool {
    $i = 0;
    foreach ($value as $key => $_) {
        if ($key !== $i++) return false;
    }
    return true;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') health_config_fail(405, 'Method not allowed');
$headers = function_exists('getallheaders') ? getallheaders() : [];
$authorization = $headers['Authorization'] ?? $headers['authorization'] ?? ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
if (!preg_match('/^Bearer ([A-Za-z0-9._~-]{32,200})$/', $authorization, $match))
    health_config_fail(401, 'Bearer token required');
$hostName = trim((string)($_GET['host'] ?? ''));
if ($hostName === '' || strlen($hostName) > 160) health_config_fail(400, 'A valid host name is required');

$db = pdo();
try {
    $tokenHash = hash('sha256', $match[1]);
    $st = $db->prepare(
        "SELECT entity_prefix,bound_host,max_batch FROM health_ingest_token WHERE token_hash=? AND enabled=true"
    );
    $st->execute([$tokenHash]);
    $token = $st->fetch(PDO::FETCH_ASSOC);
    if (!$token || !str_starts_with($hostName, (string)$token['entity_prefix'])
        || ($token['bound_host'] !== null && $token['bound_host'] !== $hostName))
        health_config_fail(401, 'Invalid token or host scope');

    $st = $db->prepare(
        "SELECT entity_id,tags FROM health_entity
          WHERE kind='host' AND name=? AND expected AND retired_at IS NULL"
    );
    $st->execute([$hostName]);
    $host = $st->fetch(PDO::FETCH_ASSOC);
    $hostId = $host ? (int)$host['entity_id'] : null;
    $tags = $host ? (is_array($host['tags']) ? $host['tags'] : json_decode($host['tags'], true)) : [];
    if (!is_array($tags)) $tags = [];

    $st = $db->query(
        "SELECT scope_kind,scope_key,tag_key,tag_value,entity_id,config,updated_at
           FROM health_collector_config WHERE enabled ORDER BY config_id"
    );
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    $layers = [];
    foreach ($rows as $row) {
        $matches = $row['scope_kind'] === 'global'
            || ($row['scope_kind'] === 'host' && $hostId !== null && (int)$row['entity_id'] === $hostId)
            || ($row['scope_kind'] === 'tag' && isset($tags[$row['tag_key']])
                && (string)$tags[$row['tag_key']] === (string)$row['tag_value']);
        if ($matches) {
            $config = is_array($row['config']) ? $row['config'] : json_decode($row['config'], true);
            if (!is_array($config)) health_config_fail(500, 'Stored collector configuration is invalid');
            $layers[] = ['kind' => $row['scope_kind'], 'key' => $row['scope_key'], 'config' => $config];
        }
    }
    usort($layers, static function ($a, $b) {
        $priority = ['global' => 0, 'tag' => 1, 'host' => 2];
        return $priority[$a['kind']] <=> $priority[$b['kind']];
    });

    $config = [];
    $merge = static function (array $left, array $right) use (&$merge): array {
        foreach ($right as $key => $value) {
            if (is_array($value) && isset($left[$key]) && is_array($left[$key])
                && !health_config_is_list($value) && !health_config_is_list($left[$key])) {
                $left[$key] = $merge($left[$key], $value);
            } else {
                $left[$key] = $value;
            }
        }
        return $left;
    };
    foreach ($layers as $layer) $config = $merge($config, $layer['config']);

    $allowed = ['identity','resources','filesystems','network','services','processes',
        'security_posture','security_events','agent_health','logs'];
    $collectors = $config['collectors'] ?? [];
    if (!is_array($collectors) || (health_config_is_list($collectors) && count($collectors) > 0))
        health_config_fail(500, 'Collector configuration must be an object');
    foreach ($collectors as $name => $settings) {
        if (!in_array($name, $allowed, true) || !is_array($settings))
            health_config_fail(500, 'Stored configuration contains an unsupported collector');
        $interval = (int)($settings['interval_seconds'] ?? 300);
        if ($interval < 30 || $interval > 86400)
            health_config_fail(500, "Invalid interval for collector '$name'");
        if (isset($settings['max_items']) && ((int)$settings['max_items'] < 1 || (int)$settings['max_items'] > 256))
            health_config_fail(500, "Invalid item cap for collector '$name'");
        if (isset($settings['sources']) && (!is_array($settings['sources']) || count($settings['sources']) > 100))
            health_config_fail(500, "Invalid source allowlist for collector '$name'");
    }
    $metricBudget = 0;
    $enabledCollectors = 0;
    $servicesEnabled = false;
    foreach ($collectors as $name => $settings) {
        if (($settings['enabled'] ?? false) !== true) continue;
        $enabledCollectors++;
        $items = (int)($settings['max_items'] ?? 64);
        $metricBudget += match ($name) {
            'resources' => 8,
            'filesystems' => 2 * $items,
            'network' => 5 * $items + 1,
            'services' => $items,
            'processes' => 2,
            'security_posture' => 4,
            'security_events' => empty($settings['sources']) ? 0 : 22,
            'agent_health' => 5,
            default => 0,
        };
        if ($name === 'services') $servicesEnabled = true;
    }
    $metricBudget += $enabledCollectors;
    if ($servicesEnabled) $metricBudget += 32;
    if ($metricBudget > (int)$token['max_batch'])
        health_config_fail(500, 'Enabled collector limits exceed this token batch budget');
    $version = hash('sha256', json_encode($layers, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    $db->prepare("UPDATE health_ingest_token SET last_used_at=now() WHERE token_hash=?")->execute([$tokenHash]);
    echo json_encode([
        'ok' => true,
        'schema_version' => 1,
        'config_version' => substr($version, 0, 20),
        'collectors' => $collectors,
        'fetched_at' => gmdate(DATE_ATOM),
    ], JSON_THROW_ON_ERROR);
} catch (PDOException $e) {
    error_log('health config fetch failed: ' . $e->getMessage());
    health_config_fail(500, 'Collector configuration unavailable');
} catch (JsonException $e) {
    error_log('health config serialization failed: ' . $e->getMessage());
    health_config_fail(500, 'Collector configuration unavailable');
}
