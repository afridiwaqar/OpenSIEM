<?php
require_once __DIR__ . '/../config/db.php';

header('Content-Type: application/json');

function health_ingest_fail(int $status, string $message): void {
    http_response_code($status);
    echo json_encode(['ok' => false, 'error' => $message]);
    exit;
}
function health_ingest_bool(array $entity, string $key): bool {
    if (!array_key_exists($key, $entity)) return true;
    $value = filter_var($entity[$key], FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    if ($value === null) throw new InvalidArgumentException("Invalid '$key' value");
    return $value;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') health_ingest_fail(405, 'Method not allowed');

$headers = function_exists('getallheaders') ? getallheaders() : [];
$authorization = $headers['Authorization'] ?? $headers['authorization'] ?? ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
if (!preg_match('/^Bearer ([A-Za-z0-9._~-]{32,200})$/', $authorization, $match))
    health_ingest_fail(401, 'Bearer token required');
$token = $match[1];
$tokenHash = hash('sha256', $token);

$length = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($length > 1048576) health_ingest_fail(413, 'Payload exceeds 1 MiB');
$raw = file_get_contents('php://input');
if (strlen($raw) > 1048576) health_ingest_fail(413, 'Payload exceeds 1 MiB');
$body = json_decode($raw ?: '', true);
if (!is_array($body)) 
    health_ingest_fail(400, 'Expected a JSON object with a samples array');
$body['samples'] = $body['samples'] ?? [];
$body['retire'] = $body['retire'] ?? [];
if (!is_array($body['samples']) || !is_array($body['retire']) ||
    (count($body['samples']) === 0 && count($body['retire']) === 0))
    health_ingest_fail(400, 'Provide samples and/or entities to retire');

$db = pdo();
$sourceIp = filter_var($_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP) ?: null;
$audit = function (int $accepted, int $rejected, ?string $reason) use ($db, $tokenHash, $sourceIp): void {
    try {
        $db->prepare("INSERT INTO health_ingest_audit (token_hash, source_ip, accepted, rejected, reason)
                      VALUES (?, ?::inet, ?, ?, ?)")
            ->execute([$tokenHash, $sourceIp, $accepted, $rejected,
                $reason === null ? null : substr($reason, 0, 160)]);
    } catch (Throwable $e) {
        error_log('health ingest audit failed: ' . $e->getMessage());
    }
};

try {
    $st = $db->prepare("SELECT description, entity_prefix, max_entities, max_batch, max_label_values
                          FROM health_ingest_token WHERE token_hash = ? AND enabled = true");
    $st->execute([$tokenHash]);
    $policy = $st->fetch(PDO::FETCH_ASSOC);
    if (!$policy) health_ingest_fail(401, 'Invalid or disabled token');

    if (count($body['samples']) + count($body['retire']) > (int)$policy['max_batch'])
        health_ingest_fail(413, 'Batch size outside token limits');

    $metricDefs = [];
    foreach ($db->query("SELECT metric_code, metric_type FROM health_metric_def WHERE enabled = true")->fetchAll(PDO::FETCH_ASSOC) as $row)
        $metricDefs[$row['metric_code']] = $row['metric_type'];

    $db->beginTransaction();
    $entityStmt = $db->prepare("SELECT entity_id, tags::text, retired_at FROM health_entity
                                 WHERE kind = ? AND name = ? AND host = ? FOR UPDATE");
    $insertEntity = $db->prepare("INSERT INTO health_entity
            (kind,name,host,tags,expected,applicable,retired_at)
            VALUES (?,?,?,?::jsonb,?,?,NULL)
            ON CONFLICT (kind,name,host) DO UPDATE SET
                tags = EXCLUDED.tags, expected = EXCLUDED.expected, applicable = EXCLUDED.applicable,
                retired_at = NULL, updated_at = now()
            RETURNING entity_id");
    $touchEntity = $db->prepare("UPDATE health_entity SET
        last_seen_at=GREATEST(COALESCE(last_seen_at,?::timestamptz),?::timestamptz),updated_at=now()
        WHERE entity_id=?");
    $insertChange = $db->prepare("INSERT INTO health_entity_change (entity_id,change_kind,old_tags,new_tags)
                                  VALUES (?, ?, ?::jsonb, ?::jsonb)");
    $sampleInsert = $db->prepare("INSERT INTO health_sample
        (entity_id,metric_code,sampled_at,value_num,value_text,source,sample_key)
        VALUES (?,?,?::timestamptz,?,?,?,?)
        ON CONFLICT (entity_id,metric_code,sample_key) DO NOTHING");
    $bindingInsert = $db->prepare("INSERT INTO health_metric_binding(entity_id,metric_code)
                                   VALUES (?,?) ON CONFLICT DO NOTHING");
    $distinctEntities = $db->prepare("SELECT count(*) FROM health_entity
        WHERE left(name,length(?)) = ?");
    $distinctTagValues = $db->prepare("SELECT count(DISTINCT tags->>?) FROM health_entity
        WHERE host = ? AND jsonb_exists(tags, ?)");
    $tagCount = $db->prepare("SELECT count(*) FROM health_entity
        WHERE host = ? AND jsonb_exists(tags, ?) AND tags->>? = ?");

    $accepted = 0;
    $duplicates = 0;
    $metricCount = 0;
    $seen = [];
    foreach ($body['samples'] as $item) {
        if (!is_array($item) || !is_array($item['entity'] ?? null) || !is_array($item['metrics'] ?? null))
            throw new InvalidArgumentException('Each sample needs entity and metrics objects');
        $entity = $item['entity'];
        $kind = trim((string)($entity['kind'] ?? ''));
        $name = trim((string)($entity['name'] ?? ''));
        $host = trim((string)($entity['host'] ?? ''));
        $tags = $entity['tags'] ?? [];
        if (!preg_match('/^[A-Za-z0-9_.:-]{1,60}$/', $kind) || $name === '' || strlen($name) > 160 || strlen($host) > 255)
            throw new InvalidArgumentException('Invalid entity kind, name, or host');
        if (!str_starts_with($name, (string)$policy['entity_prefix']))
            throw new InvalidArgumentException('Entity name is outside this token prefix');
        if (!is_array($tags) || count($tags) > 16)
            throw new InvalidArgumentException('At most 16 tags are allowed per entity');
        foreach ($tags as $key => $value) {
            if (!preg_match('/^[A-Za-z0-9_.-]{1,80}$/', (string)$key) ||
                !is_string($value) || $value === '' || strlen($value) > 160)
                throw new InvalidArgumentException('Invalid tag key or value');
        }
        if (!$item['metrics']) throw new InvalidArgumentException('Each entity needs at least one metric');

        $identity = $kind . "\0" . $name . "\0" . $host;
        if (!isset($seen[$identity])) {
            $entityStmt->execute([$kind, $name, $host]);
            $existing = $entityStmt->fetch(PDO::FETCH_ASSOC);
            if (!$existing) {
                $distinctEntities->execute([$policy['entity_prefix'],$policy['entity_prefix']]);
                if ((int)$distinctEntities->fetchColumn() >= (int)$policy['max_entities'])
                    throw new InvalidArgumentException('Token entity limit reached');
            }
            foreach ($tags as $key => $value) {
                $tagCount->execute([$host, $key, $key, $value]);
                if ((int)$tagCount->fetchColumn() === 0) {
                    $distinctTagValues->execute([$key, $host, $key]);
                    if ((int)$distinctTagValues->fetchColumn() >= (int)$policy['max_label_values'])
                        throw new InvalidArgumentException("Tag value limit reached for '$key' on host");
                }
            }
            $oldTags = $existing ? $existing['tags'] : null;
            $newTags = json_encode($tags, JSON_THROW_ON_ERROR);
            $insertEntity->execute([
                $kind, $name, $host, $newTags,
                health_ingest_bool($entity, 'expected') ? 'true' : 'false',
                health_ingest_bool($entity, 'applicable') ? 'true' : 'false',
            ]);
            $entityId = (int)$insertEntity->fetchColumn();
            if (!$existing) {
                $insertChange->execute([$entityId, 'appeared', null, $newTags]);
            } elseif ($existing['retired_at'] !== null) {
                $insertChange->execute([$entityId, 'returned', $oldTags, $newTags]);
            } elseif (json_decode($oldTags, true) !== $tags) {
                $insertChange->execute([$entityId, 'tags_changed', $oldTags, $newTags]);
            }
            $seen[$identity] = $entityId;
        }
        $entityId = $seen[$identity];

        foreach ($item['metrics'] as $metric) {
            $metricCount++;
            if ($metricCount + count($body['retire']) > (int)$policy['max_batch'])
                throw new InvalidArgumentException('Total metric and retire entries exceed token batch limits');
            if (!is_array($metric)) throw new InvalidArgumentException('Metric entries must be objects');
            $code = (string)($metric['metric'] ?? '');
            if (!isset($metricDefs[$code])) throw new InvalidArgumentException("Unknown or disabled metric '$code'");
            if (!array_key_exists('value', $metric) || !is_scalar($metric['value']))
                throw new InvalidArgumentException("Metric '$code' needs a scalar value");
            $value = $metric['value'];
            $metricType = $metricDefs[$code];
            $valueNum = null; $valueText = null;
            if ($metricType === 'state') {
                $valueText = strtolower(trim((string)$value));
                if (!in_array($valueText, ['up','down','healthy','degraded','failed','stopped','running','ok','success','unknown'], true))
                    throw new InvalidArgumentException("Invalid state value for '$code'");
            } else {
                if (!is_numeric($value) || !is_finite((float)$value))
                    throw new InvalidArgumentException("Metric '$code' requires a finite number");
                $valueNum = (float)$value;
            }
            $sampledAt = (string)($metric['sampled_at'] ?? gmdate('Y-m-d\TH:i:s\Z'));
            $parsedAt = date_create_immutable($sampledAt);
            if (!$parsedAt || $parsedAt > new DateTimeImmutable('+5 minutes') || $parsedAt < new DateTimeImmutable('-400 days'))
                throw new InvalidArgumentException("Invalid or out-of-range sample time for '$code'");
            $sampleKey = (string)($metric['sample_key'] ?? '');
            if ($sampleKey === '') $sampleKey = $parsedAt->format('Y-m-d\TH:i:s.uP') . ':' . $code;
            if (strlen($sampleKey) > 160) throw new InvalidArgumentException('sample_key exceeds 160 characters');
            $source = substr(trim((string)($metric['source'] ?? $policy['description'])), 0, 100);
            $sampledAtSql = $parsedAt->format('Y-m-d H:i:s.uP');
            $touchEntity->execute([$sampledAtSql,$sampledAtSql,$entityId]);
            $bindingInsert->execute([$entityId, $code]);
            $sampleInsert->execute([$entityId, $code, $sampledAtSql, $valueNum, $valueText, $source, $sampleKey]);
            if ($sampleInsert->rowCount()) $accepted++; else $duplicates++;
        }
    }
    $retireEntity = $db->prepare("UPDATE health_entity SET retired_at=now(),expected=false,updated_at=now()
        WHERE kind=? AND name=? AND host=? AND retired_at IS NULL RETURNING entity_id,tags::text");
    $retireChange = $db->prepare("INSERT INTO health_entity_change(entity_id,change_kind,old_tags)
                                  VALUES (?,'vanished',?::jsonb)");
    $closeRetiredEvents = $db->prepare("UPDATE health_state_event SET ended_at=now()
        WHERE entity_id=? AND ended_at IS NULL");
    $markRetiredMetrics = $db->prepare("UPDATE health_metric_state SET current_state='unknown',
        candidate_state=NULL,candidate_n=0,recovery_n=0,updated_at=now() WHERE entity_id=?");
    foreach ($body['retire'] as $item) {
        if (!is_array($item)) throw new InvalidArgumentException('Retire entries must be entity objects');
        $kind = trim((string)($item['kind'] ?? ''));
        $name = trim((string)($item['name'] ?? ''));
        $host = trim((string)($item['host'] ?? ''));
        if (!preg_match('/^[A-Za-z0-9_.:-]{1,60}$/', $kind) || $name === '' || strlen($name) > 160 || strlen($host) > 255)
            throw new InvalidArgumentException('Invalid retired entity kind, name, or host');
        if (!str_starts_with($name, (string)$policy['entity_prefix']))
            throw new InvalidArgumentException('Retired entity is outside this token prefix');
        $retireEntity->execute([$kind,$name,$host]);
        $retired = $retireEntity->fetch(PDO::FETCH_ASSOC);
        if ($retired) {
            $retiredId = (int)$retired['entity_id'];
            $retireChange->execute([$retiredId,$retired['tags']]);
            $closeRetiredEvents->execute([$retiredId]);
            $markRetiredMetrics->execute([$retiredId]);
        }
    }
    $db->prepare("UPDATE health_ingest_token SET last_used_at = now() WHERE token_hash = ?")->execute([$tokenHash]);
    $db->prepare("INSERT INTO health_ingest_audit
                  (token_hash,source_ip,accepted,rejected,reason) VALUES (?,?::inet,?,?,NULL)")
        ->execute([$tokenHash,$sourceIp,$accepted,0]);
    $db->commit();
    echo json_encode(['ok' => true, 'accepted' => $accepted, 'duplicates' => $duplicates]);
} catch (InvalidArgumentException $e) {
    if ($db->inTransaction()) $db->rollBack();
    $audit(0, count($body['samples'] ?? []), $e->getMessage());
    health_ingest_fail(400, $e->getMessage());
} catch (Throwable $e) {
    if ($db->inTransaction()) $db->rollBack();
    error_log('health ingest failed: ' . $e->getMessage());
    $audit(0, count($body['samples'] ?? []), 'database or internal error');
    health_ingest_fail(500, 'Health sample ingestion failed');
}
