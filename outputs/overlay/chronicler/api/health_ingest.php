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
function health_ingest_inventory_list(array $inventory, string $key, int $max = 1000): array {
    $value = $inventory[$key] ?? [];
    if (!is_array($value) || count($value) > $max) {
        throw new InvalidArgumentException("Invalid or oversized inventory field '$key'");
    }
    foreach ($value as $item) {
        if (!is_scalar($item) || strlen((string)$item) > 255) {
            throw new InvalidArgumentException("Invalid value in inventory field '$key'");
        }
    }
    return array_values($value);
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
$body['host'] = $body['host'] ?? [];
if (!is_array($body['samples']) || !is_array($body['retire']) ||
    !is_array($body['host']) ||
    (count($body['samples']) === 0 && count($body['retire']) === 0
        && empty($body['inventory'])))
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
    $st = $db->prepare("SELECT description, entity_prefix, bound_host, max_entities, max_batch, max_label_values
                          FROM health_ingest_token WHERE token_hash = ? AND enabled = true");
    $st->execute([$tokenHash]);
    $policy = $st->fetch(PDO::FETCH_ASSOC);
    if (!$policy) health_ingest_fail(401, 'Invalid or disabled token');

    if (count($body['samples']) + count($body['retire']) > (int)$policy['max_batch'])
        health_ingest_fail(413, 'Batch size outside token limits');
    $hostName = trim((string)($body['host']['name'] ?? ''));
    if ($hostName === '') {
        foreach ($body['samples'] as $item) {
            if (($item['entity']['kind'] ?? '') === 'host') {
                $hostName = trim((string)($item['entity']['name'] ?? ''));
                break;
            }
        }
    }
    if ($hostName === '' || !str_starts_with($hostName, (string)$policy['entity_prefix']))
        throw new InvalidArgumentException('A scoped host identity is required');

    $metricDefs = [];
    foreach ($db->query("SELECT metric_code, metric_type FROM health_metric_def WHERE enabled = true")->fetchAll(PDO::FETCH_ASSOC) as $row)
        $metricDefs[$row['metric_code']] = $row['metric_type'];

    $db->beginTransaction();
    $boundHostStmt = $db->prepare(
        "SELECT bound_host FROM health_ingest_token WHERE token_hash=? AND enabled=true FOR UPDATE"
    );
    $boundHostStmt->execute([$tokenHash]);
    $boundHost = $boundHostStmt->fetchColumn();
    if ($boundHost === false) throw new InvalidArgumentException('Token is no longer enabled');
    if ($boundHost === null) {
        $db->prepare("UPDATE health_ingest_token SET bound_host=? WHERE token_hash=?")
            ->execute([$hostName,$tokenHash]);
    } elseif ($boundHost !== $hostName) {
        throw new InvalidArgumentException('Token is bound to a different host');
    }
    $sequence = isset($body['sequence']) ? filter_var($body['sequence'], FILTER_VALIDATE_INT) : null;
    if (isset($body['schema_version']) && (int)$body['schema_version'] !== 1)
        throw new InvalidArgumentException('Unsupported health payload schema version');
    if ($sequence !== null && ($sequence === false || $sequence < 1))
        throw new InvalidArgumentException('Sequence must be a positive integer');
    if ($sequence !== null) {
        $db->prepare("INSERT INTO health_agent_sequence(token_hash,last_sequence)
                      VALUES (?,0) ON CONFLICT (token_hash) DO NOTHING")->execute([$tokenHash]);
        $st = $db->prepare("SELECT last_sequence FROM health_agent_sequence WHERE token_hash=? FOR UPDATE");
        $st->execute([$tokenHash]);
        $lastSequence = $st->fetchColumn();
        if ($lastSequence !== false && $sequence <= (int)$lastSequence) {
            $db->rollBack();
            echo json_encode(['ok' => true, 'accepted' => 0, 'duplicates' => 0, 'duplicate_sequence' => true]);
            exit;
        }
    }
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
                if (!in_array($valueText, ['up','down','healthy','degraded','failed','stopped','running','ok','success','unknown','not_applicable'], true))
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
    $hostId = null;
    if ($hostName !== '') {
        if (!str_starts_with($hostName, (string)$policy['entity_prefix']))
            throw new InvalidArgumentException('Host identity is outside this token prefix');
        $hostTags = $body['host']['tags'] ?? [];
        if (!is_array($hostTags) || count($hostTags) > 16)
            throw new InvalidArgumentException('Invalid host tags');
        foreach ($hostTags as $tagKey => $tagValue) {
            if (!preg_match('/^[A-Za-z0-9_.-]{1,80}$/', (string)$tagKey)
                || !is_string($tagValue) || $tagValue === '' || strlen($tagValue) > 160) {
                throw new InvalidArgumentException('Invalid host tag');
            }
        }
        $entityStmt->execute(['host',$hostName,$hostName]);
        $existing = $entityStmt->fetch(PDO::FETCH_ASSOC);
        if (!$existing) {
            $distinctEntities->execute([$policy['entity_prefix'],$policy['entity_prefix']]);
            if ((int)$distinctEntities->fetchColumn() >= (int)$policy['max_entities'])
                throw new InvalidArgumentException('Token entity limit reached');
        }
        foreach ($hostTags as $key => $value) {
            $tagCount->execute([$hostName,$key,$key,$value]);
            if ((int)$tagCount->fetchColumn() === 0) {
                $distinctTagValues->execute([$key,$hostName,$key]);
                if ((int)$distinctTagValues->fetchColumn() >= (int)$policy['max_label_values'])
                    throw new InvalidArgumentException("Tag value limit reached for '$key' on host");
            }
        }
        $oldTags = $existing ? $existing['tags'] : null;
        $newTags = json_encode($hostTags, JSON_THROW_ON_ERROR);
        $insertEntity->execute(['host',$hostName,$hostName,$newTags,'true','true']);
        $hostId = (int)$insertEntity->fetchColumn();
        $nowText = gmdate('Y-m-d H:i:sP');
        $touchEntity->execute([$nowText,$nowText,$hostId]);
        if (!$existing) {
            $insertChange->execute([$hostId,'appeared',null,$newTags]);
        } elseif ($existing['retired_at'] !== null) {
            $insertChange->execute([$hostId,'returned',$oldTags,$newTags]);
        } elseif (json_decode($oldTags, true) !== $hostTags) {
            $insertChange->execute([$hostId,'tags_changed',$oldTags,$newTags]);
        }
    }
    $inventory = $body['inventory'] ?? [];
    if (!is_array($inventory) || strlen(json_encode($inventory, JSON_THROW_ON_ERROR)) > 262144)
        throw new InvalidArgumentException('Invalid or oversized host inventory');
    if ($inventory && ($hostName === '' || $hostId === false || $hostId === null))
        throw new InvalidArgumentException('Host inventory requires a matching host identity');
    if ($hostId !== false && $hostId !== null && $inventory) {
        $known = ['fqdn','ips','macs','os_name','os_version','os_build','kernel','architecture',
            'virtualization','cpu_model','cpu_cores','ram_total_bytes','filesystems','timezone_name',
            'boot_time','domain_name','agent_version','config_version'];
        $unknown = array_diff(array_keys($inventory), array_merge($known, [
            'local_users','privileged_group_members','installed_software','security_changes',
            'top_process_names','listening_process_names','security_posture','security_event_counts',
            'security_events_reason','log_sources_reason','collector_failures','inventory_reasons',
            'local_user_count'
        ]));
        if ($unknown) throw new InvalidArgumentException('Inventory contains unsupported fields');
        $ips = health_ingest_inventory_list($inventory, 'ips', 64);
        $macs = health_ingest_inventory_list($inventory, 'macs', 64);
        foreach ($ips as $ip) {
            if (!filter_var($ip, FILTER_VALIDATE_IP))
                throw new InvalidArgumentException('Invalid IP address in host inventory');
        }
        foreach ($macs as $mac) {
            if (!preg_match('/^[A-Fa-f0-9:-]{11,23}$/', $mac))
                throw new InvalidArgumentException('Invalid MAC address in host inventory');
        }
        $filesystems = $inventory['filesystems'] ?? [];
        if (!is_array($filesystems) || count($filesystems) > 128)
            throw new InvalidArgumentException('Invalid or oversized filesystem inventory');
        foreach ($filesystems as $filesystem) {
            if (!is_array($filesystem) || !is_string($filesystem['mount'] ?? null)
                || !is_string($filesystem['type'] ?? null)
                || strlen($filesystem['mount']) > 255 || strlen($filesystem['type']) > 80) {
                throw new InvalidArgumentException('Invalid filesystem inventory item');
            }
        }
        foreach (['fqdn'=>255,'os_name'=>120,'os_version'=>160,'os_build'=>160,'kernel'=>160,
                  'architecture'=>60,'virtualization'=>120,'cpu_model'=>255,'timezone_name'=>100,
                  'domain_name'=>255,'agent_version'=>80,'config_version'=>80] as $key => $limit) {
            if (isset($inventory[$key]) &&
                (!is_string($inventory[$key]) || strlen($inventory[$key]) > $limit)) {
                throw new InvalidArgumentException("Invalid host inventory field '$key'");
            }
        }
        foreach (['cpu_cores'=>4096,'ram_total_bytes'=>PHP_INT_MAX,'local_user_count'=>1000000] as $key => $limit) {
            if (isset($inventory[$key]) &&
                (filter_var($inventory[$key], FILTER_VALIDATE_INT) === false ||
                 (int)$inventory[$key] < ($key === 'cpu_cores' ? 1 : 0) ||
                 (int)$inventory[$key] > $limit)) {
                throw new InvalidArgumentException("Invalid host inventory field '$key'");
            }
        }
        if (isset($inventory['boot_time']) &&
            (!is_string($inventory['boot_time']) || !date_create_immutable($inventory['boot_time']))) {
            throw new InvalidArgumentException("Invalid host inventory field 'boot_time'");
        }
        $sensitive = [];
        foreach (['local_users','privileged_group_members','installed_software','security_changes',
                  'top_process_names','listening_process_names'] as $key) {
            if (array_key_exists($key, $inventory)) {
                $sensitive[$key] = health_ingest_inventory_list($inventory, $key, 1000);
            }
        }
        foreach (['security_posture','security_event_counts'] as $key) {
            if (array_key_exists($key, $inventory)) {
                if (!is_array($inventory[$key]) || count($inventory[$key]) > 200) {
                    throw new InvalidArgumentException("Invalid inventory field '$key'");
                }
                foreach ($inventory[$key] as $name => $value) {
                    if (!preg_match('/^[A-Za-z0-9_.:-]{1,100}$/', (string)$name) ||
                        ($key === 'security_posture'
                            ? (!is_string($value) || !in_array($value, ['up','down','healthy','degraded','unknown','not_applicable'], true))
                            : (!is_numeric($value) || !is_finite((float)$value) || (float)$value < 0))) {
                        throw new InvalidArgumentException("Invalid value in inventory field '$key'");
                    }
                }
                if (array_key_exists('inventory_reasons', $inventory)) {
                    $reasons = $inventory['inventory_reasons'];
                    if (!is_array($reasons) || count($reasons) > 32) {
                        throw new InvalidArgumentException('Invalid inventory failure summary');
                    }
                    foreach ($reasons as $field => $reason) {
                        if (!preg_match('/^[A-Za-z0-9_-]{1,60}$/', (string)$field)
                            || !is_string($reason)
                            || !in_array($reason, ['unsupported','permission_denied','timeout','unavailable','collector_error'], true)) {
                            throw new InvalidArgumentException('Invalid inventory failure category');
                        }
                    }
                    $sensitive['inventory_reasons'] = $reasons;
                }
                $sensitive[$key] = $inventory[$key];
            }
        }
        if (array_key_exists('collector_failures', $inventory)) {
            $failures = $inventory['collector_failures'];
            if (!is_array($failures) || count($failures) > 16) {
                throw new InvalidArgumentException('Invalid collector failure summary');
            }
            foreach ($failures as $collector => $reason) {
                if (!preg_match('/^[A-Za-z0-9_-]{1,60}$/', (string)$collector)
                    || !is_string($reason)
                    || !in_array($reason, ['unsupported','permission_denied','timeout','unavailable','collector_error'], true)) {
                    throw new InvalidArgumentException('Invalid collector failure category');
                }
            }
            $sensitive['collector_failures'] = $failures;
        }
        if (isset($inventory['local_user_count']))
            $sensitive['local_user_count'] = (int)$inventory['local_user_count'];
        foreach (['security_events_reason','log_sources_reason'] as $key) {
            if (array_key_exists($key, $inventory)) {
                if (!is_string($inventory[$key]) || strlen($inventory[$key]) > 255) {
                    throw new InvalidArgumentException("Invalid inventory field '$key'");
                }
                $sensitive[$key] = $inventory[$key];
            }
        }
        $db->prepare(
            "INSERT INTO health_host_inventory
                (entity_id,fqdn,ips,macs,os_name,os_version,os_build,kernel,architecture,
                 virtualization,cpu_model,cpu_cores,ram_total_bytes,filesystems,timezone_name,
                 boot_time,domain_name,agent_version,config_version,sensitive_inventory,inventory_updated_at)
               VALUES (?,?,?::jsonb,?::jsonb,?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?,?,?,?::jsonb,now())
               ON CONFLICT (entity_id) DO UPDATE SET
                 fqdn=EXCLUDED.fqdn,ips=EXCLUDED.ips,macs=EXCLUDED.macs,os_name=EXCLUDED.os_name,
                 os_version=EXCLUDED.os_version,os_build=EXCLUDED.os_build,kernel=EXCLUDED.kernel,
                 architecture=EXCLUDED.architecture,virtualization=EXCLUDED.virtualization,
                 cpu_model=EXCLUDED.cpu_model,cpu_cores=EXCLUDED.cpu_cores,
                 ram_total_bytes=EXCLUDED.ram_total_bytes,filesystems=EXCLUDED.filesystems,
                 timezone_name=EXCLUDED.timezone_name,boot_time=EXCLUDED.boot_time,
                 domain_name=EXCLUDED.domain_name,agent_version=EXCLUDED.agent_version,
                 config_version=EXCLUDED.config_version,sensitive_inventory=EXCLUDED.sensitive_inventory,
                 inventory_updated_at=now()"
        )->execute([
            (int)$hostId, $inventory['fqdn'] ?? null, json_encode($ips, JSON_THROW_ON_ERROR),
            json_encode($macs, JSON_THROW_ON_ERROR), $inventory['os_name'] ?? null,
            $inventory['os_version'] ?? null, $inventory['os_build'] ?? null,
            $inventory['kernel'] ?? null, $inventory['architecture'] ?? null,
            $inventory['virtualization'] ?? null, $inventory['cpu_model'] ?? null,
            $inventory['cpu_cores'] ?? null, $inventory['ram_total_bytes'] ?? null,
            json_encode($filesystems, JSON_THROW_ON_ERROR), $inventory['timezone_name'] ?? null,
            $inventory['boot_time'] ?? null, $inventory['domain_name'] ?? null,
            $inventory['agent_version'] ?? null, $inventory['config_version'] ?? null,
            json_encode($sensitive, JSON_THROW_ON_ERROR),
        ]);
    }
    if ($sequence !== null) {
        $senderTime = isset($body['sender_time']) ? date_create_immutable((string)$body['sender_time']) : false;
        if (!$senderTime) throw new InvalidArgumentException('A valid sender_time is required with sequence');
        $skew = $senderTime ? abs(time() - $senderTime->getTimestamp()) : null;
        $db->prepare(
            "INSERT INTO health_agent_sequence
                (token_hash,entity_id,last_sequence,sender_time,received_at,clock_skew_seconds,agent_version,config_version)
               VALUES (?,?,?,?::timestamptz,now(),?,?,?)
               ON CONFLICT (token_hash) DO UPDATE SET entity_id=EXCLUDED.entity_id,
                 last_sequence=EXCLUDED.last_sequence,sender_time=EXCLUDED.sender_time,
                 received_at=now(),clock_skew_seconds=EXCLUDED.clock_skew_seconds,
                 agent_version=EXCLUDED.agent_version,config_version=EXCLUDED.config_version,
                 updated_at=now()"
        )->execute([
            $tokenHash, $hostId ?: null, $sequence,
            $senderTime ? $senderTime->format('Y-m-d H:i:sP') : null, $skew,
            substr((string)($body['agent_version'] ?? ''), 0, 80),
            substr((string)($body['config_version'] ?? ''), 0, 80),
        ]);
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
