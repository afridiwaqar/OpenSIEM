<?php
require_once __DIR__ . '/../../config/auth.php';
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/_lib.php';

require_login();
require_perm('read');
$viewer = current_user();
if (($viewer['role'] ?? '') !== 'admin') rpt_fail(403, 'Operational host inventory is restricted to administrators.');
header('Content-Type: application/json');

function health_rows(PDO $db, string $sql, array $params = []): array {
    $st = $db->prepare($sql);
    $st->execute($params);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}
function health_num($v): ?float { return $v === null ? null : (float)$v; }
function health_int($v): int { return (int)($v ?? 0); }
function health_bool($v): bool {
    return $v === true || $v === 1 || $v === '1' || $v === 't' || $v === 'true';
}
function health_tags($v): array {
    if (is_array($v)) return $v;
    if (!is_string($v) || $v === '') return [];
    $decoded = json_decode($v, true);
    return is_array($decoded) ? $decoded : [];
}

$db = pdo();
try {
    $db->exec('SET statement_timeout = 30000');
    $p = rpt_period($db, $_GET);
    $F = rpt_ts($p['from']);
    $T = rpt_ts($p['to']);
    $now = rpt_ts($p['now']);
    $periodSeconds = max(1, strtotime($p['to']) - strtotime($p['from']));
    $entityId = filter_var($_GET['entity_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

    $entitySql = "WITH expected_metrics AS (
            SELECT b.entity_id,b.metric_code FROM health_metric_binding b WHERE b.expected
            UNION
            SELECT e.entity_id,t.metric_code FROM health_entity e
              JOIN health_metric_template t ON t.enabled
             WHERE e.expected AND e.applicable
               AND e.kind LIKE replace(t.kind_pattern,'*','%')
               AND e.name LIKE replace(t.name_pattern,'*','%')
               AND (t.tag_key IS NULL OR e.tags->>t.tag_key=t.tag_value)
        ), metric_states AS (
            SELECT e.entity_id,
                   bool_or(s.current_state='down' AND s.last_sample_at >= now()-make_interval(secs=>d.stale_after_seconds)) AS has_down,
                   bool_or(s.current_state='degraded' AND s.last_sample_at >= now()-make_interval(secs=>d.stale_after_seconds)) AS has_degraded,
                   bool_or(s.entity_id IS NULL OR
                           (s.current_state <> 'not_applicable' AND
                            (s.current_state='unknown'
                             OR s.last_sample_at < now()-make_interval(secs=>d.stale_after_seconds)))) AS has_unknown,
                   count(*) FILTER (WHERE s.entity_id IS NOT NULL
                                      AND s.current_state <> 'not_applicable') AS metric_count,
                   count(*) FILTER (WHERE s.current_state='not_applicable') AS not_applicable_metric_count,
                   max(s.last_sample_at) AS latest_sample
              FROM health_entity e JOIN expected_metrics em USING(entity_id)
              JOIN health_metric_def d ON d.metric_code=em.metric_code AND d.enabled
              LEFT JOIN health_metric_state s ON s.entity_id=e.entity_id AND s.metric_code=d.metric_code
             GROUP BY e.entity_id
        )
        SELECT e.entity_id,e.kind,e.name,e.host,e.tags,e.expected,e.applicable,e.first_seen_at,
               e.last_seen_at,e.retired_at,COALESCE(ms.metric_count,0) AS metric_count,
               ms.latest_sample,
               CASE WHEN NOT e.applicable THEN 'not_applicable'
                    WHEN COALESCE(ms.has_down,false) THEN 'down'
                    WHEN COALESCE(ms.has_degraded,false) THEN 'degraded'
                    WHEN COALESCE(ms.has_unknown,false) OR ms.entity_id IS NULL THEN 'unknown'
                    WHEN ms.entity_id IS NOT NULL AND ms.metric_count=0
                         AND ms.not_applicable_metric_count > 0 THEN 'not_applicable'
                    ELSE 'healthy' END AS state
          FROM health_entity e LEFT JOIN metric_states ms USING(entity_id)";
    $summaryRows = health_rows($db, "WITH entity_states AS ($entitySql)
        SELECT count(*) FILTER (WHERE expected AND applicable AND state<>'not_applicable') AS expected,
               count(*) FILTER (WHERE expected AND applicable AND state<>'not_applicable'
                                      AND last_seen_at >= $F AND last_seen_at < $T) AS monitored,
               count(*) FILTER (WHERE expected AND applicable AND state='healthy') AS healthy,
               count(*) FILTER (WHERE expected AND applicable AND state='degraded') AS degraded,
               count(*) FILTER (WHERE expected AND applicable AND state='down') AS down,
               count(*) FILTER (WHERE expected AND applicable AND state='unknown') AS unknown,
               count(*) FILTER (WHERE expected AND (NOT applicable OR state='not_applicable')) AS not_applicable
          FROM entity_states");
    $counts = array_map('health_int', $summaryRows[0]);
    $rollupCheck = $db->prepare(
        "SELECT EXISTS(SELECT 1 FROM health_hourly WHERE hour >= ?::timestamptz AND hour < ?::timestamptz)"
    );
    $rollupCheck->execute([$F, $T]);
    $hasRolledUpData = health_bool($rollupCheck->fetchColumn());
    $groupHealthy = health_rows($db, "WITH entity_states AS ($entitySql)
        SELECT kind || ' / ' || COALESCE(tags->>'environment','unspecified') AS \"group\",
               count(*) FILTER (WHERE state='healthy') AS healthy,count(*) AS total
          FROM entity_states WHERE expected AND applicable
         GROUP BY kind,COALESCE(tags->>'environment','unspecified')
         ORDER BY count(*) DESC,kind,COALESCE(tags->>'environment','unspecified') LIMIT 30");
    foreach ($groupHealthy as &$g) {
        $g['healthy'] = health_int($g['healthy']);
        $g['total'] = health_int($g['total']);
    }
    unset($g);
    $entityRows = health_rows($db, $entitySql . ' ORDER BY e.kind,e.name,e.host,e.entity_id LIMIT 5000');
    foreach ($entityRows as &$row) {
        $row['tags'] = health_tags($row['tags']);
        $row['expected'] = health_bool($row['expected']);
        $row['applicable'] = health_bool($row['applicable']);
    }
    unset($row);

    $openIncidents = (int)$db->query("SELECT count(*) FROM health_state_event
        WHERE state IN ('down','degraded','unknown') AND ended_at IS NULL")->fetchColumn();
    $summary = [
        'expected' => $counts['expected'], 'monitored' => $counts['monitored'],
        'healthy' => $counts['healthy'], 'degraded' => $counts['degraded'], 'down' => $counts['down'],
        'unknown' => $counts['unknown'], 'not_applicable' => $counts['not_applicable'],
        'total_entities' => $counts['expected'] + $counts['not_applicable'],
        'open_incidents' => $openIncidents,
        'healthy_pct' => $counts['expected'] > 0 ? round(100 * $counts['healthy'] / $counts['expected'], 1) : null,
        'unknown_pct' => $counts['expected'] > 0 ? round(100 * $counts['unknown'] / $counts['expected'], 1) : null,
        'evaluated' => $hasRolledUpData,
        'healthy_by_group' => $groupHealthy,
    ];
    $stateEntities = ['healthy' => [], 'degraded' => [], 'down' => [], 'unknown' => [], 'not_applicable' => []];
    $groupStates = [];
    $hostCards = [];
    $hostKeys = [];
    $shared = [];
    foreach ($entityRows as $r) {
        if (!$r['expected']) continue;
        $state = $r['state'];
        $hostName = $r['kind'] === 'host' ? $r['name'] : ($r['host'] ?: '');
        $stateEntity = [
            'entity_id' => health_int($r['entity_id']), 'kind' => $r['kind'],
            'name' => $r['name'], 'host' => $r['host'], 'host_name' => $hostName,
            'state' => $state, 'since' => $r['latest_sample'],
            'reason' => $state === 'unknown' ? 'No recent metric sample' : $state,
            'tags' => $r['tags'],
        ];
        if (isset($stateEntities[$state]) && count($stateEntities[$state]) < 1000)
            $stateEntities[$state][] = $stateEntity;
        $groupName = $hostName !== '' ? 'Host · ' . $hostName
            : (($r['tags']['role'] ?? null) ? 'Role · ' . $r['tags']['role']
                : (($r['tags']['environment'] ?? null) ? 'Environment · ' . $r['tags']['environment'] : 'Shared / platform'));
        if (!isset($groupStates[$groupName])) {
            $groupStates[$groupName] = ['label' => $groupName, 'entities' => []];
            foreach (array_keys($stateEntities) as $stateKey) {
                $groupStates[$groupName][$stateKey] = 0;
                $groupStates[$groupName]['entities'][$stateKey] = [];
            }
        }
        if (isset($groupStates[$groupName][$state])) {
            $groupStates[$groupName][$state]++;
            if (count($groupStates[$groupName]['entities'][$state]) < 1000)
                $groupStates[$groupName]['entities'][$state][] = $stateEntity;
        }
        if ($r['kind'] === 'host' && $r['expected'] && $r['applicable']) {
            $hostCards[health_int($r['entity_id'])] = [
                'entity_id' => health_int($r['entity_id']), 'name' => $r['name'], 'ip' => $r['host'],
                'tags' => $r['tags'], 'state' => $state, 'last_seen_at' => $r['last_seen_at'],
                'os' => $r['tags']['os_name'] ?? $r['tags']['os'] ?? null,
                'agent_version' => $r['tags']['agent_version'] ?? null,
                'counts' => ['down' => 0, 'degraded' => 0, 'unknown' => 0],
                'expected_entities' => 0, 'healthy_entities' => 0, 'health_score_pct' => null,
                'exceptions' => [],
            ];
            $hostKeys[$r['name']] = health_int($r['entity_id']);
            if ($r['host'] !== '') $hostKeys[$r['host']] = health_int($r['entity_id']);
        }
    }
    foreach ($entityRows as $r) {
        if (!$r['expected'] || !$r['applicable']) continue;
        $hostName = $r['kind'] === 'host' ? $r['name'] : ($r['host'] ?: '');
        $hostId = $hostKeys[$hostName] ?? null;
        if ($hostId === null) continue;
        $hostCards[$hostId]['expected_entities']++;
        if ($r['state'] === 'healthy') $hostCards[$hostId]['healthy_entities']++;
    }
    foreach ($hostCards as &$hostCard) {
        if ($hostCard['expected_entities'] > 0) {
            $hostCard['health_score_pct'] = round(
                100 * $hostCard['healthy_entities'] / $hostCard['expected_entities'], 1
            );
        }
    }
    unset($hostCard);
    uasort($groupStates, static fn($a, $b) => array_sum(array_intersect_key($b, array_flip(['down','degraded','unknown'])))
        <=> array_sum(array_intersect_key($a, array_flip(['down','degraded','unknown']))) ?: strcmp($a['label'], $b['label']));
    $groupStates = array_slice(array_values($groupStates), 0, 100);
    if ($hostCards) {
        $hostIds = array_keys($hostCards);
        $placeholders = implode(',', array_fill(0, count($hostIds), '?'));
        foreach (health_rows($db, "SELECT i.entity_id,i.os_name,i.os_version,i.os_build,i.kernel,i.architecture,
                   i.agent_version,i.config_version,i.fqdn,i.domain_name,i.cpu_model,i.cpu_cores,
                   i.ram_total_bytes,i.boot_time,i.ips
              FROM health_host_inventory i WHERE i.entity_id IN ($placeholders)", $hostIds) as $inventory) {
            $id = health_int($inventory['entity_id']);
            $ips = health_tags($inventory['ips']);
            $inventory['ips'] = $ips;
            if ($ips) $hostCards[$id]['ip'] = $ips[0];
            $hostCards[$id]['inventory'] = $inventory;
            $hostCards[$id]['os'] = trim(($inventory['os_name'] ?? '') . ' ' . ($inventory['os_version'] ?? ''));
            $hostCards[$id]['agent_version'] = $inventory['agent_version'];
        }
    }

    $exceptions = [];
    foreach (health_rows($db, "WITH expected_metrics AS (
            SELECT b.entity_id,b.metric_code FROM health_metric_binding b WHERE b.expected
            UNION
            SELECT e.entity_id,t.metric_code FROM health_entity e
              JOIN health_metric_template t ON t.enabled
             WHERE e.expected AND e.applicable
               AND e.kind LIKE replace(t.kind_pattern,'*','%')
               AND e.name LIKE replace(t.name_pattern,'*','%')
               AND (t.tag_key IS NULL OR e.tags->>t.tag_key=t.tag_value)
        ), transitions AS (
            SELECT entity_id,metric_code,count(*) FILTER (WHERE started_at >= $F AND started_at < $T) AS transitions,
                   max(started_at) FILTER (WHERE state='healthy') AS recovered_at
              FROM health_state_event GROUP BY entity_id,metric_code
        )
        SELECT e.entity_id,e.kind,e.name,e.host,e.tags,d.metric_code,d.label,
               CASE WHEN NOT e.applicable OR s.current_state='not_applicable' THEN 'not_applicable'
                    WHEN s.entity_id IS NULL OR s.last_sample_at IS NULL
                      OR s.last_sample_at < now()-make_interval(secs=>d.stale_after_seconds) THEN 'unknown'
                    ELSE s.current_state END AS state,
               s.last_value_num,s.last_value_text,s.last_sample_at,d.stale_after_seconds,
               COALESCE(o.warning_threshold,d.warning_threshold) AS warning_threshold,
               COALESCE(o.critical_threshold,d.critical_threshold) AS critical_threshold,
               ev.started_at AS state_since,
               COALESCE(t.transitions,0) AS transitions,t.recovered_at,
               CASE WHEN s.current_state='not_applicable' THEN false
                    WHEN s.last_sample_at IS NULL THEN true
                    ELSE s.last_sample_at < now() - make_interval(secs => d.stale_after_seconds) END AS silent
          FROM health_entity e CROSS JOIN health_metric_def d
          JOIN expected_metrics em ON em.entity_id=e.entity_id AND em.metric_code=d.metric_code
          LEFT JOIN health_metric_state s ON s.entity_id=e.entity_id AND s.metric_code=d.metric_code
          LEFT JOIN transitions t ON t.entity_id=e.entity_id AND t.metric_code=d.metric_code
          LEFT JOIN LATERAL (
              SELECT warning_threshold,critical_threshold FROM health_threshold_override o
               WHERE o.enabled AND o.metric_code=d.metric_code
                 AND (o.entity_id=e.entity_id OR
                      (o.entity_id IS NULL AND o.tag_key IS NOT NULL AND e.tags->>o.tag_key=o.tag_value))
               ORDER BY (o.entity_id IS NOT NULL) DESC,o.override_id DESC LIMIT 1
          ) o ON true
          LEFT JOIN LATERAL (
              SELECT started_at FROM health_state_event
               WHERE entity_id=e.entity_id AND metric_code=d.metric_code
                 AND state=COALESCE(s.current_state,'unknown') AND ended_at IS NULL
               ORDER BY started_at DESC LIMIT 1
          ) ev ON true
         WHERE d.enabled AND e.expected AND e.applicable
           AND s.current_state IS DISTINCT FROM 'not_applicable'
           AND (s.current_state IN ('degraded','down','unknown') OR s.entity_id IS NULL
                OR COALESCE(t.transitions,0) >= 6
                OR (s.current_state <> 'not_applicable' AND s.last_sample_at IS NOT NULL
                    AND s.last_sample_at < now() - make_interval(secs => d.stale_after_seconds))
                OR (t.recovered_at >= now() - interval '24 hours' AND s.current_state='healthy'))
         ORDER BY CASE COALESCE(s.current_state,'unknown')
                    WHEN 'down' THEN 0 WHEN 'degraded' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END,
                  COALESCE(t.transitions,0) DESC,e.kind,e.name,d.metric_code LIMIT 1000") as $r) {
        $exception = ['entity_id' => health_int($r['entity_id']), 'kind' => $r['kind'], 'name' => $r['name'],
            'host' => $r['host'], 'tags' => health_tags($r['tags']), 'metric' => $r['metric_code'], 'label' => $r['label'],
            'state' => $r['state'], 'value' => $r['last_value_num'] ?? $r['last_value_text'],
            'threshold' => $r['critical_threshold'] ?? $r['warning_threshold'],
            'reason' => $r['silent'] ? 'No recent sample' : ($r['label'] . ' is ' . $r['state']),
            'since' => $r['state_since'] ?? $r['last_sample_at'],
            'last_sample_at' => $r['last_sample_at'], 'transitions' => health_int($r['transitions']),
            'silent' => health_bool($r['silent']), 'recovered_at' => $r['recovered_at'],
            'changed_24h' => $r['state_since'] !== null && strtotime($r['state_since']) >= time() - 86400,
            'trend' => health_int($r['transitions']) >= 6 ? 'Flapping' : null];
        $exceptions[] = $exception;
        $hostName = $r['kind'] === 'host' ? $r['name'] : $r['host'];
        $hostId = $hostKeys[$hostName] ?? null;
        if ($hostId !== null) {
            $exception['entity_name'] = $r['name'];
            $hostCards[$hostId]['exceptions'][] = $exception;
            if (isset($hostCards[$hostId]['counts'][$r['state']]))
                $hostCards[$hostId]['counts'][$r['state']]++;
            $rank = ['healthy' => 0, 'unknown' => 1, 'degraded' => 2, 'down' => 3];
            if (($rank[$r['state']] ?? 0) > ($rank[$hostCards[$hostId]['state']] ?? 0))
                $hostCards[$hostId]['state'] = $r['state'];
        } else {
            $shared[$r['kind']][] = $exception;
        }
    }

    $availabilitySql = "WITH expected_metrics AS (
            SELECT b.entity_id,b.metric_code FROM health_metric_binding b
             WHERE b.expected AND NOT EXISTS (
                 SELECT 1 FROM health_metric_state s
                  WHERE s.entity_id=b.entity_id AND s.metric_code=b.metric_code
                    AND s.current_state='not_applicable')
            UNION
            SELECT e.entity_id,t.metric_code FROM health_entity e
              JOIN health_metric_template t ON t.enabled
             WHERE e.expected AND e.applicable
               AND NOT EXISTS (
                   SELECT 1 FROM health_metric_state s
                    WHERE s.entity_id=e.entity_id AND s.metric_code=t.metric_code
                      AND s.current_state='not_applicable')
               AND e.kind LIKE replace(t.kind_pattern,'*','%')
               AND e.name LIKE replace(t.name_pattern,'*','%')
               AND (t.tag_key IS NULL OR e.tags->>t.tag_key=t.tag_value)
        ), expected AS (
            SELECT e.entity_id,e.kind,e.tags,d.metric_code,d.sample_interval_seconds,
                   GREATEST(0,$periodSeconds - COALESCE((
                       SELECT sum(EXTRACT(EPOCH FROM upper(period)-lower(period)))
                         FROM (
                             SELECT unnest(range_agg(tstzrange(GREATEST(m.starts_at,$F),
                                                                LEAST(m.ends_at,$T),'[)'))) AS period
                               FROM health_maintenance m
                              WHERE m.starts_at < $T AND m.ends_at > $F
                                AND (m.entity_id=e.entity_id OR
                                     (m.entity_id IS NULL AND e.tags->>m.tag_key=m.tag_value))
                         ) maintenance_union
                   ),0)) AS expected_seconds
              FROM health_entity e JOIN expected_metrics em USING(entity_id)
              JOIN health_metric_def d ON d.metric_code=em.metric_code AND d.availability_metric AND d.enabled
             WHERE e.expected AND e.applicable
        ), measured AS (
            SELECT x.entity_id,x.kind,COALESCE(x.tags->>'environment','unspecified') AS environment,
                   x.metric_code,x.expected_seconds,x.sample_interval_seconds,
                   COALESCE(sum(h.healthy_n),0) AS healthy_n,
                   COALESCE(sum(h.degraded_n),0) AS degraded_n,
                   COALESCE(sum(h.down_n),0) AS down_n,
                   COALESCE(sum(h.unknown_n),0) AS unknown_n,
                   COALESCE(sum(CASE WHEN h.hour IS NULL THEN 0
                                     ELSE LEAST((h.healthy_n+h.degraded_n+h.down_n)
                                                *x.sample_interval_seconds,3600) END),0) AS measured_seconds
              FROM expected x LEFT JOIN health_hourly h ON h.entity_id=x.entity_id AND h.metric_code=x.metric_code
                   AND h.hour >= date_trunc('hour',$F) AND h.hour < $T
                   AND NOT EXISTS (SELECT 1 FROM health_maintenance m
                       WHERE m.starts_at < h.hour + interval '1 hour' AND m.ends_at > h.hour
                         AND (m.entity_id=x.entity_id OR
                              (m.entity_id IS NULL AND x.tags->>m.tag_key=m.tag_value)))
             GROUP BY x.entity_id,x.kind,x.tags,x.metric_code,x.expected_seconds,x.sample_interval_seconds
        ), outage AS (
            SELECT e.entity_id,e.metric_code,count(*) FILTER (WHERE e.started_at >= $F AND e.started_at < $T) AS incidents,
                   max(EXTRACT(EPOCH FROM (LEAST(COALESCE(e.ended_at,$T),$T)-GREATEST(e.started_at,$F))))
                       FILTER (WHERE e.state='down') AS longest_outage,
                   avg(EXTRACT(EPOCH FROM (e.ended_at-e.started_at))) FILTER (WHERE e.state='down' AND e.ended_at IS NOT NULL) AS mttr
              FROM health_state_event e WHERE e.state='down' AND e.started_at < $T
               AND (e.ended_at IS NULL OR e.ended_at >= $F)
             GROUP BY e.entity_id,e.metric_code
        )
        SELECT m.kind,m.environment,count(DISTINCT m.entity_id) AS entities,
               sum(m.healthy_n) AS healthy_n,sum(m.degraded_n) AS degraded_n,sum(m.down_n) AS down_n,
               sum(m.unknown_n) AS unknown_n,sum(m.measured_seconds) AS measured_seconds,
               sum(m.expected_seconds) AS expected_seconds,
               CASE WHEN sum(m.healthy_n+m.degraded_n+m.down_n)>0
                    THEN round(100.0*sum(m.healthy_n)/sum(m.healthy_n+m.degraded_n+m.down_n),2) END AS uptime_pct,
               CASE WHEN sum(m.expected_seconds)>0
                    THEN round(100.0*LEAST(sum(m.measured_seconds),sum(m.expected_seconds))/sum(m.expected_seconds),2) END AS measured_pct,
               sum(COALESCE(o.incidents,0)) AS incidents,max(o.longest_outage) AS longest_outage,
               avg(o.mttr) AS mttr
          FROM measured m LEFT JOIN outage o USING(entity_id,metric_code)
         GROUP BY m.kind,m.environment
         ORDER BY entities DESC,m.kind,m.environment LIMIT 50";
    $availability = [];
    foreach (health_rows($db, $availabilitySql) as $r) {
        $availability[] = ['group' => $r['kind'] . ' / ' . $r['environment'], 'entities' => health_int($r['entities']),
            'uptime_pct' => health_num($r['uptime_pct']), 'measured_pct' => health_num($r['measured_pct']),
            'incidents' => health_int($r['incidents']), 'longest_outage_seconds' => health_num($r['longest_outage']),
            'mttr_seconds' => health_num($r['mttr']), 'healthy_samples' => health_int($r['healthy_n']),
            'degraded_samples' => health_int($r['degraded_n']), 'down_samples' => health_int($r['down_n']),
            'unknown_samples' => health_int($r['unknown_n'])];
    }
    $totalAvailable = 0;
    $totalMeasured = 0;
    foreach ($availability as $item) {
        $totalAvailable += $item['healthy_samples'];
        $totalMeasured += $item['healthy_samples'] + $item['degraded_samples'] + $item['down_samples'];
    }
    $summary['availability_pct'] = $totalMeasured > 0 ? round(100 * $totalAvailable / $totalMeasured, 2) : null;
    $coverageRows = health_rows($db, "WITH expected_metrics AS (
            SELECT b.entity_id,b.metric_code FROM health_metric_binding b
             WHERE b.expected AND NOT EXISTS (
                 SELECT 1 FROM health_metric_state s
                  WHERE s.entity_id=b.entity_id AND s.metric_code=b.metric_code
                    AND s.current_state='not_applicable')
            UNION
            SELECT e.entity_id,t.metric_code FROM health_entity e JOIN health_metric_template t ON t.enabled
             WHERE e.expected AND e.applicable AND e.kind LIKE replace(t.kind_pattern,'*','%')
               AND e.name LIKE replace(t.name_pattern,'*','%')
               AND NOT EXISTS (
                   SELECT 1 FROM health_metric_state s
                    WHERE s.entity_id=e.entity_id AND s.metric_code=t.metric_code
                      AND s.current_state='not_applicable')
               AND (t.tag_key IS NULL OR e.tags->>t.tag_key=t.tag_value)
        )
        SELECT COALESCE(sum(LEAST((h.healthy_n+h.degraded_n+h.down_n)*d.sample_interval_seconds,3600)),0) AS measured,
               COALESCE(count(DISTINCT (e.entity_id,d.metric_code)),0) AS metrics
          FROM health_entity e JOIN expected_metrics em USING(entity_id)
          JOIN health_metric_def d ON d.metric_code=em.metric_code AND d.availability_metric AND d.enabled
          LEFT JOIN health_hourly h ON h.entity_id=e.entity_id AND h.metric_code=d.metric_code
               AND h.hour >= date_trunc('hour',$F) AND h.hour < $T
               AND NOT EXISTS (SELECT 1 FROM health_maintenance m
                    WHERE m.starts_at < h.hour+interval '1 hour' AND m.ends_at > h.hour
                      AND (m.entity_id=e.entity_id OR (m.entity_id IS NULL AND e.tags->>m.tag_key=m.tag_value)))
         WHERE e.expected AND e.applicable");
    $measuredSeconds = (float)($coverageRows[0]['measured'] ?? 0);
    $expectedSeconds = max(0, $periodSeconds * health_int($coverageRows[0]['metrics'] ?? 0));
    $summary['measured_pct'] = $expectedSeconds > 0
        ? round(100 * min($measuredSeconds, $expectedSeconds) / $expectedSeconds, 2) : null;
    foreach (health_rows($db, "SELECT e.entity_id,
                   CASE WHEN sum(h.healthy_n+h.degraded_n+h.down_n)>0
                        THEN round(100.0*sum(h.healthy_n) / sum(h.healthy_n+h.degraded_n+h.down_n),2) END AS uptime_pct,
                   CASE WHEN $periodSeconds > 0
                        THEN round(100.0*LEAST(sum(LEAST((h.healthy_n+h.degraded_n+h.down_n)
                                                          *d.sample_interval_seconds,3600)),
                                               $periodSeconds)/$periodSeconds,2) END AS measured_pct
              FROM health_entity e
              JOIN health_metric_binding b ON b.entity_id=e.entity_id AND b.expected
              JOIN health_metric_def d ON d.metric_code=b.metric_code AND d.availability_metric
              LEFT JOIN health_hourly h ON h.entity_id=e.entity_id AND h.metric_code=d.metric_code
                   AND h.hour >= date_trunc('hour',$F) AND h.hour < $T
                   AND NOT EXISTS (SELECT 1 FROM health_maintenance m
                       WHERE m.starts_at < h.hour+interval '1 hour' AND m.ends_at > h.hour
                         AND (m.entity_id=e.entity_id OR
                              (m.entity_id IS NULL AND e.tags->>m.tag_key=m.tag_value)))
             WHERE e.kind='host' AND e.expected AND e.applicable
             GROUP BY e.entity_id") as $hostAvailability) {
        $hostId = health_int($hostAvailability['entity_id']);
        if (isset($hostCards[$hostId])) {
            $hostCards[$hostId]['uptime_pct'] = health_num($hostAvailability['uptime_pct']);
            $hostCards[$hostId]['measured_pct'] = health_num($hostAvailability['measured_pct']);
        }
    }

    $capacity = [];
    foreach (health_rows($db, "WITH effective AS (
            SELECT e.entity_id,e.kind,e.name,e.host,e.tags,d.metric_code,d.label,d.unit,d.bad_direction,
                   COALESCE(o.warning_threshold,d.warning_threshold) AS warning_threshold,
                   COALESCE(o.critical_threshold,d.critical_threshold) AS critical_threshold,
                   s.last_value_num,s.last_sample_at
              FROM health_entity e JOIN health_metric_state s USING(entity_id)
              JOIN health_metric_def d USING(metric_code)
              LEFT JOIN LATERAL (
                  SELECT warning_threshold,critical_threshold FROM health_threshold_override o
                   WHERE o.enabled AND o.metric_code=d.metric_code
                     AND (o.entity_id=e.entity_id OR
                          (o.entity_id IS NULL AND o.tag_key IS NOT NULL AND e.tags->>o.tag_key=o.tag_value))
                   ORDER BY (o.entity_id IS NOT NULL) DESC,o.override_id DESC LIMIT 1
              ) o ON true
             WHERE d.enabled AND d.metric_type='gauge' AND d.critical_threshold IS NOT NULL
               AND s.last_sample_at >= now()-make_interval(secs=>d.stale_after_seconds)
        ), trend AS (
            SELECT h.entity_id,h.metric_code,count(DISTINCT h.hour) AS hours,
                   regr_slope(h.avg_value,EXTRACT(EPOCH FROM h.hour)) AS slope
              FROM health_hourly h
             WHERE h.hour >= now()-interval '30 days'
             GROUP BY h.entity_id,h.metric_code
        )
        SELECT e.*,t.hours,t.slope,
               CASE WHEN t.hours >= 336 AND t.slope IS NOT NULL
                          AND ((e.bad_direction='high' AND t.slope>0)
                            OR (e.bad_direction='low' AND t.slope<0))
                    THEN GREATEST(0,(e.critical_threshold-e.last_value_num)/t.slope) END AS seconds_to_limit
          FROM effective e LEFT JOIN trend t USING(entity_id,metric_code)
         WHERE e.last_value_num IS NOT NULL AND e.critical_threshold IS NOT NULL
         ORDER BY CASE WHEN e.bad_direction='low'
                       THEN (e.last_value_num-e.critical_threshold)/NULLIF(ABS(e.critical_threshold),0)
                       ELSE (e.critical_threshold-e.last_value_num)/NULLIF(ABS(e.critical_threshold),0) END,
                  e.kind,e.name,e.metric_code LIMIT 50") as $r) {
        $capacity[] = ['entity_id' => health_int($r['entity_id']), 'kind' => $r['kind'], 'name' => $r['name'],
            'host' => $r['host'], 'metric' => $r['metric_code'], 'label' => $r['label'], 'unit' => $r['unit'],
            'value' => health_num($r['last_value_num']), 'warning' => health_num($r['warning_threshold']),
            'critical' => health_num($r['critical_threshold']), 'direction' => $r['bad_direction'],
            'hours' => health_int($r['hours']), 'seconds_to_limit' => health_num($r['seconds_to_limit'])];
    }

    $anomalies = [];
    foreach (health_rows($db, "WITH series AS (
            SELECT h.entity_id,h.metric_code,h.hour,h.avg_value,
                   avg(h.avg_value) OVER (PARTITION BY h.entity_id,h.metric_code ORDER BY h.hour
                     ROWS BETWEEN 168 PRECEDING AND 1 PRECEDING) AS baseline,
                   stddev_samp(h.avg_value) OVER (PARTITION BY h.entity_id,h.metric_code ORDER BY h.hour
                     ROWS BETWEEN 168 PRECEDING AND 1 PRECEDING) AS deviation,
                   count(*) OVER (PARTITION BY h.entity_id,h.metric_code ORDER BY h.hour
                     ROWS BETWEEN 168 PRECEDING AND 1 PRECEDING) AS baseline_hours
              FROM health_hourly h
             WHERE h.hour >= $F - interval '7 days' AND h.hour < $T
        )
        SELECT e.entity_id,e.kind,e.name,e.host,s.metric_code,d.label,s.hour,s.avg_value,
               s.baseline,s.deviation,s.baseline_hours
          FROM series s JOIN health_entity e USING(entity_id)
          JOIN health_metric_def d USING(metric_code)
         WHERE s.hour >= $F AND s.hour < $T AND s.baseline_hours >= 168
           AND ((s.deviation > 0 AND abs(s.avg_value-s.baseline) >= 3*s.deviation)
             OR (s.deviation = 0 AND abs(s.avg_value-s.baseline) > 0))
         ORDER BY CASE WHEN s.deviation=0 THEN 1e99
                       ELSE abs(s.avg_value-s.baseline)/s.deviation END DESC,
                  e.kind,e.name,s.metric_code,s.hour DESC LIMIT 50") as $r) {
        $anomalies[] = ['entity_id' => health_int($r['entity_id']), 'kind' => $r['kind'], 'name' => $r['name'],
            'host' => $r['host'], 'metric' => $r['metric_code'], 'label' => $r['label'], 'hour' => $r['hour'],
            'value' => health_num($r['avg_value']), 'baseline' => health_num($r['baseline']),
            'deviation' => health_num($r['deviation']), 'baseline_hours' => health_int($r['baseline_hours'])];
    }

    $blindSpots = ['entities' => [], 'log_sources' => []];
    foreach (health_rows($db, "SELECT e.entity_id,e.kind,e.name,e.host,e.last_seen_at,e.expected,
                   max(d.stale_after_seconds) AS stale_after_seconds
              FROM health_entity e LEFT JOIN health_metric_state s USING(entity_id)
              LEFT JOIN health_metric_def d USING(metric_code)
             WHERE e.expected AND e.applicable
             GROUP BY e.entity_id
            HAVING e.last_seen_at IS NULL OR e.last_seen_at < now()-make_interval(secs=>COALESCE(max(d.stale_after_seconds),300))
             ORDER BY e.last_seen_at NULLS FIRST,e.kind,e.name LIMIT 100") as $r) {
        $blindSpots['entities'][] = ['entity_id' => health_int($r['entity_id']), 'kind' => $r['kind'],
            'name' => $r['name'], 'host' => $r['host'], 'last_seen_at' => $r['last_seen_at'],
            'state' => $r['last_seen_at'] === null ? 'never reported' : 'data stale'];
    }
    foreach (health_rows($db, "SELECT w.client_name,w.source_ip,w.last_message_at,
                   (SELECT max(h.hour) FROM report_hourly h WHERE h.device_ip=w.source_ip) AS last_rollup_at,
                   CASE WHEN w.last_message_at IS NULL THEN NULL
                        ELSE EXTRACT(EPOCH FROM (now()-w.last_message_at)) END AS silent_seconds
              FROM watcher_health w
             WHERE w.last_message_at IS NULL OR w.last_message_at < now()-interval '5 minutes'
             ORDER BY w.last_message_at NULLS FIRST,w.client_name,w.source_ip LIMIT 100") as $r) {
        $blindSpots['log_sources'][] = ['name' => $r['client_name'], 'host' => $r['source_ip'],
            'last_message_at' => $r['last_message_at'], 'last_rollup_at' => $r['last_rollup_at'],
            'silent_seconds' => health_num($r['silent_seconds'])];
    }

    $inventoryChanges = [];
    foreach (health_rows($db, "SELECT c.change_id,c.change_kind,c.changed_at,e.kind,e.name,e.host,
                   c.old_tags,c.new_tags
              FROM health_entity_change c JOIN health_entity e USING(entity_id)
             WHERE c.changed_at >= $F AND c.changed_at < $T
             ORDER BY c.changed_at DESC,c.change_id DESC LIMIT 200") as $r) {
        $inventoryChanges[] = ['id' => health_int($r['change_id']), 'change' => $r['change_kind'],
            'at' => $r['changed_at'], 'kind' => $r['kind'], 'name' => $r['name'], 'host' => $r['host'],
            'old_tags' => $r['old_tags'] === null ? null : health_tags($r['old_tags']),
            'new_tags' => $r['new_tags'] === null ? null : health_tags($r['new_tags'])];
    }

    $delivery = [];
    foreach (health_rows($db, "SELECT channel,count(*) AS total,
                   count(*) FILTER (WHERE status IN ('sent','read')) AS sent,
                   count(*) FILTER (WHERE status='failed') AS failed,
                   count(*) FILTER (WHERE read_at IS NOT NULL) AS read_n,
                   count(*) FILTER (WHERE status='queued') AS queued,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM (delivered_at-queued_at)))
                     FILTER (WHERE delivered_at IS NOT NULL) AS median_delivery_seconds,
                   percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM (read_at-delivered_at)))
                     FILTER (WHERE read_at IS NOT NULL AND delivered_at IS NOT NULL) AS median_read_seconds
              FROM notification_log WHERE queued_at >= $F AND queued_at < $T
             GROUP BY channel ORDER BY total DESC,channel") as $r) {
        $delivery[] = ['channel' => $r['channel'], 'total' => health_int($r['total']),
            'sent' => health_int($r['sent']), 'failed' => health_int($r['failed']),
            'read' => health_int($r['read_n']), 'queued' => health_int($r['queued']),
            'median_delivery_seconds' => health_num($r['median_delivery_seconds']),
            'median_time_to_read_seconds' => health_num($r['median_read_seconds'])];
    }

    $pipeline = [];
    foreach (health_rows($db, "SELECT d.metric_code,d.label,d.unit,e.entity_id,e.kind,e.name,e.host,
                   CASE WHEN NOT e.applicable THEN 'not_applicable'
                        WHEN s.entity_id IS NULL OR s.last_sample_at IS NULL
                          OR s.last_sample_at < now()-make_interval(secs=>d.stale_after_seconds) THEN 'unknown'
                        ELSE s.current_state END AS state,
                   s.last_value_num,s.last_value_text,s.last_sample_at
              FROM health_metric_def d LEFT JOIN health_entity e ON e.kind='pipeline' AND e.name='OpenSIEM'
              LEFT JOIN health_metric_state s ON s.entity_id=e.entity_id AND s.metric_code=d.metric_code
             WHERE d.metric_code IN ('ingest_rejections','queue_depth','collector_lag')
             ORDER BY d.metric_code") as $r) {
        $pipeline[] = ['metric' => $r['metric_code'], 'label' => $r['label'], 'unit' => $r['unit'],
            'state' => $r['state'], 'value' => $r['last_value_num'] ?? $r['last_value_text'],
            'last_sample_at' => $r['last_sample_at']];
    }

    $sharedCards = [];
    foreach ($shared as $kind => $items) {
        $sharedCards[] = ['kind' => $kind, 'exceptions' => $items];
    }
    $stateRank = ['down' => 0, 'degraded' => 1, 'unknown' => 2, 'healthy' => 3];
    usort($hostCards, static function ($a, $b) use ($stateRank) {
        return ($stateRank[$a['state']] ?? 2) <=> ($stateRank[$b['state']] ?? 2)
            ?: count($b['exceptions']) <=> count($a['exceptions'])
            ?: strcmp($a['name'], $b['name']);
    });
    $currentPeriodIncidents = health_rows($db, "SELECT
            count(*) FILTER (WHERE started_at >= $F AND started_at < $T) AS current_count,
            count(*) FILTER (WHERE started_at >= $F-make_interval(secs=>$periodSeconds) AND started_at < $F) AS previous_count
          FROM health_state_event WHERE state IN ('down','degraded') AND started_at < $T");
    $currentPeriodIncidents = $currentPeriodIncidents[0] ?? ['current_count' => 0, 'previous_count' => 0];
    $currentN = health_int($currentPeriodIncidents['current_count']);
    $previousN = health_int($currentPeriodIncidents['previous_count']);
    $previousPeriod = [
        'current_incidents' => $currentN,
        'previous_incidents' => $previousN,
        'delta' => $currentN - $previousN,
        'summary' => sprintf('%d incidents (%s%d) vs previous period', $currentN,
            $currentN - $previousN >= 0 ? '+' : '', $currentN - $previousN),
    ];
    $topIssues = [];
    foreach (array_slice($exceptions, 0, 5) as $issue) {
        $topIssues[] = [
            'host_name' => $issue['host'] ?: 'Shared / platform',
            'reason' => $issue['reason'], 'state' => $issue['state'],
        ];
    }

    $drilldown = null;
    if ($entityId !== false && $entityId !== null) {
        $st = $db->prepare("SELECT entity_id,kind,name,host,tags,expected,applicable,first_seen_at,last_seen_at
                              FROM health_entity WHERE entity_id=?");
        $st->execute([$entityId]);
        $entity = $st->fetch(PDO::FETCH_ASSOC);
        if ($entity) {
            $timeline = health_rows($db, "SELECT metric_code,state,started_at,ended_at,reason,value_num,value_text
                FROM health_state_event WHERE entity_id=:id AND started_at < $T
                  AND (ended_at IS NULL OR ended_at >= $F)
                ORDER BY started_at DESC,event_id DESC LIMIT 500", [':id' => $entityId]);
            $history = health_rows($db, "SELECT h.hour,h.metric_code,d.label,d.unit,h.sample_count,
                    h.healthy_n,h.degraded_n,h.down_n,h.unknown_n,h.avg_value,h.min_value,h.max_value,
                    h.last_value_num,h.last_value_text
                FROM health_hourly h JOIN health_metric_def d USING(metric_code)
                WHERE h.entity_id=:id AND h.hour >= date_trunc('hour',$F) AND h.hour < $T
                ORDER BY h.hour DESC,h.metric_code LIMIT 1000", [':id' => $entityId]);
            $entity['tags'] = health_tags($entity['tags']);
            $entity['expected'] = health_bool($entity['expected']);
            $entity['applicable'] = health_bool($entity['applicable']);
            $hostInventory = null;
            if ($entity['kind'] === 'host') {
                $inventoryStmt = $db->prepare("SELECT * FROM health_host_inventory WHERE entity_id=?");
                $inventoryStmt->execute([$entityId]);
                $hostInventory = $inventoryStmt->fetch(PDO::FETCH_ASSOC) ?: null;
                if ($hostInventory) {
                    foreach (['ips','macs','filesystems','sensitive_inventory'] as $jsonField) {
                        $hostInventory[$jsonField] = health_tags($hostInventory[$jsonField]);
                    }
                }
            }
            $drilldown = ['entity' => $entity, 'timeline' => $timeline, 'metrics' => $history,
                'host_inventory' => $hostInventory];
        } else {
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'Health entity not found']);
            exit;
        }
    }

    $out = ['ok' => true, 'generated_at' => $p['now'],
        'period' => ['label' => $p['label'], 'from' => $p['from'], 'to' => $p['to']],
        'summary' => $summary, 'exceptions' => $exceptions, 'availability' => $availability,
        'capacity' => $capacity, 'anomalies' => $anomalies, 'blind_spots' => $blindSpots,
        'inventory_changes' => $inventoryChanges, 'delivery' => $delivery,
        'pipeline' => $pipeline, 'drilldown' => $drilldown,
        'state_entities' => $stateEntities, 'group_states' => $groupStates,
        'host_cards' => $hostCards, 'shared_cards' => $sharedCards,
        'top_issues' => $topIssues, 'attention_count' => $counts['degraded'] + $counts['down'] + $counts['unknown'],
        'previous_period' => $previousPeriod,
        'definitions' => ['breach_samples' => 3, 'recovery_samples' => 5,
            'availability' => 'healthy / (healthy + degraded + down), excluding maintenance; measured coverage shown separately',
            'capacity_estimate_minimum_hours' => 336, 'anomaly_baseline_hours' => 168,
            'limits' => ['exceptions' => 200, 'capacity' => 50, 'anomalies' => 50, 'blind_spots' => 100]]];
    $out['entity_options'] = array_map(fn($r) => [
        'entity_id' => health_int($r['entity_id']),
        'label' => $r['kind'] . ' / ' . $r['name'] . ($r['host'] ? ' @ ' . $r['host'] : ''),
    ], array_slice($entityRows, 0, 500));
    if ($drilldown !== null) $out['drilldown'] = $drilldown;
    echo json_encode($out);
} catch (PDOException $e) {
    if ($e->getCode() === '57014') rpt_fail(408, 'Health report took too long to build. Try a shorter period.');
    if ($e->getCode() === '42P01' || $e->getCode() === '42703')
        rpt_fail(500, 'Operational health reporting is not set up yet. Apply operational_health_migration.sql and enable its jobs.');
    rpt_fail(500, $e->getMessage());
}
