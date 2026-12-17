#!/usr/bin/env python3
"""Incremental health roll-up, state evaluator, staleness monitor, and alert outbox."""
import argparse
import configparser
import logging
import sys
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras

from health_engine import advance_state, classify_sample

LAG_SECONDS = 120
CHUNK_SIZE = 2000
LOCK_KEY = 70117
RAW_DAYS = 14
HOURLY_DAYS = 400


def connect():
    cfg = configparser.ConfigParser()
    cfg.read('/etc/opensiem/opensiem.conf')
    db = cfg['database']
    return psycopg2.connect(host=db['host'], port=db.get('port', 5432),
                            dbname=db['database'], user=db['user'], password=db['password'],
                            options='-c statement_timeout=900000')


def _insert_event(cur, entity_id, metric_code, state, sample_at, value_num, value_text, reason):
    cur.execute(
        """UPDATE health_state_event SET ended_at = %s
             WHERE entity_id = %s AND metric_code = %s AND ended_at IS NULL""",
        (sample_at, entity_id, metric_code)
    )
    cur.execute(
        """INSERT INTO health_state_event
           (entity_id,metric_code,state,value_num,value_text,started_at,reason)
           VALUES (%s,%s,%s,%s,%s,%s,%s)
           RETURNING event_id""",
        (entity_id, metric_code, state, value_num, value_text, sample_at, reason)
    )
    return cur.fetchone()[0]


def _thresholds(cur, entity_id, metric_code, tags, default_warning, default_critical):
    cur.execute(
        """SELECT warning_threshold, critical_threshold
             FROM health_threshold_override
            WHERE metric_code = %s AND enabled
              AND (entity_id = %s OR
                   (entity_id IS NULL AND tag_key IS NOT NULL AND %s::jsonb->>tag_key = tag_value))
            ORDER BY (entity_id IS NOT NULL) DESC, override_id DESC
            LIMIT 1""",
        (metric_code, entity_id, psycopg2.extras.Json(tags or {}))
    )
    row = cur.fetchone()
    if row:
        return (default_warning if row[0] is None else row[0],
                default_critical if row[1] is None else row[1])
    return default_warning, default_critical


def _record_sample_state(cur, row, job_now):
    sample_id, entity_id, code, sampled_at, value_num, value_text, tags, applicable, \
        metric_type, direction, warning, critical, stale_after, alert_on_breach = row
    cur.execute(
        """SELECT current_state,candidate_state,candidate_n,recovery_n,last_sample_at
             FROM health_metric_state WHERE entity_id=%s AND metric_code=%s FOR UPDATE""",
        (entity_id, code)
    )
    state_row = cur.fetchone()
    if state_row and state_row[4] and sampled_at <= state_row[4]:
        cur.execute("UPDATE health_sample SET evaluated_state='unknown' WHERE sample_id=%s", (sample_id,))
        cur.execute("UPDATE health_metric_state SET last_sample_id=GREATEST(last_sample_id,%s) WHERE entity_id=%s AND metric_code=%s",
                    (sample_id, entity_id, code))
        return None

    current, candidate_state, candidate_n, recovery_n, last_sample_at = \
        state_row if state_row else ('unknown', None, 0, 0, None)
    warning, critical = _thresholds(cur, entity_id, code, tags, warning, critical)
    candidate = classify_sample(metric_type, direction, warning, critical,
                                value_num, value_text, applicable)
    new_state, next_candidate, next_candidate_n, next_recovery_n, changed = advance_state(
        current, candidate, candidate_state, candidate_n, recovery_n
    )
    cur.execute(
        """INSERT INTO health_metric_state
           (entity_id,metric_code,current_state,candidate_state,candidate_n,recovery_n,
            last_sample_at,last_value_num,last_value_text,last_sample_id,updated_at)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
           ON CONFLICT (entity_id,metric_code) DO UPDATE SET
               current_state=EXCLUDED.current_state,candidate_state=EXCLUDED.candidate_state,
               candidate_n=EXCLUDED.candidate_n,recovery_n=EXCLUDED.recovery_n,
               last_sample_at=EXCLUDED.last_sample_at,last_value_num=EXCLUDED.last_value_num,
               last_value_text=EXCLUDED.last_value_text,last_sample_id=EXCLUDED.last_sample_id,
               updated_at=now()""",
        (entity_id, code, new_state, next_candidate, next_candidate_n, next_recovery_n,
         sampled_at, value_num, value_text, sample_id)
    )
    event_id = None
    if changed:
        event_id = _insert_event(cur, entity_id, code, new_state, sampled_at,
                                 value_num, value_text, 'sample')
        if alert_on_breach and new_state in ('degraded', 'down', 'unknown'):
            cur.execute("INSERT INTO health_alert_outbox(event_id) VALUES (%s) ON CONFLICT DO NOTHING",
                        (event_id,))
    cur.execute("UPDATE health_sample SET evaluated_state=%s WHERE sample_id=%s", (new_state, sample_id))
    return event_id


def _rollup_chunk(cur, sample_ids):
    cur.execute(
        """INSERT INTO health_hourly AS h
           (hour,entity_id,metric_code,sample_count,healthy_n,degraded_n,down_n,unknown_n,not_applicable_n,
            min_value,avg_value,max_value,last_value_num,last_value_text,last_sample_at)
           SELECT date_trunc('hour',sampled_at),entity_id,metric_code,count(*),
                  count(*) FILTER (WHERE evaluated_state='healthy'),
                  count(*) FILTER (WHERE evaluated_state='degraded'),
                  count(*) FILTER (WHERE evaluated_state='down'),
                  count(*) FILTER (WHERE evaluated_state='unknown'),
                  count(*) FILTER (WHERE evaluated_state='not_applicable'),
                  min(value_num),avg(value_num),max(value_num),
                  (array_agg(value_num ORDER BY sampled_at DESC) FILTER (WHERE value_num IS NOT NULL))[1],
                  (array_agg(value_text ORDER BY sampled_at DESC) FILTER (WHERE value_text IS NOT NULL))[1],
                  max(sampled_at)
             FROM health_sample
            WHERE sample_id = ANY(%s)
            GROUP BY 1,2,3
           ON CONFLICT (hour,entity_id,metric_code) DO UPDATE SET
               sample_count=h.sample_count+EXCLUDED.sample_count,
               healthy_n=h.healthy_n+EXCLUDED.healthy_n,
               degraded_n=h.degraded_n+EXCLUDED.degraded_n,
               down_n=h.down_n+EXCLUDED.down_n,
               unknown_n=h.unknown_n+EXCLUDED.unknown_n,
               not_applicable_n=h.not_applicable_n+EXCLUDED.not_applicable_n,
               min_value=CASE WHEN h.min_value IS NULL THEN EXCLUDED.min_value
                              WHEN EXCLUDED.min_value IS NULL THEN h.min_value
                              ELSE LEAST(h.min_value,EXCLUDED.min_value) END,
               avg_value=CASE WHEN h.avg_value IS NULL THEN EXCLUDED.avg_value
                              WHEN EXCLUDED.avg_value IS NULL THEN h.avg_value
                              ELSE (h.avg_value*h.sample_count+EXCLUDED.avg_value*EXCLUDED.sample_count)
                                   /(h.sample_count+EXCLUDED.sample_count) END,
               max_value=CASE WHEN h.max_value IS NULL THEN EXCLUDED.max_value
                              WHEN EXCLUDED.max_value IS NULL THEN h.max_value
                              ELSE GREATEST(h.max_value,EXCLUDED.max_value) END,
               last_value_text=CASE WHEN EXCLUDED.last_sample_at >= h.last_sample_at
                                    THEN COALESCE(EXCLUDED.last_value_text,h.last_value_text)
                                    ELSE h.last_value_text END,
               last_value_num=CASE WHEN EXCLUDED.last_sample_at >= h.last_sample_at
                                   THEN COALESCE(EXCLUDED.last_value_num,h.last_value_num)
                                   ELSE h.last_value_num END,
               last_sample_at=GREATEST(h.last_sample_at,EXCLUDED.last_sample_at)""",
        (sample_ids,)
    )


def _write_pipeline_samples(cur, now):
    cur.execute(
        """SELECT entity_id FROM health_entity
            WHERE kind='pipeline' AND name='OpenSIEM' AND host='localhost' FOR UPDATE"""
    )
    existing = cur.fetchone()
    cur.execute(
        """INSERT INTO health_entity(kind,name,host,tags,expected,applicable,last_seen_at)
           VALUES ('pipeline','OpenSIEM','localhost','{"role":"platform"}'::jsonb,true,true,%s)
           ON CONFLICT (kind,name,host) DO UPDATE SET
               last_seen_at=GREATEST(COALESCE(health_entity.last_seen_at,EXCLUDED.last_seen_at),
                                     EXCLUDED.last_seen_at),
               updated_at=now()
           RETURNING entity_id""",
        (now,)
    )
    entity_id = cur.fetchone()[0]
    if existing is None:
        cur.execute(
            """INSERT INTO health_entity_change(entity_id,change_kind,new_tags)
               VALUES (%s,'appeared','{"role":"platform"}'::jsonb)""",
            (entity_id,)
        )
    cur.execute(
        """SELECT CASE WHEN max(value::timestamp) IS NULL THEN NULL
                       ELSE GREATEST(0,EXTRACT(EPOCH FROM (now()::timestamp-max(value::timestamp)))::double precision)
                  END FROM report_state WHERE key='hourly_data_to'"""
    )
    collector_lag = cur.fetchone()[0]
    cur.execute(
        """SELECT COALESCE(sum(rejected),0)
             FROM health_ingest_audit
            WHERE happened_at >= %s - interval '1 minute' AND happened_at <= %s""",
        (now, now)
    )
    rejected = cur.fetchone()[0]
    cur.execute(
        """SELECT count(*) FROM health_sample
            WHERE evaluated_state IS NULL
              AND sampled_at <= %s-make_interval(secs=>%s)""",
        (now, LAG_SECONDS)
    )
    backlog = cur.fetchone()[0]
    metrics = {'ingest_rejections': rejected, 'queue_depth': backlog}
    if collector_lag is not None:
        metrics['collector_lag'] = float(collector_lag)
    for code, value in metrics.items():
        cur.execute(
            """INSERT INTO health_metric_binding(entity_id,metric_code)
               VALUES (%s,%s) ON CONFLICT DO NOTHING""",
            (entity_id, code)
        )
        cur.execute(
            """INSERT INTO health_sample
                   (entity_id,metric_code,sampled_at,value_num,source,sample_key)
               VALUES (%s,%s,%s,%s,'health-aggregate',%s)
               ON CONFLICT (entity_id,metric_code,sample_key) DO NOTHING""",
            (entity_id, code, now, value, f"{now.isoformat()}:{code}")
        )
    return entity_id


def _mark_stale(cur, now):
    cur.execute(
        """WITH expected_metrics AS (
               SELECT b.entity_id,b.metric_code,b.created_at AS expected_since
                 FROM health_metric_binding b WHERE b.expected
               UNION
               SELECT e.entity_id,t.metric_code,GREATEST(e.first_seen_at,t.created_at)
                 FROM health_entity e JOIN health_metric_template t ON t.enabled
                WHERE e.kind LIKE replace(t.kind_pattern,'*','%')
                  AND e.name LIKE replace(t.name_pattern,'*','%')
                  AND (t.tag_key IS NULL OR e.tags->>t.tag_key=t.tag_value)
           )
           SELECT e.entity_id,x.metric_code,d.stale_after_seconds,d.alert_on_breach,
                  x.expected_since
             FROM expected_metrics x
             JOIN health_entity e USING(entity_id)
             JOIN health_metric_def d USING(metric_code)
             LEFT JOIN health_metric_state s USING(entity_id,metric_code)
            WHERE s.entity_id IS NULL AND e.expected AND e.applicable AND d.enabled
              AND x.expected_since < %s-make_interval(secs=>d.stale_after_seconds)
            ORDER BY e.entity_id,x.metric_code""",
        (now,)
    )
    for entity_id, code, _, alert_on_breach, _ in cur.fetchall():
        cur.execute(
            """INSERT INTO health_metric_state
                   (entity_id,metric_code,current_state,last_sample_id,updated_at)
               VALUES (%s,%s,'unknown',0,%s)
               ON CONFLICT (entity_id,metric_code) DO NOTHING""",
            (entity_id, code, now)
        )
        if cur.rowcount:
            event_id = _insert_event(cur, entity_id, code, 'unknown', now,
                                     None, None, 'never_reported')
            if alert_on_breach:
                cur.execute("INSERT INTO health_alert_outbox(event_id) VALUES (%s) ON CONFLICT DO NOTHING",
                            (event_id,))

    cur.execute(
        """SELECT s.entity_id,s.metric_code,s.current_state,s.last_sample_at,
                  s.last_value_num,s.last_value_text,d.stale_after_seconds,d.alert_on_breach
             FROM health_metric_state s JOIN health_metric_def d USING(metric_code)
            WHERE s.current_state NOT IN ('unknown','not_applicable')
              AND s.last_sample_at < %s - make_interval(secs => d.stale_after_seconds)
            ORDER BY s.entity_id,s.metric_code""",
        (now,)
    )
    changed = 0
    for entity_id, code, state, sampled_at, value_num, value_text, _, alert_on_breach in cur.fetchall():
        event_id = _insert_event(cur, entity_id, code, 'unknown', now,
                                 value_num, value_text, 'stale')
        cur.execute(
            """UPDATE health_metric_state SET current_state='unknown',candidate_state=NULL,
                   candidate_n=0,recovery_n=0,updated_at=%s
                 WHERE entity_id=%s AND metric_code=%s""",
            (now, entity_id, code)
        )
        if alert_on_breach:
            cur.execute("INSERT INTO health_alert_outbox(event_id) VALUES (%s) ON CONFLICT DO NOTHING",
                        (event_id,))
        changed += 1
    return changed


def _deliver_alerts(conn):
    from alarm_system import alarm_system

    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute(
            """SELECT q.event_id,e.kind,e.name,e.host,s.metric_code,s.state,s.value_num,s.value_text
                 FROM health_alert_outbox q
                 JOIN health_state_event s ON s.event_id=q.event_id
                 JOIN health_entity e ON e.entity_id=s.entity_id
                WHERE q.delivered_at IS NULL
                ORDER BY q.event_id LIMIT 100"""
        )
        pending = cur.fetchall()
    delivered = 0
    for row in pending:
        value = row['value_text'] if row['value_text'] is not None else row['value_num']
        try:
            result = alarm_system.raise_alarm(
                case_name=f"Health {row['state']}: {row['kind']}/{row['name']} {row['metric_code']}",
                source_ip=None,
                severity='high' if row['state'] == 'down' else 'mid',
                details={'entity': row['name'], 'host': row['host'], 'kind': row['kind'],
                         'metric': row['metric_code'], 'state': row['state'], 'value': value,
                         'health_event_id': row['event_id']},
                alert_type='health'
            )
            if result.get('error'):
                raise RuntimeError(result['error'])
            with conn.cursor() as cur:
                cur.execute("UPDATE health_alert_outbox SET delivered_at=now(),attempts=attempts+1,updated_at=now() WHERE event_id=%s",
                            (row['event_id'],))
            conn.commit()
            delivered += 1
        except Exception as exc:
            logging.error("Failed to deliver health breach alert event=%s: %s", row['event_id'], exc)
            with conn.cursor() as cur:
                cur.execute("UPDATE health_alert_outbox SET attempts=attempts+1,last_error=%s,updated_at=now() WHERE event_id=%s",
                            (str(exc)[:2000], row['event_id']))
            conn.commit()
    return delivered


def run(max_chunks=None):
    conn = connect()
    cur = conn.cursor()
    try:
        cur.execute("SELECT pg_try_advisory_lock(%s)", (LOCK_KEY,))
        if not cur.fetchone()[0]:
            return {'ok': True, 'skipped': 'another health aggregation run is in progress'}
        cur.execute("SELECT last_id FROM health_job_state WHERE job_name='samples'")
        row = cur.fetchone()
        last_id = row[0] if row else 0
        cur.execute("SELECT COALESCE(max(sample_id),0) FROM health_sample WHERE sampled_at <= now() - make_interval(secs => %s)",
                    (LAG_SECONDS,))
        upper_id = cur.fetchone()[0]
        if row is None:
            cur.execute("INSERT INTO health_job_state(job_name,last_id) VALUES('samples',%s) ON CONFLICT DO NOTHING",
                        (last_id,))
            conn.commit()
        chunks = 0
        while max_chunks is None or chunks < max_chunks:
            cur.execute(
                """SELECT max(sample_id) FROM (
                       SELECT sample_id FROM health_sample
                        WHERE evaluated_state IS NULL AND sample_id<=%s
                        ORDER BY sample_id LIMIT %s
                   ) q""",
                (upper_id, CHUNK_SIZE)
            )
            high_id = cur.fetchone()[0]
            if high_id is None:
                break
            cur.execute(
                """SELECT s.sample_id,s.entity_id,s.metric_code,s.sampled_at,s.value_num,s.value_text,
                          e.tags,e.applicable,d.metric_type,d.bad_direction,d.warning_threshold,
                          d.critical_threshold,d.stale_after_seconds,d.alert_on_breach
                     FROM health_sample s
                     JOIN health_entity e USING(entity_id)
                     JOIN health_metric_def d USING(metric_code)
                    WHERE s.sample_id<=%s AND s.evaluated_state IS NULL
                    ORDER BY s.sample_id""",
                (high_id,)
            )
            samples = cur.fetchall()
            sample_ids = [sample[0] for sample in samples]
            for sample in samples:
                _record_sample_state(cur, sample, datetime.now(timezone.utc))
            _rollup_chunk(cur, sample_ids)
            last_id = max(last_id, high_id)
            cur.execute(
                """INSERT INTO health_job_state(job_name,last_id) VALUES('samples',%s)
                   ON CONFLICT(job_name) DO UPDATE SET
                       last_id=GREATEST(health_job_state.last_id,EXCLUDED.last_id),updated_at=now()""",
                (last_id,)
            )
            conn.commit()
            chunks += 1
            logging.info("evaluated health samples through id=%s (target=%s)", last_id, upper_id)
        now = datetime.now(timezone.utc)
        cur = conn.cursor()
        stale = _mark_stale(cur, now)
        _write_pipeline_samples(cur, now)
        cur.execute("DELETE FROM health_sample WHERE sampled_at < now() - make_interval(days => %s) AND sample_id <= %s AND evaluated_state IS NOT NULL",
                    (RAW_DAYS, last_id))
        cur.execute("DELETE FROM health_hourly WHERE hour < now() - make_interval(days => %s)", (HOURLY_DAYS,))
        conn.commit()
        delivered = _deliver_alerts(conn)
        cur.execute("SELECT EXISTS(SELECT 1 FROM health_sample WHERE evaluated_state IS NULL AND sample_id<=%s)",
                    (upper_id,))
        pending = cur.fetchone()[0]
        return {'ok': True, 'chunks': chunks, 'last_id': last_id, 'upper_id': upper_id,
                'up_to_date': not pending, 'stale_transitions': stale, 'alerts_delivered': delivered}
    finally:
        try:
            cur.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
            conn.commit()
        finally:
            conn.close()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
    parser = argparse.ArgumentParser()
    parser.add_argument('--max-chunks', type=int)
    args = parser.parse_args()
    try:
        print(run(args.max_chunks))
    except Exception:
        logging.exception("health aggregation failed")
        sys.exit(1)
