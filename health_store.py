#!/usr/bin/env python3
"""Internal normalized health sample writer for OpenSIEM's existing watcher feed."""
import configparser
from datetime import datetime, timezone
import json
import math

import psycopg2


def _connection():
    cfg = configparser.ConfigParser()
    cfg.read('/etc/opensiem/opensiem.conf')
    db = cfg['database']
    return psycopg2.connect(host=db['host'], port=db.get('port', 5432),
                            dbname=db['database'], user=db['user'], password=db['password'])


def record_entity_samples(kind, name, host, tags, metrics, sampled_at=None, source='watcher'):
    return record_entities_samples([{
        'kind': kind, 'name': name, 'host': host, 'tags': tags, 'metrics': metrics,
        'sampled_at': sampled_at, 'source': source,
    }])[0]


def record_entities_samples(records):
    """Persist multiple normalized entity observations in one transaction."""
    conn = _connection()
    try:
        with conn:
            with conn.cursor() as cur:
                entity_ids = []
                for record in records:
                    at = record.get('sampled_at') or datetime.now(timezone.utc)
                    if at.tzinfo is None:
                        at = at.replace(tzinfo=timezone.utc)
                    kind, name = record['kind'], record['name']
                    host, tags = record.get('host') or '', record.get('tags') or {}
                    metrics, source = record['metrics'], record.get('source', 'internal')
                    tag_json = json.dumps(tags, ensure_ascii=False)
                    cur.execute(
                        """SELECT entity_id,tags::text,retired_at FROM health_entity
                           WHERE kind=%s AND name=%s AND host=%s FOR UPDATE""",
                        (kind, name, host)
                    )
                    previous = cur.fetchone()
                    cur.execute(
                        """INSERT INTO health_entity
                               (kind,name,host,tags,expected,applicable,last_seen_at,retired_at)
                           VALUES (%s,%s,%s,%s::jsonb,true,true,%s,NULL)
                           ON CONFLICT (kind,name,host) DO UPDATE SET
                               tags=EXCLUDED.tags,
                               last_seen_at=GREATEST(COALESCE(health_entity.last_seen_at,EXCLUDED.last_seen_at),
                                                     EXCLUDED.last_seen_at),
                               retired_at=NULL,updated_at=now()
                           RETURNING entity_id""",
                        (kind, name, host, tag_json, at)
                    )
                    entity_id = cur.fetchone()[0]
                    entity_ids.append(entity_id)
                    if not previous:
                        cur.execute(
                            """INSERT INTO health_entity_change(entity_id,change_kind,new_tags)
                               VALUES (%s,'appeared',%s::jsonb)""", (entity_id, tag_json)
                        )
                    elif previous[2] is not None:
                        cur.execute(
                            """INSERT INTO health_entity_change(entity_id,change_kind,old_tags,new_tags)
                               VALUES (%s,'returned',%s::jsonb,%s::jsonb)""",
                            (entity_id, previous[1], tag_json)
                        )
                    elif json.loads(previous[1]) != tags:
                        cur.execute(
                            """INSERT INTO health_entity_change(entity_id,change_kind,old_tags,new_tags)
                               VALUES (%s,'tags_changed',%s::jsonb,%s::jsonb)""",
                            (entity_id, previous[1], tag_json)
                        )
                    for code, value in metrics.items():
                        cur.execute(
                            "SELECT metric_type FROM health_metric_def WHERE metric_code=%s AND enabled=true",
                            (code,)
                        )
                        row = cur.fetchone()
                        if not row:
                            raise ValueError(f"Unknown health metric definition: {code}")
                        if row[0] == 'state':
                            text_value = str(value).strip().lower()
                            if text_value not in ('up','down','healthy','degraded','failed','stopped','running','ok','success','unknown'):
                                raise ValueError(f"Invalid state sample for {code}: {value}")
                            numeric_value = None
                        else:
                            numeric_value = float(value)
                            if not math.isfinite(numeric_value):
                                raise ValueError(f"Health metric {code} must be finite")
                            text_value = None
                        cur.execute(
                            """INSERT INTO health_metric_binding(entity_id,metric_code)
                               VALUES (%s,%s) ON CONFLICT DO NOTHING""",
                            (entity_id, code)
                        )
                        key = f"{at.isoformat()}:{code}"
                        cur.execute(
                            """INSERT INTO health_sample
                                   (entity_id,metric_code,sampled_at,value_num,value_text,source,sample_key)
                               VALUES (%s,%s,%s,%s,%s,%s,%s)
                               ON CONFLICT (entity_id,metric_code,sample_key) DO NOTHING""",
                            (entity_id, code, at, numeric_value, text_value, source, key)
                        )
        return entity_ids
    finally:
        conn.close()
