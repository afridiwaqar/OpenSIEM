#!/usr/bin/env python3
# OpenSIEM - GPL-3.0 Licensed
# Copyright (c) 2024-present
# See LICENSE for details.
#
# Incremental hourly roll-up of log volume, used by the Reports page.
#
# Reports must never scan the message table (hundreds of millions of rows). This job
# walks forward through it in id-bounded chunks, adding each hour's counts per system
# (and keyword-based severity split) to report_hourly, plus editable regex categories
# to report_hourly_cat. Run it every 10 minutes from a systemd timer; it picks up where
# each roll-up stopped.
#
#   python3 report_aggregate.py                # catch up (first run: last 7 days)
#   python3 report_aggregate.py --days 30      # first run only: backfill 30 days
#   python3 report_aggregate.py --reset        # throw away both roll-ups and rebuild them
#   python3 report_aggregate.py --reset-categories --category-days 90  # off-hours category backfill
#
# Design notes
#  * Progress is a calendar id (message.date). Calendar rows are written at ingest time and ids only
#    grow, so an id range is a time range, and idx_message_date makes each chunk a range scan.
#  * The job stays LAG_MINUTES behind "now": rows being committed right now could otherwise be
#    skipped for good, because the watermark would move past them.
#  * Restored (rehydrated) rows have negative calendar ids and are never counted: they are old
#    data coming back, not new activity.
#  * Each chunk and its watermark commit in ONE transaction, so a crash can never double-count.
#  * Category counts have a separate watermark so they can be backfilled without replaying
#    or double-counting the existing volume roll-up. A 90-day category backfill can be slow.
import sys, json, argparse, logging, configparser
import psycopg2

LAG_MINUTES  = 2
CHUNK_IDS    = 200_000
ADVISORY_KEY = 70101
RETENTION_DAYS = 400

# MUST match LOG_SEVERITY_KEYWORDS in api/logs/_lib.php (first matching level wins).
SEVERITY_KEYWORDS = {
    'critical': ['critical', 'fatal', 'panic', 'emergency'],
    'high':     ['error', 'failed', 'failure', 'denied', 'unauthorized'],
    'mid':      ['warn', 'refused', 'invalid user', 'timeout', 'timed out'],
}

def sev_case(col='m.message'):
    # '%%' not '%': this SQL is executed with parameters, and psycopg2 would otherwise read '%c' etc. as placeholders
    parts = []
    for level, words in SEVERITY_KEYWORDS.items():
        likes = ' OR '.join(f"{col} ILIKE '%%{w}%%'" for w in words)
        parts.append(f"WHEN ({likes}) THEN '{level}'")
    return "(CASE " + ' '.join(parts) + " ELSE 'info' END)"

def category_aggregate_sql(categories):
    case = "CASE " + ' '.join("WHEN m.message ~* %s THEN %s" for _ in categories) + " ELSE NULL END"
    sql = f"""
    INSERT INTO report_hourly_cat AS r (hour, device_ip, category, n)
    SELECT date_trunc('hour', c.date + c."time"),
           COALESCE(d.device_ip, 'unknown'),
           x.category,
           count(*)
      FROM (SELECT m.date, m.device_id, {case} AS category
              FROM message m WHERE m.date > %s AND m.date <= %s) x
      JOIN device   d ON d.device_id = x.device_id
      JOIN calendar c ON c.data_id   = x.date
     WHERE x.category IS NOT NULL
     GROUP BY 1, 2, 3
    ON CONFLICT (hour, device_ip, category) DO UPDATE
       SET n = r.n + EXCLUDED.n
    """
    params = [value for code, pattern in categories for value in (pattern, code)]
    return sql, params

AGG_SQL = f"""
INSERT INTO report_hourly AS r (hour, device_ip, events, critical, high, mid)
SELECT date_trunc('hour', c.date + c."time"),
       COALESCE(d.device_ip, 'unknown'),
       count(*),
       count(*) FILTER (WHERE x.sev = 'critical'),
       count(*) FILTER (WHERE x.sev = 'high'),
       count(*) FILTER (WHERE x.sev = 'mid')
  FROM (SELECT m.date, m.device_id, {sev_case()} AS sev
          FROM message m WHERE m.date > %s AND m.date <= %s) x
  JOIN device   d ON d.device_id = x.device_id
  JOIN calendar c ON c.data_id   = x.date
 GROUP BY 1, 2
ON CONFLICT (hour, device_ip) DO UPDATE
   SET events   = r.events   + EXCLUDED.events,
       critical = r.critical + EXCLUDED.critical,
       high     = r.high     + EXCLUDED.high,
       mid      = r.mid      + EXCLUDED.mid
"""

def connect():
    cfg = configparser.ConfigParser(); cfg.read('/etc/opensiem/opensiem.conf')
    d = cfg['database']
    return psycopg2.connect(host=d['host'], port=d.get('port', 5432), dbname=d['database'],
                            user=d['user'], password=d['password'],
                            options='-c statement_timeout=900000')   # 15 min per chunk, as a safety net

def scalar(cur, sql, args=None):
    cur.execute(sql, args); r = cur.fetchone(); return r[0] if r else None

def get_state(cur, key):
    return scalar(cur, "SELECT value FROM report_state WHERE key = %s", (key,))

def set_state(cur, key, value):
    cur.execute("""INSERT INTO report_state (key, value, updated_at) VALUES (%s, %s, now())
                   ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()""", (key, str(value)))

def run(days, max_chunks, reset, category_days=7, reset_categories=False):
    conn = connect(); cur = conn.cursor()
    if not scalar(cur, "SELECT pg_try_advisory_lock(%s)", (ADVISORY_KEY,)):
        return {'ok': True, 'skipped': 'another aggregation run is in progress'}
    try:
        if reset:
            cur.execute("TRUNCATE report_hourly, report_hourly_cat")
            cur.execute("DELETE FROM report_state WHERE key LIKE 'hourly_%'")
            conn.commit()
        elif reset_categories:
            cur.execute("TRUNCATE report_hourly_cat")
            cur.execute("DELETE FROM report_state WHERE key LIKE 'hourly_cat_%'")
            conn.commit()

        upper = scalar(cur, """SELECT data_id FROM calendar
                                WHERE data_id > 0 AND (date + "time") <= now()::timestamp - make_interval(mins => %s)
                                ORDER BY (date + "time") DESC LIMIT 1""", (LAG_MINUTES,))
        if upper is None:
            return {'ok': True, 'chunks': 0, 'note': 'no log lines yet'}

        last = get_state(cur, 'hourly_last_cal_id')
        first_run = last is None
        if first_run:
            lo = scalar(cur, """SELECT data_id FROM calendar
                                 WHERE data_id > 0 AND (date + "time") >= now()::timestamp - make_interval(days => %s)
                                 ORDER BY (date + "time") ASC LIMIT 1""", (days,))
            last = (lo if lo is not None else upper) - 1
        last = int(last)

        cur.execute("SELECT code, pattern FROM report_categories WHERE enabled ORDER BY priority, code")
        categories = cur.fetchall()
        cat_last = get_state(cur, 'hourly_cat_last_cal_id')
        cat_first_run = cat_last is None
        if cat_first_run:
            cat_lo = scalar(cur, """SELECT data_id FROM calendar
                                     WHERE data_id > 0 AND (date + "time") >= now()::timestamp - make_interval(days => %s)
                                     ORDER BY (date + "time") ASC LIMIT 1""", (max(0, category_days),))
            cat_last = (cat_lo if cat_lo is not None else upper) - 1
            if cat_lo is not None:
                cat_from = scalar(cur, 'SELECT (date + "time") FROM calendar WHERE data_id = %s', (cat_lo,))
            else:
                cat_from = scalar(cur, """SELECT (date + "time") FROM calendar
                                           WHERE data_id <= %s AND data_id > 0
                                           ORDER BY data_id DESC LIMIT 1""", (upper,))
            set_state(cur, 'hourly_cat_data_from', cat_from)
        cat_last = int(cat_last)

        chunks = 0
        while (last < upper or cat_last < upper) and (max_chunks is None or chunks < max_chunks):
            if last < upper:
                hi = min(last + CHUNK_IDS, upper)
                cur.execute(AGG_SQL, (last, hi))
                last = hi
                set_state(cur, 'hourly_last_cal_id', hi)
            if cat_last < upper:
                cat_hi = min(cat_last + CHUNK_IDS, upper)
                if categories:
                    cat_sql, cat_params = category_aggregate_sql(categories)
                    cur.execute(cat_sql, (*cat_params, cat_last, cat_hi))
                cat_last = cat_hi
                set_state(cur, 'hourly_cat_last_cal_id', cat_hi)
                cat_data_to = scalar(cur, """SELECT (date + "time") FROM calendar
                                               WHERE data_id <= %s AND data_id > 0
                                               ORDER BY data_id DESC LIMIT 1""", (cat_last,))
                if cat_data_to is not None:
                    set_state(cur, 'hourly_cat_data_to', cat_data_to)
            conn.commit()                     # chunk and watermark land together, or not at all
            chunks += 1
            logging.info(f"aggregated log roll-ups through calendar ids {last}/{cat_last} (target {upper})")

        done = (last >= upper)
        if done:
            data_to = scalar(cur, 'SELECT (date + "time") FROM calendar WHERE data_id = %s', (last,))
            set_state(cur, 'hourly_data_to', data_to)
            cur.execute("DELETE FROM report_hourly WHERE hour < now()::timestamp - make_interval(days => %s)", (RETENTION_DAYS,))
        cat_done = cat_last >= upper
        if cat_done:
            cur.execute("DELETE FROM report_hourly_cat WHERE hour < now()::timestamp - make_interval(days => %s)", (RETENTION_DAYS,))
        set_state(cur, 'hourly_updated_at', scalar(cur, "SELECT now()::timestamp(0)"))
        conn.commit()
        return {'ok': True, 'chunks': chunks, 'up_to_date': done and cat_done, 'last_cal_id': last,
                'category_last_cal_id': cat_last, 'first_run': first_run, 'category_first_run': cat_first_run}
    finally:
        try: cur.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_KEY,)); conn.commit()
        except Exception: pass
        conn.close()

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s', stream=sys.stderr)
    ap = argparse.ArgumentParser()
    ap.add_argument('--days', type=int, default=7, help='first run only: how far back to backfill')
    ap.add_argument('--max-chunks', type=int, default=None)
    ap.add_argument('--reset', action='store_true')
    ap.add_argument('--category-days', type=int, default=7,
                    help='first category run/backfill only: how far back to scan')
    ap.add_argument('--reset-categories', action='store_true',
                    help='rebuild only category counts (use with --category-days, off-hours)')
    a = ap.parse_args()
    try:
        print(json.dumps(run(a.days, a.max_chunks, a.reset, a.category_days, a.reset_categories)))
    except Exception as e:
        logging.exception('aggregation failed'); print(json.dumps({'ok': False, 'error': str(e)})); sys.exit(1)
