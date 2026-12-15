-- =============================================================================
-- OpenSIEM — Reporting: database migration
--
--     psql -U opensiem -d museum -f reports_migration.sql
--
-- Run outside a transaction (CREATE INDEX CONCURRENTLY). Safe to run twice.
-- =============================================================================

-- 1) When was an alert raised? ---------------------------------------------------
-- `alerts` never stored a creation time; the only record was the first row in
-- alert_occurrences. Reports need it, so it gets a real column. The default
-- means alarm_system.py needs no change: new alerts stamp themselves.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS created_at timestamp;

UPDATE alerts a
   SET created_at = o.first_at
  FROM (SELECT alert_id_fk, MIN(occurred_at) AS first_at
          FROM alert_occurrences GROUP BY alert_id_fk) o
 WHERE o.alert_id_fk = a.id AND a.created_at IS NULL;

ALTER TABLE alerts ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_created_at
    ON alerts (created_at);

-- alert_occurrences.occurred_at had no index: any "hits in the last 30 days" query scanned the table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_occurrences_occurred_at
    ON alert_occurrences (occurred_at);

-- 2) Pre-aggregated log volume ---------------------------------------------------
-- Reports must never scan the message table (hundreds of millions of rows). A small job
-- (report_aggregate.py) adds each hour's counts here: a few hundred rows per day.
CREATE TABLE IF NOT EXISTS report_hourly (
    hour       timestamp   NOT NULL,
    device_ip  varchar(45) NOT NULL,
    events     bigint      NOT NULL DEFAULT 0,
    critical   integer     NOT NULL DEFAULT 0,
    high       integer     NOT NULL DEFAULT 0,
    mid        integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, device_ip)
);

CREATE TABLE IF NOT EXISTS report_state (
    key        varchar(50) PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- 3) Report settings (one row) ---------------------------------------------------
-- sla: minutes allowed to ACKNOWLEDGE and to RESOLVE an alert, per severity.
CREATE TABLE IF NOT EXISTS report_settings (
    id         integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    org_name   varchar(120) NOT NULL DEFAULT 'Your organization',
    sla        jsonb NOT NULL DEFAULT '{"ack":{"critical":15,"high":60,"mid":240,"low":1440},
                                        "resolve":{"critical":240,"high":1440,"mid":4320,"low":10080}}',
    workload_weights jsonb NOT NULL DEFAULT '{"critical":8,"high":4,"mid":2,"low":1}',
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE report_settings ADD COLUMN IF NOT EXISTS workload_weights jsonb NOT NULL DEFAULT '{"critical":8,"high":4,"mid":2,"low":1}';
INSERT INTO report_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- 4) Auditable assignment, acknowledgement and status history -------------------
-- These events are exact from the migration onward. Existing alert_notes remain
-- available for context but are not a reliable source of structured history.
CREATE TABLE IF NOT EXISTS alert_events (
    id            bigserial PRIMARY KEY,
    alert_id      integer NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    happened_at   timestamptz NOT NULL DEFAULT now(),
    actor_id      integer REFERENCES login(user_id) ON DELETE SET NULL,
    kind          varchar(30) NOT NULL,
    from_user_id  integer REFERENCES login(user_id) ON DELETE SET NULL,
    to_user_id    integer REFERENCES login(user_id) ON DELETE SET NULL
);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_events_time_kind
    ON alert_events (happened_at, kind);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_events_alert_time
    ON alert_events (alert_id, happened_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_events_to_time
    ON alert_events (to_user_id, happened_at) WHERE to_user_id IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alert_events_actor_time
    ON alert_events (actor_id, happened_at) WHERE actor_id IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_acknowledged_by
    ON alerts (acknowledged_by);
