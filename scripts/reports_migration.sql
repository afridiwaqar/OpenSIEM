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

-- 5) Log categories for SOC operations reports ---------------------------------
-- These editable regexes are evaluated in one CASE per message by
-- report_aggregate.py. If patterns change, reset/rebuild the hourly category
-- roll-up to make historical results consistent; do large backfills off-hours.
CREATE TABLE IF NOT EXISTS report_categories (
    code       varchar(60) PRIMARY KEY,
    label      varchar(120) NOT NULL,
    pattern    text NOT NULL,
    priority   smallint NOT NULL DEFAULT 100,
    enabled    boolean NOT NULL DEFAULT true
);

INSERT INTO report_categories (code, label, pattern, priority) VALUES
    ('win_4625', 'Windows failed logon (4625)', 'Security:4625', 10),
    ('win_4624', 'Windows successful logon (4624)', 'Security:4624', 11),
    ('win_4672', 'Windows privileged logon (4672)', 'Security:4672', 12),
    ('win_4720', 'Windows account created (4720)', 'Security:4720', 13),
    ('win_4698', 'Windows scheduled task created (4698)', 'Security:4698', 14),
    ('win_7045', 'Windows service installed (7045)', 'System:7045|SERVICE_INSTALLED', 15),
    ('win_1102', 'Windows security log cleared (1102)', 'Security:1102', 16),
    ('sudo', 'Sudo activity', 'sudo:', 20),
    ('privileged_logon', 'Linux privileged logon', '(^|[[:space:]])su([0-9])?:|session opened for user root', 30),
    ('auth_failed', 'Failed authentication', 'SSH login failed|SSH invalid user|SSH brute force|Failed password|Invalid user|authentication failure|Audit USER_AUTH FAILURE|Audit USER_LOGIN FAILURE', 40),
    ('auth_success', 'Successful authentication', 'SSH login accepted|Accepted (password|publickey|keyboard-interactive)|Audit USER_AUTH SUCCESS|Audit USER_LOGIN SUCCESS|login successful', 41)
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS report_hourly_cat (
    hour       timestamp NOT NULL,
    device_ip  varchar(45) NOT NULL,
    category   varchar(60) NOT NULL REFERENCES report_categories(code) ON DELETE CASCADE,
    n          bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, device_ip, category)
);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_report_hourly_cat_category_hour
    ON report_hourly_cat (category, hour);

-- 6) Stable correlation-rule identity and editable ATT&CK mapping --------------
-- use_case_id avoids relying on the human-readable rule name after a rename.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS use_case_id integer
    REFERENCES use_cases(case_id) ON DELETE SET NULL;

-- Existing correlation alerts include the original rule name in details.case_name.
UPDATE alerts a
   SET use_case_id = u.case_id
  FROM use_cases u
 WHERE a.use_case_id IS NULL
   AND a.alert_type = 'correlation'
   AND substring(a.admin_note FROM '"details": *[{][^}]*"case_name": *"([^"]*)"') = u.case_name;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_use_case_created
    ON alerts (use_case_id, created_at);

CREATE TABLE IF NOT EXISTS rule_tactic_map (
    case_id    integer NOT NULL REFERENCES use_cases(case_id) ON DELETE CASCADE,
    tactic     varchar(100) NOT NULL,
    technique  varchar(20) NOT NULL,
    PRIMARY KEY (case_id, tactic, technique)
);

-- Seed only when a configured rule name clearly identifies the behavior.
-- T1070.001 was superseded; MITRE currently identifies Clear Windows Event Logs
-- as T1685.005. Keep this table editable as rule names and coverage evolve.
INSERT INTO rule_tactic_map (case_id, tactic, technique)
SELECT case_id, 'Credential Access', 'T1110'
  FROM use_cases
 WHERE case_name ~* '(ssh|windows).*brute.?force|brute.?force.*(ssh|windows)'
ON CONFLICT DO NOTHING;

INSERT INTO rule_tactic_map (case_id, tactic, technique)
SELECT case_id, 'Discovery', 'T1046'
  FROM use_cases
 WHERE case_name ~* 'port.*scan|scan.*port'
ON CONFLICT DO NOTHING;

INSERT INTO rule_tactic_map (case_id, tactic, technique)
SELECT case_id, tactic, 'T1543.003'
  FROM use_cases
 CROSS JOIN (VALUES ('Persistence'), ('Privilege Escalation')) AS t(tactic)
 WHERE case_name ~* '(windows.*service.*install|service.*install.*windows|windows.*7045)'
ON CONFLICT DO NOTHING;

INSERT INTO rule_tactic_map (case_id, tactic, technique)
SELECT case_id, tactic, 'T1053.005'
  FROM use_cases
 CROSS JOIN (VALUES ('Execution'), ('Persistence'), ('Privilege Escalation')) AS t(tactic)
 WHERE case_name ~* '(windows.*scheduled.?task|scheduled.?task.*windows|windows.*4698)'
ON CONFLICT DO NOTHING;

INSERT INTO rule_tactic_map (case_id, tactic, technique)
SELECT case_id, 'Defense Impairment', 'T1685.005'
  FROM use_cases
 WHERE case_name ~* '(windows.*(log|event).*clear|(log|event).*clear.*windows|windows.*1102)'
ON CONFLICT DO NOTHING;
