-- OpenSIEM operational health report schema.
-- Safe to run repeatedly. Apply before enabling health ingest, evaluator, or probes.

CREATE TABLE IF NOT EXISTS health_entity (
    entity_id       bigserial PRIMARY KEY,
    kind            varchar(60) NOT NULL,
    name            varchar(160) NOT NULL,
    host            varchar(255) NOT NULL DEFAULT '',
    tags            jsonb NOT NULL DEFAULT '{}'::jsonb,
    expected        boolean NOT NULL DEFAULT true,
    applicable      boolean NOT NULL DEFAULT true,
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz,
    retired_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (kind, name, host)
);
CREATE INDEX IF NOT EXISTS idx_health_entity_kind_name ON health_entity (kind, name);
CREATE INDEX IF NOT EXISTS idx_health_entity_last_seen ON health_entity (last_seen_at);
CREATE INDEX IF NOT EXISTS idx_health_entity_tags ON health_entity USING gin (tags);

CREATE TABLE IF NOT EXISTS health_metric_def (
    metric_code          varchar(80) PRIMARY KEY,
    label                varchar(160) NOT NULL,
    metric_type          varchar(12) NOT NULL CHECK (metric_type IN ('state','gauge','age','count')),
    unit                 varchar(40) NOT NULL DEFAULT '',
    bad_direction        varchar(10) NOT NULL DEFAULT 'high' CHECK (bad_direction IN ('high','low','state')),
    warning_threshold   double precision,
    critical_threshold  double precision,
    sample_interval_seconds integer NOT NULL DEFAULT 60 CHECK (sample_interval_seconds > 0),
    stale_after_seconds integer NOT NULL DEFAULT 300 CHECK (stale_after_seconds > 0),
    availability_metric boolean NOT NULL DEFAULT false,
    alert_on_breach      boolean NOT NULL DEFAULT true,
    enabled              boolean NOT NULL DEFAULT true,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    CHECK (
        metric_type = 'state'
        OR warning_threshold IS NULL
        OR critical_threshold IS NULL
        OR (bad_direction = 'high' AND warning_threshold <= critical_threshold)
        OR (bad_direction = 'low' AND warning_threshold >= critical_threshold)
    )
);

INSERT INTO health_metric_def
    (metric_code,label,metric_type,unit,bad_direction,warning_threshold,critical_threshold,
     sample_interval_seconds,stale_after_seconds,availability_metric)
VALUES
    ('heartbeat_state','Heartbeat','state','','state',NULL,NULL,30,120,true),
    ('cpu_usage','CPU utilization','gauge','%', 'high',80,95,30,180,false),
    ('memory_usage','Memory utilization','gauge','%', 'high',85,95,30,180,false),
    ('disk_usage','Disk utilization','gauge','%', 'high',85,95,300,900,false),
    ('service_state','Service state','state','','state',NULL,NULL,30,180,true),
    ('probe_state','Probe state','state','','state',NULL,NULL,60,180,true),
    ('probe_latency','Probe latency','gauge','ms','high',1000,5000,60,180,false),
    ('certificate_expiry','Certificate time to expiry','age','seconds','low',2592000,604800,3600,10800,false),
    ('ingest_rejections','Ingest rejections','count','count','high',1,10,60,300,false),
    ('queue_depth','Health roll-up backlog','gauge','samples','high',1000,10000,60,300,false),
    ('collector_lag','Hourly log roll-up lag','age','seconds','high',900,3600,60,300,false)
ON CONFLICT (metric_code) DO NOTHING;

CREATE TABLE IF NOT EXISTS health_metric_binding (
    entity_id    bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    metric_code  varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    expected     boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, metric_code)
);
CREATE TABLE IF NOT EXISTS health_metric_template (
    template_id  bigserial PRIMARY KEY,
    metric_code  varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    kind_pattern varchar(80) NOT NULL DEFAULT '*',
    name_pattern varchar(160) NOT NULL DEFAULT '%',
    tag_key      varchar(80),
    tag_value    varchar(160),
    enabled      boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (metric_code,kind_pattern,name_pattern,tag_key,tag_value),
    CHECK ((tag_key IS NULL AND tag_value IS NULL) OR (tag_key IS NOT NULL AND tag_value IS NOT NULL))
);
ALTER TABLE health_metric_template ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS idx_health_metric_template_metric ON health_metric_template (metric_code,enabled);

INSERT INTO health_metric_template(metric_code,kind_pattern,name_pattern) VALUES
    ('heartbeat_state','host','%'),
    ('cpu_usage','host','%'),
    ('memory_usage','host','%'),
    ('service_state','service','%')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS health_threshold_override (
    override_id         bigserial PRIMARY KEY,
    metric_code         varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    entity_id           bigint REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    tag_key             varchar(80),
    tag_value           varchar(160),
    warning_threshold  double precision,
    critical_threshold double precision,
    enabled             boolean NOT NULL DEFAULT true,
    CHECK ((entity_id IS NOT NULL AND tag_key IS NULL AND tag_value IS NULL)
        OR (entity_id IS NULL AND tag_key IS NOT NULL AND tag_value IS NOT NULL)),
    UNIQUE NULLS NOT DISTINCT (metric_code, entity_id, tag_key, tag_value)
);
CREATE INDEX IF NOT EXISTS idx_health_override_metric_entity
    ON health_threshold_override (metric_code, entity_id) WHERE enabled;
CREATE INDEX IF NOT EXISTS idx_health_override_metric_tag
    ON health_threshold_override (metric_code, tag_key, tag_value) WHERE enabled;

CREATE TABLE IF NOT EXISTS health_sample (
    sample_id       bigserial PRIMARY KEY,
    entity_id       bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    metric_code     varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE RESTRICT,
    sampled_at      timestamptz NOT NULL,
    value_num       double precision,
    value_text      varchar(100),
    source          varchar(100) NOT NULL DEFAULT 'push',
    sample_key      varchar(160) NOT NULL,
    evaluated_state varchar(20) CHECK (evaluated_state IN ('healthy','degraded','down','unknown','not_applicable')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (entity_id, metric_code, sample_key)
);
CREATE INDEX IF NOT EXISTS idx_health_sample_id ON health_sample (sample_id);
CREATE INDEX IF NOT EXISTS idx_health_sample_unevaluated ON health_sample (sample_id)
    WHERE evaluated_state IS NULL;
CREATE INDEX IF NOT EXISTS idx_health_sample_unevaluated_time ON health_sample (sampled_at,sample_id)
    WHERE evaluated_state IS NULL;
CREATE INDEX IF NOT EXISTS idx_health_sample_metric_time ON health_sample (metric_code, sampled_at);
CREATE INDEX IF NOT EXISTS idx_health_sample_entity_time ON health_sample (entity_id, sampled_at);
INSERT INTO health_metric_binding(entity_id,metric_code)
    SELECT DISTINCT entity_id,metric_code FROM health_sample
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS health_hourly (
    hour            timestamptz NOT NULL,
    entity_id       bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    metric_code     varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    sample_count    integer NOT NULL DEFAULT 0,
    healthy_n       integer NOT NULL DEFAULT 0,
    degraded_n      integer NOT NULL DEFAULT 0,
    down_n          integer NOT NULL DEFAULT 0,
    unknown_n       integer NOT NULL DEFAULT 0,
    not_applicable_n integer NOT NULL DEFAULT 0,
    min_value       double precision,
    avg_value       double precision,
    max_value       double precision,
    last_value_num  double precision,
    last_value_text varchar(100),
    last_sample_at  timestamptz,
    PRIMARY KEY (hour, entity_id, metric_code)
);
ALTER TABLE health_hourly ADD COLUMN IF NOT EXISTS last_sample_at timestamptz;
CREATE INDEX IF NOT EXISTS idx_health_hourly_metric_hour ON health_hourly (metric_code, hour);
CREATE INDEX IF NOT EXISTS idx_health_hourly_entity_hour ON health_hourly (entity_id, hour);

CREATE TABLE IF NOT EXISTS health_metric_state (
    entity_id          bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    metric_code        varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    current_state      varchar(20) NOT NULL CHECK (current_state IN ('healthy','degraded','down','unknown','not_applicable')),
    candidate_state    varchar(20),
    candidate_n        integer NOT NULL DEFAULT 0,
    recovery_n         integer NOT NULL DEFAULT 0,
    last_sample_at     timestamptz,
    last_value_num     double precision,
    last_value_text    varchar(100),
    last_sample_id     bigint NOT NULL DEFAULT 0,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, metric_code)
);

CREATE TABLE IF NOT EXISTS health_state_event (
    event_id     bigserial PRIMARY KEY,
    entity_id    bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    metric_code  varchar(80) NOT NULL REFERENCES health_metric_def(metric_code) ON DELETE CASCADE,
    state        varchar(20) NOT NULL CHECK (state IN ('healthy','degraded','down','unknown','not_applicable')),
    value_num    double precision,
    value_text   varchar(100),
    started_at   timestamptz NOT NULL,
    ended_at     timestamptz,
    reason       varchar(100) NOT NULL DEFAULT 'sample',
    UNIQUE (entity_id, metric_code, started_at)
);
CREATE INDEX IF NOT EXISTS idx_health_state_event_time ON health_state_event (started_at, ended_at, state);
CREATE INDEX IF NOT EXISTS idx_health_state_event_entity ON health_state_event (entity_id, metric_code, started_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_health_state_event_open
    ON health_state_event (entity_id, metric_code) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS health_maintenance (
    maintenance_id bigserial PRIMARY KEY,
    entity_id      bigint REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    tag_key        varchar(80),
    tag_value      varchar(160),
    starts_at      timestamptz NOT NULL,
    ends_at        timestamptz NOT NULL,
    reason         text NOT NULL DEFAULT '',
    created_by     integer REFERENCES login(user_id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK ((entity_id IS NOT NULL AND tag_key IS NULL AND tag_value IS NULL)
        OR (entity_id IS NULL AND tag_key IS NOT NULL AND tag_value IS NOT NULL)),
    CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_health_maintenance_period ON health_maintenance (starts_at, ends_at);

CREATE TABLE IF NOT EXISTS health_check (
    check_id           bigserial PRIMARY KEY,
    entity_id          bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    check_kind         varchar(12) NOT NULL CHECK (check_kind IN ('tcp','http','certificate')),
    target_host        varchar(255) NOT NULL,
    target_port        integer,
    target_scheme      varchar(8) NOT NULL DEFAULT 'http' CHECK (target_scheme IN ('http','https')),
    target_path        varchar(500) NOT NULL DEFAULT '/',
    expected_status    integer NOT NULL DEFAULT 200,
    interval_seconds  integer NOT NULL DEFAULT 60 CHECK (interval_seconds > 0),
    timeout_seconds   integer NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
    enabled            boolean NOT NULL DEFAULT true,
    last_checked_at    timestamptz,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (target_port IS NULL OR target_port BETWEEN 1 AND 65535)
);
ALTER TABLE health_check ADD COLUMN IF NOT EXISTS target_scheme varchar(8) NOT NULL DEFAULT 'http';
CREATE INDEX IF NOT EXISTS idx_health_check_due ON health_check (enabled, last_checked_at);

CREATE TABLE IF NOT EXISTS health_entity_change (
    change_id    bigserial PRIMARY KEY,
    entity_id    bigint NOT NULL REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    change_kind  varchar(20) NOT NULL CHECK (change_kind IN ('appeared','vanished','tags_changed','returned')),
    old_tags     jsonb,
    new_tags     jsonb,
    changed_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_health_entity_change_time ON health_entity_change (changed_at, change_kind);

CREATE TABLE IF NOT EXISTS health_ingest_token (
    token_hash   char(64) PRIMARY KEY,
    description  varchar(160) NOT NULL,
    entity_prefix varchar(160) NOT NULL,
    bound_host   varchar(160),
    max_entities integer NOT NULL DEFAULT 1000 CHECK (max_entities BETWEEN 1 AND 50000),
    max_label_values integer NOT NULL DEFAULT 100 CHECK (max_label_values BETWEEN 1 AND 10000),
    max_batch    integer NOT NULL DEFAULT 500 CHECK (max_batch BETWEEN 1 AND 1000),
    enabled      boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
ALTER TABLE health_ingest_token ADD COLUMN IF NOT EXISTS max_label_values integer NOT NULL DEFAULT 100;
ALTER TABLE health_ingest_token ADD COLUMN IF NOT EXISTS bound_host varchar(160);

CREATE TABLE IF NOT EXISTS health_ingest_audit (
    audit_id    bigserial PRIMARY KEY,
    token_hash  char(64),
    source_ip   inet,
    accepted    integer NOT NULL DEFAULT 0,
    rejected    integer NOT NULL DEFAULT 0,
    reason      varchar(160),
    happened_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_health_ingest_audit_time ON health_ingest_audit (happened_at);

CREATE TABLE IF NOT EXISTS health_job_state (
    job_name   varchar(60) PRIMARY KEY,
    last_id    bigint NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS health_alert_outbox (
    event_id      bigint PRIMARY KEY REFERENCES health_state_event(event_id) ON DELETE CASCADE,
    attempts      integer NOT NULL DEFAULT 0,
    last_error    text,
    delivered_at  timestamptz,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS notification_log (
    delivery_id      bigserial PRIMARY KEY,
    notification_id  integer REFERENCES ui_notifications(id) ON DELETE SET NULL,
    alert_id         integer REFERENCES alerts(id) ON DELETE SET NULL,
    channel          varchar(40) NOT NULL,
    recipient        varchar(255) NOT NULL DEFAULT '',
    status           varchar(20) NOT NULL CHECK (status IN ('queued','sent','failed','read')),
    queued_at        timestamptz NOT NULL DEFAULT now(),
    delivered_at     timestamptz,
    read_at          timestamptz,
    error_message    text
);
CREATE INDEX IF NOT EXISTS idx_notification_log_time ON notification_log (queued_at, channel, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_log_ui_notification
    ON notification_log (notification_id) WHERE notification_id IS NOT NULL;

INSERT INTO health_metric_def
    (metric_code,label,metric_type,unit,bad_direction,warning_threshold,critical_threshold,
     sample_interval_seconds,stale_after_seconds,availability_metric,alert_on_breach)
VALUES
    ('cpu_iowait_pct','CPU I/O wait','gauge','%','high',10,25,60,180,false,true),
    ('cpu_steal_pct','CPU steal time','gauge','%','high',10,25,60,180,false,true),
    ('load_per_core','Load per CPU core','gauge','ratio','high',1.5,3,60,180,false,true),
    ('memory_available_bytes','Available memory','gauge','bytes','low',1073741824,536870912,60,180,false,true),
    ('swap_used_pct','Swap utilization','gauge','%','high',50,85,60,180,false,true),
    ('disk_free_bytes','Filesystem free space','gauge','bytes','low',10737418240,2147483648,300,900,false,true),
    ('disk_inode_used_pct','Filesystem inode utilization','gauge','%','high',85,95,300,900,false,true),
    ('disk_read_bytes_rate','Disk read throughput','gauge','bytes/s','high',NULL,NULL,60,180,false,false),
    ('disk_write_bytes_rate','Disk write throughput','gauge','bytes/s','high',NULL,NULL,60,180,false,false),
    ('network_state','Network interface state','state','','state',NULL,NULL,60,180,true,true),
    ('network_rx_bytes_rate','Network receive throughput','gauge','bytes/s','high',NULL,NULL,60,180,false,false),
    ('network_tx_bytes_rate','Network transmit throughput','gauge','bytes/s','high',NULL,NULL,60,180,false,false),
    ('network_errors_rate','Network errors','count','errors/s','high',1,10,60,180,false,true),
    ('network_drops_rate','Network drops','count','drops/s','high',1,10,60,180,false,true),
    ('tcp_connections','TCP connections','count','connections','high',500,2000,60,180,false,true),
    ('process_count','Process count','count','processes','high',NULL,NULL,60,180,false,false),
    ('process_zombies','Zombie process count','count','processes','high',1,5,60,180,false,true),
    ('service_restart_count','Service restarts','count','restarts','high',3,10,300,900,false,true),
    ('security_event_count','Security event count','count','events','high',NULL,NULL,300,900,false,false),
    ('agent_queue_depth','Agent offline queue depth','gauge','items','high',5000,20000,60,180,false,true),
    ('agent_oldest_queue_age','Oldest queued sample age','age','seconds','high',300,1800,60,180,false,true),
    ('agent_clock_skew','Agent clock skew','age','seconds','high',60,300,60,180,false,true),
    ('agent_cpu_pct','Watcher CPU utilization','gauge','%','high',1,5,60,180,false,true),
    ('agent_memory_bytes','Watcher memory use','gauge','bytes','high',104857600,268435456,60,180,false,true),
    ('collector_state','Collector status','state','','state',NULL,NULL,300,900,false,true),
    ('time_sync_state','Time synchronization state','state','','state',NULL,NULL,3600,10800,false,true),
    ('firewall_state','Firewall state','state','','state',NULL,NULL,3600,10800,false,true),
    ('antivirus_state','Antivirus state','state','','state',NULL,NULL,3600,10800,false,true),
    ('selinux_state','SELinux state','state','','state',NULL,NULL,3600,10800,false,true),
    ('apparmor_state','AppArmor state','state','','state',NULL,NULL,3600,10800,false,true),
    ('disk_read_iops','Disk read operations','gauge','IOPS','high',NULL,NULL,60,180,false,false),
    ('disk_write_iops','Disk write operations','gauge','IOPS','high',NULL,NULL,60,180,false,false),
    ('disk_latency_ms','Disk latency','gauge','ms','high',50,200,60,180,false,true),
    ('disk_utilization_pct','Disk utilization','gauge','%','high',80,95,60,180,false,true)
ON CONFLICT (metric_code) DO NOTHING;

INSERT INTO health_metric_template(metric_code,kind_pattern,name_pattern) VALUES
    ('network_state','interface','%'),
    ('network_rx_bytes_rate','interface','%'),
    ('network_tx_bytes_rate','interface','%'),
    ('network_errors_rate','interface','%'),
    ('network_drops_rate','interface','%'),
    ('disk_usage','filesystem','%'),
    ('disk_free_bytes','filesystem','%'),
    ('disk_inode_used_pct','filesystem','%'),
    ('disk_read_bytes_rate','filesystem','%'),
    ('disk_write_bytes_rate','filesystem','%'),
    ('disk_read_iops','filesystem','%'),
    ('disk_write_iops','filesystem','%'),
    ('disk_latency_ms','filesystem','%'),
    ('service_restart_count','service','%'),
    ('collector_state','collector','%')
ON CONFLICT DO NOTHING;

UPDATE health_metric_template
   SET enabled=false
 WHERE metric_code='disk_usage' AND kind_pattern='host' AND name_pattern='%'
   AND tag_key IS NULL AND tag_value IS NULL;
UPDATE health_metric_template
   SET enabled=false
 WHERE metric_code='disk_utilization_pct' AND kind_pattern='filesystem' AND name_pattern='%'
   AND tag_key IS NULL AND tag_value IS NULL;

-- Host inventory is intentionally separate from metric labels: inventory can
-- contain sensitive account, group, and installed-software identifiers.
CREATE TABLE IF NOT EXISTS health_host_inventory (
    entity_id          bigint PRIMARY KEY REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    fqdn               varchar(255),
    ips                jsonb NOT NULL DEFAULT '[]'::jsonb,
    macs               jsonb NOT NULL DEFAULT '[]'::jsonb,
    os_name            varchar(120),
    os_version         varchar(160),
    os_build           varchar(160),
    kernel             varchar(160),
    architecture       varchar(60),
    virtualization     varchar(120),
    cpu_model          varchar(255),
    cpu_cores          integer,
    ram_total_bytes    bigint,
    filesystems        jsonb NOT NULL DEFAULT '[]'::jsonb,
    timezone_name      varchar(100),
    boot_time          timestamptz,
    domain_name        varchar(255),
    agent_version      varchar(80),
    config_version     varchar(80),
    sensitive_inventory jsonb NOT NULL DEFAULT '{}'::jsonb,
    inventory_updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (cpu_cores IS NULL OR cpu_cores BETWEEN 1 AND 4096),
    CHECK (ram_total_bytes IS NULL OR ram_total_bytes >= 0),
    CHECK (jsonb_typeof(ips) = 'array'),
    CHECK (jsonb_typeof(macs) = 'array'),
    CHECK (jsonb_typeof(filesystems) = 'array'),
    CHECK (jsonb_typeof(sensitive_inventory) = 'object')
);

CREATE TABLE IF NOT EXISTS health_collector_config (
    config_id   bigserial PRIMARY KEY,
    scope_kind  varchar(12) NOT NULL CHECK (scope_kind IN ('global','tag','host')),
    scope_key   varchar(160) NOT NULL DEFAULT '',
    tag_key     varchar(80),
    tag_value   varchar(160),
    entity_id   bigint REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    config      jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled     boolean NOT NULL DEFAULT true,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (jsonb_typeof(config) = 'object'),
    CHECK (
       (scope_kind='global' AND scope_key='' AND tag_key IS NULL AND tag_value IS NULL AND entity_id IS NULL)
       OR (scope_kind='tag' AND tag_key IS NOT NULL AND tag_value IS NOT NULL AND entity_id IS NULL)
       OR (scope_kind='host' AND entity_id IS NOT NULL AND tag_key IS NULL AND tag_value IS NULL)
    ),
    UNIQUE NULLS NOT DISTINCT (scope_kind,scope_key,tag_key,tag_value,entity_id)
);

CREATE TABLE IF NOT EXISTS health_agent_sequence (
    token_hash          char(64) PRIMARY KEY REFERENCES health_ingest_token(token_hash) ON DELETE CASCADE,
    entity_id           bigint REFERENCES health_entity(entity_id) ON DELETE CASCADE,
    last_sequence       bigint NOT NULL DEFAULT 0,
    sender_time         timestamptz,
    received_at         timestamptz,
    clock_skew_seconds  double precision,
    agent_version       varchar(80),
    config_version      varchar(80),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CHECK (last_sequence >= 0)
);

CREATE INDEX IF NOT EXISTS idx_health_collector_config_tag
    ON health_collector_config (tag_key,tag_value) WHERE enabled AND scope_kind='tag';
CREATE INDEX IF NOT EXISTS idx_health_collector_config_host
    ON health_collector_config (entity_id) WHERE enabled AND scope_kind='host';

INSERT INTO health_collector_config(scope_kind,scope_key,config,enabled)
VALUES (
    'global','',
    '{
      "collectors": {
        "identity": {"enabled": true, "interval_seconds": 3600, "max_items": 64},
        "resources": {"enabled": true, "interval_seconds": 30, "max_items": 64},
        "filesystems": {"enabled": true, "interval_seconds": 300, "max_items": 64},
        "network": {"enabled": true, "interval_seconds": 60, "max_items": 32},
        "services": {"enabled": true, "interval_seconds": 300, "max_items": 64, "expected": []},
        "processes": {"enabled": true, "interval_seconds": 60, "max_items": 32},
        "security_posture": {"enabled": true, "interval_seconds": 3600, "max_items": 64},
        "security_events": {"enabled": true, "interval_seconds": 300, "max_items": 16,
          "sources": ["Security", "System", "Application", "auth", "audit", "system"]},
        "agent_health": {"enabled": true, "interval_seconds": 60, "max_items": 64},
        "logs": {"enabled": false, "interval_seconds": 300, "max_items": 64, "sources": []}
      }
    }'::jsonb,
    true
)
ON CONFLICT (scope_kind,scope_key,tag_key,tag_value,entity_id) DO NOTHING;

UPDATE health_collector_config
   SET config=jsonb_set(config,'{collectors,filesystems,max_items}','64'::jsonb),updated_at=now()
 WHERE scope_kind='global' AND config #>> '{collectors,filesystems,max_items}'='128';
UPDATE health_collector_config
   SET config=jsonb_set(config,'{collectors,network,max_items}','32'::jsonb),updated_at=now()
 WHERE scope_kind='global' AND config #>> '{collectors,network,max_items}'='64';
UPDATE health_collector_config
   SET config=jsonb_set(config,'{collectors,services,max_items}','64'::jsonb),updated_at=now()
 WHERE scope_kind='global' AND config #>> '{collectors,services,max_items}'='256';
UPDATE health_collector_config
   SET config=jsonb_set(config,'{collectors,processes,max_items}','32'::jsonb),updated_at=now()
 WHERE scope_kind='global' AND config #>> '{collectors,processes,max_items}'='64';
UPDATE health_collector_config
   SET config=jsonb_set(config,'{collectors,security_events,max_items}','16'::jsonb),updated_at=now()
 WHERE scope_kind='global' AND config #>> '{collectors,security_events,max_items}'='128';
