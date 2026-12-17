# Operational health report definitions

## Metric model

Health entities are data, not code branches. An entity is identified by its kind,
name, and host; tags are mutable labels. Metrics reference editable definitions
that specify their type (`state`, `gauge`, `age`, or `count`), unit, bad
direction, warning/critical thresholds, expected sample interval, staleness
interval, and whether the metric contributes to availability.

Effective thresholds are selected in this order: entity override, matching tag
override, then metric definition. An entity marked `applicable = false` is
reported as not applicable and excluded from availability.

Metric states are `healthy`, `degraded`, `down`, `unknown`, and
`not_applicable`. State samples `up`/`healthy` map to healthy and
`down`/`failed` map to down. Gauge, age, and count samples use the definition's
bad direction and thresholds: crossing warning means degraded; crossing
critical means down. Unknown is never counted healthy. No sample, an explicit
unknown sample, or a stale last sample gives unknown. Not applicable is an
explicit entity property, not an inference from missing data.

## Hysteresis and incidents

An unhealthy transition requires three consecutive samples at the same or
worse severity. Recovery requires five consecutive samples at a strictly
better severity. A sample at the current severity clears pending transition
counts. Staleness overrides hysteresis and changes the current metric state to
unknown immediately. A state event begins when the evaluated state changes and
ends when the next state starts. Down events are incidents; an open down event
has an outage duration through the report's end time.

## Availability

Availability uses only metrics whose definitions set `availability_metric`.
The availability numerator is measured healthy sample intervals; the denominator
is all measured healthy, degraded, or down intervals. Unknown intervals are not
healthy or downtime. Maintenance overlap is excluded from both numerator and
denominator. Measurement coverage is measured intervals divided by expected
non-maintenance intervals and is always shown beside availability. No measured
intervals means “not evaluated,” never 100%.

Hourly roll-ups approximate measurement coverage at hour granularity. Any
hourly bucket overlapping maintenance is excluded in full, while expected
non-maintenance time subtracts the exact maintenance duration. Measured
coverage is therefore conservative around partial-hour maintenance and should
be read alongside availability.

## Capacity and anomaly estimates

Gauge limits use effective warning and critical thresholds. Time-to-threshold is
an estimate from a least-squares trend over at least 14 days of hourly samples;
it is omitted for insufficient data, a non-increasing trend, or a metric with
no finite limit. Seven-day anomalies compare a sample with that entity/metric's
preceding seven-day baseline. Rankings use a stable entity/metric tie-break.

## Ingest and operating notes

The generic push endpoint accepts batches authenticated with a per-collector
Bearer token. Store only the SHA-256 token hash in `health_ingest_token`; issue
tokens with `create_health_token.py`. Batches and tag cardinality are capped per
token. Duplicate `(entity, metric, sample_key)` samples are ignored.

`health_sample` is retained for about 14 days; `health_hourly` is retained for
about 400 days. The roll-up job commits an ID watermark with each chunk, stays
two minutes behind live writes, and selects unevaluated samples so a late
transaction cannot be skipped by the watermark. Expected template metrics
that have never reported become unknown after their stale interval and raise
an alert. Run the server-side probe job only for rows explicitly configured in
`health_check`. Adding an entity, metric, expected service, or probe is a
data/configuration change, not a code change.

The pipeline view's queue-depth metric is the overdue health-sample evaluation
backlog; its collector-lag metric is the latest timestamp completed by the
hourly log roll-up job. Both are explicitly labelled so they are not confused
with an unmeasured third-party collector queue.

The report is historical review, not failure detection. The evaluator writes
breach alerts through OpenSIEM's alert system; notification delivery metrics
come from `notification_log`, including UI notification read times.
