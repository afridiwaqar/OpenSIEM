# Operational Health: collector operations

## Collection policy

The watcher reports normalized health samples and bounded inventory metadata.
It does not execute server-supplied code, upload arbitrary files, or collect
command lines, process environments, credentials, or file contents. Suspicious
activity is limited to configured operating-system event sources and normalized
event/change fields. Event records should be reduced to counts and approved
fields before transmission.

The requested collection cadence is:

| Class | Cadence | Examples |
| --- | --- | --- |
| Fast | 30–60 seconds | CPU, memory, disk capacity, agent queue and heartbeat |
| Medium | 5 minutes | Services, network interface health, log/collector status |
| Slow | 1 hour | Host identity, hardware and software inventory, security posture changes |

These are configuration defaults, not a promise that every operating-system
field is available. The UI must report permission errors and unsupported
collectors as unknown or not applicable with a reason; it must not substitute
zero.

The current overlay reports normalized collector states and bounded failure
categories (`unsupported`, `permission_denied`, `timeout`, `unavailable`, or
`collector_error`). It does not yet collect gateway/DNS reachability, update and
reboot status, scheduled jobs, SMART/RAID health, or disk I/O latency/IOPS.
Those metrics must remain unknown/not evaluated until a supported collector is
implemented. The normalized `logs` collector is disabled and reports
unsupported if explicitly enabled; log freshness continues to come from the
existing watcher and `report_hourly` path. Windows security events are reduced
to allowlisted event counts, not raw event records.

## Privileges by collector

### Linux

Run the watcher as a dedicated unprivileged service account. `/proc`, `/sys`,
`psutil`, filesystem capacity, hostname, and most interface counters are
normally readable without root. Query service state using fixed `systemctl`
arguments and a timeout. Do not grant general sudo access.

SMART, RAID, ZFS, privileged-account membership, and some security-posture
checks may require elevated access or group membership. Keep these collectors
disabled until an administrator explicitly grants the narrow required
permission. Do not run broad `sudo`, shell scripts, or arbitrary commands from
configuration.

### Windows

Run as the agreed dedicated least-privilege service account, not LocalSystem.
Grant Event Log Readers for the explicitly configured channels. Service
inventory and performance counters should run without administrator rights
where supported. If an optional collector needs elevation, report it as not
permitted until a narrowly scoped grant is approved. Never elevate the whole
watcher just to collect one optional field.

## Inventory and privacy

The approved scope includes usernames, privileged-group membership,
local-account counts, top process names, names owning listening ports, and
installed-software inventory. These fields are sensitive: restrict access to
the report/API and token scopes to administrators, retain only the configured
history, and avoid using identity strings as high-cardinality metric labels.
Prefer storing membership/software changes as bounded inventory snapshots or
change records instead of repeating full lists in every sample.

No arbitrary file scan is enabled. Log and event-log collectors use an explicit
server-managed allowlist of source paths/channels, event IDs, fields, and
retention rules. A collector may emit event counts, status, timestamps, and
approved normalized fields; it must not send file contents or unfiltered
security event payloads.

## Agent security and availability

- Configuration is data only: validated allowlisted collector IDs, intervals,
  limits, and source selections. Agents keep a last-known-good local copy.
- Software self-update is not enabled. Deploy watcher releases through the
  administrator-managed process until a signed distribution endpoint, pinned
  verification key, rollback policy, and staged rollout are approved.
- Send samples only over verified TLS using a per-host token. Never fall back
  to plaintext when TLS validation fails.
- The normalized health endpoint always uses verified HTTPS. The legacy
  watcher log-forwarding socket is a separate TLS channel; this overlay enables
  certificate verification on both platforms and fails closed if the trusted
  certificate is missing. The certificate must identify the configured server
  name (or IP) in its subject alternative names.
- Legacy XML statistics still travel separately over plaintext TCP port 51780
  in this overlay. They contain basic resource and service statistics, not the
  new sensitive inventory, but are not protected by the health endpoint's TLS.
  Firewall this port to trusted watcher networks; TLS wrapping or replacing
  this compatibility channel remains a deployment prerequisite if that
  network is not trusted.
- Bound batch size, response size, output size, collector duration, process and
  interface counts, and the persistent offline queue. Use monotonically
  increasing sequence numbers and idempotent server-side ingestion.
- Create the Linux queue directory owned by the watcher service account with
  mode `0700`; the agent sets the database file to `0600`. Protect the
  corresponding Windows `ProgramData\OpenSIEM` directory with an ACL that
  grants access only to the service account and administrators.
- Collector failures are independent: one failed or unauthorized collector
  must not stop heartbeat, logs, or other collectors.
- Track measured CPU and memory overhead. The target is below 1% CPU and about
  100 MiB RAM; report measurements rather than claiming the target without
  testing on representative Linux and Windows hosts.

## Deployment checklist

1. Review the proposed migration and API changes, then test them on a database
   copy before applying them to production.
2. Create one scoped ingest token per host. Tokens bind to the first accepted
   host identity, so sequence numbers remain unambiguous. Store
   the token in an OS-protected file and configure the endpoint's trusted TLS
   certificate.
3. Configure the allowed collectors and expected services/jobs. Confirm the
   report says unknown when a required source is missing or stale.
4. Test no-permission, unsupported-platform, offline-queue, duplicate-sequence,
   clock-skew, and hostile-label cases before broad rollout.
5. Roll out to a small canary fleet, measure resource use and queue growth,
   then expand gradually.
6. Review sensitive-field access and retention with the platform owner.

The health report is operational evidence, not a real-time safety net. Keep
existing alerting and monitoring enabled.
