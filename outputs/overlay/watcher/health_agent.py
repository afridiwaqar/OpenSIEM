#!/usr/bin/env python3
"""Bounded, data-only health collection and durable HTTPS delivery for watchers."""
import datetime as dt
import hashlib
import json
import logging
import os
import platform
import re
import socket
import sqlite3
import stat
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import psutil
except ImportError:
    psutil = None

if os.name != "nt":
    import grp
    import pwd

AGENT_VERSION = "2.0"
SCHEMA_VERSION = 1
MAX_QUEUE_BYTES = 64 * 1024 * 1024
MAX_BATCH_BYTES = 1024 * 1024
MAX_HTTP_BYTES = 1024 * 1024
MAX_ITEMS = 256
MAX_RETIRE_BATCH = 32
MAX_EVENT_RECORDS = 4096
MAX_OUTPUT_BYTES = 256 * 1024
ALLOWED_COLLECTORS = {
    "identity", "resources", "filesystems", "network", "services",
    "processes", "security_posture", "security_events", "agent_health", "logs",
}
LOCAL_EVENT_SOURCES = {"auth", "system", "application", "audit"}
LOCAL_LOG_SOURCES = {
    "auth": ("/var/log/auth.log", "/var/log/secure"),
    "system": ("/var/log/syslog", "/var/log/messages"),
    "application": (),
    "audit": ("/var/log/audit/audit.log",),
}
PSEUDO_FILESYSTEMS = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
    "overlay", "squashfs", "tracefs", "debugfs", "securityfs", "pstore",
    "autofs", "rpc_pipefs", "fusectl",
}
WINDOWS_EVENT_IDS = {
    "Security": {4624, 4625, 4672, 4698, 4720, 4728, 4732, 4740, 4756, 4771, 4776},
    "System": {6005, 6006, 6008, 7034, 7036, 7040, 7045, 1074},
    "Application": {1000, 1001, 1002},
}
DEFAULT_INTERVALS = {
    "identity": 3600, "resources": 30, "filesystems": 300, "network": 60,
    "services": 300, "processes": 60, "security_posture": 3600,
    "security_events": 300, "agent_health": 60, "logs": 300,
}


def _now():
    return dt.datetime.now(dt.timezone.utc)


def _finite(value):
    try:
        number = float(value)
        return number if number == number and abs(number) != float("inf") else None
    except (TypeError, ValueError):
        return None


def _limited_text(value, limit=255):
    return str(value or "")[:limit]


def _safe_command(args, timeout=5, output_limit=MAX_OUTPUT_BYTES):
    """Run one fixed argument vector; never invoke a shell or accept command text."""
    completed = subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=timeout, check=False, shell=False,
    )
    if len(completed.stdout) > output_limit:
        raise RuntimeError("command output exceeded collector cap")
    return completed.returncode, completed.stdout.decode("utf-8", errors="replace")


def _agent_paths():
    if os.name == "nt":
        root = os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "OpenSIEM")
        return (os.path.join(root, "health-agent.json"),
                os.path.join(root, "health-agent-cache.json"),
                os.path.join(root, "health-agent.sqlite"))
    return ("/etc/opensiem/health-agent.json",
            "/var/lib/opensiem/health-agent-cache.json",
            "/var/lib/opensiem/health-agent.sqlite")


class HealthAgent:
    def __init__(self, config_path=None, cache_path=None, queue_path=None):
        default_config, default_cache, default_queue = _agent_paths()
        self.config_path = config_path or default_config
        self.cache_path = cache_path or default_cache
        self.queue_path = queue_path or default_queue
        self.local = self._read_local_config()
        self.server_url = self.local.get("server_url", "").rstrip("/")
        self.host_name = _limited_text(self.local.get("host_name") or platform.node(), 160)
        self.tags = self._safe_tags(self.local.get("tags", {}))
        self.ca_file = self.local.get("ca_file")
        self.token = self.local.get("token", "")
        self._ssl_context = self._make_ssl_context()
        self._collector_config = self._load_cached_config()
        self._server_time = None
        self._last_run = {}
        self._rates = {}
        self._cpu_primed = False
        self._last_config_fetch = 0.0
        try:
            if os.name != "nt" and os.path.exists(self.config_path):
                mode = stat.S_IMODE(os.stat(self.config_path).st_mode)
                if mode & 0o077:
                    logging.error("Health agent config must be owner-only (mode 0600); disabling token use")
                    self.token = ""
        except OSError:
            logging.exception("Could not verify local health-agent config permissions")
            self.token = ""
        self._ensure_db()
        if psutil is not None:
            try:
                psutil.cpu_percent(interval=None)
                self._cpu_primed = True
            except Exception:
                logging.exception("Could not prime CPU sampling")

    @staticmethod
    def _safe_tags(value):
        if not isinstance(value, dict):
            return {}
        tags = {}
        for key, item in list(value.items())[:16]:
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", str(key)) and isinstance(item, str) and 0 < len(item) <= 160:
                tags[str(key)] = item
        return tags

    def _read_local_config(self):
        try:
            with open(self.config_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, dict):
                raise ValueError("configuration root must be an object")
            return data
        except FileNotFoundError:
            logging.info("Health agent is not configured; no health samples will be sent")
            return {}
        except (OSError, ValueError, json.JSONDecodeError):
            logging.exception("Could not read local health-agent configuration")
            return {}

    def _make_ssl_context(self):
        if self.ca_file:
            return ssl.create_default_context(cafile=self.ca_file)
        return ssl.create_default_context()

    def _ensure_db(self):
        queue_dir = os.path.dirname(os.path.abspath(self.queue_path))
        os.makedirs(queue_dir, mode=0o700, exist_ok=True)
        if os.name != "nt":
            os.chmod(queue_dir, 0o700)
        with sqlite3.connect(self.queue_path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS queue (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                payload BLOB NOT NULL,
                byte_count INTEGER NOT NULL,
                queued_at TEXT NOT NULL
            )""")
            db.execute("CREATE TABLE IF NOT EXISTS counter (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS file_offset (path TEXT PRIMARY KEY, offset INTEGER NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS entity_inventory (
                collector TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, host TEXT NOT NULL,
                PRIMARY KEY(collector,kind,name,host)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS event_bookmark (
                source TEXT PRIMARY KEY, record_number INTEGER NOT NULL
            )""")
        if os.name != "nt":
            os.chmod(self.queue_path, 0o600)

    def _db(self):
        return sqlite3.connect(self.queue_path, timeout=5)

    def _load_cached_config(self):
        try:
            with open(self.cache_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return self._validate_server_config(data)
        except FileNotFoundError:
            return {"config_version": "local-default", "collectors": {}}
        except (OSError, ValueError, json.JSONDecodeError):
            logging.exception("Cached health config is invalid; using safe local defaults")
            return {"config_version": "local-default", "collectors": {}}

    @staticmethod
    def _validate_server_config(data):
        if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("unsupported server config version")
        incoming = data.get("collectors", {})
        if not isinstance(incoming, dict):
            raise ValueError("collectors must be an object")
        result = {}
        for name, options in incoming.items():
            if name not in ALLOWED_COLLECTORS or not isinstance(options, dict):
                raise ValueError("unsupported collector configuration")
            interval = int(options.get("interval_seconds", DEFAULT_INTERVALS[name]))
            if not 30 <= interval <= 86400:
                raise ValueError("collector interval outside bounds")
            max_items = int(options.get("max_items", 64))
            if not 1 <= max_items <= MAX_ITEMS:
                raise ValueError("collector item cap outside bounds")
            sources = options.get("sources", [])
            if not isinstance(sources, list) or len(sources) > 100:
                raise ValueError("collector sources must be a bounded list")
            if name == "security_events":
                if any(source not in set(WINDOWS_EVENT_IDS) | LOCAL_EVENT_SOURCES for source in sources):
                    raise ValueError("security source is not on the local allowlist")
            if name == "logs" and any(source not in LOCAL_EVENT_SOURCES for source in sources):
                raise ValueError("log source is not on the local allowlist")
            result[name] = {
                "enabled": options.get("enabled") is True,
                "interval_seconds": interval, "max_items": max_items, "sources": sources,
                "expected": options.get("expected", []),
            }
        return {"config_version": _limited_text(data.get("config_version") or "unknown", 80),
                "collectors": result}

    def _request(self, url, method="GET", body=None, max_bytes=MAX_HTTP_BYTES):
        data = None if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            url, data=data, method=method,
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json",
                     "Content-Type": "application/json", "User-Agent": f"OpenSIEM-Health/{AGENT_VERSION}"},
        )
        with urllib.request.urlopen(request, context=self._ssl_context, timeout=8) as response:
            if response.status < 200 or response.status >= 300:
                raise RuntimeError(f"health endpoint returned HTTP {response.status}")
            result = response.read(max_bytes + 1)
            if len(result) > max_bytes:
                raise RuntimeError("health endpoint response exceeded size cap")
            return json.loads(result.decode("utf-8"))

    def _fetch_config(self):
        if not self.token or not self.server_url.startswith("https://"):
            return
        url = f"{self.server_url}/api/health_config.php?host={urllib.parse.quote(self.host_name)}"
        try:
            data = self._request(url)
            checked = self._validate_server_config(data)
            tmp = self.cache_path + ".tmp"
            os.makedirs(os.path.dirname(os.path.abspath(self.cache_path)), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"))
            os.replace(tmp, self.cache_path)
            self._collector_config = checked
            fetched = data.get("fetched_at")
            self._server_time = dt.datetime.fromisoformat(fetched.replace("Z", "+00:00")) if fetched else None
        except Exception:
            logging.exception("Health config refresh failed; retaining last-known-good config")

    def _options(self, name):
        config = self._collector_config.get("collectors", {}).get(name)
        if config is not None:
            return config
        return {"enabled": False, "interval_seconds": DEFAULT_INTERVALS[name],
                "max_items": 64, "sources": [], "expected": []}

    def _entity(self, kind, name=None, tags=None, host=None):
        name = name or self.host_name
        if kind != "host":
            suffix_limit = 159 - len(self.host_name)
            if suffix_limit < 12:
                raise ValueError("Host name is too long to namespace component entities")
            suffix = str(name)
            if len(suffix) > suffix_limit:
                digest = hashlib.sha256(suffix.encode("utf-8")).hexdigest()[:10]
                suffix = f"{suffix[:suffix_limit - 11]}-{digest}"
            name = f"{self.host_name}:{suffix}"
        return {"kind": kind, "name": _limited_text(name, 160), "host": host or self.host_name,
                "tags": {**self.tags, **self._safe_tags(tags or {})}}

    @staticmethod
    def _metric(code, value, sample_at, key, source="watcher-v2"):
        sampled_at = sample_at.isoformat() if isinstance(sample_at, dt.datetime) else str(sample_at)
        return {"metric": code, "value": value, "sampled_at": sampled_at,
                "sample_key": key, "source": source}

    def _sample(self, entity, metrics, now):
        metrics = {code: value for code, value in metrics.items()
                   if value is not None and (not isinstance(value, float) or _finite(value) is not None)}
        if not metrics:
            return None
        return {"entity": entity, "metrics": [
            self._metric(code, value, now, f"{now}:{code}")
            for code, value in metrics.items()
        ]}

    def _inventory(self):
        inv = {
            "fqdn": _limited_text(socket.getfqdn(), 255),
            "os_name": platform.system(), "os_version": platform.release(),
            "os_build": platform.version(), "kernel": platform.release(),
            "architecture": platform.machine(), "timezone_name": _now().astimezone().tzname(),
            "boot_time": dt.datetime.fromtimestamp(psutil.boot_time(), dt.timezone.utc).isoformat()
                if psutil is not None else None,
            "agent_version": AGENT_VERSION, "config_version": self._collector_config.get("config_version"),
        }
        if psutil is not None:
            inv["cpu_cores"] = psutil.cpu_count(logical=True)
            inv["ram_total_bytes"] = int(psutil.virtual_memory().total)
            inv["cpu_model"] = _limited_text(platform.processor(), 255)
            addresses = []
            macs = []
            for items in psutil.net_if_addrs().values():
                for address in items:
                    if address.family == socket.AF_INET or address.family == socket.AF_INET6:
                        addresses.append(address.address.split("%")[0])
                    elif getattr(psutil, "AF_LINK", object()) == address.family and address.address:
                        macs.append(address.address)
            inv["ips"] = sorted(set(addresses))[:64]
            inv["macs"] = sorted(set(macs))[:64]
            inv["filesystems"] = [
                {"mount": _limited_text(part.mountpoint, 255), "type": _limited_text(part.fstype, 80)}
                for part in psutil.disk_partitions(all=False)[:128]
            ]
        return {key: value for key, value in inv.items() if value is not None}

    def _collect_identity(self, now):
        inventory = self._inventory()
        reasons = {}
        if os.name == "nt":
            try:
                import win32net
                _name, domain, join_status = win32net.NetGetJoinInformation(None)
                if join_status in (1, 3) and domain:
                    inventory["domain_name"] = _limited_text(domain, 255)
            except Exception:
                logging.debug("Windows domain membership is unavailable", exc_info=True)
                reasons["domain_name"] = "unavailable"
            try:
                import win32net
                users, _total, _resume = win32net.NetUserEnum(None, 0, win32net.FILTER_NORMAL_ACCOUNT)
                inventory["local_users"] = sorted({
                    _limited_text(user.get("name", ""), 255) for user in users if user.get("name")
                })[:1000]
                inventory["local_user_count"] = int(_total)
            except Exception:
                logging.info("Windows local-account inventory is not permitted")
                reasons["local_users"] = "permission_denied"
            try:
                import win32net
                _total, members, _resume = win32net.NetLocalGroupGetMembers(None, "Administrators", 2)
                inventory["privileged_group_members"] = sorted({
                    _limited_text(member.get("domainandname", member.get("name", "")), 255)
                    for member in members
                })[:1000]
            except Exception:
                logging.info("Local administrator membership is not permitted")
                reasons["privileged_group_members"] = "permission_denied"
            software = self._windows_software_inventory()
            if software is None:
                reasons["installed_software"] = "unavailable"
            else:
                inventory["installed_software"] = software
        else:
            try:
                inventory["local_users"] = sorted({entry.pw_name for entry in pwd.getpwall()})[:1000]
                inventory["local_user_count"] = len(inventory["local_users"])
            except PermissionError:
                reasons["local_users"] = "permission_denied"
            privileged = {}
            for group_name in ("sudo", "wheel"):
                try:
                    group = grp.getgrnam(group_name)
                    privileged[group_name] = sorted(set(group.gr_mem))[:1000]
                except KeyError:
                    continue
                except PermissionError:
                    logging.info("Privileged group membership is not permitted")
                    reasons["privileged_group_members"] = "permission_denied"
            inventory["privileged_group_members"] = [
                f"{group}:{member}" for group, members in privileged.items() for member in members
            ][:1000]
            software = self._linux_software_inventory()
            if software is None:
                reasons["installed_software"] = "unavailable"
            else:
                inventory["installed_software"] = software
        if reasons:
            inventory["inventory_reasons"] = reasons
        return [], inventory

    @staticmethod
    def _linux_software_inventory():
        if not sys.platform.startswith("linux"):
            return None
        try:
            code, output = _safe_command(["dpkg-query", "-W", "-f=${binary:Package}\\n"], timeout=8)
            if code == 0:
                return sorted({_limited_text(line.strip(), 255) for line in output.splitlines() if line.strip()})[:1000]
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            code, output = _safe_command(["rpm", "-qa", "--qf", "%{NAME}\\n"], timeout=8)
            if code == 0:
                return sorted({_limited_text(line.strip(), 255) for line in output.splitlines() if line.strip()})[:1000]
        except (OSError, subprocess.TimeoutExpired):
            pass
        return None

    @staticmethod
    def _windows_software_inventory():
        if os.name != "nt":
            return []
        try:
            import winreg
            names = set()
            roots = (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER)
            paths = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            )
            for root in roots:
                for path in paths:
                    try:
                        key = winreg.OpenKey(root, path)
                        with key:
                            subkeys = min(winreg.QueryInfoKey(key)[0], 2000)
                            for index in range(subkeys):
                                try:
                                    subkey_name = winreg.EnumKey(key, index)
                                    subkey = winreg.OpenKey(key, subkey_name)
                                    with subkey:
                                        value, _ = winreg.QueryValueEx(subkey, "DisplayName")
                                        if value:
                                            names.add(_limited_text(value, 255))
                                except OSError:
                                    continue
                    except OSError:
                        continue
            return sorted(names)[:1000]
        except Exception:
            logging.info("Installed-software inventory is not permitted", exc_info=True)
            return None

    def _collect_resources(self, now):
        if psutil is None:
            raise RuntimeError("psutil is not installed")
        metrics = {"heartbeat_state": "up"}
        cpu = psutil.cpu_percent(interval=None)
        if self._cpu_primed:
            metrics["cpu_usage"] = _finite(cpu)
        vm = psutil.virtual_memory()
        metrics["memory_usage"] = _finite(vm.percent)
        if "memory_available_bytes" in self._metric_codes():
            metrics["memory_available_bytes"] = int(vm.available)
        swap = psutil.swap_memory()
        metrics["swap_used_pct"] = _finite(swap.percent)
        if hasattr(psutil, "cpu_times_percent"):
            cpu_times = psutil.cpu_times_percent(interval=None)
            for field, code in (("iowait", "cpu_iowait_pct"), ("steal", "cpu_steal_pct")):
                value = getattr(cpu_times, field, None)
                if value is not None:
                    metrics[code] = _finite(value)
        if hasattr(os, "getloadavg"):
            load = os.getloadavg()[0]
            metrics["load_per_core"] = _finite(load / max(1, psutil.cpu_count() or 1))
        rows = [self._sample(self._entity("host"), metrics, now)]
        return [row for row in rows if row], None

    def _metric_codes(self):
        return {
            "heartbeat_state", "cpu_usage", "memory_usage", "memory_available_bytes",
            "swap_used_pct", "cpu_iowait_pct", "cpu_steal_pct", "load_per_core",
            "disk_usage", "disk_free_bytes", "network_state", "network_rx_bytes_rate",
            "network_tx_bytes_rate", "network_errors_rate", "network_drops_rate",
            "tcp_connections", "process_count", "process_zombies", "service_state",
            "agent_queue_depth", "agent_oldest_queue_age", "agent_clock_skew",
            "agent_cpu_pct", "agent_memory_bytes", "collector_state",
            "time_sync_state", "firewall_state", "antivirus_state",
            "selinux_state", "apparmor_state",
        }

    def _counter_rate(self, key, current, now):
        previous = self._rates.get(key)
        self._rates[key] = (current, now)
        if previous is None:
            return None
        old, old_time = previous
        elapsed = (now - old_time).total_seconds()
        if elapsed <= 0 or current < old:
            return None
        return (current - old) / elapsed

    def _collect_filesystems(self, now, max_items):
        if psutil is None:
            raise RuntimeError("psutil is not installed")
        rows = []
        partitions = psutil.disk_partitions(all=False)
        complete = len(partitions) < max_items
        reasons = {}
        for part in partitions[:max_items]:
            if part.fstype.lower() in PSEUDO_FILESYSTEMS:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError) as exc:
                complete = False
                reasons["filesystem"] = (
                    "permission_denied" if isinstance(exc, PermissionError) else "unavailable"
                )
                continue
            tags = {"mount": _limited_text(part.mountpoint, 160), "filesystem": _limited_text(part.fstype, 80)}
            values = {"disk_usage": _finite(usage.percent), "disk_free_bytes": int(usage.free)}
            rows.append(self._sample(self._entity("filesystem", part.mountpoint, tags),
                                     values, now))
        return [row for row in rows if row], {
            "_inventory_complete": complete, "_inventory_reasons": reasons,
        }

    def _collect_network(self, now, max_items):
        if psutil is None:
            raise RuntimeError("psutil is not installed")
        rows = []
        reasons = {}
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        for name in sorted(counters)[:max_items]:
            item = counters[name]
            status = "up" if stats.get(name) and stats[name].isup else "down"
            values = {"network_state": status}
            for field, code in (
                ("bytes_recv", "network_rx_bytes_rate"), ("bytes_sent", "network_tx_bytes_rate"),
                ("errin", "network_errors_rate"), ("errout", "network_errors_rate"),
                ("dropin", "network_drops_rate"), ("dropout", "network_drops_rate"),
            ):
                rate = self._counter_rate(f"net:{name}:{field}", int(getattr(item, field, 0)), now)
                if rate is not None:
                    values[code] = values.get(code, 0) + rate
            rows.append(self._sample(self._entity("interface", name, {"interface": _limited_text(name, 120)}),
                                     values, now))
        try:
            tcp = psutil.net_connections(kind="tcp")
            rows.append(self._sample(self._entity("network", "tcp-connections"),
                                     {"tcp_connections": len(tcp)}, now))
        except (PermissionError, OSError):
            logging.info("TCP connection state is not permitted")
            reasons["tcp_connections"] = "permission_denied"
        return [row for row in rows if row], {
            "_inventory_complete": len(counters) < max_items, "_inventory_reasons": reasons,
        }

    def _linux_services(self, max_items):
        if not sys.platform.startswith("linux"):
            return None
        result, output = _safe_command(
            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"],
            timeout=8,
        )
        if result not in (0, 1):
            raise RuntimeError("systemctl service inventory failed")
        services = {}
        lines = output.splitlines()
        complete = len(lines) < max_items
        for line in lines[:max_items]:
            fields = line.split()
            if len(fields) >= 4 and fields[0].endswith(".service"):
                if fields[2] == "active":
                    services[fields[0][:-8]] = "up"
                elif fields[2] == "failed":
                    services[fields[0][:-8]] = "down"
        return services, complete

    def _windows_services(self, max_items):
        if os.name != "nt":
            return None
        if psutil is None or not hasattr(psutil, "win_service_iter"):
            raise RuntimeError("Windows service API is unavailable")
        result = {}
        complete = True
        for index, service in enumerate(psutil.win_service_iter()):
            if index >= max_items:
                complete = False
                break
            info = service.as_dict()
            name = _limited_text(info.get("name"), 160)
            status = info.get("status")
            if name:
                if status == "running":
                    result[name] = "up"
                elif status == "paused":
                    result[name] = "degraded"
                elif status not in {"stopped", "stop_pending"}:
                    result[name] = "unknown"
        return result, complete

    def _collect_services(self, now, max_items, options):
        inventory = self._linux_services(max_items) if sys.platform.startswith("linux") else self._windows_services(max_items)
        if inventory is None:
            raise RuntimeError("service inventory is not applicable on this operating system")
        services, complete = inventory
        rows = []
        expected = options.get("expected", [])
        if not isinstance(expected, list):
            expected = []
        for name in expected[:max_items]:
            service_name = _limited_text(name, 160)
            if service_name and service_name not in services:
                services[service_name] = "down"
        for name, state in sorted(services.items())[:max_items]:
            rows.append(self._sample(
                self._entity("service", name, {"service": _limited_text(name, 160)}),
                {"service_state": state}, now,
            ))
        return [row for row in rows if row], {"_inventory_complete": complete}

    def _collect_processes(self, now, max_items):
        if psutil is None:
            raise RuntimeError("psutil is not installed")
        process_names = []
        zombies = 0
        count = 0
        for proc in psutil.process_iter(attrs=["name", "status", "memory_info"]):
            count += 1
            try:
                info = proc.info
                if info.get("status") == psutil.STATUS_ZOMBIE:
                    zombies += 1
                process_names.append((int(info.get("memory_info").rss if info.get("memory_info") else 0),
                                      _limited_text(info.get("name"), 120)))
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        process_names.sort(reverse=True)
        rows = [self._sample(self._entity("host"), {
            "process_count": count, "process_zombies": zombies,
        }, now)]
        inventory = {"top_process_names": [name for _, name in process_names[:min(max_items, 20)] if name]}
        try:
            listening = []
            for connection in psutil.net_connections(kind="inet"):
                if connection.status != psutil.CONN_LISTEN or not connection.laddr:
                    continue
                process_name = ""
                if connection.pid:
                    try:
                        process_name = psutil.Process(connection.pid).name()
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        process_name = "not_permitted"
                listening.append(f"{connection.laddr.ip}:{connection.laddr.port} {process_name}"[:255])
            inventory["listening_process_names"] = listening[:min(max_items, 50)]
        except (psutil.AccessDenied, OSError):
            logging.info("Listening socket ownership is not permitted")
            inventory["inventory_reasons"] = {"listening_process_names": "permission_denied"}
        return [row for row in rows if row], inventory

    def _collect_security_posture(self, now, max_items):
        values = {}
        if sys.platform.startswith("linux"):
            try:
                code, output = _safe_command(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=4, output_limit=1024)
                values["time_sync_state"] = "up" if code == 0 and output.strip().lower() == "yes" else "down"
            except (OSError, subprocess.TimeoutExpired):
                values["time_sync_state"] = "unknown"
            if os.path.exists("/sys/module/apparmor/parameters/enabled"):
                try:
                    with open("/sys/module/apparmor/parameters/enabled", "r", encoding="ascii") as handle:
                        values["apparmor_state"] = "up" if handle.read(8).strip().lower() == "y" else "down"
                except PermissionError:
                    values["apparmor_state"] = "unknown"
            try:
                code, output = _safe_command(["getenforce"], timeout=3, output_limit=1024)
                values["selinux_state"] = "up" if code == 0 and output.strip().lower() == "enforcing" else "degraded"
            except FileNotFoundError:
                values["selinux_state"] = "not_applicable"
            try:
                code, output = _safe_command(["ufw", "status"], timeout=3, output_limit=1024)
                values["firewall_state"] = "up" if code == 0 and "active" in output.lower() else "degraded"
            except FileNotFoundError:
                try:
                    code, output = _safe_command(["firewall-cmd", "--state"], timeout=3, output_limit=1024)
                    values["firewall_state"] = "up" if code == 0 and output.strip().lower() == "running" else "degraded"
                except FileNotFoundError:
                    values["firewall_state"] = "unknown"
        elif os.name == "nt":
            try:
                import win32serviceutil
                values["windows_time_service_state"] = _check_service("W32Time", win32serviceutil)
                values["windows_eventlog_state"] = _check_service("EventLog", win32serviceutil)
                values["windows_defender_state"] = _check_service("WinDefend", win32serviceutil)
            except Exception:
                values["windows_security_state"] = "unknown"
            values["time_sync_state"] = values.pop("windows_time_service_state", "unknown")
            values["antivirus_state"] = values.pop("windows_defender_state", "unknown")
            try:
                code, output = _safe_command(
                    ["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=5, output_limit=4096
                )
                values["firewall_state"] = "up" if code == 0 and "state on" in output.lower() else "degraded"
            except (OSError, subprocess.TimeoutExpired):
                values["firewall_state"] = "unknown"
        else:
            raise RuntimeError("security posture collector is not applicable")
        row = self._sample(self._entity("host"), values, now)
        return ([row] if row else []), {"security_posture": values}

    def _collect_security_events(self, now, options, max_items):
        if os.name != "nt":
            counts = {}
            file_offsets = {}
            for source in (options.get("sources") or [])[:max_items]:
                if source not in LOCAL_EVENT_SOURCES:
                    continue
                source_counts, file_offset = self._count_linux_security_log(source)
                file_offsets[file_offset[0]] = file_offset[1]
                event_names = {
                    "auth": ("authentication_failed", "authentication_success", "sudo", "privilege_escalation"),
                    "audit": ("audit_events",),
                    "system": ("service_failure", "oom_kill"),
                }.get(source, ())
                for event in event_names:
                    counts[f"{source}:{event}"] = source_counts.get(event, 0)
            rows = [
                self._sample(self._entity("security_event", event), {"security_event_count": count}, now)
                for event, count in counts.items()
            ]
            return [row for row in rows if row], {
                "security_event_counts": counts, "_file_offsets": file_offsets,
            }
        try:
            import win32evtlog
        except ImportError as exc:
            raise RuntimeError("Windows event-log API is not installed") from exc
        requested = options.get("sources") or []
        rows = []
        counts = {}
        start = _now() - dt.timedelta(hours=1)
        limited = False
        bookmarks = {}
        for channel in requested[:max_items]:
            if channel not in WINDOWS_EVENT_IDS:
                continue
            for event_id in WINDOWS_EVENT_IDS[channel]:
                counts[f"{channel}:{event_id}"] = 0
            with self._db() as db:
                previous = db.execute(
                    "SELECT record_number FROM event_bookmark WHERE source=?", (channel,)
                ).fetchone()
            last_record = int(previous[0]) if previous else 0
            handle = win32evtlog.OpenEventLog(None, channel)
            try:
                oldest = int(win32evtlog.GetOldestEventLogRecord(handle))
                record_count = int(win32evtlog.GetNumberOfEventLogRecords(handle))
                latest = oldest + record_count - 1
                if last_record == 0:
                    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                    events = win32evtlog.ReadEventLog(handle, flags, 0) or []
                    events = events[:MAX_EVENT_RECORDS]
                    limited = limited or len(events) >= MAX_EVENT_RECORDS
                    current_record = last_record
                    for event in events:
                        record_number = int(event.RecordNumber)
                        current_record = max(current_record, record_number)
                        event_id = event.EventID & 0xFFFF
                        event_time = event.TimeGenerated.Format("%Y-%m-%dT%H:%M:%S")
                        generated = dt.datetime.strptime(event_time, "%Y-%m-%dT%H:%M:%S").replace(
                            tzinfo=dt.datetime.now().astimezone().tzinfo
                        )
                        if generated.astimezone(dt.timezone.utc) >= start and event_id in WINDOWS_EVENT_IDS[channel]:
                            counts[f"{channel}:{event_id}"] += 1
                else:
                    if last_record < oldest - 1 or last_record > latest:
                        last_record = oldest - 1
                        limited = True
                    current_record = last_record
                    while current_record < MAX_EVENT_RECORDS + last_record:
                        flags = (win32evtlog.EVENTLOG_SEEK_READ | win32evtlog.EVENTLOG_FORWARDS_READ
                                 if current_record == last_record
                                 else win32evtlog.EVENTLOG_SEQUENTIAL_READ | win32evtlog.EVENTLOG_FORWARDS_READ)
                        events = win32evtlog.ReadEventLog(
                            handle, flags, current_record + 1 if current_record == last_record else 0
                        ) or []
                        if not events:
                            break
                        remaining = MAX_EVENT_RECORDS - (current_record - last_record)
                        for event in events[:remaining]:
                            record_number = int(event.RecordNumber)
                            if record_number <= current_record:
                                continue
                            current_record = record_number
                            event_id = event.EventID & 0xFFFF
                            if event_id in WINDOWS_EVENT_IDS[channel]:
                                counts[f"{channel}:{event_id}"] += 1
                        if len(events) > remaining:
                            limited = True
                            break
                    if current_record - last_record >= MAX_EVENT_RECORDS:
                        limited = True
                bookmarks[channel] = current_record
            finally:
                win32evtlog.CloseEventLog(handle)
        rows = [
            self._sample(self._entity("security_event", event), {"security_event_count": count}, now)
            for event, count in counts.items()
        ]
        extra = {"security_event_counts": counts}
        extra["_event_bookmarks"] = bookmarks
        if limited:
            extra["security_events_reason"] = "bounded_event_batch_may_be_incomplete"
        return [row for row in rows if row], extra

    def _count_linux_security_log(self, source):
        counts = {}
        pattern_counts = {
            "auth": {
                "authentication_failed": re.compile(r"failed password|authentication failure", re.I),
                "authentication_success": re.compile(r"accepted (password|publickey)", re.I),
                "sudo": re.compile(r"\bsudo:", re.I),
                "privilege_escalation": re.compile(r"\bsu:", re.I),
            },
            "audit": {
                "audit_events": re.compile(r"type=(USER_AUTH|USER_LOGIN|USER_CMD|ANOM_ABEND)", re.I),
            },
            "system": {
                "service_failure": re.compile(r"failed to start|failed with result", re.I),
                "oom_kill": re.compile(r"out of memory|oom-kill", re.I),
            },
        }.get(source, {})
        paths = LOCAL_LOG_SOURCES.get(source, ())
        if not paths:
            raise FileNotFoundError(f"no configured log path exists for source '{source}'")
        path = next((candidate for candidate in paths if os.path.isfile(candidate)), None)
        if path is None:
            raise FileNotFoundError(f"no configured log file is available for source '{source}'")
        try:
            with self._db() as db:
                previous = db.execute("SELECT offset FROM file_offset WHERE path=?", (path,)).fetchone()
                offset = int(previous[0]) if previous else 0
                size = os.path.getsize(path)
                if offset > size:
                    offset = 0
                with open(path, "rb") as handle:
                    handle.seek(offset)
                    raw = handle.read(MAX_OUTPUT_BYTES)
                    new_offset = handle.tell()
            text = raw.decode("utf-8", errors="replace")
            for line in text.splitlines()[-10000:]:
                for event_name, pattern in pattern_counts.items():
                    if pattern.search(line):
                        counts[event_name] = counts.get(event_name, 0) + 1
        except (PermissionError, OSError) as exc:
            raise PermissionError(f"configured security log source '{source}' is not readable") from exc
        return counts, (path, new_offset)

    def _collect_agent_health(self, now):
        with self._db() as db:
            count, oldest = db.execute("SELECT COUNT(*),MIN(queued_at) FROM queue").fetchone()
        oldest_age = None
        if oldest:
            oldest_age = max(0, (now - dt.datetime.fromisoformat(oldest)).total_seconds())
        values = {"agent_queue_depth": int(count)}
        if oldest_age is not None:
            values["agent_oldest_queue_age"] = oldest_age
        if self._server_time:
            values["agent_clock_skew"] = abs((now - self._server_time).total_seconds())
        if psutil is not None:
            try:
                process = psutil.Process(os.getpid())
                values["agent_cpu_pct"] = _finite(process.cpu_percent(interval=None))
                values["agent_memory_bytes"] = int(process.memory_info().rss)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                logging.info("Agent resource self-measurement is not permitted")
        return [self._sample(self._entity("host"), values, now)], None

    @staticmethod
    def _unsupported_log_collector(_options):
        raise NotImplementedError("normalized log freshness collection is not implemented")

    def _run_collectors(self):
        now = _now()
        samples = []
        inventory = {}
        retire = []
        entity_snapshots = {}
        file_offsets = {}
        event_bookmarks = {}
        methods = {
            "identity": lambda options: self._collect_identity(now),
            "resources": lambda options: self._collect_resources(now),
            "filesystems": lambda options: self._collect_filesystems(now, options["max_items"]),
            "network": lambda options: self._collect_network(now, options["max_items"]),
            "services": lambda options: self._collect_services(now, options["max_items"], options),
            "processes": lambda options: self._collect_processes(now, options["max_items"]),
            "security_posture": lambda options: self._collect_security_posture(now, options["max_items"]),
            "security_events": lambda options: self._collect_security_events(now, options, options["max_items"]),
            "agent_health": lambda options: self._collect_agent_health(now),
            "logs": self._unsupported_log_collector,
        }
        failures = {}
        for name in ALLOWED_COLLECTORS:
            options = self._options(name)
            if not options["enabled"]:
                continue
            if now.timestamp() - self._last_run.get(name, 0) < options["interval_seconds"]:
                continue
            started = time.monotonic()
            try:
                collected, extra = methods[name](options)
                samples.extend(collected or [])
                partial_reasons = {}
                if extra:
                    complete = extra.pop("_inventory_complete", True)
                    partial_reasons.update(extra.pop("_inventory_reasons", {}))
                    file_offsets.update(extra.pop("_file_offsets", {}))
                    event_bookmarks.update(extra.pop("_event_bookmarks", {}))
                    if partial_reasons:
                        existing_reasons = extra.setdefault("inventory_reasons", {})
                        if isinstance(existing_reasons, dict):
                            existing_reasons.update(partial_reasons)
                    status = "degraded" if extra.get("inventory_reasons") else "up"
                    inventory.update(extra)
                else:
                    complete = True
                    status = "up"
                if name in {"filesystems", "network", "services"}:
                    tracked_kind = {
                        "filesystems": "filesystem", "network": "interface", "services": "service",
                    }[name]
                    reported = {
                        (row["entity"]["kind"], row["entity"]["name"], row["entity"]["host"])
                        for row in (collected or [])
                        if row and row.get("entity", {}).get("kind") == tracked_kind
                    }
                    with self._db() as db:
                        previous = set(db.execute(
                            "SELECT kind,name,host FROM entity_inventory WHERE collector=?", (name,)
                        ).fetchall())
                    missing = previous - reported
                    if complete and len(reported) < options["max_items"]:
                        remaining_capacity = max(0, MAX_RETIRE_BATCH - len(retire))
                        to_retire = sorted(missing)[:remaining_capacity]
                        retired_keys = set(to_retire)
                        retire.extend(
                            {"kind": kind, "name": entity_name, "host": host}
                            for kind, entity_name, host in to_retire
                        )
                        entity_snapshots[name] = reported | (missing - retired_keys)
                    else:
                        entity_snapshots[name] = previous | reported
                self._last_run[name] = now.timestamp()
                logging.debug("health collector %s completed in %.3fs", name, time.monotonic() - started)
            except Exception as exc:
                logging.warning("health collector %s failed: %s", name, exc)
                message = str(exc).lower()
                if isinstance(exc, NotImplementedError):
                    status, reason = "not_applicable", "unsupported"
                elif isinstance(exc, (PermissionError, getattr(psutil, "AccessDenied", PermissionError))):
                    status, reason = "down", "permission_denied"
                elif isinstance(exc, subprocess.TimeoutExpired):
                    status, reason = "down", "timeout"
                elif "not applicable" in message or "not available" in message:
                    status, reason = "not_applicable", "unsupported"
                elif isinstance(exc, (FileNotFoundError, ImportError)):
                    status, reason = "down", "unavailable"
                else:
                    status, reason = "down", "collector_error"
                failures[name] = reason
                self._last_run[name] = now.timestamp()
            status_row = self._sample(
                self._entity("collector", name, {"collector": name}),
                {"collector_state": status}, now,
            )
            if status_row:
                samples.append(status_row)
        if failures:
            inventory["collector_failures"] = failures
        return samples, inventory, retire, entity_snapshots, file_offsets, event_bookmarks

    def _next_payload(self):
        with self._db() as db:
            row = db.execute("SELECT sequence,payload,byte_count FROM queue ORDER BY sequence LIMIT 1").fetchone()
        return row

    def _enqueue(self, samples, inventory, retire, entity_snapshots, file_offsets, event_bookmarks):
        now = _now()
        payload = {
            "schema_version": SCHEMA_VERSION, "host": {"name": self.host_name, "tags": self.tags},
            "agent_version": AGENT_VERSION, "config_version": self._collector_config.get("config_version"),
            "sender_time": now.isoformat(), "samples": samples, "retire": retire,
        }
        if inventory:
            # Inventory remains bounded to explicit fields and never contains file contents.
            allowed = {
                "fqdn","ips","macs","os_name","os_version","os_build","kernel","architecture",
                "virtualization","cpu_model","cpu_cores","ram_total_bytes","filesystems","timezone_name",
                "boot_time","domain_name","agent_version","config_version","top_process_names",
                "listening_process_names","local_users","privileged_group_members",
                "installed_software","security_changes","security_posture","security_event_counts",
                "security_events_reason","log_sources_reason","collector_failures","inventory_reasons",
                "local_user_count",
            }
            payload["inventory"] = {key: value for key, value in inventory.items() if key in allowed}
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_BATCH_BYTES:
            raise RuntimeError("health batch exceeds size cap")
        with self._db() as db:
            current = db.execute("SELECT COALESCE(SUM(byte_count),0) FROM queue").fetchone()[0]
            if current + len(encoded) > MAX_QUEUE_BYTES:
                raise RuntimeError("durable health queue reached its configured size cap")
            db.execute("INSERT INTO queue(payload,byte_count,queued_at) VALUES(?,?,?)",
                       (encoded, len(encoded), now.isoformat()))
            for collector, snapshot in entity_snapshots.items():
                db.execute("DELETE FROM entity_inventory WHERE collector=?", (collector,))
                db.executemany(
                    "INSERT INTO entity_inventory(collector,kind,name,host) VALUES(?,?,?,?)",
                    [(collector, kind, name, host) for kind, name, host in sorted(snapshot)],
                )
            db.executemany(
                """INSERT INTO file_offset(path,offset) VALUES(?,?)
                   ON CONFLICT(path) DO UPDATE SET offset=excluded.offset""",
                sorted(file_offsets.items()),
            )
            db.executemany(
                """INSERT INTO event_bookmark(source,record_number) VALUES(?,?)
                   ON CONFLICT(source) DO UPDATE SET record_number=excluded.record_number""",
                sorted(event_bookmarks.items()),
            )

    def _send_pending(self):
        if not self.server_url.startswith("https://") or not self.token:
            return
        while True:
            row = self._next_payload()
            if not row:
                return
            sequence, raw, _byte_count = row
            body = json.loads(raw.decode("utf-8"))
            body["sequence"] = int(sequence)
            url = f"{self.server_url}/api/health_ingest.php"
            try:
                response = self._request(url, method="POST", body=body)
                if response.get("ok") is not True:
                    raise RuntimeError("health ingest did not confirm acceptance")
                with self._db() as db:
                    db.execute("DELETE FROM queue WHERE sequence=?", (sequence,))
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    with self._db() as db:
                        db.execute("DELETE FROM queue WHERE sequence=?", (sequence,))
                    continue
                logging.warning("Health batch delivery failed with HTTP %s", exc.code)
                return
            except Exception:
                logging.exception("Health batch delivery failed; retaining durable queue")
                return

    def tick(self):
        if not self.server_url or not self.token:
            return
        if not self.server_url.startswith("https://"):
            logging.error("Health agent requires an https:// server_url; refusing plaintext")
            return
        if time.monotonic() - self._last_config_fetch >= 300:
            self._fetch_config()
            self._last_config_fetch = time.monotonic()
        try:
            samples, inventory, retire, entity_snapshots, file_offsets, event_bookmarks = self._run_collectors()
            if samples or inventory or retire:
                self._enqueue(samples, inventory, retire, entity_snapshots, file_offsets, event_bookmarks)
            self._send_pending()
        except Exception:
            logging.exception("Health-agent cycle failed; existing queued batches are retained")


def _check_service(name, win32serviceutil):
    try:
        status = win32serviceutil.QueryServiceStatus(name)
        return "up" if status[1] == 4 else "down"
    except Exception:
        return "unknown"
