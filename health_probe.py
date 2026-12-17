#!/usr/bin/env python3
"""Execute explicitly configured health_check rows and store normalized samples."""
import configparser
import http.client
import logging
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

import psycopg2

import health_store


def _db_connect():
    cfg = configparser.ConfigParser()
    cfg.read('/etc/opensiem/opensiem.conf')
    db = cfg['database']
    return psycopg2.connect(host=db['host'], port=db.get('port', 5432),
                            dbname=db['database'], user=db['user'], password=db['password'])


def _probe(check):
    kind, host = check['check_kind'], check['target_host']
    port = check['target_port']
    timeout = int(check['timeout_seconds'])
    started = time.monotonic()
    metrics = {}
    try:
        if kind == 'tcp':
            if not port:
                raise ValueError('TCP probe requires target_port')
            with socket.create_connection((host, port), timeout=timeout):
                pass
        elif kind == 'http':
            if not port:
                port = 443 if check['target_path'].startswith('https://') else 80
            use_tls = check['target_scheme'] == 'https'
            path = check['target_path']
            connection = (http.client.HTTPSConnection if use_tls else http.client.HTTPConnection)(
                host, port, timeout=timeout
            )
            try:
                connection.request('GET', path or '/')
                response = connection.getresponse()
                if response.status != int(check['expected_status']):
                    metrics['probe_state'] = 'down'
                else:
                    metrics['probe_state'] = 'up'
                response.read(1024)
            finally:
                connection.close()
            metrics['probe_latency'] = (time.monotonic() - started) * 1000
            return metrics
        elif kind == 'certificate':
            if not port:
                port = 443
            context = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cert = tls.getpeercert()
            not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            metrics['certificate_expiry'] = max(0, (not_after - datetime.now(timezone.utc)).total_seconds())
        else:
            raise ValueError(f'Unsupported health check type: {kind}')
        metrics['probe_state'] = 'up'
    except Exception as exc:
        metrics['probe_state'] = 'down'
        logging.warning("health check %s failed: %s", check['check_id'], exc)
    metrics['probe_latency'] = (time.monotonic() - started) * 1000
    return metrics


def run():
    conn = _db_connect()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT c.check_id,c.entity_id,c.check_kind,c.target_host,c.target_port,c.target_path,c.target_scheme,
                          c.expected_status,c.timeout_seconds,e.kind,e.name,e.host,e.tags
                     FROM health_check c JOIN health_entity e USING(entity_id)
                    WHERE c.enabled AND (c.last_checked_at IS NULL
                       OR c.last_checked_at <= now() - make_interval(secs => c.interval_seconds))
                    ORDER BY c.last_checked_at NULLS FIRST,c.check_id LIMIT 500"""
            )
            checks = cur.fetchall()
        names = ('check_id','entity_id','check_kind','target_host','target_port','target_path','target_scheme',
                 'expected_status','timeout_seconds','kind','name','host','tags')
        completed = 0
        for raw in checks:
            check = dict(zip(names, raw))
            samples = _probe(check)
            health_store.record_entity_samples(
                check['kind'], check['name'], check['host'], check['tags'], samples,
                datetime.now(timezone.utc), f"probe:{check['check_id']}"
            )
            with conn.cursor() as cur:
                cur.execute("UPDATE health_check SET last_checked_at=now() WHERE check_id=%s",
                            (check['check_id'],))
            conn.commit()
            completed += 1
        return {'ok': True, 'checked': completed}
    finally:
        conn.close()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
    try:
        print(run())
    except Exception:
        logging.exception("health probes failed")
        sys.exit(1)
