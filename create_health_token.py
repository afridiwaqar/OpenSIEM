#!/usr/bin/env python3
"""Create a scoped bearer token for the operational health ingest endpoint."""
import argparse
import configparser
import hashlib
import secrets

import psycopg2


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--description', required=True)
    parser.add_argument('--entity-prefix', required=True,
                        help='Entity names accepted for this token, e.g. prod-')
    parser.add_argument('--max-entities', type=int, default=1000)
    parser.add_argument('--max-label-values', type=int, default=100)
    parser.add_argument('--max-batch', type=int, default=500)
    args = parser.parse_args()
    if not args.entity_prefix or len(args.entity_prefix) > 160:
        parser.error('--entity-prefix must contain 1..160 characters')
    if not 1 <= args.max_entities <= 50000:
        parser.error('--max-entities must be 1..50000')
    if not 1 <= args.max_label_values <= 10000:
        parser.error('--max-label-values must be 1..10000')
    if not 1 <= args.max_batch <= 1000:
        parser.error('--max-batch must be 1..1000')

    cfg = configparser.ConfigParser()
    if not cfg.read('/etc/opensiem/opensiem.conf') or 'database' not in cfg:
        parser.error('Unable to read database configuration from /etc/opensiem/opensiem.conf')
    db = cfg['database']
    token = secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(token.encode('ascii')).hexdigest()
    with psycopg2.connect(host=db['host'], port=db.get('port', 5432), dbname=db['database'],
                          user=db['user'], password=db['password']) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO health_ingest_token
                   (token_hash, description, entity_prefix, max_entities, max_label_values, max_batch)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (token_hash, args.description[:160], args.entity_prefix,
                 args.max_entities, args.max_label_values, args.max_batch)
            )
    print('Bearer token (store securely; it cannot be retrieved again):')
    print(token)


if __name__ == '__main__':
    main()
