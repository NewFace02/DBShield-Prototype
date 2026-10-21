"""Explicit PostgreSQL configuration for portable verification scripts."""
import os


def require_postgres_dsn():
    value = os.environ.get('DBSHIELD_PG_DSN', '').strip()
    if not value:
        raise ValueError('Set DBSHIELD_PG_DSN before using --pg; no local credentials are bundled')
    return value
