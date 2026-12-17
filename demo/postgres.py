"""Session-local PostgreSQL storage for the DBShield walkthrough."""

import psycopg2


class PostgresBackend:
    def __init__(self, dsn):
        self._conn = psycopg2.connect(dsn)
        self._conn.autocommit = True
        self._transaction = None
        try:
            with self._conn.cursor() as cursor:
                cursor.execute("CREATE TEMP TABLE edb_blocks (addr BYTEA PRIMARY KEY, block BYTEA NOT NULL)")
                cursor.execute("CREATE TEMP TABLE emm (u BYTEA PRIMARY KEY, e BYTEA NOT NULL)")
        except Exception:
            self.close()
            raise

    def block_store(self, version_stamp):
        return _Store(self, "edb_blocks", "addr", "block", version_stamp)

    def emm(self):
        return _Store(self, "emm", "u", "e")

    def close(self):
        self._conn.close()

    def begin_snapshot(self, *, track_pending=True):
        if self._transaction is not None:
            raise RuntimeError("PostgreSQL demonstration transaction already active")
        with self._conn.cursor() as cursor:
            cursor.execute("BEGIN")
        self._transaction = object()
        return self._transaction

    def _finish_snapshot(self, token, statement):
        if token is None or token is not self._transaction:
            raise ValueError("unknown or expired PostgreSQL demonstration transaction")
        with self._conn.cursor() as cursor:
            cursor.execute(statement)
        self._transaction = None

    def release_snapshot(self, token):
        self._finish_snapshot(token, "COMMIT")

    def rollback_snapshot(self, token):
        self._finish_snapshot(token, "ROLLBACK")


class _Store:
    def __init__(self, backend, table, key_column, value_column, version_stamp=None):
        self.backend = backend
        self.version_stamp = version_stamp
        table = f"pg_temp.{table}"
        self._select = f"SELECT {key_column}, {value_column} FROM {table} WHERE {key_column} = ANY(%s::bytea[])"
        self._upsert = (
            f"INSERT INTO {table} ({key_column}, {value_column}) VALUES (%s, %s) "
            f"ON CONFLICT ({key_column}) DO UPDATE SET {value_column} = EXCLUDED.{value_column}"
        )
        self._delete = f"DELETE FROM {table} WHERE {key_column} = ANY(%s::bytea[])"
        self._count = f"SELECT count(*) FROM {table}"

    def get(self, address):
        return self.get_many((address,)).get(address)

    def get_many(self, addresses):
        with self.backend._conn.cursor() as cursor:
            cursor.execute(self._select, (list(addresses),))
            return {bytes(address): bytes(value) for address, value in cursor}

    def put(self, address, value):
        with self.backend._conn.cursor() as cursor:
            cursor.execute(self._upsert, (address, value))

    def put_many(self, updates):
        with self.backend._conn.cursor() as cursor:
            cursor.executemany(self._upsert, updates.items())

    def put_rebuilt(self, make_items):
        with self.backend._conn.cursor() as cursor:
            cursor.executemany(self._upsert, make_items())

    def delete(self, address):
        return self.delete_many((address,)) > 0

    def delete_many(self, addresses):
        with self.backend._conn.cursor() as cursor:
            cursor.execute(self._delete, (list(addresses),))
            return cursor.rowcount

    def delete_consumed(self, addresses):
        self.delete_many(addresses)

    def __len__(self):
        with self.backend._conn.cursor() as cursor:
            cursor.execute(self._count)
            return cursor.fetchone()[0]
