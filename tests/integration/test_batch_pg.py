"""Real PostgreSQL batch/rollback tests in an isolated temporary cluster."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]
from dbshield import p1p2
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.pg_backend import PgBackend, PgEMM, PgBlockStore
from dbshield.roles import Schema


class PgBatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix='dbshield-batch-pg-', dir='/tmp')
        cls.addClassCleanup(cls.folder.cleanup)
        root = Path(cls.folder.name)
        binary = Path(subprocess.check_output(['pg_config', '--bindir'], text=True).strip())
        cluster = root / 'pgdata'
        subprocess.run([str(binary/'initdb'), '-D', str(cluster), '--auth-local=peer',
                        '--auth-host=reject', '--no-locale'], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([str(binary/'pg_ctl'), '-D', str(cluster), '-l', str(root/'postgres.log'),
                        '-o', f"-k {root} -p 55432 -c listen_addresses=''", '-w', 'start'],
                       check=True, stdout=subprocess.DEVNULL)
        cls.addClassCleanup(subprocess.run, [str(binary/'pg_ctl'), '-D', str(cluster),
                            '-m', 'fast', '-w', 'stop'], check=True, stdout=subprocess.DEVNULL)
        cls.dsn = f'host={root} port=55432 dbname=postgres user={os.environ.get("USER", "lenovo")}'

    def backend(self):
        backend = PgBackend(self.dsn, namespace='batch_' + uuid.uuid4().hex[:16])
        self.addCleanup(backend.close)
        return backend

    def test_bulk_pages_roll_back_without_committing_earlier_writes(self):
        backend = self.backend(); emm = PgEMM(backend)
        emm.put(b'existing', b'old'); backend.commit()
        snapshot = backend.begin_snapshot()
        updates = {i.to_bytes(4, 'big'): b'opaque-ciphertext' for i in range(260)}
        updates[b'existing'] = b'changed'
        updates[b'invalid'] = None  # Fail on the third SQL page, after partial writes.
        with self.assertRaises(Exception):
            emm.put_many(updates)
        backend.rollback_snapshot(snapshot)
        self.assertEqual(len(emm), 1)
        self.assertEqual(emm.get(b'existing'), b'old')
        updates.pop(b'invalid')
        snapshot = backend.begin_snapshot()
        emm.put_many(updates); emm.put_many({})
        backend.release_snapshot(snapshot)
        self.assertEqual(len(emm), 261)
        self.assertEqual(emm.get(b'existing'), b'changed')

    def database(self):
        schema = Schema('pg_batch', ('id','value'), 'id')
        db = setup_database([schema], clients={'A':[schema]},
                            domains={c:AttributeDomain(c,0,255) for c in schema.columns},
                            remote=True, pg_dsn=self.dsn, pg_namespace_prefix='batch_'+uuid.uuid4().hex[:12])
        self.addCleanup(db.close)
        return db, schema

    def test_block_pages_preserve_bytes_overwrites_and_atomic_rollback(self):
        backend = self.backend(); blocks = PgBlockStore(backend)
        existing = b'existing'
        blocks.put(existing, b'old'); backend.commit()
        updates = {i.to_bytes(32,'big'): bytes(range(256)) for i in range(450)}
        updates[existing] = b'new\x00\xff'
        snapshot = backend.begin_snapshot()
        from psycopg2.errors import NotNullViolation
        with self.assertRaises(NotNullViolation):
            blocks.put_many({**updates, b'invalid': None})  # Failure after earlier COPY rows were accepted.
        backend.rollback_snapshot(snapshot)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks.get(existing), b'old')
        snapshot = backend.begin_snapshot()
        self.assertEqual(blocks.put_many(updates), 451)
        self.assertEqual(blocks.put_many({}), 0)
        self.assertEqual(blocks.put_many({existing: b'last\x00\xff'}), 1)
        updates[existing] = b'last\x00\xff'
        backend.release_snapshot(snapshot)
        self.assertEqual(len(blocks), 451)
        self.assertEqual(blocks.get_many(updates), updates)
        self.assertIsNone(backend.fetchone("SELECT to_regclass('pg_temp.dbshield_block_batch')")[0])

    def test_consumed_block_deletes_roll_back_after_partial_pages(self):
        backend = self.backend(); blocks = PgBlockStore(backend)
        updates = {i.to_bytes(32, 'big'): b'opaque\x00\xff' for i in range(1100)}
        blocks.put_many(updates); backend.commit()
        token = backend.begin_snapshot()
        execute = backend.execute
        pages = []
        def fail_second(sql, params=()):
            if sql.startswith('DELETE FROM edb_blocks'):
                pages.append(len(params[0]))
                if len(pages) == 2:
                    raise OSError('test failure after one real delete page')
            return execute(sql, params)
        with patch.object(backend, 'execute', side_effect=fail_second):
            with self.assertRaises(OSError):
                blocks.delete_many(iter(updates))
        backend.rollback_snapshot(token)
        self.assertEqual(blocks.get_many(updates), updates)
        self.assertEqual(pages, [500, 500])
        token = backend.begin_snapshot()
        self.assertEqual(blocks.delete_many(list(updates) + [b'missing']), 1100)
        self.assertEqual(blocks.delete_many([]), 0)
        backend.release_snapshot(token)
        self.assertEqual(len(blocks), 0)

    def test_remote_p2_lost_write_ack_rolls_back_rows_blocks_and_counters(self):
        db, schema = self.database(); client = db.client('A'); w = db.table(schema)
        client.insert(schema, [dict(id=0, value=5)])
        for i in range(1,5):
            req = p1p2.client_submit_p1(client._views[w.table_id], w.host, dict(id=i,value=7))
            p1p2.enclave_accept_p1(w.enclave,w.host,req,client_id='A')
        stats = w.host.call('stats', {})
        ct = dict(w.host.ct_db.slots); cr = w.secret.sme_counter.cr
        pending = list(w.secret.pending_updates); call = w.host.call
        def lose_ack(op, *args, **kwargs):
            result = call(op, *args, **kwargs)
            if op == 'apply_updates':
                raise OSError('test lost acknowledgement after real PostgreSQL writes')
            return result
        with patch.object(w.host, 'call', side_effect=lose_ack):
            with self.assertRaises(p1p2.P2CommitError):
                p1p2.enclave_p2_maintain(w.enclave,w.host)
        after = w.host.call('stats', {})
        for field in ('blocks','emm','edb_rows','index_keys'):
            self.assertEqual(after[field], stats[field])
        self.assertEqual(dict(w.host.ct_db.slots), ct)
        self.assertEqual(w.secret.sme_counter.cr, cr)
        self.assertEqual(w.secret.pending_updates, pending)
        self.assertEqual(w.enclave.counter, 1)
        p1p2.enclave_p2_maintain(w.enclave,w.host)
        self.assertEqual(sorted(r['id'] for r in client.query_equal(schema,'value',7)), [1,2,3,4])
        self.assertEqual(client.query_equal(schema,'id',0), [dict(id=0,value=5)])

    def test_remote_duplicate_addresses_preserve_last_write(self):
        db, schema = self.database(); host = db.table(schema).host
        token = host.snapshot()
        host.call('apply_updates', {'updates': [['61','31'], ['61','32']]})
        host.release(token)
        stats = host.call('stats', {})
        self.assertEqual(stats['emm'], 1)
        # Inspect real storage through a separate connection after commit.
        import psycopg2
        with psycopg2.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                from psycopg2 import sql
                cur.execute(sql.SQL('SELECT e FROM {}.emm WHERE u=%s').format(
                    sql.Identifier(stats['pg_namespace'])), (b'a',))
                self.assertEqual(bytes(cur.fetchone()[0]), b'2')

    def test_late_p2_failure_restores_adopted_counter(self):
        db, schema = self.database(); client = db.client('A'); w = db.table(schema)
        client.insert(schema, [dict(id=0, value=5)])
        req = p1p2.client_submit_p1(client._views[w.table_id], w.host, dict(id=1,value=7))
        p1p2.enclave_accept_p1(w.enclave,w.host,req,client_id='A')
        before = dict(w.host.ct_db.slots), w.secret.sme_counter.cr, dict(w.secret.sme_counter.committed)
        pending = list(w.secret.pending_updates)
        check = p1p2.check_counter_invariant
        def fail_after_adopt(enclave, host):
            if enclave.counter == 2:
                return ['injected failure after Host adopted the new counter']
            return check(enclave, host)
        with patch.object(p1p2, 'check_counter_invariant', side_effect=fail_after_adopt):
            with self.assertRaises(p1p2.CounterDivergenceError):
                p1p2.enclave_p2_maintain(w.enclave, w.host)
        w.host.refresh_counter_state()
        self.assertEqual((dict(w.host.ct_db.slots), w.secret.sme_counter.cr,
                          dict(w.secret.sme_counter.committed)), before)
        self.assertEqual(w.secret.pending_updates, pending)
        self.assertEqual(check(w.enclave,w.host), [])
        self.assertEqual(w.host.call('stats')['emm'], 1)
        p1p2.enclave_p2_maintain(w.enclave,w.host)
        self.assertEqual(client.query_equal(schema,'id',0), [dict(id=0,value=5)])
        self.assertEqual(client.query_equal(schema,'id',1), [dict(id=1,value=7)])


if __name__ == '__main__':
    unittest.main(verbosity=2)
