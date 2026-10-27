"""Batch optimization oracles; no test instrumentation in production code."""
from pathlib import Path
from contextlib import ExitStack, closing
import hashlib
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT)]
from env_check import ensure_import_paths
ensure_import_paths()
import lake
from lake.blobstore import BlobCorrupted, BlobNotFound, LocalFileBlobStore
from dbshield import edb_block, p1p2
from dbshield.codec import encode_int
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from dbshield.split import HostService
from dbshield.updates import HostUpdate, SCEMMAddress, MaskedPayload
from primitive import crypto

SCHEMAS = [Schema(n, ('id', 'value', 'equal'), 'id') for n in ('batch_a', 'batch_b')]
DOMAINS = {c: AttributeDomain(c, 0, 255, indexed=c != 'equal') for c in SCHEMAS[0].columns}
ROWS = [dict(id=i, value=7, equal=9) for i in range(1, 5)]


class BatchTests(unittest.TestCase):
    def test_xor_preserves_bytewise_mask_and_unmask(self):
        for size in (0, 1, 16, 31, 32, 49, 64, 128, 257, 4096):
            pattern = hashlib.shake_256(b'xor-equivalence').digest(size)
            for a in (bytes(size), b'\xff' * size, pattern):
                for b in (bytes(size), b'\xff' * size, pattern):
                    expected = bytes(x ^ y for x, y in zip(a, b))
                    self.assertEqual(crypto.xor_bytes(a, b), expected)
                    self.assertEqual(crypto.xor_bytes(expected, b), a)
        with self.assertRaises(ValueError):
            crypto.xor_bytes(b'one', b'four')
        entry = edb_block.EdbEntry('add', bytes(32), bytes(16))
        state = b's' * 32
        for number in (1, 128, (1 << 32) - 1):
            masked = bytes(x ^ y for x, y in zip(entry.encode(), edb_block.entry_mask(state, number)))
            self.assertEqual(entry.masked(state, number), masked)
            self.assertEqual(edb_block.EdbEntry.unmask(masked, state, number), entry)

    def database(self, remote=False, refs=False):
        schemas = [lake.reference_schema(s) for s in SCHEMAS] if refs else SCHEMAS
        domains = lake.reference_domains(DOMAINS) if refs else DOMAINS
        db = setup_database(schemas, clients={'A': schemas}, domains=domains, remote=remote)
        self.addCleanup(db.close)
        return db

    def pending(self, db, schema, rows=ROWS):
        w = db.table(schema)
        view = db.client('A')._views[w.table_id]
        for row in rows:
            request = p1p2.client_submit_p1(view, w.host, row)
            p1p2.enclave_accept_p1(w.enclave, w.host, request, client_id='A')
        return w

    def test_phi_matches_rowwise_protocol_for_multiple_tables_and_rounds(self):
        db = self.database()
        db.client('A').insert(SCHEMAS[0], [dict(id=0, value=1, equal=2)])
        for schema in SCHEMAS:
            self.pending(db, schema)
        w = db.table(SCHEMAS[0])
        expected, nodes = {}, {s.table_id: set() for s in SCHEMAS}
        # Independent old row-wise construction, including equality-only nodes.
        for upd in w.secret.pending_updates:
            target = db.table(upd.table_id).enclave
            for col in target._st.schema.columns:
                dom = target.domains[col]
                path = dom.path(upd.record[col]) if dom.indexed else (encode_int(upd.record[col]),)
                cid = target._st.schema.column_id(col)
                for node in path:
                    nodes[upd.table_id].add((cid, node))
                    state = target.node_state(cid, node, target.next_write_state, upd.f_point)
                    expected.setdefault(state, []).append(edb_block.EdbEntry('add', upd.rid, upd.trusted.trusted.row_token))
        captured = {}
        original = edb_block.index_entries
        def capture(state, entries):
            self.assertNotIn(state, captured)
            captured[state] = list(entries)
            return original(state, entries)
        attrs = {s.table_id: set(vars(db.table(s).secret)) for s in SCHEMAS}
        with ExitStack() as stack:
            spies = {s.table_id: stack.enter_context(patch.object(db.table(s).enclave, 'node_state', wraps=db.table(s).enclave.node_state)) for s in SCHEMAS}
            stack.enter_context(patch.object(edb_block, 'index_entries', side_effect=capture))
            report = p1p2.enclave_p2_maintain(w.enclave, w.host)
        self.assertEqual(captured, expected)
        for schema in SCHEMAS:
            self.assertEqual(spies[schema.table_id].call_count, len(nodes[schema.table_id]))
            self.assertEqual(set(vars(db.table(schema).secret)), attrs[schema.table_id])
        for state, entries in expected.items():
            self.assertEqual(edb_block.decrypt_header(state, w.public.blocks.get(edb_block.block_address(state))), (len(entries), 1))
            old = original(state, entries)
            for i in range(1, len(entries) + 1):
                address = edb_block.entry_address(state, i)
                self.assertEqual(w.public.blocks.get(address), old[address])
        self.assertEqual(report.counters_after, {SCHEMAS[0].table_id: 2, SCHEMAS[1].table_id: 1})
        self.assertEqual(w.secret.pending_updates, [])
        for schema in SCHEMAS:
            self.assertEqual(sorted(db.client('A').query_equal(schema, 'value', 7), key=lambda r:r['id']), ROWS)

    def test_remote_batch_has_one_row_rpc_and_only_opaque_payloads(self):
        db = self.database(remote=True)
        w = self.pending(db, SCHEMAS[0])
        expected = [[u.trusted.host_update.address.u.hex(), u.trusted.host_update.payload.e.hex()] for u in w.secret.pending_updates]
        with patch.object(w.host, 'call', wraps=w.host.call) as calls:
            p1p2.enclave_p2_maintain(w.enclave, w.host)
        writes = [c for c in calls.call_args_list if c.args[0] == 'apply_updates']
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].args[1], {'updates': expected})
        self.assertNotIn('apply_update', [c.args[0] for c in calls.call_args_list])
        self.assertEqual(sorted(db.client('A').query_equal(SCHEMAS[0], 'value', 7), key=lambda r:r['id']), ROWS)

    def test_partial_row_write_rolls_back_all_p2_state(self):
        db = self.database()
        w = self.pending(db, SCHEMAS[0])
        pending = list(w.secret.pending_updates)
        before = dict(w.public.blocks._blocks), dict(w.public.emm.entries), dict(w.host.ct_db.slots), w.secret.sme_counter.cr
        def fail(updates):
            first = next(iter(updates))
            w.host.apply_update(first)
            raise OSError('failure after first row')
        with patch.object(w.host, 'apply_updates', side_effect=fail):
            with self.assertRaises(p1p2.P2CommitError):
                p1p2.enclave_p2_maintain(w.enclave, w.host)
        self.assertEqual((dict(w.public.blocks._blocks), dict(w.public.emm.entries), dict(w.host.ct_db.slots), w.secret.sme_counter.cr), before)
        self.assertEqual(w.secret.pending_updates, pending)
        self.assertEqual(w.enclave.counter, 0)
        p1p2.enclave_p2_maintain(w.enclave, w.host)
        self.assertEqual(len(db.client('A').query_equal(SCHEMAS[0], 'value', 7)), 4)

    def test_unconfirmed_rollback_preserves_unknown_outcome(self):
        db = self.database(remote=True)
        w = self.pending(db, SCHEMAS[0])
        with patch.object(w.host, 'apply_updates', side_effect=OSError('disconnected')), patch.object(w.host, 'restore', side_effect=OSError('still disconnected')):
            with self.assertRaises(p1p2.P2CommitError) as error:
                p1p2.enclave_p2_maintain(w.enclave, w.host)
        self.assertTrue(error.exception.outcome_unknown)
        self.assertTrue(w.secret.sme_counter.halted)
        self.assertTrue(db.table(SCHEMAS[1]).secret.sme_counter.halted)
        before = dict(w.secret.uc), len(w.secret.pending_updates)
        with self.assertRaises(p1p2.P2CommitError) as blocked:
            db.client('A').insert(SCHEMAS[1], ROWS)
        self.assertTrue(blocked.exception.outcome_unknown)
        self.assertEqual((dict(w.secret.uc), len(w.secret.pending_updates)), before)
        with self.assertRaises(p1p2.P2CommitError):
            p1p2.enclave_p2_maintain(w.enclave, w.host)
        from lake.persist import _serialize_trusted, PersistError
        w.secret.pending_updates.clear()  # Isolate the halt guard from the pending-work guard.
        with self.assertRaisesRegex(PersistError, 'unconfirmed P2 outcome'):
            _serialize_trusted(w.secret)

    def test_rollback_verification_failure_halts_database(self):
        db = self.database()
        w = self.pending(db, SCHEMAS[0])
        with patch.object(w.host, 'apply_updates', side_effect=OSError('write failed')), \
                patch.object(p1p2, 'check_counter_invariant', return_value=['bad restored counter']):
            with self.assertRaises(p1p2.P2CommitError) as error:
                p1p2.enclave_p2_maintain(w.enclave, w.host)
        self.assertTrue(error.exception.outcome_unknown)
        self.assertTrue(w.secret.sme_counter.halted)
        with self.assertRaises(p1p2.P2CommitError):
            db.client('A').query_equal(SCHEMAS[0], 'value', 7)

    def test_duplicate_addresses_and_empty_batch_keep_sequential_semantics(self):
        db = self.database(); w = db.table(SCHEMAS[0])
        items = [HostUpdate(SCEMMAddress(b'address'), MaskedPayload(v), b'label') for v in (b'first', b'last')]
        w.host.apply_updates(items)
        w.host.apply_updates([])
        self.assertEqual(w.public.emm.entries, {b'address': b'last'})
        service = HostService(); service.host = w.host
        service.rpc_apply_updates({'updates': [['61', '31'], ['61', '32']]})
        self.assertEqual(w.public.emm.get(b'a'), b'2')

    def test_invalid_batch_is_decoded_before_any_write(self):
        db = self.database(); w = db.table(SCHEMAS[0])
        service = HostService(); service.host = w.host
        with self.assertRaises(ValueError):
            service.rpc_apply_updates({'updates': [['61', '31'], ['invalid hex', '32']]})
        self.assertEqual(w.public.emm.entries, {})

    def application(self):
        db = self.database(refs=True)
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        app = lake.Lake(folder.name, b'batch-test-password'); app.attach_database(db)
        client = db.client('A')
        result = app.ingest('batch_a', dict(id=0,value=1,equal=2), [b'authentic-file'], client=client, commit=False)
        obj = result['objects'][0]
        # Deliberately forged metadata: only the locator may be trusted as input.
        handle = lake.ObjectHandle(bytes.fromhex(obj['object_id']), 1, b'', 999, b'X'*32)
        key = LocalFileBlobStore.make_key(SCHEMAS[0].table_id, handle.object_id, 1)
        return app, db, client, handle, key, result

    def test_lake_reuses_only_authenticated_metadata_within_one_ingest(self):
        app, db, client, handle, key, _ = self.application()
        attrs = set(vars(app))
        for rows in (ROWS[:2], ROWS[2:]):
            with patch.object(app.blobs, 'get', wraps=app.blobs.get) as reads:
                result = app.batch_ingest('batch_a', [(r,[handle]) for r in rows], client=client, commit=False)
            self.assertEqual(sum(c.args == (key,) for c in reads.call_args_list), 2)
            for item in result['items']:
                obj = item['objects'][0]
                self.assertEqual(obj['plaintext_len'], len(b'authentic-file'))
                self.assertEqual(obj['source_sha256'], hashlib.sha256(b'authentic-file').hexdigest())
            self.assertEqual(set(vars(app)), attrs)
        self.assertEqual(len(app.query('batch_a', 'value', '=', 7, client=client)), 4)

    def test_lake_rejects_corruption_before_first_read(self):
        app, _, client, handle, key, _ = self.application()
        path = Path(app.blobs._path(key)); data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with patch.object(client, 'insert', side_effect=AssertionError('must not reach P1')):
            with self.assertRaises(BlobCorrupted):
                app.batch_ingest('batch_a', [(ROWS[0],[handle])], client=client, commit=False)

    def midbatch_change(self, change, exception):
        app, db, client, handle, key, _ = self.application()
        before = set(app.blobs.list_keys()); put = app.rows.put
        def modify(*args, **kwargs):
            number = put(*args, **kwargs)
            change(app, key)
            return number
        with patch.object(app.rows, 'put', side_effect=modify), patch.object(client, 'insert', side_effect=AssertionError('must not reach P1')):
            with self.assertRaises(exception):
                app.batch_ingest('batch_a', [(r,[handle]) for r in ROWS], client=client, commit=False)
        self.assertFalse(set(app.blobs.list_keys()) - before)
        self.assertEqual(db.table(SCHEMAS[0]).secret.pending_updates, [])
        self.assertEqual(db.table(SCHEMAS[0]).enclave.counter, 1)

    def test_lake_rejects_valid_aead_replacement_before_p1(self):
        self.midbatch_change(lambda app,key: app.blobs.put_bytes(key,b'different-content'), BlobCorrupted)

    def test_lake_rejects_deleted_import_before_p1(self):
        self.midbatch_change(lambda app,key: app.blobs.delete(key), BlobNotFound)

    def test_lake_rejects_corrupted_import_before_p1(self):
        changed = False
        def corrupt(app,key):
            nonlocal changed
            if changed:
                return
            path = Path(app.blobs._path(key)); data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            changed = True
        self.midbatch_change(corrupt, BlobCorrupted)

    def test_lake_read_still_checks_reference_hash_after_ingest(self):
        app, _, client, handle, key, _ = self.application()
        result = app.batch_ingest('batch_a', [(ROWS[0],[handle])], client=client, commit=False)
        app.blobs.put_bytes(key, b'valid-encryption-wrong-content')
        with self.assertRaises(BlobCorrupted):
            app.get_object('batch_a', handle.object_id, lake_row_id=result['items'][0]['lake_row_id'], client=client)

    def test_lake_import_metadata_is_scoped_to_dataset_and_version(self):
        app, _, client, handle, _, _ = self.application()
        second = lake.ObjectHandle(handle.object_id, 2, b'')
        key2 = LocalFileBlobStore.make_key(SCHEMAS[0].table_id, handle.object_id, 2)
        app.blobs.put_bytes(key2, b'version-two')
        result = app.batch_ingest('batch_a', [(ROWS[0],[handle,second])], client=client, commit=False)
        self.assertNotEqual(result['items'][0]['objects'][0]['source_sha256'], result['items'][0]['objects'][1]['source_sha256'])
        with self.assertRaises(BlobNotFound):
            app.batch_ingest('batch_b', [(ROWS[0],[handle])], client=client, commit=False)

    def test_pipeline_overlaps_only_next_lake_batch_and_preserves_order(self):
        app, db, client, _, _, _ = self.application()
        ready=threading.Event(); prepared=[]; calls=[]
        prepare,insert=app._prepare_ingest,client.insert
        main=threading.get_ident()
        def prepare_next(*args):
            self.assertNotEqual(threading.get_ident(),main)
            result=prepare(*args);prepared.append(result)
            if len(prepared)==2:ready.set()
            return result
        def submit(table,rows):
            self.assertEqual(threading.get_ident(),main)
            if not calls:
                self.assertTrue(ready.wait(5),'next Lake batch did not overlap submission')
                self.assertEqual(len(prepared),2,'lookahead exceeded one batch')
            for row in rows:
                stored=app.rows.read(table.table_id,row['lake_row_id'])
                self.assertEqual(stored['record'],{k:v for k,v in row.items() if k!='lake_row_id'})
                obj=stored['objects'][0]
                self.assertEqual(app.blobs.get(LocalFileBlobStore.make_key(table.table_id,bytes.fromhex(obj['object_id']),1)),b'image')
            calls.append([r['id'] for r in rows])
            return insert(table,rows)
        batches=[[(r,[b'image']) for r in group] for group in (ROWS[:2],ROWS[2:3],ROWS[3:])]
        with patch.object(app,'_prepare_ingest',side_effect=prepare_next),patch.object(client,'insert',side_effect=submit):
            reports=list(app.ingest_batches('batch_a',batches,client=client,commit=False))
        self.assertEqual(calls,[[1,2],[3],[4]])
        self.assertEqual([r['p2_updates'] for r in reports],[2,1,1])
        self.assertEqual(db.table(SCHEMAS[0]).enclave.counter,4)  # Initial insert plus three P2s.
        self.assertEqual([r['metadata'] for r in app.query('batch_a','value','eq',7,client=client)],ROWS)

    def test_pipeline_close_and_unknown_outcome_discard_only_unsubmitted_files(self):
        for fail in (False,True):
            with self.subTest(unknown_outcome=fail):
                app, db, client, _, _, _ = self.application()
                before=set(app.blobs.list_keys());prepared=[];ready=threading.Event()
                prepare,insert=app._prepare_ingest,client.insert
                failure=p1p2.P2CommitError('test lost confirmation',outcome_unknown=True)
                def prepare_next(*args):
                    result=prepare(*args);prepared.append(result)
                    if len(prepared)==2:ready.set()
                    return result
                def submit(*args):
                    self.assertTrue(ready.wait(5))
                    if fail:raise failure
                    return insert(*args)
                with patch.object(app,'_prepare_ingest',side_effect=prepare_next),patch.object(client,'insert',side_effect=submit) as calls:
                    with closing(app.ingest_batches('batch_a',([ (r,[b'image']) ] for r in ROWS),client=client,commit=False)) as reports:
                        if fail:
                            with self.assertRaises(p1p2.P2CommitError) as raised:next(reports)
                            self.assertIs(raised.exception,failure)
                            self.assertTrue(raised.exception.outcome_unknown)
                        else:next(reports)
                self.assertEqual(calls.call_count,1)
                self.assertEqual(len(prepared),2)
                self.assertEqual(set(app.blobs.list_keys())-before,set(prepared[0].written))
                self.assertEqual(db.table(SCHEMAS[0]).enclave.counter,1 if fail else 2)

    def test_pipeline_reauthenticates_import_after_lookahead_wait(self):
        app, db, client, handle, key, _ = self.application()
        ready=threading.Event();count=0
        prepare,insert=app._prepare_ingest,client.insert
        def prepare_next(*args):
            nonlocal count
            result=prepare(*args);count+=1
            if count==2:ready.set()
            return result
        def submit(*args):
            self.assertTrue(ready.wait(5))
            app.blobs.put_bytes(key,b'valid-aead-replacement-during-wait')
            return insert(*args)
        batches=[[(ROWS[0],[b'new-file'])],[(ROWS[1],[handle])]]
        with patch.object(app,'_prepare_ingest',side_effect=prepare_next),patch.object(client,'insert',side_effect=submit) as calls:
            with closing(app.ingest_batches('batch_a',batches,client=client,commit=False)) as reports:
                next(reports)
                with self.assertRaises(BlobCorrupted):next(reports)
        self.assertEqual(calls.call_count,1)
        self.assertEqual([r['metadata'] for r in app.query('batch_a','value','eq',7,client=client)],[ROWS[0]])


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(BatchTests))
    failed = len(result.failures) + len(result.errors) + len(result.skipped)
    print(f'SUMMARY: {result.testsRun-failed} passed, {failed} failed')
    raise SystemExit(0 if failed == 0 else 1)
