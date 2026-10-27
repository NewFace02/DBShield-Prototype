"""Random record identities: real P1/P2, ciphertext binding and restart.

Plaintext expectations and captured protocol messages belong to this external
test process. The application must reconstruct results from canonical state.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT)]
from env_check import ensure_import_paths
ensure_import_paths()

from dbshield import p1p2, record_identity
from dbshield.codec import H1, encode_id, encode_int
from dbshield.domain import AttributeDomain
from dbshield.index import row_binding_id
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from dbshield.split import _slots_to_wire
from lake import multi_persist, persist

SCHEMA = Schema('random_identity', ('id', 'value'), 'id')
DOMAINS = {name: AttributeDomain(name, 0, 255) for name in SCHEMA.columns}
ROW = {'id': 13, 'value': 42}
FORBIDDEN = {'label_to_row', 'rid_to_label', 'rtk_to_row', 'version_ledger',
             'record_id_by_pk', 'pk_to_record_id', 'trusted_f_by_table'}
PASSWORD = b'random-id-external-test-password'


class RandomRecordIdentityTests(unittest.TestCase):
    def database(self, remote=False):
        database = setup_database([SCHEMA], clients={'A': [SCHEMA]},
                                  domains=DOMAINS, remote=remote)
        self.addCleanup(database.close)
        return database

    def request(self, database, row=None):
        world = database.table(SCHEMA)
        client = database.client('A')
        return p1p2.client_submit_p1(client._views[SCHEMA.table_id], world.host,
                                   ROW if row is None else row)

    def accept(self, database, request):
        world = database.table(SCHEMA)
        return p1p2.enclave_accept_p1(world.enclave, world.host, request, client_id='A')

    def commit(self, database):
        world = database.table(SCHEMA)
        return p1p2.enclave_p2_maintain(world.enclave, world.host)

    def candidates(self, database, column='value', lo=42, hi=42):
        world = database.table(SCHEMA)
        view = database.client('A')._views[SCHEMA.table_id]
        value = view._f1.eval_constrained(view._k_C, view.table_id, view._registry)
        token = world.enclave.issue_range_token(column, lo, hi, f=value)
        return world.host.search(token)

    def wire(self, request):
        return dict(seq_u=request.seq_u, table_id=request.table_id.hex(),
                    record=request.record, record_id=request.record_id.hex(),
                    op=request.op, rho=request.rho.hex(),
                    ct_shifted=_slots_to_wire(request.ct_shifted))

    def test_entropy_source_is_32_byte_cryptographic_random(self):
        # This isolated source-contract check never patches an application run.
        chosen = bytes(range(32))
        with patch.object(record_identity.secrets, 'token_bytes', return_value=chosen) as entropy:
            self.assertEqual(record_identity.new_record_id(), chosen)
        entropy.assert_called_once_with(32)
        self.assertEqual(record_identity.RECORD_ID_BYTES, 32)

    def test_client_identity_reaches_sc_emm_and_p2_unchanged(self):
        database = self.database()
        world = database.table(SCHEMA)
        request = self.request(database)
        self.assertIsInstance(request.record_id, bytes)
        self.assertEqual(len(request.record_id), 32)
        with patch.object(world.enclave._sc_emm, 'update_token',
                          wraps=world.enclave._sc_emm.update_token) as generation:
            update = self.accept(database, request)
            self.assertEqual(generation.call_args.args[0], request.record_id)
            self.assertEqual(update.trusted.content.record_id, request.record_id)
            self.assertEqual(update.rid, row_binding_id(SCHEMA.table_id, request.record_id))
            row_token = update.trusted.row_token
            with patch.object(world.enclave, 'prepare_insert',
                              side_effect=AssertionError('P2 regenerated the record identity')):
                self.commit(database)
            self.assertEqual(generation.call_count, 1)
        entries, _ = self.candidates(database)
        self.assertEqual([(entry.rid, entry.rtk) for entry in entries], [(update.rid, row_token)])
        self.assertEqual(database.client('A').query_equal(SCHEMA, 'id', 13), [ROW])

    def test_equal_business_rows_have_independent_identities(self):
        database = self.database()
        identities, bindings = [], []
        # This checks insertion identity only, not deferred SQL UPDATE/uniqueness semantics.
        for _ in range(2):
            request = self.request(database)
            identities.append(request.record_id)
            bindings.append(self.accept(database, request).rid)
            self.commit(database)
        self.assertNotEqual(identities[0], identities[1])
        self.assertNotEqual(bindings[0], bindings[1])
        self.assertEqual(database.client('A').query_equal(SCHEMA, 'id', 13), [ROW, ROW])

    def test_direct_preparation_requires_the_client_identity_without_a_primary_key_map(self):
        database = self.database()
        world = database.table(SCHEMA)
        with self.assertRaises(TypeError):
            world.enclave.prepare_insert(ROW)
        record_id = record_identity.new_record_id()
        first = world.enclave.prepare_insert(ROW, record_id=record_id)
        self.assertEqual(first.content.record_id, record_id)
        self.assertFalse(FORBIDDEN.intersection(vars(world.secret)))
        self.assertEqual(world.secret.pending_updates, [])

    def test_small_primary_key_dictionary_no_longer_matches_rid(self):
        database = self.database()
        database.client('A').insert(SCHEMA, [ROW])
        entries, _ = self.candidates(database)
        self.assertEqual(len(entries), 1)
        old_candidates = {row_binding_id(SCHEMA.table_id,
                            encode_id('R', SCHEMA.table_id, encode_int(primary_key)))
                          for primary_key in range(256)}
        self.assertNotIn(entries[0].rid, old_candidates)
        self.assertFalse(hasattr(SCHEMA, 'record_id'))

    def test_identity_is_encrypted_even_after_host_sc_emm_unmasking(self):
        database = self.database()
        world = database.table(SCHEMA)
        request = self.request(database)
        update = self.accept(database, request)
        host_update = update.trusted.host_update
        for value in host_update.as_host_dict().values():
            if isinstance(value, bytes):
                self.assertNotIn(request.record_id, value)
        self.commit(database)
        entries, payloads = self.candidates(database)
        envelope = world.enclave._unmask_row(dict(payloads)[H1(entries[0].rtk)], entries[0].rtk)
        self.assertTrue(envelope.startswith(b'DS4AG1'))
        self.assertNotIn(request.record_id, envelope)
        self.assertNotIn(request.record_id, b''.join(world.public.blocks._blocks.values()))
        self.assertNotIn(request.record_id, b''.join(world.public.emm.entries.values()))
        self.assertEqual(world.enclave._decrypt_row(envelope, expected_rid=entries[0].rid), ROW)

    def test_remote_host_rpc_does_not_receive_random_identity(self):
        database = self.database(remote=True)
        world = database.table(SCHEMA)
        accepted, calls = [], []
        original_accept = p1p2.enclave_accept_p1
        original_call = world.host.call

        def capture_accept(enclave, host, request, **kwargs):
            accepted.append(request.record_id)
            return original_accept(enclave, host, request, **kwargs)

        def capture_call(operation, *args, **kwargs):
            calls.append((operation, args, kwargs))
            return original_call(operation, *args, **kwargs)

        with patch.object(p1p2, 'enclave_accept_p1', side_effect=capture_accept), \
             patch.object(world.host, 'call', side_effect=capture_call):
            database.client('A').insert(SCHEMA, [ROW])
            self.assertEqual(database.client('A').query_equal(SCHEMA, 'id', 13), [ROW])
        self.assertEqual(len(accepted), 1)
        transcript = json.dumps(calls)
        self.assertNotIn(accepted[0].hex(), transcript)
        self.assertNotIn('record_id', transcript)

    def test_candidate_rid_cannot_be_substituted_with_another_valid_row(self):
        database = self.database()
        database.client('A').insert(SCHEMA, [ROW, {'id': 14, 'value': 42}])
        world = database.table(SCHEMA)
        entries, payloads = self.candidates(database)
        self.assertEqual(len(entries), 2)
        substituted = replace(entries[0], rid=entries[1].rid)
        with self.assertRaises(ValueError):
            world.enclave.process_block_entries('value', 42, 42, [substituted], payloads)

    def test_malformed_p1_identity_rejected_before_freshness_or_pending_changes(self):
        database = self.database()
        world = database.table(SCHEMA)
        request = self.request(database)
        before = dict(database.uc)
        for malformed in (None, b'', b'x' * 31, b'x' * 33, 'x' * 32,
                          bytearray(32), 32):
            with self.subTest(value_type=type(malformed).__name__, size=len(malformed) if hasattr(malformed, '__len__') else None):
                with self.assertRaises((TypeError, ValueError)):
                    self.accept(database, replace(request, record_id=malformed))
                self.assertEqual(database.uc, before)
                self.assertEqual(world.secret.pending_updates, [])
        self.accept(database, request)
        self.commit(database)
        self.assertEqual(database.client('A').query_equal(SCHEMA, 'id', 13), [ROW])

    def test_missing_or_malformed_wire_identity_rejected_without_consuming_request(self):
        database = self.database()
        world = database.table(SCHEMA)
        request = self.request(database)
        message = self.wire(request)
        public = database.client('A')._channel.call('counter_state')
        missing = dict(message)
        del missing['record_id']
        malformed_messages = [missing]
        malformed_messages.extend(dict(message, record_id=value)
                                  for value in (None, 32, '', 'xx' * 32, 'aa' * 31, 'aa' * 33))
        before = dict(database.uc)
        for bad in malformed_messages:
            with self.subTest(record_id=bad.get('record_id', 'missing')):
                with self.assertRaises(p1p2.P1P2Error):
                    database.client('A')._channel.call('insert_batch', requests=[bad], counter_state=public)
                self.assertEqual(database.uc, before)
                self.assertEqual(world.secret.pending_updates, [])
        result = database.client('A')._channel.call('insert_batch', requests=[message], counter_state=public)
        self.assertTrue(result['committed'])
        self.assertEqual(database.client('A').query_equal(SCHEMA, 'id', 13), [ROW])

    def test_repeated_rebuild_and_later_insert_preserve_original_binding(self):
        database = self.database()
        request = self.request(database)
        update = self.accept(database, request)
        self.commit(database)
        expected = (update.rid, update.trusted.row_token)
        for _ in range(3):
            entries, payloads = self.candidates(database)
            self.assertEqual([(entry.rid, entry.rtk) for entry in entries], [expected])
            self.assertEqual(database.table(SCHEMA).enclave.process_block_entries(
                'value', 42, 42, entries, payloads), [ROW])
        database.client('A').insert(SCHEMA, [{'id': 14, 'value': 42}])
        entries, _ = self.candidates(database)
        self.assertEqual(len(entries), 2)
        self.assertIn(expected, [(entry.rid, entry.rtk) for entry in entries])
        self.assertEqual(database.table(SCHEMA).enclave.counter, 2)

    def test_checkpoint_has_no_id_map_and_fresh_process_can_query(self):
        database = self.database()
        request = self.request(database)
        self.accept(database, request)
        self.commit(database)
        world = database.table(SCHEMA)
        database.client('A').query_equal(SCHEMA, 'id', 13)
        self.assertFalse(FORBIDDEN.intersection(vars(world.secret)))
        trusted_document = persist._serialize_trusted(world.secret)
        self.assertFalse(FORBIDDEN.intersection(trusted_document))
        self.assertNotIn(request.record_id.hex(), json.dumps(trusted_document))
        self.assertEqual(world.secret.pending_updates, [])
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder, database, PASSWORD)
            result = subprocess.run([sys.executable, '-X', 'utf8', str(Path(__file__)),
                                     '--checkpoint-child', folder],
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(json.loads(result.stdout), [ROW])

    def test_ds3_envelope_is_rejected_instead_of_guessing_identity(self):
        database = self.database()
        database.client('A').insert(SCHEMA, [ROW])
        world = database.table(SCHEMA)
        entries, payloads = self.candidates(database)
        envelope = world.enclave._unmask_row(dict(payloads)[H1(entries[0].rtk)], entries[0].rtk)
        for prefix in (b'DS2', b'DS3'):
            with self.subTest(prefix=prefix):
                with self.assertRaises(ValueError):
                    world.enclave._decrypt_row(prefix + envelope[3:], expected_rid=entries[0].rid)


if __name__ == '__main__':
    if '--checkpoint-child' in sys.argv:
        restored = multi_persist.load_database(sys.argv[-1], PASSWORD)
        try:
            print(json.dumps(restored.client('A').query_equal(SCHEMA, 'id', 13)))
        finally:
            restored.close()
        raise SystemExit(0)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(RandomRecordIdentityTests))
    failed = len(result.failures) + len(result.errors) + len(result.skipped)
    print(f'SUMMARY: {result.testsRun - failed} passed, {failed} failed')
    raise SystemExit(0 if failed == 0 else 1)
