"""External regressions for concurrent public snapshots and bound table grants."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
import copy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'project')]
from dbshield import p1p2
from dbshield.cprf_adapter import TableNotAuthorized
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema

SCHEMAS = [Schema('session_'+str(i), ('id','value'), 'id') for i in range(4)]
ROW = dict(id=1, value=22)


class SessionTests(unittest.TestCase):
    def database(self, shared=False):
        db = setup_database(SCHEMAS, clients={str(i): [SCHEMAS[0] if shared else s]
                            for i, s in enumerate(SCHEMAS)},
                            domains={c: AttributeDomain(c,0,255) for c in ROW})
        self.addCleanup(db.close)
        return db

    def state(self, db):
        w = db.table(SCHEMAS[0])
        return (dict(db.uc), [db.table(s).enclave.counter for s in SCHEMAS],
                list(w.secret.pending_updates), dict(w.host.ct_db.slots), w.secret.sme_counter.cr)

    def capture(self, client):
        call = client._channel.call
        captured = {}
        def intercept(op, **payload):
            if op == 'insert_batch':
                captured.update(copy.deepcopy(payload))
                raise RuntimeError('test intercept before submission')
            return call(op, **payload)
        with patch.object(client._channel,'call',side_effect=intercept):
            with self.assertRaisesRegex(RuntimeError,'test intercept'):
                client.insert(SCHEMAS[0], [ROW])
        return captured

    def test_stale_snapshot_is_rejected_before_p1_without_state_changes(self):
        db = self.database(); a = db.client('0')
        payload = self.capture(a)
        db.client('1').insert(SCHEMAS[1], [ROW])
        before = self.state(db)
        with patch.object(p1p2,'enclave_accept_p1', wraps=p1p2.enclave_accept_p1) as accept:
            with self.assertRaises(p1p2.StaleCounterState):
                a._channel.call('insert_batch', **payload)
            accept.assert_not_called()
        self.assertEqual(before, self.state(db))

    def test_client_rebuilds_stale_batch_and_preserves_generator_input(self):
        db = self.database(); a = db.client('0'); b = db.client('1')
        call = a._channel.call
        attempts = []
        def interleave(op, **payload):
            if op == 'insert_batch':
                attempts.append(copy.deepcopy(payload))
                if len(attempts) == 1:
                    b.insert(SCHEMAS[1], [ROW])
            return call(op, **payload)
        with patch.object(a._channel,'call',side_effect=interleave):
            receipt = a.insert(SCHEMAS[0], (dict(id=i,value=22) for i in range(3)))
        self.assertEqual(len(attempts), 2)
        self.assertEqual(receipt.updates, 3)
        self.assertNotEqual(attempts[0]['counter_state'], attempts[1]['counter_state'])
        self.assertEqual(sorted(a.query_range(SCHEMAS[0],'id',0,255),key=lambda r:r['id']),
                         [dict(id=i,value=22) for i in range(3)])
        self.assertEqual(b.query_equal(SCHEMAS[1],'id',1), [ROW])
        self.assertEqual([db.table(s).enclave.counter for s in SCHEMAS], [1,1,0,0])

    def test_missing_snapshot_cannot_bypass_consistency_check(self):
        db = self.database(); a = db.client('0'); payload = self.capture(a)
        del payload['counter_state']
        before = self.state(db)
        with self.assertRaisesRegex(p1p2.P1P2Error,'snapshot'):
            a._channel.call('insert_batch', **payload)
        self.assertEqual(before,self.state(db))

    def test_entire_mixed_batch_authorized_before_any_p1(self):
        db = self.database(); a = db.client('0'); payload = self.capture(a)
        bad = copy.deepcopy(payload['requests'][0]); bad['table_id'] = SCHEMAS[1].table_id.hex()
        payload['requests'].append(bad)
        before = self.state(db)
        with self.assertRaises(TableNotAuthorized):
            a._channel.call('insert_batch', **payload)
        self.assertEqual(before,self.state(db))
        a.insert(SCHEMAS[0],[ROW])
        self.assertEqual(a.query_equal(SCHEMAS[0],'id',1),[ROW])

    def test_raw_query_and_query_plan_reject_foreign_sources(self):
        db = self.database(); a = db.client('0'); b = db.client('1')
        b.insert(SCHEMAS[1],[ROW]); before = self.state(db)
        with self.assertRaises(TableNotAuthorized):
            a._channel.call('query',table_id=SCHEMAS[1].table_id.hex(),seq_u=1,column='id',lo=0,hi=255,f=0)
        call = a._channel.call
        for part in ('sources', 'queries'):
            def redirect(op, **payload):
                if op == 'query_plan':
                    if part == 'sources':
                        payload['F']['sources'].append(SCHEMAS[1].table_id.hex())
                    else:
                        payload['queries'][0]['table_id'] = SCHEMAS[1].table_id.hex()
                return call(op, **payload)
            with self.subTest(part=part), patch.object(a._channel,'call',side_effect=redirect):
                with self.assertRaises(TableNotAuthorized):
                    a.query_sql('SELECT * FROM session_0')
        self.assertEqual(before,self.state(db))

    def test_commit_failures_and_connection_loss_are_never_automatically_retried(self):
        for failure in (p1p2.P2CommitError('unknown',outcome_unknown=True),
                        p1p2.P2CommitError('rolled back'), OSError('connection lost')):
            with self.subTest(error=str(failure)):
                db = self.database(); a = db.client('0'); call = a._channel.call
                attempts = []
                def fail(op, **payload):
                    if op == 'insert_batch':
                        attempts.append(payload); raise failure
                    return call(op, **payload)
                with patch.object(a._channel,'call',side_effect=fail):
                    with self.assertRaises(type(failure)):
                        a.insert(SCHEMAS[0],[ROW])
                self.assertEqual(len(attempts),1)

    def concurrent(self, shared):
        db = self.database(shared); barrier = Barrier(4)
        clients = [db.client(str(i)) for i in range(4)]
        def run(i):
            client = clients[i]; call = client._channel.call; snapshots = 0
            def sync(op, **payload):
                nonlocal snapshots
                result = call(op, **payload)
                if op == 'counter_state':
                    snapshots += 1
                    if snapshots == 1:
                        barrier.wait(timeout=20)
                return result
            with patch.object(client._channel,'call',side_effect=sync):
                for offset in range(0,32,8):
                    client.insert(SCHEMAS[0] if shared else SCHEMAS[i],
                                  [dict(id=i*32+j,value=i) for j in range(offset,offset+8)])
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(run, range(4)))
        for i, client in enumerate(clients):
            expected = [dict(id=j,value=j//32) for j in range(128)] if shared else [
                dict(id=i*32+j,value=i) for j in range(32)]
            self.assertEqual(sorted(client.query_range(SCHEMAS[0] if shared else SCHEMAS[i],
                                                     'id',0,255),key=lambda r:r['id']),expected)
        w = db.table(SCHEMAS[0])
        self.assertEqual(w.secret.pending_updates,[])
        self.assertEqual(p1p2.check_counter_invariant(w.enclave,w.host),[])

    def test_four_clients_separate_tables(self):
        self.concurrent(False)

    def test_four_authorized_clients_shared_table(self):
        self.concurrent(True)


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SessionTests))
    failed = len(result.errors)+len(result.failures)
    print(f'SUMMARY: {result.testsRun-failed} passed, {failed} failed')
    raise SystemExit(not result.wasSuccessful())
