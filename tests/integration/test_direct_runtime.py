"""Small runtime boundary/restart checks, separate from application modules."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT),str(ROOT/'project')]
from deploy.gramine.runtime import DirectRuntime
from dbshield.roles import Schema
from dbshield.domain import AttributeDomain
from dbshield.cprf_adapter import TableNotAuthorized


class RuntimeTests(unittest.TestCase):
    def test_managed_stop_drains_saves_and_recovers(self):
        schema = Schema('managed', ('id',), 'id')
        private = Schema('private', ('id',), 'id')
        setup = dict(schemas=[schema, private], clients={'A': [schema], 'B': [private]},
                     domains={'id': AttributeDomain('id', 0, (1 << 32) - 1)})
        observations = []
        with tempfile.TemporaryDirectory(prefix='managed-stop-') as name:
            folder = Path(name)
            options = dict(checkpoint=folder/'saved', passphrase=os.urandom(32))
            with patch.dict(os.environ, DBSHIELD_INPUT_PASSWORD='manager-only-test-password'):
                runtime = DirectRuntime.open(output=folder/'first', **options, **setup)
            try:
                info = runtime.process_info()
                self.assertTrue(info['enclave']['gramine_pal'])
                self.assertFalse(info['host']['gramine_pal'])
                self.assertNotEqual(os.getpgrp(), os.getpgid(runtime.process.pid))
                self.assertNotEqual(os.getpgrp(), os.getpgid(runtime.host_process.pid))
                for child in (runtime.host_process, runtime.process):
                    environment = Path('/proc/%s/environ' % child.pid).read_bytes().split(b'\0')
                    self.assertFalse(any(item.startswith(b'DBSHIELD_INPUT_PASSWORD=') for item in environment))
                client, other = runtime.client('A'), runtime.client('B')
                entered, release = threading.Event(), threading.Event()
                original_call = client._channel.call

                def delayed(operation, **payload):
                    result = original_call(operation, **payload)
                    if operation == 'counter_state':
                        # Hold between RPCs, while the SDK still owns a whole
                        # insertion. The real P1/P2 code runs after release.
                        entered.set()
                        if not release.wait(15):
                            raise TimeoutError('test release was not signalled')
                    return result

                blocked_path = folder/'not-a-directory'
                blocked_path.write_text('save must fail')
                with ThreadPoolExecutor(max_workers=2) as pool, patch.object(client._channel, 'call', delayed):
                    insert = pool.submit(client.insert, schema, [dict(id=4294967295)])
                    try:
                        self.assertTrue(entered.wait(15))
                        stop = pool.submit(runtime.stop, blocked_path)
                        self.assertTrue(other._stopping.wait(15))
                        self.assertFalse(stop.done())
                        sequence = other.seq_u
                        with self.assertRaisesRegex(RuntimeError, 'stopping'):
                            other.query_equal(private, 'id', 1)
                        self.assertEqual(other.seq_u, sequence)
                    finally:
                        release.set()
                    self.assertTrue(insert.result(timeout=30).committed)
                    with self.assertRaisesRegex(RuntimeError, 'checkpoint failed'):
                        stop.result(timeout=30)
                self.assertIsNone(runtime.process.poll())
                self.assertIsNone(runtime.host_process.poll())
                sequence = client.seq_u
                with self.assertRaisesRegex(RuntimeError, 'stopping'):
                    client.insert(schema, [dict(id=123)])
                self.assertEqual(client.seq_u, sequence)
                status = runtime.stop()  # Retry the real save at the configured path.
                self.assertEqual(status['counters']['managed'], 1)
                self.assertEqual(status['pending_updates'], 0)
                self.assertEqual(status['counter_invariant_errors'], [])
                self.assertEqual(runtime.process.returncode, 0)
                self.assertEqual(runtime.host_process.returncode, 0)
                self.assertEqual(runtime.stop(), status)  # Repeated stop is harmless.
                observations.append(dict(generation=0, processes=info, counters=status['counters']))
            finally:
                runtime.close(graceful=False)
            for generation in (1, 2):
                # No Setup supplied: reopening must recover the saved database.
                with DirectRuntime.open(output=folder/str(generation), **options) as runtime:
                    info = runtime.process_info()
                    self.assertTrue(info['enclave']['gramine_pal'])
                    self.assertFalse(info['host']['gramine_pal'])
                    client = runtime.client('A')
                    self.assertEqual(client.seq_u, sequence)
                    if generation == 1:
                        self.assertEqual(client.query_equal(schema, 'id', 4294967295), [dict(id=4294967295)])
                        client.insert(schema, [dict(id=65536)])
                    self.assertEqual(sorted(r['id'] for r in client.query_sql('SELECT * FROM managed')),
                                     [65536, 4294967295])
                    with self.assertRaises(TableNotAuthorized):
                        runtime.client('B').query_equal(schema, 'id', 65536)
                    sequence = client.seq_u
                    observations.append(dict(generation=generation, processes=info,
                                             counters=runtime.status()['counters']))
                self.assertEqual(runtime.process.returncode, 0)
                self.assertEqual(runtime.host_process.returncode, 0)
            # An existing incomplete checkpoint is never replaced by Setup.
            incomplete = folder/'incomplete'
            incomplete.mkdir()
            with self.assertRaises(FileNotFoundError):
                DirectRuntime.open(checkpoint=incomplete, output=folder/'bad',
                                   passphrase=options['passphrase'], **setup)
            self.assertEqual(list(incomplete.iterdir()), [])
            print('MANAGED_RESTART ' + json.dumps(observations), flush=True)

    def test_multitable_sessions_and_encrypted_restart(self):
        schemas=[Schema('runtime_left',('id','value'),'id'),Schema('runtime_right',('id','value'),'id')]
        domains={c:AttributeDomain(c,0,255) for c in schemas[0].columns}
        password=os.urandom(32)
        native=os.environ.get('DBSHIELD_RUNTIME_TEST_NATIVE')=='1'
        with tempfile.TemporaryDirectory(prefix='runtime-boundary-') as name:
            folder=Path(name)
            with DirectRuntime(output=folder/'first',passphrase=password,schemas=schemas,
                               clients={'left_only':schemas[:1],'both':schemas},domains=domains,native=native) as runtime:
                left,both=runtime.client('left_only'),runtime.client('both')
                left.insert(schemas[0],[dict(id=1,value=42)])
                both.insert(schemas[1],[dict(id=1,value=55)])
                with self.assertRaises(TableNotAuthorized):
                    left.query_equal(schemas[1],'id',1)
                self.assertEqual(both.query_sql('SELECT runtime_left.value AS a, runtime_right.value AS b '
                    'FROM runtime_left JOIN runtime_right ON runtime_left.id = runtime_right.id'),[dict(a=42,b=55)])
                runtime.checkpoint(folder/'checkpoint')
                first_pids=runtime.process_info()
                original=(folder/'checkpoint/enclave.bin').read_bytes()
                self.assertNotIn(b'"sk_db"',original)
                self.assertNotIn(b'"table_counters"',original)
            with DirectRuntime(output=folder/'second',passphrase=password,checkpoint=folder/'checkpoint',native=native) as runtime:
                left,both=runtime.client('left_only'),runtime.client('both')
                self.assertNotEqual(first_pids['enclave']['pid'],runtime.process.pid)
                self.assertEqual(left.query_equal(schemas[0],'id',1),[dict(id=1,value=42)])
                both.insert(schemas[0],[dict(id=2,value=99)])
                self.assertEqual(sorted(left.query_range(schemas[0],'id',0,255),key=lambda r:r['id']),
                                 [dict(id=1,value=42),dict(id=2,value=99)])
                self.assertEqual(runtime.status()['counters'],dict(runtime_left=2,runtime_right=1))
                self.assertEqual(runtime.status()['counter_invariant_errors'],[])
                # Bypass SDK resolution after restore: the worker must retain
                # the Manager's grant, including the legitimate shared grant.
                with self.assertRaises(TableNotAuthorized):
                    left._channel.call('query',table_id=schemas[1].table_id.hex(),
                                       seq_u=left.seq_u+1,column='id',lo=0,hi=255,f=0)
            # Authenticity is checked inside the worker before restoring state.
            damaged=bytearray(original);damaged[-1]^=1
            (folder/'checkpoint/enclave.bin').write_bytes(damaged)
            with self.assertRaisesRegex(RuntimeError,'checkpoint authentication failed'):
                DirectRuntime(output=folder/'tampered',passphrase=password,checkpoint=folder/'checkpoint',native=native)


if __name__=='__main__':
    unittest.main(verbosity=2)
