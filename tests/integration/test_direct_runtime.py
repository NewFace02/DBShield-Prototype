"""Small runtime boundary/restart checks, separate from application modules."""
from pathlib import Path
import os
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT),str(ROOT/'project')]
from deploy.gramine.runtime import DirectRuntime
from dbshield.roles import Schema
from dbshield.domain import AttributeDomain
from dbshield.cprf_adapter import TableNotAuthorized


class RuntimeTests(unittest.TestCase):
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
