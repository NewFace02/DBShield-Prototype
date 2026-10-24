"""Boundary/configuration checks, not a ten-million-row performance claim."""
from pathlib import Path
import copy
import json
import os
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT),str(ROOT/'project')]
from dbshield import scalar_field as sf
from dbshield.cprf_adapter import F2, COUNTER_SPACE
from dbshield.counters import TableCounter, CounterBoundError
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from lake import Lake
from lake.schema import ocean_domains
from lake import persist, multi_persist


class DomainTests(unittest.TestCase):
    def test_counter_bound_and_constrained_states(self):
        self.assertEqual(COUNTER_SPACE, 1 << 32)
        self.assertEqual(TableCounter(65535).commit_batch().c_T,65536)
        self.assertEqual(TableCounter(78124).commit_batch().c_T,78125)
        with self.assertRaises(CounterBoundError):
            TableCounter(COUNTER_SPACE-1).commit_batch()
        self.assertEqual(sf.F_SAFE,sf.N-COUNTER_SPACE)
        self.assertEqual(sf.check_batch_sum(sf.F_SAFE-1,COUNTER_SPACE-1),sf.N-1)
        with self.assertRaises(sf.ScalarDomainError): sf.check_batch_sum(0,COUNTER_SPACE)
        f2=F2(); key=f2.keygen(); cap=f2.constrain_prefix(key,78125,b'boundary')
        for c in (1,65535,65536,78125):
            self.assertEqual(f2.eval_constrained(cap,c),f2.state(key,c))
        self.assertIsNone(f2.eval_constrained(cap,78126))
        self.assertEqual(len(f2.state(key,COUNTER_SPACE-1)),32)
        with self.assertRaises(ValueError): f2.state(key,COUNTER_SPACE)

    def test_lake_configuration_survives_restart_and_tampering_is_rejected(self):
        domains=ocean_domains(0)
        self.assertEqual(domains['record_id'].hi,(1<<32)-1)
        domains['station_id']=AttributeDomain('station_id',0,(1<<16)-1)
        domains['timestamp_s']=AttributeDomain('timestamp_s',0,(1<<32)-1)
        with tempfile.TemporaryDirectory() as folder:
            lake=Lake(folder,b'test-password'); ds=lake.create_dataset('configured',domains=domains)
            row=dict(record_id=(1<<32)-1,timestamp_s=(1<<32)-1,station_id=65535,
                     depth_cm=100,temperature_milli_c=-1000)
            lake.ingest('configured',row,[b'configuration-boundary'])
            lake.close()
            restored=Lake(folder,b'test-password')
            self.assertEqual(restored.datasets['configured'].domains,ds.domains)
            answer=restored.query('configured','record_id','eq',row['record_id'])
            self.assertEqual(len(answer),1)
            self.assertEqual({k:answer[0]['metadata'][k] for k in row},row)
            restored.close()
            path=Path(folder)/'lake_registry.json'; doc=json.loads(path.read_text())
            doc['datasets'][0]['domains']['record_id']['hi']=(1<<24)-1
            path.write_text(json.dumps(doc))
            with self.assertRaisesRegex(persist.StateCorrupted,'domain configuration'):
                Lake(folder,b'test-password')

    def test_large_ids_roundtrip_and_manifest_domains_are_authenticated(self):
        schema=Schema('wide',('id',),'id'); domains={'id':AttributeDomain('id',0,(1<<32)-1)}
        db=setup_database([schema],clients={'A':[schema]},domains=domains)
        self.addCleanup(db.close)
        values=[65536,10000000,(1<<32)-1]
        db.client('A').insert(schema,[dict(id=x) for x in values])
        for value in values:
            self.assertEqual(db.client('A').query_equal(schema,'id',value),[dict(id=value)])
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'test-password')
            restored=multi_persist.load_database(folder,b'test-password'); self.addCleanup(restored.close)
            self.assertEqual(restored.client('A').query_equal(schema,'id',values[-1]),[dict(id=values[-1])])
            with self.assertRaisesRegex(persist.StateCorrupted,'domain override'):
                multi_persist.load_database(folder,b'test-password',domains={'id':AttributeDomain('id',0,65535)})
            path=Path(folder)/'database.json'; doc=json.loads(path.read_text())
            doc['domains'][schema.table_id.hex()]['id']['hi']=(1<<24)-1
            path.write_text(json.dumps(doc))
            with self.assertRaisesRegex(persist.StateCorrupted,'domain configuration'):
                multi_persist.load_database(folder,b'test-password')

    def test_restore_rejects_old_counter_domain_and_keeps_large_counters(self):
        schema=Schema('boundary',('id',),'id')
        db=setup_database([schema],clients={'A':[schema]},domains={'id':AttributeDomain('id',0,255)})
        self.addCleanup(db.close); world=db.table(schema)
        doc=persist._serialize_trusted(world.secret)
        old=copy.deepcopy(doc); old['format_version']=4
        with self.assertRaises(persist.StateCorrupted): persist._deserialize_trusted(old,schema,world.enclave.domains)
        old=copy.deepcopy(doc); old['f2_L']=1<<16
        with self.assertRaises(persist.StateCorrupted): persist._deserialize_trusted(old,schema,world.enclave.domains)
        with self.assertRaises(sf.ProtocolVersionMismatch): sf.require_current(2)
        # Isolated serialization boundary only, not a fabricated ingestion run.
        for count in (65536,78125,(1<<32)-1):
            modified=copy.deepcopy(doc)
            modified['table_counters'][schema.table_id.hex()]=count
            modified['sme']['committed'][schema.table_id.hex()]=count
            restored=persist._deserialize_trusted(modified,schema,world.enclave.domains)
            self.assertEqual(restored.table_counters.as_dict()[schema.table_id],count)

    @unittest.skipUnless(os.environ.get('DBSHIELD_TEST_DIRECT')=='1','explicit real Direct run')
    def test_direct_32bit_query_and_restart(self):
        from deploy.gramine.runtime import DirectRuntime
        schema=Schema('wide_direct',('id',),'id'); domains={'id':AttributeDomain('id',0,(1<<32)-1)}
        with tempfile.TemporaryDirectory(dir='/tmp') as folder:
            root=Path(folder); password=os.urandom(32)
            with DirectRuntime(output=root/'first',passphrase=password,schemas=[schema],
                               clients={'A':[schema]},domains=domains) as runtime:
                client=runtime.client('A'); client.insert(schema,[dict(id=(1<<32)-1)])
                self.assertEqual(client.query_equal(schema,'id',(1<<32)-1),[dict(id=(1<<32)-1)])
                runtime.checkpoint(root/'saved')
            with DirectRuntime(output=root/'second',passphrase=password,checkpoint=root/'saved') as runtime:
                self.assertEqual(runtime.client('A').query_equal(schema,'id',(1<<32)-1),[dict(id=(1<<32)-1)])
            with self.assertRaisesRegex(ValueError,'checkpoint configuration'):
                DirectRuntime(output=root/'bad',passphrase=password,checkpoint=root/'saved',domains=domains)


if __name__=='__main__': unittest.main(verbosity=2)
