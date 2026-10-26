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
from dbshield.cprf_adapter import TableNotAuthorized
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
        other=Schema('private_direct',('id',),'id')
        with tempfile.TemporaryDirectory(dir='/tmp') as folder:
            root=Path(folder); password=os.urandom(32)
            values, sequence, observations = [], 0, []
            # Each context starts new Host/Gramine processes; the prior ones
            # must have exited. Only the on-disk checkpoint carries state.
            for generation in range(3):
                options = (dict(schemas=[schema,other],clients={'A':[schema],'B':[other]},domains=domains)
                           if generation == 0 else dict(checkpoint=root/'saved'))
                with DirectRuntime(output=root/str(generation),passphrase=password,**options) as runtime:
                    processes=runtime.process_info()
                    self.assertTrue(processes['enclave']['gramine_pal'])
                    self.assertFalse(processes['host']['gramine_pal'])
                    client=runtime.client('A')
                    self.assertEqual(client.seq_u,sequence)
                    self.assertEqual(runtime.initial_status['counters'][schema.table_name],len(values))
                    for value in values:
                        self.assertEqual(client.query_equal(schema,'id',value),[dict(id=value)])
                    b=runtime.client('B')
                    with self.assertRaises(TableNotAuthorized):
                        b.query_equal(schema,'id',1)
                    with self.assertRaises(TableNotAuthorized):
                        b._channel.call('query',table_id=schema.table_id.hex(),seq_u=b.seq_u+1,
                                        column='id',lo=1,hi=1,f=1)
                    self.assertEqual(b.query_equal(other,'id',1),[])
                    if generation < 2:
                        value = (1<<32)-1 if generation == 0 else 65536
                        client.insert(schema,[dict(id=value)])
                        values.append(value)
                    self.assertEqual(sorted(r['id'] for r in client.query_range(schema,'id',0,(1<<32)-1)),sorted(values))
                    sequence=client.seq_u
                    status=runtime.checkpoint(root/'saved')
                    self.assertEqual(status['pending_updates'],0)
                    self.assertEqual(status['counter_invariant_errors'],[])
                    for name in ('enclave.bin','clients.bin','public.json','runtime.json'):
                        self.assertGreater((root/'saved'/name).stat().st_size,0)
                self.assertEqual(runtime.process.returncode,0)
                self.assertEqual(runtime.host_process.returncode,0)
                observations.append(dict(generation=generation,processes=processes,
                                         counters=status['counters'],client_sequence=sequence,
                                         rows=sorted(values),exit_codes=dict(host=0,enclave=0)))
            print('DIRECT_RESTART ' + json.dumps(observations),flush=True)
            with self.assertRaisesRegex(ValueError,'checkpoint configuration'):
                DirectRuntime(output=root/'bad',passphrase=password,checkpoint=root/'saved',domains=domains)


if __name__=='__main__': unittest.main(verbosity=2)
