"""Paper protocol INSERT scope: real primitives, actual storage and data flow.

The oracle and synthetic plaintext live only in this external test process.
Deletion and the paper's unresolved first-round pseudocode discrepancy are not
claimed as verified. Existing c+1 numbering is exercised, not reattributed.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
from env_check import ensure_import_paths
ensure_import_paths()
from dbshield import edb_block, p1p2
from dbshield.cprf_adapter import F1,F2,TableNotAuthorized,ZP_PRIME
from dbshield.domain import AttributeDomain
from dbshield.roles import Schema,SecretState,Enclave,Host
from dbshield.multiclient import setup_database,Database
from dbshield.codec import H1, encode_id, encode_int
from dbshield.split import _token_to_wire,serialize_public_state
from primitive.sme import scalar_to_point
from lake import persist,multi_persist
from lake.persist import StateCorrupted

SCHEMAS=[Schema('insert_'+str(i),('id','v'),'id') for i in range(3)]
DOMAINS={c:AttributeDomain(c,0,255,True) for c in ('id','v')}
FORBIDDEN={'trusted_f_by_table','label_to_row','rid_to_label','rtk_to_row','blocks_entries','version_ledger','clients','client_k_C'}

class InsertProtocolTests(unittest.TestCase):
    def database(self,remote=False):
        db=setup_database(SCHEMAS,clients={'A':SCHEMAS[:2],'B':SCHEMAS[2:]},domains=DOMAINS,remote=remote)
        self.addCleanup(db.close)
        return db

    def value(self,client,schema):
        view=client._views[schema.table_id]
        return view._f1.eval_constrained(view._k_C,view.table_id,view._registry)

    def state(self,db,client,column,value,round_number,schema=SCHEMAS[0]):
        w=db.table(schema);node=w.enclave._domain(column).cover(value,value)[0]
        return w.enclave.node_state(schema.column_id(column),node,round_number,self.value(client,schema))

    def test_scalar_and_recovered_point_are_same_F(self):
        f2=F2();key=os.urandom(32)
        for value in (0,1,ZP_PRIME-1,*[int.from_bytes(os.urandom(32),'big')%ZP_PRIME for _ in range(24)]):
            self.assertEqual(f2.node_key(key,value,b'eta'),f2.node_key_from_point(key,scalar_to_point(value),b'eta'))
        with self.assertRaises(ValueError):f2.node_key(key,ZP_PRIME,b'eta')
        with self.assertRaises(ValueError):f2.node_key_from_point(key,b'not a point',b'eta')

    def test_setup_is_one_database_vector(self):
        db=self.database()
        self.assertEqual(len({id(w.host) for w in db.tables.values()}),1)
        self.assertEqual(len({id(w.secret.sme_counter) for w in db.tables.values()}),1)
        self.assertEqual(len({id(w.secret.table_counters) for w in db.tables.values()}),1)
        self.assertEqual(len(next(iter(db.tables.values())).host.ct_db),3)
        self.assertTrue(all(w.secret.keys.K0==b'' and w.secret.K0==b'' for w in db.tables.values()))

    def test_mixed_batch_increments_tables_once(self):
        db=self.database();a=db.client('A')
        report=a.insert_batch([(SCHEMAS[0],[{'id':1,'v':3},{'id':2,'v':3}]),(SCHEMAS[1],[{'id':3,'v':4}])])
        self.assertEqual([db.table(s).enclave.counter for s in SCHEMAS],[1,1,0])
        self.assertEqual(report.updates,3);self.assertTrue(report.committed)
        self.assertFalse({'counters_before','counters_after','sme_committed_after','cr'}.intersection(report.as_dict()))
        self.assertEqual(p1p2.check_counter_invariant(db.table(SCHEMAS[0]).enclave,db.table(SCHEMAS[0]).host),[])
        self.assertEqual(len(a.query_equal(SCHEMAS[0],'v',3)),2)
        self.assertEqual(a.query_equal(SCHEMAS[1],'v',4),[{'id':3,'v':4}])

    def test_query_requires_actual_client_f1(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}])
        view=a._views[SCHEMAS[0].table_id]
        with patch.object(view._f1,'eval_constrained',side_effect=RuntimeError('Client F1 disabled')):
            with self.assertRaises(RuntimeError):a.query_equal(SCHEMAS[0],'v',3)
        view._k_C=None
        with self.assertRaises(Exception):a.query_equal(SCHEMAS[0],'v',3)
        with self.assertRaises(Exception):db.table(SCHEMAS[0]).enclave.issue_range_token('v',3,3)

    def test_wrong_f_cannot_retrieve_authorized_index(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}])
        f=(self.value(a,SCHEMAS[0])+1)%ZP_PRIME
        a._seq_holder[0]+=1
        self.assertEqual(a._channel.call('query',seq_u=a.seq_u,table_id=SCHEMAS[0].table_id.hex(),column='v',lo=3,hi=3,f=f),[])

    def test_client_object_graph_has_no_database_or_secrets(self):
        db=self.database();a=db.client('A')
        self.assertFalse(hasattr(a,'_db'));self.assertNotIn(SCHEMAS[2].table_id,a._views)
        queue=[a];seen=set()
        while queue:
            obj=queue.pop()
            if id(obj) in seen:continue
            seen.add(id(obj))
            self.assertNotIsInstance(obj,(Database,Enclave,Host,SecretState))
            if isinstance(obj,dict):queue.extend(obj.values())
            elif isinstance(obj,(tuple,list)):queue.extend(obj)
            elif hasattr(obj,'__dict__'):queue.extend(vars(obj).values())
        with self.assertRaises(TableNotAuthorized):a.query_equal(SCHEMAS[2],'id',1)

    def test_identity_bound_to_endpoint(self):
        db=self.database();a=db.client('A')
        with self.assertRaises(Exception):a._channel.call('counter_state',client_id='B')
        self.assertEqual(db.uc,{'A':0,'B':0})

    def test_client_credential_roundtrip_and_restriction(self):
        db=self.database();a=db.client('A');fresh=F1()
        document=a.credential_bundle()['capability']
        cap=fresh.import_capability(document,db.registry)
        self.assertEqual(fresh.eval_constrained(cap,SCHEMAS[0].table_id,db.registry),self.value(a,SCHEMAS[0]))
        with self.assertRaises(TableNotAuthorized):fresh.eval_constrained(cap,SCHEMAS[2].table_id,db.registry)
        document['nodes'][0][2]='00'
        with self.assertRaises(ValueError):fresh.import_capability(document,db.registry)

    def test_p1_prepares_sc_emm_p2_does_not_regenerate(self):
        db=self.database();a=db.client('A');w=db.table(SCHEMAS[0]);view=a._views[w.table_id]
        before=dict(w.host.ct_db.slots)
        req=p1p2.client_submit_p1(view,w.host,{'id':1,'v':3})
        with patch.object(w.enclave._sc_emm,'update_token',wraps=w.enclave._sc_emm.update_token) as generation:
            upd=p1p2.enclave_accept_p1(w.enclave,w.host,req,client_id='A')
            self.assertEqual(generation.call_count,1)
            self.assertEqual(upd.f_point,scalar_to_point(self.value(a,SCHEMAS[0])))
            self.assertEqual(dict(w.host.ct_db.slots),before)
            self.assertIsNone(w.host.emm.entries.get(upd.trusted.host_update.address.u))
            with patch.object(w.enclave,'prepare_insert',side_effect=AssertionError('P2 regenerated token')):
                p1p2.enclave_p2_maintain(w.enclave,w.host)
            self.assertEqual(generation.call_count,1)
        self.assertEqual(a.query_equal(SCHEMAS[0],'id',1),[{'id':1,'v':3}])

    def test_wire_only_contains_constrained_capabilities(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}]);w=db.table(SCHEMAS[0])
        token=w.enclave.issue_range_token('v',3,3,f=self.value(a,SCHEMAS[0]))
        wire=_token_to_wire(token)
        self.assertEqual(set(wire),{'capabilities'})
        self.assertTrue(all(set(c)=={'ck','c','domain_size'} for c in wire['capabilities']))
        cap=token.capabilities[0]
        self.assertIsNotNone(w.secret.f2.eval_constrained(cap,cap.c))
        self.assertIsNone(w.secret.f2.eval_constrained(cap,cap.c+1))

    def test_no_host_duplicate_or_keyword_index(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':i,'v':3} for i in range(8)])
        w=db.table(SCHEMAS[0]);a.query_equal(SCHEMAS[0],'v',3)
        self.assertEqual(w.host.edb.rows,{})
        self.assertEqual(w.host.index._index,{})
        wire=serialize_public_state(w.public)
        self.assertNotIn('index',wire);self.assertNotIn('edb',wire)

    def test_no_runtime_or_serialized_trusted_history(self):
        db=self.database();a=db.client('A');w=db.table(SCHEMAS[0]);initial=w.secret.trusted_bytes()
        a.insert(SCHEMAS[0],[{'id':i,'v':i%8} for i in range(96)])
        a.query_range(SCHEMAS[0],'v',0,7)
        self.assertTrue(all(not hasattr(w.secret,name) for name in FORBIDDEN))
        document=persist._serialize_trusted(w.secret)
        self.assertFalse(FORBIDDEN.intersection(document));self.assertNotIn('ledger',document)
        self.assertLess(w.secret.trusted_bytes()-initial,256)
        self.assertEqual(w.secret.pending_updates,[])
        self.assertEqual(w.secret.sme_counter.pending_candidates(), ())
        self.assertFalse(hasattr(w.secret.sme_counter, '_history'))

    def test_row_payload_has_no_plaintext_pk_aad(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':5,'v':3}]);w=db.table(SCHEMAS[0])
        token=w.enclave.issue_range_token('v',3,3,f=self.value(a,SCHEMAS[0]))
        entries,payloads=w.host.search(token)
        envelope=w.enclave._unmask_row(payloads[0][1],entries[0].rtk)
        self.assertTrue(envelope.startswith(b'DS4AG1'))
        with self.assertRaises(ValueError):w.enclave._decrypt_row(b'DS2'+envelope[3:])
        self.assertEqual(w.enclave.process_block_entries('v',3,3,entries,payloads),[{'id':5,'v':3}])
        forged=edb_block.EdbEntry(op='add',rid=bytes(32),rtk=entries[0].rtk)
        with self.assertRaises(ValueError):w.enclave.process_block_entries('v',3,3,[forged],payloads)
        # Raw record IDs cannot enter the old pre-H3 compatibility branch.
        with self.assertRaises(ValueError):
            w.enclave._decrypt_row(envelope,expected_rid=encode_id('R',w.table_id,encode_int(5)))

    def test_independent_one_based_index_entries(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}]);w=db.table(SCHEMAS[0])
        state=self.state(db,a,'v',3,1)
        header=w.public.blocks.get(edb_block.block_address(state))
        self.assertEqual(edb_block.decrypt_header(state,header),(1,1))
        entry=w.public.blocks.get(edb_block.entry_address(state,1))
        self.assertEqual(edb_block.EdbEntry.unmask(entry,state,1).op,'add')
        self.assertIsNone(w.public.blocks.get(edb_block.entry_address(state,0)))

    def test_default_search_consumes_and_rebuilds_only_queried_nodes(self):
        db=self.database();a=db.client('A');w=db.table(SCHEMAS[0])
        a.insert(SCHEMAS[0],[{'id':1,'v':3},{'id':2,'v':9}]);a.insert(SCHEMAS[0],[{'id':3,'v':3}])
        state1=self.state(db,a,'v',3,1);state2=self.state(db,a,'v',3,2)
        unrelated=self.state(db,a,'v',9,1);other=w.public.blocks.get(edb_block.block_address(unrelated))
        cr=w.secret.sme_counter.cr;ct=dict(w.host.ct_db.slots)
        self.assertEqual({r['id'] for r in a.query_equal(SCHEMAS[0],'v',3)},{1,3})
        self.assertIsNone(w.public.blocks.get(edb_block.block_address(state1)))
        self.assertIsNone(w.public.blocks.get(edb_block.entry_address(state1,1)))
        self.assertEqual(edb_block.decrypt_header(state2,w.public.blocks.get(edb_block.block_address(state2))),(2,0))
        self.assertEqual(w.public.blocks.get(edb_block.block_address(unrelated)),other)
        self.assertEqual(w.secret.sme_counter.cr,cr);self.assertEqual(dict(w.host.ct_db.slots),ct)

    def test_repeat_fusion_then_new_update(self):
        db=self.database();a=db.client('A');w=db.table(SCHEMAS[0])
        a.insert(SCHEMAS[0],[{'id':1,'v':3}]);a.insert(SCHEMAS[0],[{'id':2,'v':3}])
        a.query_equal(SCHEMAS[0],'v',3)
        # A header older than a fusion must not be read. This is a failure
        # vector for ignoring flag or scanning in the wrong direction.
        old=self.state(db,a,'v',3,1)
        w.public.blocks.put(edb_block.block_address(old),b'invalid older header')
        a.insert(SCHEMAS[0],[{'id':3,'v':3}])
        for _ in range(2):self.assertEqual({r['id'] for r in a.query_equal(SCHEMAS[0],'v',3)},{1,2,3})

    def test_empty_database_and_sparse_node(self):
        db=self.database();a=db.client('A')
        self.assertEqual(a.query_equal(SCHEMAS[0],'v',3),[])
        a.insert(SCHEMAS[0],[{'id':1,'v':9}])
        self.assertEqual(a.query_equal(SCHEMAS[0],'v',3),[])
        a.insert(SCHEMAS[0],[{'id':2,'v':3}])
        self.assertEqual(a.query_equal(SCHEMAS[0],'v',3),[{'id':2,'v':3}])

    def test_missing_emm_never_falls_back_to_answers(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}]);w=db.table(SCHEMAS[0])
        w.public.emm.entries.clear();before=dict(w.public.blocks._blocks)
        with self.assertRaises(Exception):a.query_equal(SCHEMAS[0],'v',3)
        self.assertEqual(w.public.blocks._blocks,before)

    def test_corrupt_index_never_rebuilds_partial_results(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':1,'v':3}]);w=db.table(SCHEMAS[0])
        state=self.state(db,a,'v',3,1);w.public.blocks.delete(edb_block.entry_address(state,1))
        before=dict(w.public.blocks._blocks)
        with self.assertRaises(Exception):a.query_equal(SCHEMAS[0],'v',3)
        self.assertEqual(w.public.blocks._blocks,before)

    def test_missing_later_entry_page_preserves_index_and_recovers_full_result(self):
        schema = SCHEMAS[0]
        db = setup_database([schema], clients={'A': [schema]},
                            domains={'id': AttributeDomain('id', 0, 1023),
                                     'v': AttributeDomain('v', 0, 3)})
        self.addCleanup(db.close)
        client = db.client('A')
        rows = [{'id': i, 'v': 3} for i in range(501)]
        client.insert(schema, rows)
        state = self.state(db, client, 'v', 3, 1)
        store = db.table(schema).public.blocks
        address = edb_block.entry_address(state, 501)
        value = store.get(address)
        store.delete(address)
        before = dict(store._blocks)
        with self.assertRaisesRegex(p1p2.P1P2Error, 'missing EDB index entry'):
            client.query_equal(schema, 'v', 3)
        self.assertEqual(store._blocks, before)
        store.put(address, value)
        self.assertEqual(sorted(client.query_equal(schema, 'v', 3), key=lambda r: r['id']), rows)

    def test_p2_failure_reuses_p1_token_without_full_history(self):
        db=self.database();a=db.client('A');w=db.table(SCHEMAS[0]);a.insert(SCHEMAS[0],[{'id':1,'v':3}])
        view=a._views[w.table_id];req=p1p2.client_submit_p1(view,w.host,{'id':2,'v':3})
        update=p1p2.enclave_accept_p1(w.enclave,w.host,req,client_id='A')
        before=dict(w.public.blocks._blocks);ct=dict(w.host.ct_db.slots)
        with patch.object(w.host,'apply_updates',side_effect=OSError('test write failure')):
            with self.assertRaises(p1p2.P2CommitError):p1p2.enclave_p2_maintain(w.enclave,w.host)
        self.assertEqual(w.public.blocks._blocks,before);self.assertEqual(dict(w.host.ct_db.slots),ct)
        self.assertIs(w.secret.pending_updates[0].trusted,update.trusted)
        with patch.object(w.enclave,'prepare_insert',side_effect=AssertionError('regenerated')):
            p1p2.enclave_p2_maintain(w.enclave,w.host)
        self.assertEqual({r['id'] for r in a.query_equal(SCHEMAS[0],'v',3)},{1,2})

    def test_shared_checkpoint_and_individual_credentials(self):
        db=self.database();a=db.client('A');a.insert_batch([(s,[{'id':i,'v':3}]) for i,s in enumerate(SCHEMAS[:2])])
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'test-only-passphrase')
            self.assertFalse((Path(folder)/'tables').exists())
            self.assertEqual(len(list((Path(folder)/'client_credentials').glob('*.bin'))),2)
            restored=multi_persist.load_database(folder,b'test-only-passphrase');self.addCleanup(restored.close)
            c=restored.client('A')
            self.assertEqual(c.query_equal(SCHEMAS[1],'id',1),[{'id':1,'v':3}])
            c.insert(SCHEMAS[1],[{'id':2,'v':3}])
            self.assertEqual(len(c.query_equal(SCHEMAS[1],'v',3)),2)
            self.assertTrue(all(not hasattr(w.secret,n) for w in restored.tables.values() for n in FORBIDDEN))

    def test_legacy_checkpoint_is_not_loaded_or_overwritten(self):
        db=self.database()
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'database.json';original=b'{"magic":"DBSHIELD-MULTI","format_version":1}'
            path.write_bytes(original)
            with self.assertRaises(StateCorrupted):multi_persist.load_database(folder,b'test-only-passphrase')
            with self.assertRaises(StateCorrupted):multi_persist.save_database(folder,db,b'test-only-passphrase')
            self.assertEqual(path.read_bytes(),original)

    def test_remote_host_runs_default_protocol(self):
        db=self.database(remote=True);a=db.client('A')
        a.insert_batch([(SCHEMAS[0],[{'id':1,'v':3}]),(SCHEMAS[1],[{'id':2,'v':3}])])
        self.assertEqual(a.query_equal(SCHEMAS[1],'id',2),[{'id':2,'v':3}])
        a.insert(SCHEMAS[1],[{'id':3,'v':3}])
        self.assertEqual(len(a.query_equal(SCHEMAS[1],'v',3)),2)
        self.assertEqual(db.table(SCHEMAS[0]).host.call('stats')['edb_rows'],0)

    def test_real_client_process_only_receives_own_credential(self):
        db=self.database();a=db.client('A')
        a.insert(SCHEMAS[0],[{'id':7,'v':3}])
        descriptor=a._channel._connection.socket.fileno()
        options={} if os.name=='nt' else dict(pass_fds=(descriptor,))
        process=subprocess.Popen([sys.executable,'-X','utf8',str(Path(__file__)),'--client-child'],
                                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**options)
        bundle=a.credential_bundle()
        if os.name=='nt':bundle['socket']=a._channel._connection.socket.share(process.pid).hex()
        else:bundle['socket_fd']=descriptor
        stdout,stderr=process.communicate(json.dumps(bundle).encode(),timeout=30)
        self.assertEqual(process.returncode,0,stderr.decode(errors='replace'))
        reply=json.loads(stdout)
        self.assertNotEqual(reply['pid'],os.getpid());self.assertFalse(reply['has_database'])
        self.assertEqual({r['id'] for r in reply['rows']},{7,8})
        a._seq_holder[0]=reply['seq_u']  # returned Client state, not an Enclave fallback

    def test_checkpoint_loaded_in_fresh_process(self):
        db=self.database();a=db.client('A');a.insert(SCHEMAS[0],[{'id':7,'v':3}])
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'test-only-passphrase')
            result=subprocess.run([sys.executable,'-X','utf8',str(Path(__file__)),'--checkpoint-child',folder],
                                  capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.assertEqual(json.loads(result.stdout),[{'id':7,'v':3}])

    def test_attached_lake_reopens_shared_state_and_object_bindings(self):
        import lake
        schemas=[lake.reference_schema(s) for s in SCHEMAS]
        db=setup_database(schemas,clients={'A':schemas[:2],'B':schemas[2:]},domains=lake.reference_domains(DOMAINS))
        self.addCleanup(db.close);a=db.client('A')
        with tempfile.TemporaryDirectory() as folder:
            app=lake.Lake(folder,b'test-only-passphrase');app.attach_database(db)
            raw=b'object payload belonging to the first table'
            record=app.ingest(SCHEMAS[0].table_name,{'id':7,'v':3},[raw],client=a)
            app.ingest(SCHEMAS[1].table_name,{'id':8,'v':4},client=a)
            app.close();db.close()
            restored=lake.Lake(folder,b'test-only-passphrase')
            self.addCleanup(restored._db.close)
            own=restored._db.client('A')
            rows=restored.query(SCHEMAS[0].table_name,'id','equal',7,client=own)
            self.assertEqual([r['metadata'] for r in rows],[{'id':7,'v':3}])
            self.assertEqual(restored.get_object(SCHEMAS[0].table_name,record['objects'][0]['object_id'],client=own),raw)
            self.assertEqual(len({id(w.secret.sme_counter) for w in restored._db.tables.values()}),1)
            self.assertTrue(all(not hasattr(w.secret,name) for w in restored._db.tables.values() for name in FORBIDDEN))
            restored.close()

if __name__=='__main__':
    if '--client-child' in sys.argv:
        import socket
        from dbshield.channel import ClientChannel,_JsonConnection
        from dbshield.cprf_adapter import TableRegistry
        from dbshield.roles import Client,ClientState
        from dbshield.multiclient import MultiClient
        document=json.loads(sys.stdin.buffer.read())
        f1=F1();registry=TableRegistry()
        for t in document['table_order']:registry.register(bytes.fromhex(t))
        cap=f1.import_capability(document['capability'],registry)
        seq=[document['seq_u']];views={}
        for data in document['schemas']:
            schema=Schema(data['table_name'],tuple(data['columns']),data['primary_key'])
            view=Client(ClientState(schema.table_name,schema.columns,schema.primary_key,cap),client_id=document['client_id'],seq=seq)
            view._bind_f1(f1,registry);views[schema.table_id]=view
        sock=(socket.fromshare(bytes.fromhex(document['socket'])) if os.name=='nt'
              else socket.socket(fileno=document['socket_fd']))
        sdk=MultiClient(document['client_id'],cap,views,seq,ClientChannel(_JsonConnection(sock)))
        first=next(iter(views))
        sdk.insert(first,[{'id':8,'v':3}]);rows=sdk.query_equal(first,'v',3)
        print(json.dumps(dict(pid=os.getpid(),has_database=hasattr(sdk,'_db'),rows=rows,seq_u=sdk.seq_u)))
        sdk.close();raise SystemExit(0)
    if '--checkpoint-child' in sys.argv:
        restored=multi_persist.load_database(sys.argv[-1],b'test-only-passphrase')
        print(json.dumps(restored.client('A').query_equal(SCHEMAS[0],'id',7)))
        restored.close();raise SystemExit(0)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(InsertProtocolTests))
    failed=len(result.failures)+len(result.errors)+len(result.skipped)
    print(f'SUMMARY: {result.testsRun-failed} passed, {failed} failed')
    raise SystemExit(0 if failed == 0 else 1)
