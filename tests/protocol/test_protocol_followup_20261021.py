"""External oracles for query plans, Lake references and actual Host visibility."""
from pathlib import Path
import collections
import copy
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
from env_check import ensure_import_paths
ensure_import_paths()
import lake
from lake import persist,multi_persist
from dbshield import edb_block,p1p2
from dbshield.codec import H1
from dbshield.domain import AttributeDomain
from dbshield.roles import Schema
from dbshield.multiclient import setup_database
from dbshield.split import serialize_public_state,HostService,_token_to_wire,_write_frame

BASE=[Schema('follow_a',('id','age','score'),'id'),Schema('follow_b',('id','age','score'),'id')]
DOMAINS={c:AttributeDomain(c,0,255) for c in BASE[0].columns}
RECORDS=[dict(id=1,age=22,score=80),dict(id=2,age=22,score=90),dict(id=3,age=31,score=70)]

class FollowupTests(unittest.TestCase):
    def database(self,refs=False,remote=False):
        schemas=[lake.reference_schema(s) for s in BASE] if refs else BASE
        domains=lake.reference_domains(DOMAINS) if refs else DOMAINS
        db=setup_database(schemas,clients={'A':schemas[:1],'B':schemas[1:],'C':schemas},domains=domains,remote=remote)
        self.addCleanup(db.close)
        return db

    def application(self,remote=False):
        db=self.database(True,remote);folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        app=lake.Lake(folder.name,b'followup-test-password');app.attach_database(db)
        return app,db,db.client('A')

    def populated(self,remote=False):
        db=self.database(remote=remote);c=db.client('C')
        c.insert_batch([(BASE[0],RECORDS),(BASE[1],[dict(id=1,age=20,score=7),dict(id=3,age=30,score=8)])])
        return db,c

    def test_multi_condition_query_and_freshness_once(self):
        db,c=self.populated();before=c.seq_u
        result=c.query(BASE[0],where=[('age','between',20,30),('score','>=',85)],select=['id'])
        self.assertEqual(result,[{'id':2}]);self.assertEqual(c.seq_u,before+1)
        self.assertEqual(db.uc['C'],c.seq_u)

    def test_sql_aggregates_match_external_sqlite(self):
        _,c=self.populated()
        connection=sqlite3.connect(':memory:');self.addCleanup(connection.close)
        connection.execute('create table follow_a(id integer, age integer, score integer)')
        connection.executemany('insert into follow_a values (?,?,?)',[(r['id'],r['age'],r['score']) for r in RECORDS])
        sql='SELECT count(*) AS n, sum(score) AS total, avg(score) AS mean, min(score) AS low, max(score) AS high FROM follow_a WHERE age BETWEEN 20 AND 30 AND score >= 80'
        actual=c.query_sql(sql)
        expected=connection.execute(sql).fetchone()
        self.assertEqual(tuple(actual.values()),expected)

    def test_sql_group_projection_and_join(self):
        _,c=self.populated()
        self.assertEqual(c.query_sql('SELECT age, sum(score) AS total FROM follow_a GROUP BY age'),
                         [{'age':22,'total':170},{'age':31,'total':70}])
        result=c.query_sql('SELECT follow_a.id AS id, follow_b.score AS other FROM follow_a JOIN follow_b ON follow_a.id = follow_b.id WHERE follow_a.score >= 70')
        self.assertEqual(sorted(result,key=lambda r:r['id']),[{'id':1,'other':7},{'id':3,'other':8}])

    def test_empty_aggregates_and_distinct(self):
        _,c=self.populated()
        self.assertEqual(c.query_sql('SELECT count(*) AS n, sum(score) AS s, avg(score) AS a, min(score) AS lo, max(score) AS hi FROM follow_a WHERE age > 200'),
                         {'n':0,'s':None,'a':None,'lo':None,'hi':None})
        self.assertEqual({r['age'] for r in c.query_sql('SELECT DISTINCT age FROM follow_a')},{22,31})

    def test_unsupported_sql_fails_before_request(self):
        _,c=self.populated();before=c.seq_u
        for sql in ('SELECT * FROM follow_a; DELETE FROM follow_a',
                    'SELECT * FROM follow_a WHERE age = 22 OR score = 70',
                    'SELECT * FROM follow_a ORDER BY age','SELECT __import__(score) FROM follow_a'):
            with self.assertRaises(Exception):c.query_sql(sql)
        self.assertEqual(c.seq_u,before)

    def test_plan_cannot_evaluate_unauthorized_table(self):
        db,_=self.populated();a=db.client('A')
        with self.assertRaises(Exception):a.query(BASE[1],aggregates={'n':('count','*')})
        with self.assertRaises(Exception):a.query_sql('SELECT * FROM follow_b')

    def test_client_f1_required_for_plan(self):
        db,c=self.populated();view=c._views[BASE[0].table_id]
        with patch.object(view._f1,'eval_constrained',side_effect=RuntimeError('F1 disabled')):
            with self.assertRaises(RuntimeError):c.query_sql('SELECT count(*) FROM follow_a')
        self.assertFalse(hasattr(db.table(BASE[0]).secret,'trusted_f_by_table'))

    def test_plan_payload_not_sent_to_host(self):
        db,c=self.populated(remote=True);host=db.table(BASE[0]).host;calls=[];original=host.call
        def record(op,*args,**kwargs):calls.append((op,args,kwargs));return original(op,*args,**kwargs)
        with patch.object(host,'call',side_effect=record):
            c.query_sql('SELECT avg(score) FROM follow_a WHERE age BETWEEN 20 AND 30 AND score >= 80')
        search=next(args[0] for op,args,_ in calls if op=='search')
        self.assertEqual(set(search),{'token'});self.assertEqual(set(search['token']),{'capabilities'})
        self.assertNotIn('predicates',json.dumps(calls));self.assertNotIn('avg',json.dumps(calls))

    def test_local_delivery_precedes_rebuild(self):
        db,c=self.populated();w=db.table(BASE[0]);v=c._views[w.table_id]
        f=v._f1.eval_constrained(v._k_C,v.table_id,v._registry)
        token=w.enclave.issue_range_token('age',22,22,f=f)
        state=w.secret.f2.eval_constrained(token.capabilities[0],1)
        address=edb_block.block_address(state)
        with w.host.search_delivery(token) as (entries,payloads):
            self.assertEqual(len(entries),2);self.assertTrue(payloads)
            self.assertIsNone(w.public.blocks.get(address))
        self.assertEqual(edb_block.decrypt_header(state,w.public.blocks.get(address)),(2,0))

    def test_rpc_frame_precedes_rebuild_without_ack(self):
        db,c=self.populated();w=db.table(BASE[0]);v=c._views[w.table_id]
        f=v._f1.eval_constrained(v._k_C,v.table_id,v._registry)
        token=w.enclave.issue_range_token('age',22,22,f=f)
        svc=HostService();svc.host=w.host
        state=w.secret.f2.eval_constrained(token.capabilities[0],1);address=edb_block.block_address(state)
        reply=svc.rpc_search({'token':_token_to_wire(token)})
        self.assertIsNone(w.public.blocks.get(address))
        frame=io.BytesIO();_write_frame(frame,reply)
        self.assertGreater(len(frame.getvalue()),0)
        svc.complete_response()
        self.assertEqual(edb_block.decrypt_header(state,w.public.blocks.get(address)),(2,0))
        self.assertIsNone(svc._after_send)

    def test_rebuild_failure_occurs_after_delivery(self):
        db,c=self.populated();w=db.table(BASE[0]);v=c._views[w.table_id]
        token=w.enclave.issue_range_token('age',22,22,f=v._f1.eval_constrained(v._k_C,v.table_id,v._registry))
        delivered=[]
        with patch.object(w.public.blocks,'put',side_effect=RuntimeError('maintenance failure')):
            with self.assertRaises(RuntimeError):
                with w.host.search_delivery(token) as data:delivered.append(data)
        self.assertEqual(len(delivered),1)

    def test_no_global_k1_in_runtime_or_checkpoint(self):
        db,_=self.populated();w=db.table(BASE[0])
        self.assertFalse(hasattr(w.secret,'K1'));self.assertFalse(hasattr(w.secret.keys,'K1'))
        self.assertEqual(set(persist._serialize_trusted(w.secret)['keys']),{'sk_db','col_keys'})
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'followup-test-password')
            loaded=multi_persist.load_database(folder,b'followup-test-password');self.addCleanup(loaded.close)
            self.assertFalse(hasattr(loaded.table(BASE[0]).secret.keys,'K1'))

    def test_lake_rows_exist_before_db_update_and_no_search(self):
        app,db,a=self.application();w=db.table(BASE[0]);original=p1p2.enclave_accept_p1;seen=[]
        def accept(enclave,host,request,**kw):
            number=request.record['lake_row_id']
            self.assertEqual(app.rows.get(w.table_id,number)[0]['plaintext_len'],7)
            seen.append(number);return original(enclave,host,request,**kw)
        with patch.object(p1p2,'enclave_accept_p1',side_effect=accept),patch.object(w.host,'search_delivery',side_effect=AssertionError('insert performed Search')):
            result=app.ingest(BASE[0].table_name,RECORDS[0],[b'PRIVATE'],client=a)
        self.assertEqual(seen,[result['lake_row_id']]);self.assertEqual(db.uc['A'],1)
        self.assertFalse(hasattr(app.datasets[BASE[0].table_name],'assoc'))
        self.assertFalse(hasattr(app.datasets[BASE[0].table_name],'pk_index'))

    def test_batch_and_fileless_insert_have_no_extra_query(self):
        app,db,a=self.application();w=db.table(BASE[0])
        with patch.object(w.host,'search_delivery',side_effect=AssertionError('extra Search')):
            result=app.batch_ingest(BASE[0].table_name,[(RECORDS[0],[b'A']),(RECORDS[1],[])],client=a)
        self.assertEqual(w.enclave.counter,1);self.assertEqual(db.uc['A'],2)
        self.assertEqual(result['items'][1]['objects'],[])
        self.assertEqual(app.rows.get(w.table_id,result['items'][1]['lake_row_id']),[])

    def test_lake_reference_is_inside_encrypted_db_row(self):
        app,db,a=self.application();result=app.ingest(BASE[0].table_name,RECORDS[0],[b'PRIVATE-MARKER'],client=a)
        w=db.table(BASE[0]);number=result['lake_row_id'];oid=bytes.fromhex(result['objects'][0]['object_id'])
        host_bytes=b''.join(w.public.blocks._blocks.values())+b''.join(w.public.emm.entries.values())
        self.assertNotIn(number.to_bytes(8,'big'),host_bytes);self.assertNotIn(oid,host_bytes)
        direct=a.query_equal(BASE[0],'id',1)
        self.assertEqual(direct[0]['lake_row_id'],number)
        for key in app.blobs.list_keys():
            path=app.blobs._path(key)
            self.assertNotIn(b'PRIVATE-MARKER',Path(path).read_bytes())
        item=app.query(BASE[0].table_name,'id','=',1,client=a)[0]
        self.assertEqual(item['objects'],result['objects'])

    def test_get_object_uses_authorized_row_locator(self):
        app,db,a=self.application();result=app.ingest(BASE[0].table_name,RECORDS[0],[b'payload'],client=a)
        self.assertEqual(app.get_object(BASE[0].table_name,result['objects'][0]['object_id'],lake_row_id=result['lake_row_id'],client=a),b'payload')
        with self.assertRaises(Exception):app.get_object(BASE[0].table_name,result['objects'][0]['object_id'],lake_row_id=result['lake_row_id'],client=db.client('B'))
        with self.assertRaises(Exception):app.get_object(BASE[0].table_name,result['objects'][0]['object_id'],lake_row_id=result['lake_row_id']+1,client=a)

    def test_encrypted_lake_row_swap_rejected(self):
        app,db,a=self.application()
        one=app.ingest(BASE[0].table_name,RECORDS[0],[b'A'],client=a)
        two=app.ingest(BASE[0].table_name,RECORDS[1],[b'B'],client=a)
        target=Path(app.blobs._path(app.rows.key(BASE[0].table_id,one['lake_row_id'])))
        source=Path(app.blobs._path(app.rows.key(BASE[0].table_id,two['lake_row_id'])))
        target.write_bytes(source.read_bytes())
        with self.assertRaises(Exception):app.query(BASE[0].table_name,'id','=',1,client=a)

    def test_missing_lake_row_has_no_association_fallback(self):
        app,db,a=self.application();result=app.ingest(BASE[0].table_name,RECORDS[0],[b'A'],client=a)
        app.rows.delete(BASE[0].table_id,result['lake_row_id'])
        with self.assertRaises(Exception):app.query(BASE[0].table_name,'id','=',1,client=a)

    def test_lake_does_not_reconstruct_missing_db_rows(self):
        app,db,a=self.application();app.ingest(BASE[0].table_name,RECORDS[0],[b'A'],client=a)
        db.table(BASE[0]).public.emm.entries.clear()
        with self.assertRaises(Exception):app.query(BASE[0].table_name,'id','=',1,client=a)

    def test_stream_hash_and_shared_file_access_rule(self):
        app,db,a=self.application();b=db.client('B');both=db.client('C')
        one=app.ingest(BASE[0].table_name,RECORDS[0],[io.BytesIO(b'SHARED')],client=a)
        app.ingest(BASE[1].table_name,RECORDS[0],[b'SHARED'],client=b)
        with self.assertRaises(lake.ObjectAccessDenied):app.get_object(BASE[0].table_name,one['objects'][0]['object_id'],lake_row_id=one['lake_row_id'],client=a)
        self.assertEqual(app.get_object(BASE[0].table_name,one['objects'][0]['object_id'],lake_row_id=one['lake_row_id'],client=both),b'SHARED')

    def test_known_failure_removes_only_new_lake_data(self):
        app,db,a=self.application();old=app.ingest(BASE[0].table_name,RECORDS[0],[b'OLD'],client=a)
        before=set(app.blobs.list_keys());w=db.table(BASE[0])
        with patch.object(w.host,'apply_block_updates',side_effect=RuntimeError('write failure')):
            with self.assertRaises(Exception):app.ingest(BASE[0].table_name,RECORDS[1],[b'NEW'],client=a)
        self.assertEqual(set(app.blobs.list_keys()),before);self.assertEqual(w.secret.pending_updates,[])
        self.assertEqual(app.get_object(BASE[0].table_name,old['objects'][0]['object_id'],lake_row_id=old['lake_row_id'],client=a),b'OLD')

    def test_removing_shared_reference_does_not_shrink_file_permissions(self):
        app,db,a=self.application()
        one=app.ingest(BASE[0].table_name,RECORDS[0],[b'SHARED'],client=a)
        two=app.ingest(BASE[1].table_name,RECORDS[0],[b'SHARED'],client=db.client('B'))
        app.rows.delete(BASE[1].table_id,two['lake_row_id'])
        with self.assertRaises(lake.ObjectAccessDenied):
            app.get_object(BASE[0].table_name,one['objects'][0]['object_id'],lake_row_id=one['lake_row_id'],client=a)
        self.assertEqual(set(app.file_permissions.owners),{__import__('hashlib').sha256(b'SHARED').hexdigest()})

    def test_missing_or_tampered_file_permission_state_rejected(self):
        app,_,a=self.application();app.ingest(BASE[0].table_name,RECORDS[0],[b'A'],client=a)
        path=Path(app.root)/'file_permissions.bin';original=path.read_bytes()
        path.write_bytes(original[:-1]+bytes([original[-1]^1]))
        with self.assertRaises(persist.StateCorrupted):lake.Lake(app.root,b'followup-test-password')
        path.unlink()
        with self.assertRaises(persist.StateCorrupted):lake.Lake(app.root,b'followup-test-password')

    def test_unknown_outcome_keeps_encrypted_files(self):
        app,_,a=self.application()
        with patch.object(a,'insert',side_effect=p1p2.P2CommitError('unknown',outcome_unknown=True)):
            with self.assertRaises(p1p2.P2CommitError):app.ingest(BASE[0].table_name,RECORDS[0],[b'DATA'],client=a)
        self.assertEqual(len(app.blobs.list_keys()),2)

    def test_restart_needs_no_record_maps(self):
        app,db,a=self.application(remote=True);result=app.ingest(BASE[0].table_name,RECORDS[0],[b'DATA'],client=a)
        root=app.root;app.close();db.close()
        loaded=lake.Lake(root,b'followup-test-password',split_host=True);self.addCleanup(loaded._db.close)
        c=loaded._db.client('A');row=loaded.query(BASE[0].table_name,'id','=',1,client=c)[0]
        self.assertEqual(row['lake_row_id'],result['lake_row_id'])
        self.assertEqual(loaded.get_object(BASE[0].table_name,row['objects'][0]['object_id'],lake_row_id=row['lake_row_id'],client=c),b'DATA')
        self.assertFalse(hasattr(loaded.datasets[BASE[0].table_name],'assoc'))
        self.assertEqual(set(loaded.object_extras()[BASE[0].table_id.hex()]),{'lake_flow'})

    def test_old_schema_is_not_modified_on_attach(self):
        db=self.database();folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        app=lake.Lake(folder.name,b'followup-test-password')
        with self.assertRaises(lake.LakeError):app.attach_database(db)
        self.assertEqual(db.table(BASE[0]).schema.columns,BASE[0].columns)

    def test_old_checkpoint_rejected_without_overwrite(self):
        db,_=self.populated()
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'followup-test-password')
            path=Path(folder)/'database.json';document=json.loads(path.read_text());document['format_version']=2
            path.write_text(json.dumps(document));before=path.read_bytes()
            with self.assertRaises(persist.StateCorrupted):multi_persist.load_database(folder,b'followup-test-password')
            with self.assertRaises(persist.StateCorrupted):multi_persist.save_database(folder,db,b'followup-test-password')
            self.assertEqual(path.read_bytes(),before)

    def test_public_schema_order_cannot_override_trusted_schema(self):
        db,_=self.populated();world=db.table(BASE[0])
        document=persist._serialize_trusted(world.secret)
        forged=Schema(BASE[0].table_name,tuple(reversed(BASE[0].columns)),BASE[0].primary_key)
        with self.assertRaises(persist.StateCorrupted):
            persist._deserialize_trusted(document,forged,DOMAINS)
        with tempfile.TemporaryDirectory() as folder:
            multi_persist.save_database(folder,db,b'followup-test-password')
            path=Path(folder)/'database.json';manifest=json.loads(path.read_text())
            manifest['schemas'][1]['columns'].reverse()
            path.write_text(json.dumps(manifest))
            with self.assertRaises(persist.StateCorrupted):
                multi_persist.load_database(folder,b'followup-test-password')

if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(FollowupTests))
    failed=len(result.failures)+len(result.errors)+len(result.skipped)
    print(f'SUMMARY: {result.testsRun-failed} passed, {failed} failed')
    raise SystemExit(0 if failed==0 else 1)
