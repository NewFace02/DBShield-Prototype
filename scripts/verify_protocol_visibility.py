"""Inspect real runtime Host views, not comments; outputs no secret key values.

The plaintext oracle is only in this external program. Uses a unique namespace
for --pg, leaves all existing databases untouched, and records permitted leakage
as well as negative plaintext/key scans. A negative scan is not a security proof.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import tempfile
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT)]
from env_check import ensure_import_paths
from connection_config import require_postgres_dsn
ensure_import_paths()
import lake
from dbshield.domain import AttributeDomain
from dbshield.roles import Schema
from dbshield.multiclient import setup_database
from dbshield.split import serialize_public_state
from dbshield.index import row_binding_id
from dbshield.codec import encode_id, encode_int
from dbshield import p1p2,edb_block


def development_dsn():
    return require_postgres_dsn()


def visible_bytes(obj):
    values=[json.dumps(obj,sort_keys=True).encode()]
    def visit(value):
        if isinstance(value,dict):
            for item in value.values():visit(item)
        elif isinstance(value,(list,tuple)):
            for item in value:visit(item)
        elif isinstance(value,str) and len(value)>=16:
            try:values.append(bytes.fromhex(value))
            except ValueError:pass
    visit(obj)
    return values


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--pg',action='store_true')
    parser.add_argument('--output',default='logs/protocol-visibility.json')
    args=parser.parse_args()
    try:
        dsn=development_dsn() if args.pg else None
    except ValueError as exc:
        parser.error(str(exc))
    schemas=[lake.reference_schema(Schema('visibility_'+str(i),('id','value'),'id')) for i in range(2)]
    domains=lake.reference_domains({'id':AttributeDomain('id',0,255),'value':AttributeDomain('value',0,(1<<63)-1)})
    prefix='visibility_20261021_'+uuid.uuid4().hex[:10]
    db=setup_database(schemas,clients={'reader':schemas[:1],'other':schemas[1:]},domains=domains,
                      remote=True,pg_dsn=dsn,pg_namespace_prefix=prefix)
    folder=tempfile.TemporaryDirectory(prefix='dbshield-visibility-')
    app=lake.Lake(folder.name,b'visibility-only-passphrase',split_host=True,pg_dsn=dsn)
    app.attach_database(db);client=db.client('reader');w=db.table(schemas[0]);host=w.host
    messages=[];original=host.call
    # External observer only: identifiers are never supplied back to runtime.
    identities=[];original_accept=p1p2.enclave_accept_p1
    def observe_identity(enclave,host,request,**kwargs):
        identities.append((request.record['id'],request.record_id))
        return original_accept(enclave,host,request,**kwargs)
    def record(operation,payload=None):
        messages.append((operation,copy_payload(payload)))
        return original(operation,payload)
    def copy_payload(value):return json.loads(json.dumps(value)) if value is not None else None
    raw=b'PRIVATE-RAW-FILE-CONTENT-FOR-VISIBILITY-ONLY\x00'*257
    values=[dict(id=13,value=11223344556677),dict(id=14,value=22334455667788)]
    try:
        trace=[dict(c=0,invariant=p1p2.check_counter_invariant(w.enclave,host)==[])]
        with patch.object(host,'call',side_effect=record), patch.object(p1p2,'enclave_accept_p1',side_effect=observe_identity):
            report=app.batch_ingest(schemas[0].table_name,[(values[0],[raw]),(values[1],[])],client=client,commit=False)
        assert len(identities)==2 and len({identity for _,identity in identities})==2
        assert all(len(identity)==32 for _,identity in identities)
        update_operations=[op for op,_ in messages]
        assert not any(op.startswith('search') or op=='fetch_rows_by_token' for op in update_operations)
        assert db.uc['reader']==2 and w.enclave.counter==1
        trace.append(dict(c=1,invariant=p1p2.check_counter_invariant(w.enclave,host)==[]))
        public=serialize_public_state(host.dump_public_state())
        storage_view=visible_bytes(public)
        update_view=visible_bytes(messages)
        private=[w.secret.keys.sk_db,w.secret.sme_counter.cr,*w.secret.sme_counter.secret_keys.values(),
                 *(k for columns in w.secret.sigma.values() for k in columns.values()),
                 app._blob_master,app.file_permissions.key,
                 *(node.seed for cap in db.clients.values() for node in cap.ck.nodes)]
        expected_refs=report['items'][0]['lake_row_id']
        markers={'raw_file':raw[:40],'business_value':values[0]['value'].to_bytes(8,'big'),
                 'lake_row_id':expected_refs.to_bytes(8,'big'),
                 'random_record_id':identities[0][1]}
        hits={name:any(marker in value for value in storage_view+update_view) for name,marker in markers.items()}
        assert not any(hits.values())
        secret_hits=any(key in value or key.hex().encode() in value for key in private for value in storage_view+update_view)
        assert not secret_hits
        messages.clear()
        with patch.object(host,'call',side_effect=record):
            aggregate=client.query_sql('SELECT count(*) AS n, sum(value) AS total FROM visibility_0 WHERE id BETWEEN 10 AND 20 AND value > 0')
        assert aggregate=={'n':2,'total':sum(r['value'] for r in values)}
        queries=[payload for op,payload in messages if op=='search']
        assert len(queries)==1 and set(queries[0]['token'])=={'capabilities'}
        assert 'predicates' not in json.dumps(messages) and 'sum' not in json.dumps(messages)
        record_result=app.query(schemas[0].table_name,'id','=',13,client=client)[0]
        assert record_result['lake_row_id']==expected_refs
        payload=app.get_object(schemas[0].table_name,record_result['objects'][0]['object_id'],lake_row_id=expected_refs,client=client)
        assert hashlib.sha256(payload).digest()==hashlib.sha256(raw).digest()
        # Re-run the former PK dictionary attack against a real queried rid.
        # The positive control proves this dictionary detects the old design.
        view=client._views[schemas[0].table_id]
        f=view._f1.eval_constrained(view._k_C,view.table_id,view._registry)
        token=w.enclave.issue_range_token('id',13,13,f=f)
        with host.search_delivery(token) as (entries,payloads):
            candidate=entries[0]
            guesses={pk:row_binding_id(w.table_id,encode_id('R',w.table_id,encode_int(pk))) for pk in range(256)}
            old_binding=guesses[13]
            legacy_recovered=[pk for pk,rid in guesses.items() if rid==old_binding]
            recovered=[pk for pk,rid in guesses.items() if rid==candidate.rid]
            assert candidate.rid==row_binding_id(w.table_id,dict(identities)[13])
            masked=dict(payloads)[__import__('dbshield.codec',fromlist=['H1']).H1(candidate.rtk)]
            inner=w.enclave._unmask_row(masked,candidate.rtk)
            assert inner.startswith(b'DS4AG1') and markers['business_value'] not in inner
            assert all(identity not in inner for _,identity in identities)
        assert legacy_recovered==[13] and recovered==[]
        query_identity_hits=any(identity in value or identity.hex().encode() in value
                                for _,identity in identities for value in visible_bytes(messages))
        assert not query_identity_hits
        with patch.object(host,'call',side_effect=record):
            app.ingest(schemas[0].table_name,dict(id=15,value=3),client=client,commit=False)
        trace.append(dict(c=2,invariant=p1p2.check_counter_invariant(w.enclave,host)==[]))
        assert trace[-1]['invariant']
        stats=host.stats();assert stats['edb_rows']==0 and stats['index_keys']==0
        assert not hasattr(w.secret,'K1') and not hasattr(w.secret.keys,'K1')
        assert not hasattr(app.datasets[schemas[0].table_name],'assoc')
        # Lake rows/ACL and files are ciphertext on disk. Their opaque storage
        # identifiers, object lengths, operation timing are still observable.
        app.close()
        disk_values=[path.read_bytes() for path in Path(folder.name).rglob('*') if path.is_file()]
        disk_hits=any(raw[:40] in value or hashlib.sha256(raw).hexdigest().encode() in value for value in disk_values)
        disk_secret_hits=any(key in value or key.hex().encode() in value for key in private for value in disk_values)
        disk_identity_hits=any(identity in value or identity.hex().encode() in value
                               for _,identity in identities for value in disk_values)
        assert not disk_hits and not disk_secret_hits and not disk_identity_hits
        db.close()
        restored=lake.Lake(folder.name,b'visibility-only-passphrase',split_host=True,pg_dsn=dsn)
        try:
            again=restored.query(schemas[0].table_name,'id','=',13,client=restored._db.client('reader'))[0]
            assert again['lake_row_id']==expected_refs
        finally:restored._db.close()
        result=dict(backend='postgresql' if args.pg else 'memory',real_remote_host=True,
                    namespace=prefix+'_db' if args.pg else None,
                    insert_search_calls=0,lake_first=True,lake_locator_in_encrypted_db_row=True,
                    plaintext_marker_hits=hits,secret_key_material_in_host_view=secret_hits,
                    raw_data_or_source_digest_in_disk_plaintext=disk_hits,
                    secret_key_material_in_disk_plaintext=disk_secret_hits,
                    random_record_id_in_disk_plaintext=disk_identity_hits,
                    random_record_id_in_host_query_view=query_identity_hits,
                    random_record_id_bits=256,legacy_pk_attack_positive_control=True,
                    business_pk_dictionary_matches=len(recovered),
                    query_plan_or_predicate_in_host_request=False,query_plan_result_matches=True,
                    post_search_inner_payload_still_symmetric_ciphertext=True,
                    extra_host_rows=stats['edb_rows'],extra_host_keywords=stats['index_keys'],
                    runtime_global_K1=False,long_term_row_maps=False,restart=True,
                    counter_trace=trace,paper_Q2_resolved=False,counter_numbering_user_approved=True,
                    observed_remaining_leakage=dict(business_primary_key_enumerable_from_queried_rid=False,
                        public_lake_object_addresses=True,lake_row_numbers_visible_at_lake_storage=True,
                        ciphertext_lengths=True,operation_counts_and_access_patterns=True),
                    source_sha256=hashlib.sha256(raw).hexdigest(),
                    formal_leakage_security_proof=False,hardware_TEE_verified=False)
        output=ROOT/args.output;output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result,indent=2))
    finally:
        db.close();folder.cleanup()
    return 0

if __name__=='__main__':raise SystemExit(main())
