"""Non-destructive protocol integration: unique PG namespace, real Argo input.

No existing database/namespace is cleared or migrated. Outputs contain counts,
test namespace, IDs and synthetic/Argo integrity observations, never credentials.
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


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--pg',action='store_true')
    parser.add_argument('--argo',action='store_true')
    parser.add_argument('--output',default='logs/protocol-integration.json')
    args=parser.parse_args()
    result={}
    if args.pg:
        from dbshield.multiclient import setup_database
        from dbshield.roles import Schema
        from dbshield.domain import AttributeDomain
        from lake.multi_persist import save_database,load_database
        try:
            dsn=require_postgres_dsn()
        except ValueError as exc:
            parser.error(str(exc))
        prefix='proto_20261021_'+uuid.uuid4().hex[:10]
        schemas=[Schema('pg_protocol_'+str(i),('id','v'),'id') for i in range(3)]
        domains={c:AttributeDomain(c,0,255,True) for c in ('id','v')}
        db=setup_database(schemas,clients={'A':schemas[:2],'B':schemas[2:]},domains=domains,
                          remote=True,pg_dsn=dsn,pg_namespace_prefix=prefix)
        try:
            client=db.client('A')
            client.insert_batch([(schemas[0],[{'id':i,'v':i%4} for i in range(20)]),
                                 (schemas[1],[{'id':100+i,'v':i%4} for i in range(10)])])
            assert [db.table(s).enclave.counter for s in schemas]==[1,1,0]
            assert len(client.query_equal(schemas[0],'v',3))==5
            assert len(client.query_equal(schemas[0],'v',3))==5
            client.insert(schemas[0],[{'id':30,'v':3}])
            assert len(client.query_equal(schemas[0],'v',3))==6
            info=db.table(schemas[0]).host.call('stats')
            assert info['edb_rows']==0 and info['index_keys']==0
            with tempfile.TemporaryDirectory(prefix='dbshield-pg-checkpoint-') as folder:
                save_database(folder,db,b'integration-only-password')
                db.close()
                restored=load_database(folder,b'integration-only-password',remote=True,pg_dsn=dsn,
                                       pg_namespace_prefix=prefix)
                try:
                    c=restored.client('A')
                    assert len(c.query_equal(schemas[0],'v',3))==6
                    c.insert(schemas[1],[{'id':150,'v':3}])
                    assert len(c.query_equal(schemas[1],'v',3))==3
                    assert len(restored.table(schemas[0]).host.ct_db)==3
                finally:
                    restored.close()
            result['postgresql']=dict(namespace=prefix+'_db',real_remote_host=True,
                mixed_table_batch=True,repeated_query=True,append_after_fusion=True,
                restart_and_append=True,extra_host_rows=0,extra_host_keywords=0)
        finally:
            db.close()
    if args.argo:
        from ingest_argo import parse_nc,fixed
        import lake
        path=ROOT/'data/argo/D13857_001.nc'
        parsed=parse_nc(str(path),0)
        observations=parsed['observations'] if 'observations' in parsed else parsed['obs']
        sample=observations[:32]
        assert sample
        records=[dict(record_id=i,timestamp_s=o['unix_s'],depth_cm=fixed(o['pres_dbar'],100),
                      temperature_milli_c=fixed(o['temp_c'],1000),station_id=0) for i,o in enumerate(sample)]
        raw=path.read_bytes()
        with tempfile.TemporaryDirectory(prefix='dbshield-real-argo-') as folder:
            app=lake.Lake(folder,b'integration-only-password')
            ds=app.create_dataset('argo',ts_origin=min(o['unix_s'] for o in sample))
            # Existing Lake object extension, independently checked from core.
            with patch.object(ds.host,'search_delivery',side_effect=AssertionError('insert performed Search')):
                for i,record in enumerate(records):app.ingest('argo',record,[raw] if i==0 else [])
            value=records[0]['temperature_milli_c']
            expected={r['record_id'] for r in records if r['temperature_milli_c']==value}
            actual=app.query('argo','temperature_milli_c','equal',value=value)
            assert {r['metadata']['record_id'] for r in actual}==expected
            depth_lo=min(r['depth_cm'] for r in records)
            depth_hi=max(r['depth_cm'] for r in records)
            selected=[r for r in records if depth_lo<=r['depth_cm']<=depth_hi and r['temperature_milli_c']>=value]
            aggregate=ds.client.query(ds.enclave,ds.host,
                where=[('depth_cm','between',depth_lo,depth_hi),('temperature_milli_c','>=',value)],
                aggregates={'n':('count','*'),'average':('avg','temperature_milli_c')})
            assert aggregate=={'n':len(selected),'average':sum(r['temperature_milli_c'] for r in selected)/len(selected)}
            first=app.query('argo','record_id','equal',value=0)[0]
            payload=app.get_object('argo',first['objects'][0]['object_id'],lake_row_id=first['lake_row_id'])
            assert hashlib.sha256(payload).digest()==hashlib.sha256(raw).digest()
            app.close()
            loaded=lake.Lake(folder,b'integration-only-password')
            assert {r['metadata']['record_id'] for r in loaded.query('argo','temperature_milli_c','equal',value=value)}==expected
            loaded.close()
        result['argo']=dict(source=str(path.relative_to(ROOT)),records=len(records),
                            encrypted_query_matches=True,object_sha256=hashlib.sha256(raw).hexdigest(),restart=True,
                            lake_locator_in_encrypted_row=True,insert_performs_search=False,
                            conjunctive_plan_aggregate_matches=True)
    if not result:parser.error('select --pg and/or --argo')
    output=ROOT/args.output;output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result,indent=2))
    return 0

if __name__=='__main__':raise SystemExit(main())
