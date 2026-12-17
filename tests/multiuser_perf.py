"""LINEITEM Q6 over one complete table; Lake demo is outside Q6 timing.

Uses RocksDB and Gramine Direct.
Prices are cents, discounts are percentages; divide revenue by 10000.
"""
from pathlib import Path
from contextlib import closing, nullcontext
import argparse
import hashlib
import json
import os
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'project')]
from tpch_data import LINEITEM_TEMPLATE, load_lineitem_template, prepare_data, qualifies, plaintext_sql, Q6_SELECT, Q6_WHERE
from benchmark_support import benchmark_state
from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.rows import ROW_COLUMN
from lake.blobstore import LocalFileBlobStore
from lake.lake import ObjectHandle, new_object_id


def save(path,value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def run_once(args,rows,originals,oracle,number):
    output=args.output/f'run{number}'; output.mkdir()
    schemas, domains, grants = load_lineitem_template()
    schema = schemas['lineitem']
    resume=getattr(args,'resume',False); checkpoint=getattr(args,'checkpoint',None)
    rocks_root=getattr(args,'rocks_root',None)
    if resume and (not checkpoint or rocks_root is None or getattr(args,'passphrase',None) is None):
        raise ValueError('resume requires a saved checkpoint, storage directory and passphrase')
    passphrase=getattr(args,'passphrase',None) or os.urandom(32)
    result=dict(completed=False,hardware_tee=False,records=len(rows),batch=args.batch,resumed=resume,pipeline=True,
                query_sql='SELECT '+Q6_SELECT+' FROM lineitem WHERE '+Q6_WHERE,
                plaintext_q6=oracle)
    with benchmark_state(root=rocks_root, state_dir=getattr(args,'state_dir',None)) as state:
        result['state_directory'] = str(state)
        adaptation=nullcontext(None)
        if args.mode=='diagnostic':
            from profile_runtime import diagnostic_launch
            adaptation=diagnostic_launch(output/'runtime')
        common=dict(output=output/'runtime',passphrase=passphrase,rocks_path=state/'rocksdb',
                    native=args.native,
                    sgx_key=(Path.home()/'.config/gramine/enclave-key.pem' if args.sgx else None))
        with adaptation as host_argv:
            runtime=(DirectRuntime(checkpoint=checkpoint,host_argv=host_argv,**common) if resume else
                     DirectRuntime(schemas=list(schemas.values()),domains=domains,clients=grants,
                                   host_argv=host_argv,**common))
        result['hardware_tee'] = runtime.process_info()['hardware_tee']
        try:
            client=runtime.client('user1')
            if not resume:
                example=next((r for r in rows if qualifies(r)),None)
                if example is None: raise ValueError('input contains no Q6 match for Lake demo')
                raw=originals[example['record_id']]
                app=Lake(str(state/'lake'),os.urandom(32)); app.attach_session(client,[schema],domains)
                oid=new_object_id()
                began=time.perf_counter()
                app.blobs.put_bytes(LocalFileBlobStore.make_key(schema.table_id,oid,1),raw)
                result['lake_object_upload_s']=time.perf_counter()-began
                handle=ObjectHandle(oid,1,b'',len(raw))
                if args.mode=='diagnostic':
                    result['client_before_upload']=args.client_timing.report()
                began=time.perf_counter()
                batches=([(r,[handle] if r['record_id']==example['record_id'] else [])
                          for r in rows[left:left+args.batch]] for left in range(0,len(rows),args.batch))
                reports=app.ingest_batches('lineitem',batches,client=client,commit=False)
                with closing(reports):
                    for _ in reports: pass
                result['upload_wall_s']=time.perf_counter()-began
                result['rows_per_second']=len(rows)/result['upload_wall_s']
                if checkpoint:
                    began=time.perf_counter(); runtime.checkpoint(checkpoint)
                    result['checkpoint_s']=time.perf_counter()-began
                if args.mode=='diagnostic':
                    result['client_after_upload']=args.client_timing.report()
                    result['profile_before_q6']=runtime.status()
            if args.mode=='diagnostic' and resume:
                result['profile_before_q6']=runtime.status()
            began=time.perf_counter()
            actual=client.query_sql(result['query_sql'])
            result['q6_s']=time.perf_counter()-began
            result['q6_result']=actual
            assert actual==oracle, (actual,oracle)
            if args.mode=='diagnostic':
                result['profile_after_q6']=runtime.status()
            if not resume:
                # Independent demonstration: locate by DBShield, follow authenticated
                # Lake row references, then let get_object recheck DB authorization.
                began=time.perf_counter()
                located=client.query_equal(schema,'record_id',example['record_id'])
                result['demo_dbshield_query_s']=time.perf_counter()-began
                assert len(located)==1 and qualifies(located[0])
                began=time.perf_counter()
                reference=app.rows.read(schema.table_id,located[0][ROW_COLUMN])
                assert reference['record']==example and len(reference['objects'])==1
                obj=reference['objects'][0]
                recovered=app.get_object('lineitem',obj['object_id'],version=obj['version'],
                                        lake_row_id=located[0][ROW_COLUMN],client=client)
                result['lake_retrieval_s']=time.perf_counter()-began
                assert recovered==raw
                result['demo']=dict(record_id=example['record_id'],dbshield_row=located[0],
                    lake_row_id=located[0][ROW_COLUMN],object_id=obj['object_id'],
                    original_line=raw.decode('ascii').rstrip(),recovered_line=recovered.decode('ascii').rstrip(),
                    sha256=hashlib.sha256(recovered).hexdigest(),identical=True)
            result['status']=runtime.status()
            assert result['status']['host']['emm']==len(rows)
            assert not result['status']['counter_invariant_errors']
            assert result['status']['counters']['lineitem']==(len(rows)+args.batch-1)//args.batch
            if not resume and args.restart:
                checkpoint=checkpoint or state/'checkpoint'
                if not getattr(args,'checkpoint',None): runtime.checkpoint(checkpoint)
            runtime.close()
            result['exit_codes']=[runtime.host_process.returncode,runtime.process.returncode]
            assert result['exit_codes']==[0,0]
            if not resume and args.restart:
                with DirectRuntime(output=output/'restart',passphrase=passphrase,
                                   checkpoint=checkpoint,rocks_path=common['rocks_path'],native=args.native,
                                   sgx_key=common['sgx_key']) as restored:
                    assert restored.client('user1').query_sql(result['query_sql'])==oracle
                result['restart_verified']=True
            result.update(completed=True,validation_passed=True)
        finally:
            runtime.close(graceful=False)
            save(output/'result.json',result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path,default=ROOT/'benchmarks/data/tpch')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--state-dir',type=Path,help='parent directory for RocksDB, Lake and checkpoints')
    parser.add_argument('--records',type=int,default=65536)
    parser.add_argument('--batch',type=int,default=128)
    parser.add_argument('--repeats',type=int,default=1)
    parser.add_argument('--mode',choices=('timing','diagnostic'),default='timing')
    parser.add_argument('--restart',action='store_true')
    parser.add_argument('--native',action='store_true',help='development only; default is Gramine Direct')
    parser.add_argument('--sgx',action='store_true',help='sign and run the worker with Gramine SGX')
    args=parser.parse_args()
    args.output=args.output.expanduser().resolve()
    args.data_dir=args.data_dir.expanduser().resolve()
    if args.native and args.sgx:
        parser.error('--native and --sgx are mutually exclusive')
    if args.output.exists() or not 1<=args.records<=1000000 or args.batch<1 or args.repeats<1:
        parser.error('new output directory, 1..1000000 records and positive batch/repeats required')
    args.output.mkdir(parents=True)
    if args.mode=='diagnostic':
        from benchmark_support import Timings
        from profile_runtime import install_client
        args.client_timing=Timings()
        install_client(args.client_timing)
    sources,rows,data,originals=prepare_data(args.data_dir,args.records)
    save(args.output/'dataset.json',dict(sources=sources,data=data))
    oracle=plaintext_sql(rows)
    paths=[ROOT/p for p in ('project/dbshield/query.py','project/dbshield/roles.py',
        'project/dbshield/p1p2.py','project/dbshield/cprf_adapter.py','project/primitive/cprf.py',
        'project/primitive/_ggm.c','project/dbshield/rocks_backend.py','lake/tabular.py','tests/profile_runtime.py')]
    paths+=list((ROOT/'project/primitive').glob('_ggm*.so'))
    paths += [Path(__file__),Path(__file__).with_name('tpch_data.py'),LINEITEM_TEMPLATE]
    hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    runs=[]
    for i in range(1,args.repeats+1):
        result=run_once(args,rows,originals,oracle,i);runs.append(result)
        print(json.dumps({k:result[k] for k in ('q6_s','q6_result','lake_object_upload_s','lake_retrieval_s','demo')},ensure_ascii=False),flush=True)
    assert all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h for p,h in hashes.items())
    save(args.output/'summary.json',dict(validation_passed=True,source_hashes=hashes,
        records=len(rows),batch=args.batch,runs=len(runs),
        q6_seconds=[r['q6_s'] for r in runs],upload_seconds=[r['upload_wall_s'] for r in runs],
        q6_result=oracle,revenue_divisor=10000,hardware_tee=all(r['hardware_tee'] for r in runs)))


if __name__=='__main__':
    main()
