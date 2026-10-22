"""Timing-only Direct/PG/Lake workload; no test assertions or observers.

The audited integration driver remains separate. All timing samples stay in
memory until the run ends. Production validation, encryption and durable I/O
are unchanged. Input preparation is performed once, outside workload timing.
"""
from pathlib import Path
import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]
from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.rows import reference_schema, reference_domains
from lake.schema import ocean_schema, ocean_domains
from lake.lake import ObjectHandle, new_object_id
from lake.blobstore import LocalFileBlobStore
from argo_real_data import prepare_data


def query_workload(client, schema, rows, label, complete=True):
    """Same principal query order as the audited run, without an answer oracle."""
    table = schema.table_name
    calls = [
        ('equal_first',lambda:client.query_equal(schema,'record_id',0)),
        ('equal_last',lambda:client.query_equal(schema,'record_id',rows[-1]['record_id'])),
        ('missing_key',lambda:client.query_equal(schema,'record_id',16383)),
        ('inclusive_range',lambda:client.query_range(schema,'record_id',3,17)),
        ('repeat_range',lambda:client.query_range(schema,'record_id',3,17)),
        ('all_rows',lambda:client.query_sql('SELECT * FROM '+table)),
        ('aggregate_count_sum_avg_min_max',lambda:client.query_sql(
            'SELECT count(*) AS n, sum(temperature_milli_c) AS total, avg(temperature_milli_c) AS mean, '
            'min(temperature_milli_c) AS minimum, max(temperature_milli_c) AS maximum FROM '+table)),
    ]
    if complete:
        pressures=sorted(r['depth_cm'] for r in rows)
        lo,hi=pressures[len(rows)//4],pressures[len(rows)//2]
        temperature=rows[len(rows)//3]['temperature_milli_c']
        calls.extend([
            ('pressure_range',lambda:client.query_range(schema,'depth_cm',lo,hi)),
            ('and_predicates',lambda:client.query_sql(
                f'SELECT * FROM {table} WHERE depth_cm BETWEEN {lo} AND {hi} AND temperature_milli_c >= {temperature}')),
            ('projection',lambda:client.query_sql(
                f'SELECT record_id, temperature_milli_c FROM {table} WHERE record_id BETWEEN 3 AND 17')),
            ('empty_temperature_range',lambda:client.query_range(schema,'temperature_milli_c',-5000,-4900)),
            ('group_by',lambda:client.query_sql(
                f'SELECT station_id, count(*) AS n, sum(temperature_milli_c) AS total FROM {table} GROUP BY station_id')),
            ('distinct',lambda:client.query_sql(f'SELECT DISTINCT station_id FROM {table}')),
        ])
    timings=[]
    for name,call in calls:
        began=time.perf_counter()
        returned=call()
        elapsed=time.perf_counter()-began
        item=dict(stage=label,name=name,seconds=elapsed,
                  result_rows=len(returned) if isinstance(returned,list) else 1)
        if name=='aggregate_count_sum_avg_min_max':
            item['returned_aggregate']=returned
        timings.append(item)
        del returned
    return timings


def phase(args):
    inputs=json.load(sys.stdin)  # One pipe transfer, not a persisted oracle file.
    rows,sources=inputs['rows'],inputs['sources']
    append=max(1,len(rows)//20)
    initial,split=len(rows)-2*append,len(rows)-append
    state=Path(os.environ['DBSHIELD_PERF_STATE'])
    schema=reference_schema(ocean_schema('direct_argo'))
    domains=reference_domains(ocean_domains(0))
    # Consume the parent-to-manager secret before spawning the untrusted Host.
    passphrase=bytes.fromhex(os.environ.pop('DBSHIELD_PERF_PASSPHRASE'))
    started=time.perf_counter()
    runtime=DirectRuntime(output=state/f'runtime{args.phase}',passphrase=passphrase,
        schemas=[schema],clients={'reader':[schema]},domains=domains,
        pg_dsn=os.environ['DBSHIELD_PG_DSN'],pg_namespace=os.environ['DBSHIELD_PERF_NAMESPACE'],
        checkpoint=state/'checkpoint' if args.phase==2 else None)
    result=dict(phase=args.phase,startup_s=time.perf_counter()-started,queries=[],batches=[],timings={},
                manager_pid=os.getpid(),host_pid=runtime.host_process.pid,enclave_pid=runtime.process.pid)
    began=time.perf_counter()
    try:
        client=runtime.client('reader')
        lake=Lake(str(state/'lake'),passphrase)
        lake.attach_session(client,[schema],domains)
        handles={}
        if args.phase==2:
            result['queries']+=query_workload(client,schema,rows[:split],'restart',complete=False)
            tick=time.perf_counter()
            for station in sorted({r['station_id'] for r in rows[:split]}):
                first=next(r for r in rows[:split] if r['station_id']==station)
                found=lake.query(schema.table_name,'record_id','eq',first['record_id'],client=client)
                obj=found[0]['objects'][0]
                handles[station]=ObjectHandle(bytes.fromhex(obj['object_id']),obj['version'],b'',obj['plaintext_len'])
            result['timings']['recover_file_references_s']=time.perf_counter()-tick
        tick=time.perf_counter()
        for station in sorted({r['station_id'] for r in rows} - set(handles)):
            source=sources[station]
            oid=new_object_id()
            lake.blobs.put_bytes(LocalFileBlobStore.make_key(schema.table_id,oid,1),Path(source['path']).read_bytes())
            handles[station]=ObjectHandle(oid,1,b'',source['bytes'])
        result['timings']['raw_file_encrypt_write_s']=time.perf_counter()-tick

        def ingest(start,stop,label):
            tick=time.perf_counter()
            for left in range(start,stop,args.batch):
                right=min(left+args.batch,stop)
                batch_start=time.perf_counter()
                lake.batch_ingest(schema.table_name,[(r,[handles[r['station_id']]]) for r in rows[left:right]],
                                  client=client,commit=False)
                result['batches'].append(dict(stage=label,start=left,stop=right,seconds=time.perf_counter()-batch_start))
            result['timings'][label+'_s']=time.perf_counter()-tick

        if args.phase==1:
            ingest(0,initial,'initial_insert')
            result['queries']+=query_workload(client,schema,rows[:initial],'before_update')
            ingest(initial,split,'append_after_queries')
            result['queries']+=query_workload(client,schema,rows[:split],'after_update',complete=False)
            tick=time.perf_counter()
            runtime.checkpoint(state/'checkpoint')  # Required for real process restart.
            result['timings']['restart_state_save_s']=time.perf_counter()-tick
        else:
            ingest(split,len(rows),'append_after_restart')
            result['queries']+=query_workload(client,schema,rows,'final')
        result['workload_s']=time.perf_counter()-began
    except BaseException:
        runtime.close(graceful=False)
        raise
    else:
        runtime.close()
        result['host_exit_code']=runtime.host_process.returncode
        result['worker_exit_code']=runtime.process.returncode
    result['phase_total_s']=time.perf_counter()-started
    print(json.dumps(result))


def launch(args):
    if args.output.exists():
        raise FileExistsError('Use a new result file; historical results are never overwritten')
    prepared=time.perf_counter()
    sources,rows,data=prepare_data(args.data_dir,args.records)
    inputs=json.dumps(dict(sources=sources,rows=rows))
    preparation_s=time.perf_counter()-prepared
    state=Path(tempfile.mkdtemp(prefix='dbshield-perf-',dir='/tmp'))
    binary=Path(subprocess.check_output(['pg_config','--bindir'],text=True).strip())
    cluster=state/'pgdata'
    with (state/'pg-init.log').open('w') as log:
        subprocess.run([str(binary/'initdb'),'-D',str(cluster),'--auth-local=peer','--auth-host=reject','--no-locale'],
                       check=True,stdout=log,stderr=subprocess.STDOUT)
    subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'-l',str(state/'postgres.log'),'-o',
                    f"-k {state} -p 55432 -c listen_addresses=''",'-w','start'],check=True,stdout=subprocess.DEVNULL)
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',DBSHIELD_PERF_STATE=str(state),
             DBSHIELD_PERF_PASSPHRASE=os.urandom(32).hex(),DBSHIELD_PERF_NAMESPACE='perf_'+uuid.uuid4().hex[:16],
             DBSHIELD_PG_DSN=f'host={state} port=55432 dbname=postgres user={os.environ.get("USER","lenovo")}')
    result=dict(completed=False,mode='gramine-direct',hardware_tee=False,records=len(rows),batch_size=args.batch,
                data=data,sources=sources,input_preparation_s=preparation_s,phases=[],
                platform=platform.platform(),state_directory=str(state),
                assertions_executed=0,correctness_revalidated=False,observer_enabled=False,
                production_durability_unchanged=True,periodic_test_file_writes=0,
                runtime_restart_state_saves=1)
    began=time.perf_counter()
    try:
        for number in (1,2):
            process=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'--phase',str(number),
                                    '--batch',str(args.batch)],input=inputs,text=True,capture_output=True,env=env)
            if process.returncode:
                (state/f'phase{number}-error.log').write_text(process.stdout+'\n'+process.stderr)
                raise RuntimeError(f'Phase {number} exited {process.returncode}; see {state}/phase{number}-error.log')
            phase_result=json.loads(process.stdout)
            result['phases'].append(phase_result)
            if phase_result['host_exit_code'] or phase_result['worker_exit_code']:
                raise RuntimeError('Runtime process did not exit normally')
        ingestion=sum(b['seconds'] for p in result['phases'] for b in p['batches'])
        result.update(completed=True,ingestion_s=ingestion,rows_per_second=len(rows)/ingestion,
                      final_queries=result['phases'][1]['queries'][7:])
    except BaseException as exc:
        result['error']=str(exc)
        raise
    finally:
        result['wall_seconds']=time.perf_counter()-began
        subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'-m','fast','-w','stop'],check=True,stdout=subprocess.DEVNULL)
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
        print(json.dumps({k:result[k] for k in ('completed','wall_seconds','state_directory')}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--records',type=int,default=10000)
    parser.add_argument('--batch',type=int,default=128)
    parser.add_argument('--phase',type=int,choices=(1,2))
    args=parser.parse_args()
    if args.batch<1 or (not args.phase and (args.data_dir is None or args.output is None)):
        parser.error('positive --batch and parent --data-dir/--output are required')
    phase(args) if args.phase else launch(args)
