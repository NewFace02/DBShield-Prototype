"""Four separate clients, four private tables: timing, ACL audit or diagnostics.

All modes use real Gramine Direct and a private PostgreSQL cluster. Timing mode
has no answer oracle or instrumentation. Audit/diagnostic modes are separate runs.
"""
from contextlib import contextmanager, nullcontext
from pathlib import Path
import argparse
import hashlib
import json
import multiprocessing as mp
import os
import statistics
import subprocess
import sys
import time
import traceback
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'project')]
from argo_real_data import prepare_data
from benchmark_support import private_postgres
from deploy.gramine.runtime import DirectRuntime, client_from_bundle
from dbshield.channel import ClientChannel, _JsonConnection
from dbshield.cprf_adapter import TableNotAuthorized
from lake import Lake
from lake.blobstore import LocalFileBlobStore
from lake.lake import ObjectHandle, new_object_id
from lake.rows import ROW_COLUMN, reference_domains, reference_schema
from lake.schema import ocean_domains, ocean_schema


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')


def test_access(client, schema, schemas, example):
    """Only the attacking client's own credential is used; no victim key oracle."""
    result = dict(sdk=[], wire_queries=[], wire_insert=None)
    for other in schemas:
        if other == schema:
            continue
        for operation in ('query', 'insert'):
            try:
                if operation == 'query':
                    client.query_range(other, 'record_id', 0, 16383)
                else:
                    client.insert(other, [dict(example, **{ROW_COLUMN: 1})])
            except TableNotAuthorized:
                denied = True
            else:
                denied = False
            result['sdk'].append(dict(table=other.table_name, operation=operation, denied=denied))
        call = client._channel.call
        def redirect(op, **payload):
            if op == 'query':
                payload['table_id'] = other.table_id.hex()
            return call(op, **payload)
        try:
            with patch.object(client._channel, 'call', side_effect=redirect):
                rows = client.query_range(schema, 'record_id', 0, 16383)
            result['wire_queries'].append(dict(table=other.table_name, rejected=False, returned_rows=len(rows)))
        except Exception as exc:
            result['wire_queries'].append(dict(table=other.table_name, rejected=True,
                                               error=type(exc).__name__, returned_rows=0))
    try:
        client._channel.call('counter_state', client_id='another-user')
    except Exception as exc:
        result['identity_field_rejected'] = True
        result['identity_error'] = type(exc).__name__
    else:
        result['identity_field_rejected'] = False
    # Probe write authorization last, in this disposable database only. Report
    # acceptance honestly rather than treating an invisible polluted row as denial.
    other = schemas[(schemas.index(schema)+1) % len(schemas)]
    call = client._channel.call
    def redirect_insert(op, **payload):
        if op == 'insert_batch':
            for request in payload['requests']:
                request['table_id'] = other.table_id.hex()
        return call(op, **payload)
    try:
        with patch.object(client._channel, 'call', side_effect=redirect_insert):
            receipt = client.insert(schema, [dict(example, **{ROW_COLUMN: 1})])
        result['wire_insert'] = dict(table=other.table_name, rejected=False,
                                     committed=receipt.committed, updates=receipt.updates)
    except Exception as exc:
        result['wire_insert'] = dict(table=other.table_name, rejected=True,
                                     committed=False, error=type(exc).__name__)
    return result


def client_process(pipe, barrier, sock, bundle, schema, schemas, rows, directory, batch, mode):
    client = None
    try:
        client = client_from_bundle(bundle, ClientChannel(_JsonConnection(sock)))
        del bundle
        domains = reference_domains(ocean_domains(0))
        app = Lake(str(directory), os.urandom(32))
        app.attach_session(client, [schema], domains)
        # Export only this user's genuine observations, in memory. Encrypt before
        # writing; do not give any user a full source file containing other rows.
        payload = b''.join((json.dumps(row,sort_keys=True)+'\n').encode() for row in rows)
        timing = None
        if mode == 'diagnostic':
            from benchmark_support import Timings
            from profile_runtime import install_client
            timing = Timings(); install_client(timing)
        pipe.send(dict(ready=True, pid=os.getpid(), records=len(rows), private_file_bytes=len(payload)))
        while True:
            command = pipe.recv()
            if command == 'stop':
                pipe.send(dict(profile=timing.report() if timing else None))
                break
            if command == 'upload':
                barrier.wait(timeout=900)
                started = time.perf_counter()
                oid = new_object_id()
                app.blobs.put_bytes(LocalFileBlobStore.make_key(schema.table_id,oid,1), payload)
                file_s = time.perf_counter()-started
                handle = ObjectHandle(oid,1,b'',len(payload))
                batches = []
                for left in range(0,len(rows),batch):
                    right = min(left+batch,len(rows))
                    began = time.perf_counter()
                    app.batch_ingest(schema.table_name, [(r,[handle]) for r in rows[left:right]],
                                     client=client, commit=False)
                    batches.append(dict(records=right-left,seconds=time.perf_counter()-began))
                pipe.send(dict(started=started,finished=time.perf_counter(),batches=batches,
                               raw_file_write_s=file_s,records=len(rows)))
            elif command == 'queries':
                barrier.wait(timeout=900)
                started = time.perf_counter()
                lo, hi = rows[0]['record_id'], rows[min(24,len(rows)-1)]['record_id']
                operations = [
                    ('equal',lambda: client.query_equal(schema,'record_id',rows[0]['record_id'])),
                    ('range',lambda: client.query_range(schema,'record_id',lo,hi)),
                    ('all_rows',lambda: client.query_sql('SELECT * FROM '+schema.table_name)),
                    ('aggregate',lambda: client.query_sql('SELECT count(*) AS n, sum(temperature_milli_c) AS total FROM '+schema.table_name)),
                ]
                samples, answers = [], {}
                for name, operation in operations:
                    began = time.perf_counter(); returned = operation(); elapsed = time.perf_counter()-began
                    samples.append(dict(name=name,seconds=elapsed,result_rows=len(returned) if isinstance(returned,list) else 1))
                    if mode == 'audit':
                        answers[name] = returned
                pipe.send(dict(started=started,finished=time.perf_counter(),samples=samples,answers=answers))
            elif command == 'access':
                pipe.send(test_access(client,schema,schemas,rows[0]))
            else:
                raise ValueError('unknown test command')
    except BaseException:
        pipe.send(dict(fatal=traceback.format_exc()))
    finally:
        if client is not None:
            client.close()
        pipe.close()


def receive(pipe):
    if not pipe.poll(900):
        raise TimeoutError('client test process did not respond within 900 seconds')
    value = pipe.recv()
    if 'fatal' in value:
        raise RuntimeError(value['fatal'])
    return value


def runtime_context(output, schemas, domains, dsn, namespace, mode, native):
    options = dict(output=output,schemas=schemas,domains=domains,passphrase=os.urandom(32),
                   clients={f'user{i+1}':[s] for i,s in enumerate(schemas)},
                   pg_dsn=dsn,pg_namespace=namespace,native=native)
    if mode == 'audit':
        options['host_argv'] = [sys.executable,'-B',str(Path(__file__).with_name('host_observer.py')),str(output/'host-observer.json')]
    if mode != 'diagnostic':
        return nullcontext(), options
    if native:
        raise ValueError('diagnostics require the actual Gramine Direct worker')
    from profile_runtime import diagnostic_launch
    @contextmanager
    def adaptation():
        with diagnostic_launch(output) as host_argv:
            options['host_argv'] = host_argv
            yield
    return adaptation(), options


def validate_answers(result, partitions, schemas, batch):
    checks = []
    def check(name, passed):
        checks.append(dict(name=name,passed=bool(passed)))
    for i, rows in enumerate(partitions):
        answers = result['queries'][i].pop('answers')
        def clean(values):
            return sorted(({k:v for k,v in row.items() if k != ROW_COLUMN} for row in values),key=lambda r:r['record_id'])
        check(f'user{i+1}/all_own_rows',clean(answers['all_rows']) == rows)
        check(f'user{i+1}/equal',clean(answers['equal']) == rows[:1])
        check(f'user{i+1}/range',clean(answers['range']) == rows[:25])
        check(f'user{i+1}/aggregate',answers['aggregate'] == dict(n=len(rows),total=sum(r['temperature_milli_c'] for r in rows)))
        check(f'user{i+1}/counter',result['status_before_attacks']['counters'][schemas[i].table_name] == (len(rows)+batch-1)//batch)
    check('host/exact_row_count',result['status_before_attacks']['host']['emm'] == sum(map(len,partitions)))
    check('protocol/no_pending',result['status_before_attacks']['pending_updates'] == 0)
    check('protocol/counters_consistent',not result['status_before_attacks']['counter_invariant_errors'])
    for i, access in enumerate(result['access']):
        for item in access['sdk']:
            check(f'user{i+1}/sdk_{item["operation"]}/{item["table"]}',item['denied'])
        for item in access['wire_queries']:
            check(f'user{i+1}/wire_no_foreign_rows/{item["table"]}',
                  item['rejected'] and item.get('error') == 'TableNotAuthorized' and item['returned_rows'] == 0)
        check(f'user{i+1}/no_identity_spoof',access['identity_field_rejected'])
        check(f'user{i+1}/wire_write_denied',access['wire_insert']['rejected']
              and access['wire_insert'].get('error') == 'TableNotAuthorized')
    check('access/no_foreign_write_side_effect',result['status_after_attacks']['host']['emm'] == result['status_before_attacks']['host']['emm'])
    check('access/no_counter_or_pending_side_effect',
          result['status_after_attacks']['counters'] == result['status_before_attacks']['counters']
          and result['status_after_attacks']['pending_updates'] == 0
          and not result['status_after_attacks']['counter_invariant_errors'])
    result['checks'] = checks
    result['validation_passed'] = all(c['passed'] for c in checks)


def run_once(args, rows, number):
    output = args.output/f'run{number}'
    output.mkdir(parents=True)
    schemas = [reference_schema(ocean_schema(f'private_argo_{i+1}')) for i in range(4)]
    domains = reference_domains(ocean_domains(0))
    partitions = [rows[i::4] for i in range(4)]
    context = mp.get_context('spawn')
    barrier = context.Barrier(5)
    children, pipes = [], []
    result = dict(completed=False,mode=args.mode,native=args.native,hardware_tee=False,
                  client_layout='four separate processes, four distinct table capabilities',batch=args.batch)
    with private_postgres() as (state,dsn):
        result['state_directory'] = str(state)
        adaptation, options = runtime_context(output/'runtime',schemas,domains,dsn,'multi_'+str(number),args.mode,args.native)
        with adaptation:
            runtime = DirectRuntime(**options)
        try:
            for i, schema in enumerate(schemas):
                client = runtime.client(f'user{i+1}')
                parent, child = context.Pipe()
                process = context.Process(target=client_process,args=(child,barrier,
                    client._channel._connection.socket,client.credential_bundle(),schema,schemas,partitions[i],
                    state/f'lake_user{i+1}',args.batch,args.mode))
                process.start(); child.close()
                children.append(process); pipes.append(parent)
            result['clients'] = [receive(p) for p in pipes]
            for command in ('upload','queries'):
                for pipe in pipes:
                    pipe.send(command)
                barrier.wait(timeout=900)
                values = [receive(p) for p in pipes]
                result[command] = values
                result[command+'_wall_s'] = max(v['finished'] for v in values)-min(v['started'] for v in values)
                result[command+'_start_spread_s'] = max(v['started'] for v in values)-min(v['started'] for v in values)
            if args.mode == 'audit':
                result['status_before_attacks'] = runtime.status()
                result['access'] = []
                for pipe in pipes:
                    pipe.send('access'); result['access'].append(receive(pipe))
                result['status_after_attacks'] = runtime.status()
                validate_answers(result,partitions,schemas,args.batch)
            for pipe in pipes:
                pipe.send('stop')
            result['client_profiles'] = [receive(p)['profile'] for p in pipes]
            for process in children:
                process.join(30)
                if process.exitcode != 0:
                    raise RuntimeError(f'client exited with {process.exitcode}')
            if args.mode == 'diagnostic':
                result['worker_profile'] = runtime.status()['test_diagnostic_timing']
            runtime.close()
            result.update(completed=True,rows_per_second=len(rows)/result['upload_wall_s'],
                          host_exit_code=runtime.host_process.returncode,worker_exit_code=runtime.process.returncode)
            if result['host_exit_code'] or result['worker_exit_code']:
                raise RuntimeError('runtime did not exit cleanly')
        except BaseException as exc:
            result['error'] = str(exc)
            raise
        finally:
            for process in children:
                if process.is_alive():
                    process.terminate(); process.join(10)
            for pipe in pipes:
                pipe.close()
            runtime.close(graceful=False)
            save(output/'result.json',result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--records',type=int,default=10000)
    parser.add_argument('--batch',type=int,default=128)
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--mode',choices=('timing','audit','diagnostic'),default='timing')
    parser.add_argument('--native',action='store_true',help='development smoke test only')
    args = parser.parse_args()
    if args.output.exists() or not 20 <= args.records <= 16384 or args.records % 4 or args.batch < 1 or args.repeats < 1:
        parser.error('new output directory, positive batch/repeats and records divisible by four required')
    args.output = args.output.resolve(); args.output.mkdir(parents=True)
    sources, rows, data = prepare_data(args.data_dir,args.records)
    # Input provenance is test evidence, never supplied to Host/Enclave as answers.
    save(args.output/'dataset.json',dict(data=data,sources=sources,
        partition='round-robin rows[i::4], no duplication',file_payload='private per-user JSONL export, encrypted before storage'))
    source_paths = list((ROOT/'project/dbshield').glob('*.py'))+list((ROOT/'project/primitive').glob('*.py'))+list((ROOT/'lake').glob('*.py'))
    source_paths += list((ROOT/'deploy/gramine').glob('*.py'))+[ROOT/'deploy/gramine/runtime.manifest.template']
    source_paths += [Path(__file__),Path(__file__).with_name('benchmark_support.py'),Path(__file__).with_name('profile_runtime.py')]
    hashes = {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in source_paths}
    save(args.output/'source-hashes.json',hashes)
    runs = []
    for number in range(1,args.repeats+1):
        result = run_once(args,rows,number); runs.append(result)
        print(json.dumps(dict(run=number,mode=args.mode,upload_s=result['upload_wall_s'],queries_s=result['queries_wall_s'],
                              validation_passed=result.get('validation_passed'))),flush=True)
    unchanged = all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==digest for p,digest in hashes.items())
    summary = dict(mode=args.mode,records=len(rows),users=4,per_user=len(rows)//4,batch=args.batch,repeats=len(runs),
        production_source_unchanged=unchanged,source_observations_sha256=data['selected_observations_sha256'],
        hardware_tee=False,concurrency='four client processes; existing global Enclave protocol lock preserved')
    for name in ('upload_wall_s','rows_per_second','queries_wall_s'):
        values = [r[name] for r in runs]
        summary[name] = dict(values=values,median=statistics.median(values),minimum=min(values),maximum=max(values))
    summary['validation_passed'] = all(r.get('validation_passed',True) for r in runs) if args.mode=='audit' else None
    save(args.output/'summary.json',summary)
    print(json.dumps(summary),flush=True)
    if not unchanged or summary['validation_passed'] is False:
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
