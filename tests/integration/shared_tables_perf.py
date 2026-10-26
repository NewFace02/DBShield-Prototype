"""CSV/Direct benchmark: A=T1..T4, B=T1,T2, C=T3, D=T4. Test code only."""
import argparse
from contextlib import nullcontext
import csv
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import sys
import time
import traceback
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'project')]
from argo_real_data import prepare_data, benchmark_domains
from benchmark_support import private_postgres
from multiuser_perf import save, receive
from deploy.gramine.runtime import DirectRuntime, client_from_bundle
from dbshield.channel import ClientChannel, _JsonConnection
from dbshield.cprf_adapter import TableNotAuthorized
from lake import Lake
from lake.rows import ROW_COLUMN
from lake.tabular import parse_template, csv_batches

GRANTS = {'A': ['table1','table2','table3','table4'], 'B': ['table1','table2'],
          'C': ['table3'], 'D': ['table4']}


def digest(rows):
    rows = sorted(({k:v for k,v in r.items() if k != ROW_COLUMN} for r in rows),
                  key=lambda r:r['record_id'])
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def client_worker(pipe, barrier, sock, bundle, template, jobs, lake_roots, passwords,
                  query_specs, mode, concurrency, batch_size):
    client = None
    try:
        client = client_from_bundle(bundle, ClientChannel(_JsonConnection(sock)))
        schemas, domains, grants = parse_template(template)
        apps = {}
        for name in GRANTS[client.client_id]:
            app = Lake(lake_roots[name], passwords[name])
            app.attach_session(client, [schemas[name]], domains)
            apps[name] = app
        timing = None
        if mode == 'diagnostic':
            from benchmark_support import Timings
            from profile_runtime import install_client
            timing = Timings(); install_client(timing)
        pipe.send(dict(ready=True, pid=os.getpid(), tables=list(apps)))
        while True:
            command = pipe.recv()
            if command == 'upload':
                barrier.wait(timeout=1800)
                started = time.perf_counter()
                tables = []
                for name, path in jobs:
                    began = time.perf_counter()
                    schema = schemas[name]
                    count = batches = 0
                    with open(path, encoding='utf-8-sig', newline='') as source:
                        for _ in csv_batches(source, schema, domains[schema.table_id], batch_size): pass
                        source.seek(0)
                        for batch in csv_batches(source, schema, domains[schema.table_id], batch_size):
                            apps[name].batch_ingest(name, batch, client=client, commit=False)
                            count += len(batch); batches += 1
                    tables.append(dict(table=name, records=count, batches=batches,
                                       seconds=time.perf_counter()-began))
                pipe.send(dict(started=started, finished=time.perf_counter(), tables=tables))
            elif command == 'queries':
                if concurrency == 4: barrier.wait(timeout=1800)
                started = time.perf_counter()
                samples, answers = [], []
                for name in apps:
                    schema = schemas[name]; spec = query_specs[name]
                    operations = [
                        ('equal', lambda: client.query_equal(schema, 'record_id', spec['lo'])),
                        ('range', lambda: client.query_range(schema, 'record_id', spec['lo'], spec['hi'])),
                        ('all_rows', lambda: client.query_sql('SELECT * FROM '+name)),
                        ('aggregate', lambda: client.query_sql('SELECT count(*) AS n, sum(temperature_milli_c) AS total FROM '+name)),
                    ]
                    for kind, operation in operations:
                        began = time.perf_counter(); answer = operation(); elapsed = time.perf_counter()-began
                        samples.append(dict(table=name, name=kind, seconds=elapsed, seq_u=client.seq_u))
                        answers.append(answer)
                finished = time.perf_counter()
                # Correctness work happens after both request and whole-phase timers stop.
                for sample, answer in zip(samples, answers):
                    sample.update(result_rows=len(answer) if isinstance(answer,list) else 1,
                                  result=digest(answer) if isinstance(answer,list) else answer)
                del answers, answer
                pipe.send(dict(started=started, finished=finished, samples=samples))
            elif command == 'access':
                checks = []
                def check(name, passed): checks.append(dict(name=name, passed=bool(passed)))
                for name, app in apps.items():
                    answer = app.query(name, 'record_id', 'eq', query_specs[name]['lo'])
                    check('lake_original/'+name, len(answer)==1 and
                          digest([answer[0]['metadata']])==query_specs[name]['equal'])
                denied = [s for n,s in schemas.items() if n not in apps]
                if denied:
                    other = denied[0]; own = next(iter(apps)); schema = schemas[own]
                    example = {c:d.lo for c,d in domains[schema.table_id].items()}
                    example[ROW_COLUMN] = 1
                    for kind in ('query', 'insert'):
                        try:
                            if kind == 'query': client.query_equal(other, 'record_id', 0)
                            else: client.insert(other, [example])
                        except TableNotAuthorized: rejected = True
                        else: rejected = False
                        check('sdk_denied/'+kind, rejected)
                        call = client._channel.call
                        def redirect(op, **payload):
                            if op == 'query': payload['table_id'] = other.table_id.hex()
                            if op == 'insert_batch':
                                for request in payload['requests']: request['table_id'] = other.table_id.hex()
                            return call(op, **payload)
                        try:
                            with patch.object(client._channel, 'call', side_effect=redirect):
                                if kind == 'query': client.query_equal(schema, 'record_id', query_specs[own]['lo'])
                                else: client.insert(schema, [example])
                        except TableNotAuthorized: rejected = True
                        else: rejected = False
                        check('server_denied/'+kind, rejected)
                pipe.send(checks)
            elif command == 'stop':
                pipe.send(timing.report() if timing else {})
                break
            else: raise ValueError('unknown test command')
    except BaseException:
        pipe.send(dict(fatal=traceback.format_exc()))
    finally:
        if client is not None: client.close()
        pipe.close()


def run(args, rows):
    output = args.output
    output.mkdir(parents=True)
    columns = [dict(name=c, type='integer', min=d.lo, max=d.hi) for c,d in benchmark_domains(len(rows)).items()]
    template = dict(tables=[dict(name='table'+str(i), primary_key='record_id', columns=columns)
                           for i in range(1,5)], clients=GRANTS)
    save(output/'template.json', template)
    schemas, domains, grants = parse_template(template)
    jobs, expected, cursor = {}, {name:[] for name in schemas}, 0
    for user, names in GRANTS.items():
        jobs[user] = []
        count = len(rows)//4//len(names)
        for name in names:
            selected = rows[cursor:cursor+count]; cursor += count
            expected[name].extend(selected)
            path = output/f'{user}-{name}.csv'
            with path.open('w', encoding='utf-8', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(selected)
            jobs[user].append((name,str(path)))
    if cursor != len(rows): raise ValueError('workload partition lost rows')
    specs = {}
    for name, data in expected.items():
        data.sort(key=lambda r:r['record_id'])
        specs[name] = dict(lo=data[0]['record_id'], hi=data[min(24,len(data)-1)]['record_id'],
                          equal=digest(data[:1]), range=digest(data[:25]), all_rows=digest(data),
                          aggregate=dict(n=len(data),total=sum(r['temperature_milli_c'] for r in data)))
    paths = [p for folder in ('project/dbshield','project/primitive','lake','deploy/gramine')
             for p in (ROOT/folder).glob('*.py')]+[Path(__file__),ROOT/'scripts/table_input.py']
    hashes = {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    save(output/'source-hashes.json', hashes)
    result = dict(completed=False, mode=args.mode, records=len(rows), batch=args.batch,
                  query_concurrency=args.query_concurrency, hardware_tee=False, grants=GRANTS,
                  table_rows={n:len(v) for n,v in expected.items()}, query_count=32)
    context = mp.get_context('spawn'); barrier = context.Barrier(5)
    children, pipes = [], []
    with private_postgres('dbshield-shared-') as (state, dsn):
        result['state_directory'] = str(state)
        passwords = {name:os.urandom(32) for name in schemas}
        lake_roots = {name:str(state/'lake'/name) for name in schemas}
        # Initialize table keys before clients start. Concurrent clients share no plaintext map.
        for name in schemas: Lake(lake_roots[name], passwords[name])
        options = dict(output=output/'runtime', passphrase=os.urandom(32), schemas=list(schemas.values()),
                       clients=grants, domains=domains, pg_dsn=dsn, pg_namespace='shared')
        adaptation = nullcontext()
        if args.mode == 'diagnostic':
            from profile_runtime import diagnostic_launch
            adaptation = diagnostic_launch(output/'runtime')
        with adaptation as host_argv:
            if host_argv: options['host_argv'] = host_argv
            runtime = DirectRuntime(**options)
        try:
            result['processes'] = runtime.process_info()
            for user, names in GRANTS.items():
                client = runtime.client(user)
                parent, child = context.Pipe()
                process = context.Process(target=client_worker,args=(child,barrier,
                    client._channel._connection.socket, client.credential_bundle(), template, jobs[user],
                    {n:lake_roots[n] for n in names}, {n:passwords[n] for n in names},
                    {n:specs[n] for n in names}, args.mode,args.query_concurrency,args.batch))
                process.start(); child.close(); children.append(process); pipes.append(parent)
            result['clients'] = [receive(p) for p in pipes]
            for command in ('upload','queries'):
                if command == 'queries' and args.query_concurrency == 1:
                    values = []
                    for pipe in pipes: pipe.send(command); values.append(receive(pipe))
                else:
                    for pipe in pipes: pipe.send(command)
                    barrier.wait(timeout=1800)
                    values = [receive(p) for p in pipes]
                result[command] = values
                result[command+'_wall_s'] = max(v['finished'] for v in values)-min(v['started'] for v in values)
                result[command+'_status'] = runtime.status()
                print(json.dumps(dict(stage=command, seconds=result[command+'_wall_s'])),flush=True)
            result['checks'] = []
            for user, queries in zip(GRANTS, result['queries']):
                for sample in queries['samples']:
                    result['checks'].append(dict(name=user+'/'+sample['table']+'/'+sample['name'],
                        passed=sample['result']==specs[sample['table']][sample['name']]))
            if args.mode == 'diagnostic':
                measured = {(v['client_id'],v['seq_u']):v for v in result['queries_status']['test_query_timings']}
                for user, queries in zip(GRANTS, result['queries']):
                    for sample in queries['samples']:
                        span = measured[(user,sample['seq_u'])]
                        sample.update(wait_s=span['wait_s'], service_s=span['service_s'])
                        sample['outside_lock_s'] = sample['seconds']-span['wait_s']-span['service_s']
                        if not span['succeeded'] or sample['outside_lock_s'] < -0.001:
                            raise RuntimeError('invalid query timing')
            for user, pipe in zip(GRANTS,pipes):
                pipe.send('access')
                result['checks'].extend(dict(name=user+'/'+c['name'],passed=c['passed']) for c in receive(pipe))
            after = runtime.status()
            expected_counters = {n:sum(t['batches'] for upload in result['upload'] for t in upload['tables']
                                       if t['table']==n) for n in schemas}
            result['checks'].append(dict(name='protocol/counters_rows_and_no_pending', passed=(
                after['counters']==expected_counters and after['host']['emm']==len(rows)
                and after['pending_updates']==0 and not after['counter_invariant_errors'])))
            for pipe in pipes: pipe.send('stop')
            result['client_profiles'] = [receive(p) for p in pipes]
            for child in children:
                child.join(30)
                if child.exitcode != 0: raise RuntimeError('client process failed')
            runtime.close()
            result['exit_codes'] = [runtime.host_process.returncode, runtime.process.returncode]
            result['production_source_unchanged'] = all(hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h for p,h in hashes.items())
            result.update(completed=True, rows_per_second=len(rows)/result['upload_wall_s'],
                          validation_passed=all(c['passed'] for c in result['checks']))
            if any(result['exit_codes']) or not result['production_source_unchanged'] or not result['validation_passed']:
                raise RuntimeError('benchmark verification failed')
        except BaseException:
            result['error'] = traceback.format_exc()
            raise
        finally:
            for child in children:
                if child.is_alive(): child.terminate(); child.join(10)
            for pipe in pipes: pipe.close()
            runtime.close(graceful=False)
            save(output/'result.json',result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--records',type=int,default=65536)
    parser.add_argument('--batch',type=int,default=128)
    parser.add_argument('--mode',choices=('timing','diagnostic'),default='timing')
    parser.add_argument('--query-concurrency',type=int,choices=(1,4),default=4)
    args = parser.parse_args()
    args.output = args.output.resolve()
    if args.output.exists() or args.records % 16 or args.batch <= 0:
        parser.error('new output directory, rows divisible by 16 and positive batch required')
    sources, rows, data = prepare_data(args.data_dir,args.records)
    result = run(args,rows)
    save(args.output/'dataset.json', dict(data=data,sources=sources,partition='disjoint contiguous chunks; no duplication'))
    print(json.dumps({k:result[k] for k in ('completed','upload_wall_s','queries_wall_s','rows_per_second','validation_passed')}),flush=True)
