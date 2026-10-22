"""External integration/scale driver. All plaintext oracles live in this file.

Uses real crypto, real Gramine Direct, real PostgreSQL and encrypted local Lake.
Runs two separate application processes with an encrypted checkpoint between
them. The private test cluster and Lake use a fresh Linux temporary directory.
No production module imports this file; no expected rows enter Host or Enclave.
"""
from pathlib import Path
import argparse
import collections
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT), str(ROOT / 'scripts')]
from deploy.gramine.runtime import DirectRuntime
from dbshield.domain import AttributeDomain
from dbshield.roles import Schema
from lake import Lake
from lake.rows import reference_schema, reference_domains, ROW_COLUMN
from lake.schema import ocean_schema, ocean_domains
from lake.lake import ObjectHandle, new_object_id
from lake.blobstore import LocalFileBlobStore
from ingest_argo import parse_nc, fixed


def save(path, document):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding='utf-8')


def source_hashes():
    paths = [ROOT/'deploy/gramine/runtime.py',ROOT/'deploy/gramine/runtime.manifest.template',
             ROOT/'scripts/ingest_argo.py',Path(__file__),Path(__file__).with_name('host_observer.py')]
    for directory in ('project/dbshield','project/primitive','lake'):
        paths.extend((ROOT/directory).rglob('*.py'))
    return {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def prepare_data(directory, count):
    sources, observations = [], []
    for index, path in enumerate(sorted(Path(directory).glob('*.nc'))):
        parsed = parse_nc(str(path), index)
        sources.append(dict(path=str(path), filename=path.name, bytes=path.stat().st_size,
                            sha256=hashlib.sha256(path.read_bytes()).hexdigest(), valid=parsed['n_ok']))
        observations.extend(parsed['obs'])
    if not observations:
        raise ValueError('No valid Argo observations')
    if count > 16384 or count < 20:
        raise ValueError('Use 20..16384 records for the existing ocean ID domain')
    base = min(o['unix_s'] for o in observations)
    rows = []
    for index in range(count):
        obs = observations[index % len(observations)]
        rows.append(dict(record_id=index, timestamp_s=int(obs['unix_s'] - base),
                         depth_cm=fixed(obs['pres_dbar'], 100),
                         temperature_milli_c=fixed(obs['temp_c'], 1000), station_id=int(obs['file_idx'])))
    return sources, rows, dict(original_valid_observations=len(observations), records=count,
        distinct_original_observations_used=min(count, len(observations)),
        repeated_observation_rows=max(0, count-len(observations)),
        expansion='cyclic repetition with distinct record_id' if count > len(observations) else 'none',
        timestamp_origin_unix_s=base,
        pressure_encoding='PRES dbar * 100, retained legacy depth_cm column; no pressure-to-depth conversion',
        temperature_encoding='TEMP degrees C * 1000; existing fixed() rounding')


class Checks:
    def __init__(self, path):
        self.path, self.items = path, []

    def verify(self, name, condition, **detail):
        item = dict(name=name, passed=bool(condition), **detail)
        self.items.append(item)
        save(self.path, self.items)
        if not condition:
            raise AssertionError(name + ': ' + json.dumps(detail))


def query_checks(runtime, lake, client, schema, expected, checks, label, complete=True):
    before = runtime.status()
    timings = []

    def query(name, call, want, *, rows=False):
        started = time.perf_counter()
        actual = call()
        elapsed = time.perf_counter() - started
        if name == 'all_rows':
            locators = [r.get(ROW_COLUMN) for r in actual]
            checks.verify(label + '/all_Lake_locators_valid_unique',
                all(type(v) is int and 0 < v < (1 << 63) for v in locators)
                and len(set(locators)) == len(expected))
        if rows:
            actual = [{k: v for k, v in r.items() if k != ROW_COLUMN} for r in actual]
            actual = sorted(actual, key=lambda r: r['record_id'])
            want = sorted(want, key=lambda r: r['record_id'])
        checks.verify(label + '/' + name, actual == want,
                      rows=len(actual) if isinstance(actual, list) else None, seconds=round(elapsed, 6))
        timings.append(dict(name=name, seconds=elapsed, result_rows=len(actual) if isinstance(actual, list) else 1))
        return actual

    table = schema.table_name
    query('equal_first', lambda: client.query_equal(schema, 'record_id', 0), expected[:1], rows=True)
    query('equal_last', lambda: client.query_equal(schema, 'record_id', expected[-1]['record_id']), expected[-1:], rows=True)
    query('missing_key', lambda: client.query_equal(schema, 'record_id', 16383),
          [r for r in expected if r['record_id'] == 16383], rows=True)
    query('inclusive_range', lambda: client.query_range(schema, 'record_id', 3, 17),
          [r for r in expected if 3 <= r['record_id'] <= 17], rows=True)
    query('repeat_range', lambda: client.query_range(schema, 'record_id', 3, 17),
          [r for r in expected if 3 <= r['record_id'] <= 17], rows=True)
    query('all_rows', lambda: client.query_sql('SELECT * FROM ' + table), expected, rows=True)
    temperatures = [r['temperature_milli_c'] for r in expected]
    query('aggregate_count_sum_avg_min_max', lambda: client.query_sql(
        'SELECT count(*) AS n, sum(temperature_milli_c) AS total, avg(temperature_milli_c) AS mean, '
        'min(temperature_milli_c) AS minimum, max(temperature_milli_c) AS maximum FROM ' + table),
        dict(n=len(expected), total=sum(temperatures), mean=sum(temperatures)/len(temperatures),
             minimum=min(temperatures), maximum=max(temperatures)))
    if complete:
        lo, hi = sorted(r['depth_cm'] for r in expected)[len(expected)//4], sorted(r['depth_cm'] for r in expected)[len(expected)//2]
        query('pressure_range', lambda: client.query_range(schema, 'depth_cm', lo, hi),
              [r for r in expected if lo <= r['depth_cm'] <= hi], rows=True)
        temperature = temperatures[len(temperatures)//3]
        query('and_predicates', lambda: client.query_sql(
            f'SELECT * FROM {table} WHERE depth_cm BETWEEN {lo} AND {hi} AND temperature_milli_c >= {temperature}'),
            [r for r in expected if lo <= r['depth_cm'] <= hi and r['temperature_milli_c'] >= temperature], rows=True)
        query('projection', lambda: client.query_sql(
            f'SELECT record_id, temperature_milli_c FROM {table} WHERE record_id BETWEEN 3 AND 17'),
            [{k: r[k] for k in ('record_id','temperature_milli_c')} for r in expected if 3 <= r['record_id'] <= 17], rows=True)
        query('empty_temperature_range', lambda: client.query_range(schema, 'temperature_milli_c', -5000, -4900),
            [r for r in expected if -5000 <= r['temperature_milli_c'] <= -4900], rows=True)
        groups = collections.defaultdict(list)
        for row in expected:
            groups[row['station_id']].append(row['temperature_milli_c'])
        wanted = [dict(station_id=s, n=len(v), total=sum(v)) for s, v in sorted(groups.items())]
        query('group_by', lambda: sorted(client.query_sql(
            f'SELECT station_id, count(*) AS n, sum(temperature_milli_c) AS total FROM {table} GROUP BY station_id'),
            key=lambda r: r['station_id']), wanted)
        query('distinct', lambda: sorted(client.query_sql(f'SELECT DISTINCT station_id FROM {table}'), key=lambda r: r['station_id']),
            [dict(station_id=s) for s in sorted(groups)])
    after = runtime.status()
    checks.verify(label + '/query_preserves_update_counter', before['counters'] == after['counters'])
    checks.verify(label + '/counter_invariant', not after['counter_invariant_errors'])
    checks.verify(label + '/no_pending_plaintext', after['pending_updates'] == 0)
    checks.verify(label + '/no_legacy_host_maps', after['host']['edb_rows'] == 0 and after['host']['index_keys'] == 0)
    return timings


def unsupported_checks(runtime, client, schema, checks):
    from dbshield import p1p2
    from dbshield.split import _slots_from_wire, _slots_to_wire
    from primitive.sme import SMERecipients
    from types import SimpleNamespace
    before = runtime.status()
    for verb in ('UPDATE', 'DELETE'):
        sql = (f'UPDATE {schema.table_name} SET temperature_milli_c = 123 WHERE record_id = 0'
               if verb == 'UPDATE' else f'DELETE FROM {schema.table_name} WHERE record_id = 0')
        try:
            client.query_sql(sql)
        except ValueError as exc:
            checks.verify('unsupported/' + verb + '_SQL_rejected', True, reason=str(exc))
        else:
            checks.verify('unsupported/' + verb + '_SQL_rejected', False)
    # Bypass only the SDK parser to confirm real Enclave rejects non-add P1.
    for operation in ('update', 'del'):
        public = client._channel.call('counter_state')
        counter = SimpleNamespace(ct_db=_slots_from_wire(public['ct_db']), recipients=SMERecipients(
            {bytes.fromhex(t): bytes.fromhex(k) for t, k in public['public_keys'].items()}, key_epoch=public['key_epoch']))
        request = p1p2.client_submit_p1(client._resolve(schema), SimpleNamespace(_pt=SimpleNamespace(sme_counter_host=counter)),
            dict(record_id=0, timestamp_s=0, depth_cm=0, temperature_milli_c=123, station_id=0, lake_row_id=1))
        message = dict(seq_u=request.seq_u, table_id=request.table_id.hex(), record=request.record,
            record_id=request.record_id.hex(), op=operation, rho=request.rho.hex(), ct_shifted=_slots_to_wire(request.ct_shifted))
        try:
            client._channel.call('insert_batch', requests=[message])
        except p1p2.P1P2Error as exc:
            checks.verify('unsupported/' + operation + '_Enclave_rejected', 'deferred' in str(exc), reason=str(exc))
        else:
            checks.verify('unsupported/' + operation + '_Enclave_rejected', False)
    after = runtime.status()
    checks.verify('unsupported/no_counter_or_row_mutation', before['counters'] == after['counters']
                  and before['host']['emm'] == after['host']['emm'] and after['pending_updates'] == 0)


def scan_storage(dsn, namespace, lake_root, sources, client, checks):
    import psycopg2
    # External scanner compares known inputs with stored bytes. Markers never
    # enter Host request handling, query evaluation, or the project's modules.
    markers = {('source_' + str(i)): Path(s['path']).read_bytes()[64:128] for i, s in enumerate(sources)}
    markers = {k: v for k, v in markers.items() if len(set(v)) >= 8}
    markers['record_json'] = b'"temperature_milli_c":'
    for i, node in enumerate(client._cap.ck.nodes):
        markers['client_capability_' + str(i)] = node.seed
    hits = {k: False for k in markers}
    def scan(data):
        for key, value in markers.items():
            hits[key] |= value in data or value.hex().encode() in data
    with psycopg2.connect(dsn) as connection:
        with connection.cursor() as cursor:
            # Namespace generated by this test, never user SQL.
            cursor.execute('SET search_path TO "' + namespace + '"')
            for table, columns in [('edb_blocks','addr,block'),('emm','u,e'),('edb_rows','label,e')]:
                cursor.execute('SELECT ' + columns + ' FROM ' + table)
                while True:
                    values = cursor.fetchmany(2000)
                    if not values:
                        break
                    for row in values:
                        for value in row:
                            scan(bytes(value))
    files = 0
    for path in Path(lake_root).rglob('*'):
        if path.is_file():
            scan(path.read_bytes())
            files += 1
    checks.verify('visibility/known_plaintext_and_client_key_not_in_storage', not any(hits.values()),
                  marker_hits=hits, lake_files_scanned=files)
    return dict(marker_hits=hits, lake_files_scanned=files, formal_security_proof=False,
                remaining_visibility=['ciphertext size', 'operation/access patterns', 'Lake storage row/object addresses'])


def phase(args):
    output = args.output / ('phase' + str(args.phase))
    output.mkdir(parents=True, exist_ok=True)
    checks = Checks(output / 'checks.json')
    sources, rows, data_info = prepare_data(args.data_dir, args.records)
    schema = reference_schema(ocean_schema('direct_argo'))
    domains = reference_domains(ocean_domains(0))
    passphrase = bytes.fromhex(os.environ['DBSHIELD_SCALE_PASSPHRASE'])
    namespace = os.environ['DBSHIELD_SCALE_NAMESPACE']
    dsn = os.environ['DBSHIELD_PG_DSN']
    append = max(1, args.records//20)
    initial = args.records - 2*append
    split = args.records-append
    checkpoint = args.state / 'checkpoint'
    observer_path = output / 'host-observer.json'
    runtime = DirectRuntime(output=output / 'runtime', passphrase=passphrase,
        schemas=[schema], clients={'reader':[schema]}, domains=domains,
        pg_dsn=dsn, pg_namespace=namespace, checkpoint=checkpoint if args.phase==2 else None,
        native=args.native, host_argv=[sys.executable,'-B',str(Path(__file__).with_name('host_observer.py')),str(observer_path)])
    started = time.perf_counter()
    result = dict(phase=args.phase, data=data_info, timings={}, batches=[], queries=[], process=runtime.process_info())
    try:
        checks.verify('process/Enclave_backend', result['process']['enclave']['gramine_pal'] == (not args.native))
        checks.verify('process/Host_native', not result['process']['host']['gramine_pal'])
        client = runtime.client('reader')
        lake = Lake(str(args.state / 'lake'), passphrase)
        lake.attach_session(client,[schema],domains)
        checks.verify('client/no_Enclave_or_Host_reference',
            set(vars(client)) == {'client_id','_cap','_views','_seq_holder','_channel'}
            and all(ds.enclave is None and ds.host is None for ds in lake.datasets.values()))
        handles = {}
        if args.phase == 1:
            upload_started = time.perf_counter()
            for index, source in enumerate(sources):
                oid = new_object_id()
                key = LocalFileBlobStore.make_key(schema.table_id,oid,1)
                lake.blobs.put_bytes(key,Path(source['path']).read_bytes())
                handles[index] = ObjectHandle(oid,1,b'',source['bytes'])
            result['timings']['raw_file_encrypt_write_s'] = time.perf_counter()-upload_started
            result['raw_file_bytes'] = sum(s['bytes'] for s in sources)
            result['raw_file_count'] = len(sources)
        else:
            # Recover object references through actual DB queries. No persisted
            # test row->object mapping is used to reconnect the application.
            result['queries'] += query_checks(runtime,lake,client,schema,rows[:split],checks,'restart',complete=False)
            for station in sorted({r['station_id'] for r in rows}):
                original = next(r for r in rows[:split] if r['station_id']==station)
                found = lake.query(schema.table_name,'record_id','eq',original['record_id'],client=client)
                obj = found[0]['objects'][0]
                handles[station] = ObjectHandle(bytes.fromhex(obj['object_id']),obj['version'],b'',obj['plaintext_len'])

        def ingest(start, stop, label):
            from unittest.mock import patch
            phase_started = time.perf_counter()
            for left in range(start,stop,args.batch):
                right = min(left+args.batch,stop)
                before = runtime.status()
                previous = json.loads(observer_path.read_text())['operations'].get('search',0)
                original_insert = client.insert
                observed_lake_rows = 0
                def observe_then_submit(table, records):
                    nonlocal observed_lake_rows
                    # Observe the actual call boundary. Do not replace results
                    # or hand expected rows to any production component.
                    for row in records:
                        objects = lake.rows.get(schema.table_id,row[ROW_COLUMN])
                        if not objects or any(not lake.blobs.exists(LocalFileBlobStore.make_key(
                            schema.table_id,bytes.fromhex(o['object_id']),o['version'])) for o in objects):
                            raise AssertionError('Lake ciphertext/reference missing before DBShield INSERT')
                        observed_lake_rows += 1
                    return original_insert(table,records)
                tick = time.perf_counter()
                with patch.object(client,'insert',side_effect=observe_then_submit):
                    receipt = lake.batch_ingest(schema.table_name,[(r,[handles[r['station_id']]]) for r in rows[left:right]],
                                                client=client,commit=False)
                elapsed = time.perf_counter()-tick
                after = runtime.status()
                observed = json.loads(observer_path.read_text())
                checks.verify(label + f'/batch_{left}_{right}', receipt['records']==right-left
                    and receipt['p2_updates']==right-left and after['host']['emm']==right
                    and after['counters'][schema.table_name]==before['counters'][schema.table_name]+1
                    and not after['counter_invariant_errors'] and after['pending_updates']==0)
                checks.verify(label + f'/no_insert_search_{left}', observed['operations'].get('search',0)==previous)
                checks.verify(label + f'/encrypted_Lake_before_DBShield_{left}',observed_lake_rows==right-left)
                result['batches'].append(dict(label=label,start=left,stop=right,records=right-left,
                                             seconds=elapsed,rows_per_second=(right-left)/elapsed,
                                             counter=after['counters'][schema.table_name]))
                print(json.dumps(dict(stage=label,committed=right,total=args.records,seconds=round(elapsed,3))),flush=True)
                save(output / 'progress.json',result)
            result['timings'][label+'_s'] = time.perf_counter()-phase_started

        if args.phase==1:
            ingest(0,initial,'initial_insert')
            result['queries'] += query_checks(runtime,lake,client,schema,rows[:initial],checks,'before_update')
            ingest(initial,split,'append_after_queries')
            result['queries'] += query_checks(runtime,lake,client,schema,rows[:split],checks,'after_update',complete=False)
        else:
            ingest(split,args.records,'append_after_restart')
            result['queries'] += query_checks(runtime,lake,client,schema,rows,checks,'final')
            unsupported_checks(runtime,client,schema,checks)
            query_checks(runtime,lake,client,schema,rows,checks,'after_rejected_update',complete=False)
        expected = rows[:split] if args.phase==1 else rows
        # One original file per station; full retrieval includes DB authorization,
        # encrypted reference lookup, AEAD and SHA-256 comparison.
        verify_started = time.perf_counter()
        for station in sorted({r['station_id'] for r in expected}):
            wanted = next(r for r in expected if r['station_id']==station)
            found = lake.query(schema.table_name,'record_id','eq',wanted['record_id'],client=client)
            checks.verify(f'file/{station}/metadata',found[0]['metadata']==wanted)
            obj = found[0]['objects'][0]
            raw = lake.get_object(schema.table_name,obj['object_id'],version=obj['version'],
                                  lake_row_id=found[0]['lake_row_id'],client=client)
            checks.verify(f'file/{station}/sha256',hashlib.sha256(raw).hexdigest()==sources[station]['sha256'])
        result['timings']['file_retrieval_s'] = time.perf_counter()-verify_started
        result['status'] = runtime.status()
        tick = time.perf_counter()
        runtime.checkpoint(checkpoint)
        result['timings']['checkpoint_s'] = time.perf_counter()-tick
        if args.phase==2:
            result['visibility'] = scan_storage(dsn,namespace,args.state/'lake',sources,client,checks)
        observer = json.loads(observer_path.read_text())
        checks.verify('visibility/no_private_query_or_record_fields_in_host_rpc',not observer['forbidden_plaintext_fields'])
        checks.verify('visibility/no_pending_or_extra_row_index_maps', result['status']['pending_updates']==0
            and result['status']['host']['edb_rows']==0 and result['status']['host']['index_keys']==0)
        result.update(ok=True, checks=len(checks.items), seconds=time.perf_counter()-started)
    except BaseException as exc:
        result.update(ok=False,error=type(exc).__name__+': '+str(exc),seconds=time.perf_counter()-started)
        save(output/'result.json',result)
        runtime.close(graceful=False)
        raise
    else:
        runtime.close()
        result['clean_process_exit'] = runtime.process.returncode==0 and runtime.host_process.returncode==0
        if not result['clean_process_exit']:
            result['ok'] = False
        save(output/'result.json',result)
    return 0


def launch(args):
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError('output must be new or empty; previous evidence is never overwritten')
    args.output.mkdir(parents=True,exist_ok=True)
    sources, rows, data_info = prepare_data(args.data_dir,args.records)
    save(args.output/'dataset.json',dict(**data_info,sources=sources))
    # Linux local ext4 storage: no modification of the user's running PG server.
    state = Path(tempfile.mkdtemp(prefix='dbshield-scale-',dir='/tmp'))
    binary = Path(subprocess.check_output(['pg_config','--bindir'],text=True).strip())
    cluster = state/'pgdata'
    env = dict(os.environ,DBSHIELD_SCALE_PASSPHRASE=os.urandom(32).hex(),
               DBSHIELD_SCALE_NAMESPACE='scale_'+uuid.uuid4().hex[:16],PYTHONDONTWRITEBYTECODE='1',PYTHONUNBUFFERED='1')
    port = 55432  # Unix socket is inside this new private 0700 directory.
    env['DBSHIELD_PG_DSN'] = f'host={state} port={port} dbname=postgres user={os.environ.get("USER","lenovo")}'
    subprocess.run([str(binary/'initdb'),'-D',str(cluster),'--auth-local=peer','--auth-host=reject','--no-locale'],
                   check=True,stdout=(args.output/'pg-init.log').open('w'),stderr=subprocess.STDOUT)
    subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'-l',str(state/'postgres.log'),'-o',
                    f"-k {state} -p {port} -c listen_addresses=''",'-w','start'],check=True)
    began = time.perf_counter()
    summary = dict(ok=False,records=args.records,batch_size=args.batch,data=data_info,state_directory=str(state),
                   database='real isolated PostgreSQL',mode='native' if args.native else 'gramine-direct',
                   hardware_tee=False,sql_update_supported=False,platform=platform.platform(),
                   source_files_separate_from_test_oracle=True,source_sha256=source_hashes())
    try:
        for number in (1,2):
            argv = [sys.executable,'-B',str(Path(__file__).resolve()),'--phase',str(number),'--state',str(state),
                    '--output',str(args.output),'--data-dir',str(args.data_dir),'--records',str(args.records),'--batch',str(args.batch)]
            if args.native:
                argv.append('--native')
            with (args.output/f'phase{number}.log').open('w') as log:
                process = subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
                print(json.dumps(dict(phase=number,pid=process.pid,state=str(state),output=str(args.output))),flush=True)
                code = process.wait()
            if code:
                raise RuntimeError(f'phase {number} exited {code}; see phase{number}.log')
        one=json.loads((args.output/'phase1/result.json').read_text())
        two=json.loads((args.output/'phase2/result.json').read_text())
        summary['independent_application_restart'] = one['process']['manager_pid']!=two['process']['manager_pid']
        summary['all_processes_restarted'] = all(one['process'][role]['pid']!=two['process'][role]['pid'] for role in ('host','enclave'))
        summary['phases'] = [one,two]
        summary['checks_passed'] = one['checks']+two['checks']
        summary['source_unchanged_during_run'] = summary['source_sha256']==source_hashes()
        if not summary['source_unchanged_during_run']:
            raise RuntimeError('source files changed during the test run')
        summary['ok'] = one['ok'] and two['ok'] and summary['independent_application_restart'] and summary['all_processes_restarted']
    except BaseException as exc:
        summary['error']=type(exc).__name__+': '+str(exc)
        raise
    finally:
        summary['seconds']=time.perf_counter()-began
        save(args.output/'result.json',summary)
        subprocess.run([str(binary/'pg_ctl'),'-D',str(cluster),'-m','fast','-w','stop'],check=True)
        shutil.copy2(state/'postgres.log',args.output/'postgres.log')
        # Keep encrypted state and stopped PG files for inspection. Passphrase
        # remains memory-only in this test run, not bundled in evidence.
        print(json.dumps(dict(ok=summary['ok'],seconds=round(summary['seconds'],3),output=str(args.output))),flush=True)
    return 0


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--records',type=int,default=10000)
    parser.add_argument('--batch',type=int,default=250)
    parser.add_argument('--native',action='store_true')
    parser.add_argument('--phase',type=int,choices=(1,2))
    parser.add_argument('--state',type=Path)
    args=parser.parse_args()
    args.output=args.output.resolve()
    args.data_dir=args.data_dir.resolve()
    if args.batch<1:
        parser.error('--batch must be positive')
    return phase(args) if args.phase else launch(args)


if __name__=='__main__':
    raise SystemExit(main())
