"""Measure one 128-row append to a populated table under real Gramine Direct.

Only test code: no protocol shortcuts, result caches, or production probes.
The outer clock includes encrypted Lake rows; the inner clock covers Client
insert through the committed P1/P2 response. Validation/checkpoint are untimed.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]
from argo_real_data import prepare_data, benchmark_domains
from benchmark_support import private_postgres
from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.rows import ROW_COLUMN, reference_domains, reference_schema
from lake.schema import ocean_schema

BATCH = 128


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--initial', type=int, default=65536)
    args = parser.parse_args()
    if args.output.exists() or args.initial < BATCH or args.initial % BATCH:
        parser.error('new output directory and positive initial multiple of 128 required')
    args.output.mkdir(parents=True)
    def save(name, value):
        (args.output / name).write_text(json.dumps(value, indent=2) + '\n')
    source_paths = [p for folder in ('project/dbshield', 'project/primitive', 'lake', 'deploy/gramine')
                    for p in (ROOT / folder).glob('*.py')]
    source_paths += [Path(__file__), Path(__file__).with_name('argo_real_data.py'),
                     Path(__file__).with_name('benchmark_support.py'), ROOT/'deploy/gramine/runtime.manifest.template']
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in source_paths}
    save('source-hashes.json', hashes)
    sources, rows, data = prepare_data(args.data_dir, args.initial + BATCH)
    save('dataset.json', dict(sources=sources, data=data))
    schema = reference_schema(ocean_schema('append_observations'))
    domains = reference_domains(benchmark_domains(len(rows)))
    result = dict(initial_rows=args.initial, append_rows=BATCH, batch=BATCH,
                  users=1, tables=1, hardware_tee=False,
                  lake_payload='authenticated encrypted original rows; no attached file',
                  queries_before_append=False)
    with private_postgres('dbshield-append-') as (state, dsn):
        runtime = DirectRuntime(output=state/'runtime', schemas=[schema],
                                clients={'A': [schema]}, domains=domains,
                                passphrase=os.urandom(32), pg_dsn=dsn,
                                pg_namespace='append_benchmark')
        try:
            result['processes'] = runtime.process_info()
            assert result['processes']['enclave']['gramine_pal']
            assert not result['processes']['host']['gramine_pal']
            client = runtime.client('A')
            lake = Lake(str(state/'lake'), os.urandom(32))
            lake.attach_session(client, [schema], domains)
            def ingest(batch):
                return lake.batch_ingest(schema.table_name, [(row, []) for row in batch],
                                         client=client, commit=False)
            start = time.perf_counter()
            for offset in range(0, args.initial, BATCH):
                ingest(rows[offset:offset+BATCH])
                if (offset+BATCH) % 8192 == 0:
                    print(json.dumps(dict(preloaded=offset+BATCH,
                                          elapsed_s=time.perf_counter()-start)), flush=True)
            result['preload_s'] = time.perf_counter()-start
            before = runtime.status()
            assert before['host']['emm'] == args.initial
            assert before['counters'][schema.table_name] == args.initial // BATCH
            # One clock pair around the existing API, scoped to this append only.
            original = client.insert
            def timed_insert(*a, **kw):
                begin = time.perf_counter()
                receipt = original(*a, **kw)
                result['dbshield_insert_s'] = time.perf_counter()-begin
                assert receipt.committed and receipt.updates == BATCH
                return receipt
            with patch.object(client, 'insert', side_effect=timed_insert):
                begin = time.perf_counter()
                ingest(rows[args.initial:])
                result['lake_and_dbshield_s'] = time.perf_counter()-begin
            after = runtime.status()
            result['before'], result['after'] = before, after
            assert after['host']['emm'] == len(rows)
            assert after['counters'][schema.table_name] == args.initial // BATCH + 1
            assert not after['pending_updates'] and not after['counter_invariant_errors']
            returned = client.query_sql('SELECT * FROM ' + schema.table_name)
            actual = [{k: v for k, v in row.items() if k != ROW_COLUMN} for row in returned]
            assert sorted(actual, key=lambda row: row['record_id']) == rows
            for row in returned:
                if row['record_id'] >= args.initial:
                    assert lake.rows.read(schema.table_id, row[ROW_COLUMN])['record'] == rows[row['record_id']]
            result['validation_passed'] = True
            runtime.stop(state/'checkpoint')
            result['checkpoint_saved'] = True
        finally:
            runtime.close(graceful=False)
            result['exit_codes'] = [runtime.host_process.returncode, runtime.process.returncode]
            result['production_source_unchanged'] = all(
                hashlib.sha256((ROOT/p).read_bytes()).hexdigest() == digest for p, digest in hashes.items())
            save('result.json', result)
    print(json.dumps(result), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
