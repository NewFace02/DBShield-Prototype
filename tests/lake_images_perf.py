"""Distinct real images through Lake, PostgreSQL and Gramine Direct; no OCR."""
from pathlib import Path
from contextlib import closing
import argparse
import hashlib
import json
import os
import shutil
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]
from benchmark_support import private_postgres
from deploy.gramine.runtime import DirectRuntime
from dbshield.cprf_adapter import TableNotAuthorized
from lake import Lake, LocalFileBlobStore
from lake.rows import ROW_COLUMN
from lake.tabular import parse_template


def run(source, output, count, batch, pipeline=True):
    manifest = json.loads((source / 'manifest.json').read_text())
    files = manifest['files'][:count]
    if len(files) != count or len({f['sha256'] for f in files}) != count:
        raise ValueError('insufficient distinct images; repetition is disabled')
    output.mkdir(parents=True, exist_ok=False)
    template = dict(tables=[dict(name=name, primary_key='id', columns=[
        dict(name='id', type='integer', min=0, max=(1 << 32)-1),
        dict(name='file_bytes', type='integer', min=0, max=(1 << 32)-1)])
        for name in ('photos', 'other')], clients={'A': ['photos'], 'B': ['other']})
    schemas, domains, grants = parse_template(template)
    password = os.urandom(32)
    result = dict(completed=False, images=count, batch=batch, hardware_tee=False,
                  source=manifest['source_page'], pipeline=pipeline, checks={}, timings={})
    checks, timings = result['checks'], result['timings']
    with private_postgres(prefix='dbshield-images-') as (state, dsn):
        result['state_directory'] = str(state)
        inputs = state / 'inputs'
        inputs.mkdir()
        # Source validation and copying to Linux storage are outside timing.
        for item in files:
            name = item['file']
            if Path(name).name != name:
                raise ValueError('manifest filenames must be basenames')
            path = source / 'originals' / name
            data = path.read_bytes()
            if not data.startswith(b'\xff\xd8') or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('source image mismatch: ' + name)
            shutil.copyfile(path, inputs / name)
        result['plaintext_bytes'] = sum((inputs / f['file']).stat().st_size for f in files)
        options = dict(passphrase=password, pg_dsn=dsn, pg_namespace='lake_images')
        with DirectRuntime(output=output / 'runtime', schemas=list(schemas.values()),
                           domains=domains, clients=grants, **options) as rt:
            result['processes'] = rt.process_info()
            checks['enclave_under_gramine'] = result['processes']['enclave']['gramine_pal']
            checks['host_outside_gramine'] = not result['processes']['host']['gramine_pal']
            client = rt.client('A')
            app = Lake(state / 'lake', password)
            app.attach_session(client, [schemas['photos']], domains)
            receipts = []
            started = time.perf_counter()
            batches = ([(dict(id=i, file_bytes=(inputs / files[i]['file']).stat().st_size),
                         [inputs / files[i]['file']]) for i in range(left, min(left+batch, count))]
                       for left in range(0, count, batch))
            reports = (app.ingest_batches('photos', batches, client=client, commit=False) if pipeline else
                       (app.batch_ingest('photos', rows, client=client, commit=False) for rows in batches))
            with closing(reports):
                for report in reports:
                    receipts.extend(report['items'])
            timings['upload_end_to_end_s'] = time.perf_counter() - started
            checks['one_distinct_locator_per_image'] = len({r['lake_row_id'] for r in receipts}) == count
            checks['stored_object_hashes'] = all(r['objects'][0]['source_sha256'] == f['sha256']
                                                for r, f in zip(receipts, files))
            sample = receipts[0]
            try:
                app.get_object('photos', sample['objects'][0]['object_id'],
                               lake_row_id=sample['lake_row_id'], client=rt.client('B'))
            except TableNotAuthorized:
                checks['unauthorized_image_denied'] = True
            else:
                checks['unauthorized_image_denied'] = False
            started = time.perf_counter()
            rt.checkpoint(state / 'checkpoint')
            timings['checkpoint_s'] = time.perf_counter() - started
        result['initial_exit_codes'] = [rt.host_process.returncode, rt.process.returncode]
        del app, client
        with DirectRuntime(output=output / 'restart', checkpoint=state / 'checkpoint', **options) as rt:
            client = rt.client('A')
            app = Lake(state / 'lake', password)
            app.attach_session(client, [schemas['photos']], domains)
            started = time.perf_counter()
            rows = client.query_sql('SELECT * FROM photos')
            timings['all_metadata_query_s'] = time.perf_counter() - started
            expected = {i: (f['bytes'], r['lake_row_id']) for i, (f, r) in enumerate(zip(files, receipts))}
            actual = {r['id']: (r['file_bytes'], r[ROW_COLUMN]) for r in rows}
            checks['restart_all_metadata_and_references'] = len(rows) == count and actual == expected
            # Hash assertions run after each measured API call, not inside it.
            download_s, all_match = 0.0, True
            for receipt, item in zip(receipts, files):
                started = time.perf_counter()
                raw = app.get_object('photos', receipt['objects'][0]['object_id'],
                                     lake_row_id=receipt['lake_row_id'], client=client)
                download_s += time.perf_counter() - started
                all_match &= hashlib.sha256(raw).hexdigest() == item['sha256']
            timings['authorized_download_sum_s'] = download_s
            checks['restart_all_images_sha256'] = all_match
            status = rt.status()
            checks['no_pending_or_counter_errors'] = not status['pending_updates'] and not status['counter_invariant_errors']
            checks['expected_batch_counter'] = status['counters']['photos'] == (count+batch-1)//batch
            keys = [LocalFileBlobStore.make_key(schemas['photos'].table_id,
                    bytes.fromhex(r['objects'][0]['object_id']), 1) for r in receipts]
            result['image_ciphertext_bytes'] = sum(Path(app.blobs._path(k)).stat().st_size for k in keys)
        result['restart_exit_codes'] = [rt.host_process.returncode, rt.process.returncode]
    checks['clean_exit'] = result['initial_exit_codes'] + result['restart_exit_codes'] == [0]*4
    result.update(completed=True, validation_passed=all(checks.values()),
                  images_per_second=count/timings['upload_end_to_end_s'])
    (output / 'result.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result), flush=True)
    return 0 if result['validation_passed'] else 2


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT/'benchmarks/data/images')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--images', type=int, default=4096)
    parser.add_argument('--batch', type=int, default=128)
    parser.add_argument('--serial', action='store_true', help='disable lookahead for a serial comparison')
    args = parser.parse_args()
    if args.images < 1 or args.batch < 1:
        parser.error('images and batch must be positive')
    raise SystemExit(run(args.source.resolve(), args.output.resolve(), args.images, args.batch, not args.serial))
