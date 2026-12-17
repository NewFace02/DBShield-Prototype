"""Core Argo NetCDF: range aggregate, RocksDB ingest, and Lake original retrieval."""

import argparse
from contextlib import closing
from datetime import date, timedelta
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]
from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.blobstore import LocalFileBlobStore
from lake.lake import ObjectHandle, new_object_id
from lake.rows import ROW_COLUMN
from lake.tabular import parse_template


def digest_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def prepare_data(directory, limit):
    import netCDF4
    import numpy as np

    def text(value):
        return np.ma.filled(value, b' ').tobytes().strip(b' \0')

    seen, sources, chunks = set(), [], []
    count = 0
    for path in sorted(directory.rglob('*_prof.nc')):
        start = count
        with netCDF4.Dataset(path) as dataset:
            pressure, temp, juld = (np.ma.asarray(dataset[name][:], dtype='f8').filled(np.nan)
                                    for name in ('PRES', 'TEMP', 'JULD'))
            pqc, tqc, jqc = (np.isin(np.ma.filled(dataset[name][:], b''), (b'1', b'2'))
                             for name in ('PRES_QC', 'TEMP_QC', 'JULD_QC'))
            platforms, cycles, directions, schemes = (dataset[name][:] for name in
                ('PLATFORM_NUMBER', 'CYCLE_NUMBER', 'DIRECTION', 'VERTICAL_SAMPLING_SCHEME'))
            valid = pqc & tqc & (pressure > -50) & (pressure < 12000) & (temp > -3) & (temp < 41)
            for profile in np.flatnonzero(jqc & (juld > 0) & (juld < 40000)):
                if not text(schemes[profile]).startswith(b'Primary sampling:'):
                    continue
                wmo, direction = text(platforms[profile]), text(directions[profile])
                cycle = cycles[profile]
                if (not wmo.isdigit() or direction not in (b'A', b'D')
                        or np.ma.is_masked(cycle) or cycle < 0):
                    continue
                key = wmo, int(cycle), direction
                if key in seen:
                    continue
                levels = np.flatnonzero(valid[profile])
                if not len(levels):
                    continue
                seen.add(key)
                _, unique = np.unique(pressure[profile, levels], return_index=True)
                levels = levels[np.sort(unique)[:limit - count]]
                data = np.empty((len(levels), 4), dtype='<i4')
                data[:, 0] = int(juld[profile])
                data[:, 1] = np.rint(pressure[profile, levels] * 100)
                data[:, 2] = np.rint(temp[profile, levels] * 1000)
                data[:, 3] = len(sources)
                chunks.append(data)
                count += len(levels)
                if count == limit:
                    break
        if count != start:
            sources.append(dict(path=str(path), sha256=digest_file(path), rows=count - start))
        if count == limit:
            return np.concatenate(chunks), sources
    raise ValueError(f'Need {limit:,} distinct valid Argo observations, found {count:,}')


def template(rows):
    def column(name, low, high, index):
        return dict(name=name, type='integer', min=low,
                    max=low + (1 << (high - low).bit_length()) - 1, index=index)

    columns = [column('record_id', 0, len(rows) - 1, 'equality')]
    columns.extend(column(name, int(values.min()), int(values.max()), kind)
                   for name, values, kind in zip(
                       ('observation_day', 'pressure_centi_dbar', 'temperature_milli_c'),
                       rows.T, ('range', 'range', 'none')))
    document = dict(tables=[dict(name='argo', primary_key='record_id', columns=columns)],
                    clients={'user1': ['argo']})
    return parse_template(document), columns


def plaintext_query(rows, where):
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE argo (observation_day INTEGER, pressure_centi_dbar INTEGER, '
                   'temperature_milli_c INTEGER)')
        db.executemany('INSERT INTO argo VALUES (?, ?, ?)',
                       (tuple(map(int, row[:3])) for row in rows))
        return db.execute('SELECT AVG(temperature_milli_c), COUNT(*) FROM argo WHERE ' +
                          where).fetchone()


def file_size(root):
    return sum(path.stat().st_size for path in root.rglob('*') if path.is_file())


def run(args, state, rows, sources, result):
    import numpy as np

    (schemas, domains, grants), columns = template(rows)
    schema = schemas['argo']
    days, pressures = rows[:, 0], rows[:, 1]
    low, high = sorted(round(value * 100) for value in args.pressure)
    low, high = max(low, columns[2]['min']), min(high, columns[2]['max'])
    pressure = (low <= pressures) & (pressures <= high)
    if not pressure.any():
        raise ValueError('No observation matches --pressure; choose another dbar interval')
    # Anchor a seven-day query at the day with the most pressure matches.
    day = int(np.bincount(days[pressure]).argmax())
    end = min(day + 6, columns[1]['max'])
    where = (f'observation_day BETWEEN {day} AND {end} AND '
             f'pressure_centi_dbar BETWEEN {low} AND {high}')
    query = 'SELECT AVG(temperature_milli_c) AS mean FROM argo WHERE ' + where
    select = int(np.flatnonzero(pressure & (day <= days) & (days <= end))[0])
    source = sources[int(rows[select, 3])]
    example = Path(source['path'])
    start = time.perf_counter()
    expected, matched = plaintext_query(rows, where)
    result.update(query=query, matched=matched, average_celsius=expected / 1000,
                  plaintext_prepare_s=time.perf_counter() - start,
                  observation_dates=[(date(1950, 1, 1) + timedelta(days=d)).isoformat()
                                     for d in (day, end)],
                  indexes={column['name']: column['index'] for column in columns},
                  sources=sources, selected_sha256=hashlib.sha256(rows.tobytes()).hexdigest())
    emit('data_ready', rows=len(rows), matched=matched, source_files=len(sources),
         query=query)

    def record(idx):
        obs_day, obs_pressure, temperature = map(int, rows[idx, :3])
        return dict(record_id=idx, observation_day=obs_day, pressure_centi_dbar=obs_pressure,
                    temperature_milli_c=temperature)

    host_path = state / 'rocksdb'
    with DirectRuntime(output=args.output / 'runtime', passphrase=os.urandom(32),
                       rocks_path=host_path, schemas=list(schemas.values()), domains=domains,
                       clients=grants, native=args.native,
                       sgx_key=args.sgx_key) as runtime:
        client = runtime.client('user1')
        lake = Lake(str(state / 'lake'), os.urandom(32))
        lake.attach_session(client, [schema], domains)
        oid = new_object_id()
        start = time.perf_counter()
        with example.open('rb') as original:
            info = lake.blobs.put_stream(LocalFileBlobStore.make_key(schema.table_id, oid, 1),
                                         original)
        result['lake_upload_s'] = time.perf_counter() - start
        handle = ObjectHandle(oid, 1, b'', int(info['total_len']))
        batches = ([(record(i), (handle,) if i == select else ()) for i in indices]
                   for indices in (range(start, min(start + args.batch, len(rows)))
                                   for start in range(0, len(rows), args.batch)))

        uploaded = 0
        start = last = time.perf_counter()
        with closing(lake.ingest_batches('argo', batches, client=client, commit=False)) as reports:
            for report in reports:
                uploaded += report['records']
                now = time.perf_counter()
                if now - last >= args.progress_seconds:
                    emit('update', rows=uploaded, elapsed_s=now - start)
                    last = now
        result['update_s'] = time.perf_counter() - start
        result['rows_per_second'] = uploaded / result['update_s']
        emit('update_finished', rows=uploaded, elapsed_s=result['update_s'])
        for label in ('q6_first_s', 'q6_repeat_s'):
            start = time.perf_counter()
            obtained = client.query_sql(query)
            result[label] = time.perf_counter() - start
            if obtained != {'mean': expected}:
                raise AssertionError((obtained, expected))
            emit(label, seconds=result[label], average_celsius=result['average_celsius'])

        start = time.perf_counter()
        located, = client.query_equal(schema, 'record_id', select)
        result['lake_locate_s'] = time.perf_counter() - start
        row_id = located.pop(ROW_COLUMN)
        if located != record(select):
            raise AssertionError('Lake sample row differs from the matching source observation')
        start = time.perf_counter()
        recovered = lake.get_object('argo', oid, lake_row_id=row_id, client=client)
        result['lake_retrieval_s'] = time.perf_counter() - start
        actual = hashlib.sha256(recovered).hexdigest()
        if actual != source['sha256']:
            raise AssertionError('Retrieved NetCDF differs from its source file')
        result['lake_demo'] = dict(file=example.name, record_id=select, lake_row_id=row_id,
                                   object_id=oid.hex(), bytes=len(recovered), sha256=actual)
        status = runtime.status()
        if status['host']['emm'] != len(rows) or status['counter_invariant_errors']:
            raise AssertionError(status)
        result.update(edb_entries=status['host']['blocks'],
                      protocol_batches=status['counters']['argo'])
        result['hardware_tee'] = runtime.process_info()['hardware_tee']
    result.update(rocksdb_bytes=file_size(host_path), lake_bytes=file_size(state / 'lake'))


def emit(phase, **values):
    print(json.dumps(dict(phase=phase, **values), ensure_ascii=False), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--state-dir', type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rows', type=int, default=1_000_000)
    parser.add_argument('--batch', type=int, default=512)
    parser.add_argument('--pressure', nargs=2, type=float, default=(100, 125), metavar=('LO', 'HI'))
    parser.add_argument('--progress-seconds', type=int, default=60)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--native', action='store_true', help='Run without hardware SGX')
    mode.add_argument('--sgx-key', type=Path)
    args = parser.parse_args()
    if not 1 <= args.rows <= 1 << 32 or args.batch <= 0 or args.progress_seconds <= 0:
        parser.error('positive rows, batch and progress interval required; rows must fit uint32')
    args.output.mkdir(parents=True)
    start = time.perf_counter()
    rows, sources = prepare_data(args.data_dir.resolve(), args.rows)
    result = dict(rows=args.rows, batch=args.batch, parse_s=time.perf_counter() - start)
    args.state_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='dbshield-argo-', dir=args.state_dir) as state:
        run(args, Path(state), rows, sources, result)
    (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    emit('result', **result)


if __name__ == '__main__':
    main()
