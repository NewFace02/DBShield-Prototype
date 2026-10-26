"""Trusted Manager CLI: templates, metadata/files, CSV and queries through Direct."""
import argparse
from contextlib import ExitStack
import fcntl
import getpass
import json
import os
import signal
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]

from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.multi_persist import _seal, _unseal
from lake.tabular import parse_template, csv_batches, file_record, jsonl_batches

AAD = b'DBShieldTableInput1'


def input_batches(args, schema, domains):
    if args.metadata:
        metadata = json.loads(args.metadata.read_text(encoding='utf-8-sig'))
        yield [file_record(metadata, args.file, domains)]
    else:
        path = args.csv or args.records
        with path.open(encoding='utf-8-sig', newline='') as source:
            if args.csv:
                yield from csv_batches(source, schema, domains, args.batch)
            else:
                yield from jsonl_batches(source, domains, args.batch, base_dir=path.parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('init')
    create.add_argument('--template', type=Path, required=True)
    create.add_argument('--pg-namespace', help='requires DBSHIELD_PG_DSN')
    upload = commands.add_parser('import')
    upload.add_argument('--client', required=True)
    upload.add_argument('--table', required=True)
    sources = upload.add_mutually_exclusive_group(required=True)
    sources.add_argument('--csv', type=Path)
    sources.add_argument('--records', type=Path, help='JSONL: metadata and optional file paths')
    sources.add_argument('--metadata', type=Path, help='one JSON metadata record')
    upload.add_argument('--file', type=Path, action='append', default=[], help='repeat for multiple files; requires --metadata')
    upload.add_argument('--batch', type=int, default=128)
    query = commands.add_parser('query')
    query.add_argument('--client', required=True)
    query.add_argument('--sql', required=True)
    download = commands.add_parser('download')
    download.add_argument('--client', required=True)
    download.add_argument('--table', required=True)
    download.add_argument('--lake-row-id', type=int, required=True)
    download.add_argument('--object-id', required=True)
    download.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'import':
        if args.file and not args.metadata:
            parser.error('--file requires --metadata; JSONL records carry their own files')
        if args.batch <= 0:
            parser.error('--batch must be positive')
    password = (os.environ.get('DBSHIELD_INPUT_PASSWORD') or getpass.getpass('Manager password: ')).encode()
    if len(password) < 8:
        parser.error('password must contain at least 8 bytes')
    stop_signal = None

    def request_stop(signum, frame):
        nonlocal stop_signal
        stop_signal = signum

    def check_stop():
        if stop_signal is not None:
            raise SystemExit(128 + stop_signal)

    args.root.mkdir(parents=True, exist_ok=True)
    # One Manager owns this checkpoint. Independent invocations cannot restore stale state.
    with ExitStack() as cleanup, (args.root / 'manager.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Defer signals to operation/batch boundaries; never interrupt P1/P2.
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, request_stop)
            cleanup.callback(signal.signal, signum, previous)
        config_path = args.root / 'template.bin'
        saved = args.root / 'checkpoint'
        dsn = os.environ.get('DBSHIELD_PG_DSN')
        if args.command == 'init':
            if config_path.exists() or saved.exists():
                raise ValueError('database already exists; templates are immutable after Setup')
            config = dict(template=json.loads(args.template.read_text(encoding='utf-8-sig')),
                          namespace=args.pg_namespace)
        else:
            config = _unseal(config_path, password, AAD)
        schemas, domains, grants = parse_template(config['template'])
        options = dict(output=args.root / 'runtime', passphrase=password,
                       pg_dsn=dsn, pg_namespace=config['namespace'])
        if args.command == 'init':
            options.update(schemas=list(schemas.values()), clients=grants, domains=domains)
        check_stop()
        result = None
        try:
            with DirectRuntime.open(checkpoint=saved, **options) as runtime:
                if args.command == 'init':
                    _seal(config_path, config, password, AAD)
                    result = dict(created=list(schemas), clients=list(grants))
                else:
                    check_stop()
                    client = runtime.client(args.client)
                    if args.command == 'query':
                        result = client.query_sql(args.sql)
                    else:
                        schema = schemas[args.table]
                        client._resolve(schema)  # Reject unauthorized input before Lake writes.
                        if args.command == 'import':
                            # Validate before writes, without retaining all input in RAM.
                            for _ in input_batches(args, schema, domains[schema.table_id]):
                                check_stop()
                        app = Lake(str(args.root / 'lake' / args.table), password)
                        app.attach_session(client, [schema], domains)
                        if args.command == 'download':
                            data = app.get_object(args.table, args.object_id,
                                                  lake_row_id=args.lake_row_id, client=client)
                            with args.output.open('xb') as target:
                                target.write(data)
                            result = dict(output=str(args.output), bytes=len(data))
                        else:
                            completed = 0
                            for batch in input_batches(args, schema, domains[schema.table_id]):
                                check_stop()
                                receipt = app.batch_ingest(schema.table_name, batch, client=client, commit=False)
                                completed += len(batch)
                                progress = dict(table=args.table, completed=completed)
                                if not args.csv:
                                    progress['items'] = receipt['items']
                                print(json.dumps(progress), flush=True)
        except SystemExit:
            # The managed context saved successfully, or it would raise an error.
            print('Checkpoint saved; runtime stopped.', file=sys.stderr, flush=True)
            raise
        print('Checkpoint saved; runtime stopped.', file=sys.stderr, flush=True)
        if result is not None:
            print(json.dumps(result, ensure_ascii=False))
        check_stop()


if __name__ == '__main__':
    main()
