#!/usr/bin/env python3
"""Manager CLI: initialize, import, query and download through Gramine."""
import argparse
from contextlib import ExitStack, closing
from decimal import Decimal
import fcntl
import getpass
import json
import os
from pathlib import Path
import signal
import sys

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]

from deploy.gramine.runtime import DirectRuntime
from lake import Lake
from lake.multi_persist import _seal, _unseal
from lake.reference_flow import SealedAttachment
from lake.tabular import parse_template, csv_batches, file_record, jsonl_batches

AAD = b'DBShieldTableInput1'
SAVED = 'Checkpoint saved; runtime stopped.'


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path,
                        default=Path(os.environ.get('DBSHIELD_HOME', ROOT / 'state')),
                        help='database directory (default: DBSHIELD_HOME or project/state)')
    parser.add_argument('--sgx', action='store_true', help='launch the Enclave with Gramine SGX')
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('init', help='create a database from its template')
    create.add_argument('template', type=Path)
    create.add_argument('--pg-namespace', help='requires DBSHIELD_PG_DSN')
    upload = commands.add_parser('import', help='import CSV or metadata with optional files')
    upload.add_argument('table')
    upload.add_argument('--client', required=True)
    sources = upload.add_mutually_exclusive_group(required=True)
    sources.add_argument('--csv', type=Path)
    sources.add_argument('--records', type=Path, help='JSONL: metadata and optional file paths')
    sources.add_argument('--metadata', type=Path, help='one JSON metadata record')
    attachments = upload.add_mutually_exclusive_group()
    attachments.add_argument('--sealed-file', type=Path, action='append', default=[],
                             help='client-encrypted file; repeat with --metadata')
    attachments.add_argument('--file', type=Path, action='append', default=[],
                             help='legacy Lake encryption; repeat with --metadata')
    upload.add_argument('--batch', type=int, default=128)
    query = commands.add_parser('query', help='execute an authorized SQL query')
    query.add_argument('sql')
    query.add_argument('--client', required=True)
    download = commands.add_parser('download', help='retrieve an authorized Lake object')
    download.add_argument('table')
    download.add_argument('--client', required=True)
    download.add_argument('--lake-row-id', type=int, required=True)
    download.add_argument('--object-id', required=True)
    download.add_argument('--output', type=Path, required=True)
    download.add_argument('--sealed', action='store_true', help='return client-encrypted bytes and the recipient envelope')
    args = parser.parse_args(argv)
    if args.command == 'import':
        if (args.file or args.sealed_file) and not args.metadata:
            parser.error('--file and --sealed-file require --metadata')
        if args.batch <= 0:
            parser.error('--batch must be positive')
    args.root = args.root.expanduser().resolve()
    return args


class StopRequest:
    """Defer terminal signals until a complete operation or import batch ends."""
    def __init__(self):
        self.signum = None

    def __call__(self, signum, frame):
        self.signum = signum

    def check(self):
        if self.signum is not None:
            raise SystemExit(128 + self.signum)


def input_batches(args, schema, domains, recipients):
    if args.metadata:
        metadata = json.loads(args.metadata.read_text(encoding='utf-8-sig'), parse_float=Decimal)
        record, paths = file_record(metadata, args.sealed_file or args.file, domains)
        files = [SealedAttachment(path, recipients) for path in paths] if args.sealed_file else paths
        yield [(record, files)]
        return
    path = args.csv or args.records
    with path.open(encoding='utf-8-sig', newline='') as source:
        if args.csv:
            yield from csv_batches(source, schema, domains, args.batch)
            return
        yield from jsonl_batches(source, domains, args.batch, base_dir=path.parent)


def run_operation(args, runtime, schemas, domains, password, stop):
    """Dispatch after restore; authorize before creating or writing Lake data."""
    stop.check()
    client = runtime.client(args.client)
    if args.command == 'query':
        return client.query_sql(args.sql, domains=domains)

    schema = schemas[args.table]
    client._resolve(schema)
    if args.command == 'import':
        recipients = frozenset()
        if args.sealed_file:
            recipients = frozenset(user for user, session in runtime.sessions.items()
                                   if schema.table_id in session.authorized_table_ids)
        # Validate the entire input before the first write, without retaining it.
        for _ in input_batches(args, schema, domains[schema.table_id], recipients):
            stop.check()
    app = Lake(str(args.root / 'lake' / args.table), password)
    app.attach_session(client, [schema], domains)
    if args.command == 'download':
        if args.sealed:
            size = app.get_sealed_object(args.table, args.object_id, args.output,
                                         lake_row_id=args.lake_row_id, client=client)
            return dict(output=str(args.output), bytes=size)
        data = app.get_object(args.table, args.object_id,
                              lake_row_id=args.lake_row_id, client=client)
        with args.output.open('xb') as target:
            target.write(data)
        return dict(output=str(args.output), bytes=len(data))

    completed = 0
    batches = input_batches(args, schema, domains[schema.table_id], recipients)
    with closing(app.ingest_batches(schema.table_name, batches, client=client, commit=False)) as reports:
        for receipt in reports:
            completed += receipt['records']
            progress = dict(table=args.table, completed=completed)
            if not args.csv:
                progress['items'] = receipt['items']
            print(json.dumps(progress), flush=True)
            stop.check()
    return None


def run_database(args, password, stop):
    config_path = args.root / 'template.bin'
    saved = args.root / 'checkpoint'
    if args.command == 'init':
        if config_path.exists() or saved.exists():
            raise ValueError('database already exists; templates are immutable after Setup')
        config = dict(template=json.loads(args.template.read_text(encoding='utf-8-sig'), parse_float=str),
                      namespace=args.pg_namespace)
    else:
        config = _unseal(config_path, password, AAD)
    schemas, domains, grants = parse_template(config['template'])
    options = dict(output=args.root / 'runtime', passphrase=password,
                   pg_dsn=os.environ.get('DBSHIELD_PG_DSN'), pg_namespace=config['namespace'])
    if args.sgx:
        options['sgx_key'] = Path.home() / '.config/gramine/enclave-key.pem'
    if args.command == 'init':
        options.update(schemas=list(schemas.values()), clients=grants, domains=domains)
    stop.check()
    try:
        with DirectRuntime.open(checkpoint=saved, **options) as runtime:
            if args.command == 'init':
                _seal(config_path, config, password, AAD)
                return dict(created=list(schemas), clients=list(grants))
            return run_operation(args, runtime, schemas, domains, password, stop)
    except SystemExit:
        # A checkpoint error propagates instead; it must never print success.
        print(SAVED, file=sys.stderr, flush=True)
        raise


def main():
    args = parse_args()
    password = (os.environ.get('DBSHIELD_INPUT_PASSWORD') or getpass.getpass('Manager password: ')).encode()
    if len(password) < 8:
        raise ValueError('password must contain at least 8 bytes')
    args.root.mkdir(parents=True, exist_ok=True)
    stop = StopRequest()
    with ExitStack() as cleanup:
        lock = cleanup.enter_context((args.root / 'manager.lock').open('a'))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, stop)
            cleanup.callback(signal.signal, signum, previous)
        result = run_database(args, password, stop)
        print(SAVED, file=sys.stderr, flush=True)
        if result is not None:
            print(json.dumps(result, ensure_ascii=False, default=str))
        stop.check()


if __name__ == '__main__':
    main()
