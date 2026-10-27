#!/usr/bin/env python3
"""Replay four public CORD images through Lake and the real Gramine Direct runtime.

Demo-only observation includes plaintext and transient protocol values. Never
enable it for private data. Extraction is a saved, manually verified fixture;
this project does not perform OCR. Production protocol methods run unchanged.
"""
import argparse
from collections import Counter
from dataclasses import asdict, is_dataclass
from functools import wraps
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]
from deploy.gramine import runtime

EVENTS, COUNTS = [], Counter()
PASSWORD = b'four-public-images-demo-only'


def brief(value):
    """Bounded display summaries, not protocol encodings."""
    if isinstance(value, bytes):
        return dict(bytes=len(value), hex_prefix=value[:24].hex(),
                    sha256=hashlib.sha256(value).hexdigest())
    if is_dataclass(value):
        value = asdict(value)
    if isinstance(value, dict):
        return {str(k): brief(v) for k, v in list(value.items())[:10]}
    if isinstance(value, (tuple, list)):
        return dict(count=len(value), sample=[brief(v) for v in value[:2]])
    if isinstance(value, str) and len(value) > 128:
        return dict(characters=len(value), prefix=value[:96])
    return value


def emit(layer, data, limit=2):
    if COUNTS[layer] < limit:
        EVENTS.append(dict(layer=layer, observed_ns=time.time_ns(), data=brief(data)))
        COUNTS[layer] += 1


def observe(owner, name, layer, describe, limit=2):
    original = getattr(owner, name)

    @wraps(original)
    def wrapped(*args, **kwargs):
        result = original(*args, **kwargs)
        emit(layer, describe(args, kwargs, result), limit)
        return result

    setattr(owner, name, wrapped)


def worker():
    from dbshield import p1p2
    from dbshield.roles import Enclave
    from dbshield.split import RemoteHost

    observe(p1p2, 'enclave_accept_p1', 'Enclave.P1', lambda a, k, r: dict(
        record=r.record, f_point=r.f_point, rid=r.rid,
        row_token=r.trusted.trusted.row_token, pending=len(a[0]._st.pending_updates)))
    observe(p1p2, 'enclave_p2_maintain', 'Enclave.P2', lambda a, k, r: dict(
        report=r.as_dict(), pending=len(a[0]._st.pending_updates),
        cr=a[0]._st.sme_counter.cr), limit=6)
    observe(Enclave, 'node_key', 'Enclave.node_key', lambda a, k, r: dict(
        column=a[1], node=a[2], key_bytes=len(r), key_sha256=hashlib.sha256(r).hexdigest()))
    observe(Enclave, 'node_state', 'Enclave.node_state', lambda a, k, r: dict(
        column=a[1], node=a[2], round=a[3], state=r))
    original_call = RemoteHost.call

    def host_call(self, op, args=None):
        result = original_call(self, op, args)
        if op in ('apply_shift', 'apply_block_updates', 'apply_updates', 'search'):
            emit('Enclave.Host.' + op, dict(request=args, response=result))
        return result

    RemoteHost.call = host_call
    original_send = runtime.PipeConnection.send

    def send(self, document):
        # Direct stderr can share the control pipe. Export observations only in
        # this demo's Manager status reply, never in Client protocol messages.
        result = document.get('result')
        if isinstance(result, dict) and 'counters' in result:
            document = dict(document, result=dict(result, demo_trace=list(EVENTS)))
        return original_send(self, document)

    runtime.PipeConnection.send = send
    return runtime.worker()


def host():
    from dbshield.split import HostService
    original = HostService.complete_response

    def complete(self):
        before = dict(self.host._pt.blocks._blocks) if self._after_send is not None else None
        result = original(self)
        if before is not None and COUNTS['Host.Rebuild'] < 2:
            after = self.host._pt.blocks._blocks
            changed = [key for key in before.keys() | after.keys() if before.get(key) != after.get(key)]
            emit('Host.Rebuild', dict(changed=len(changed), sample=[dict(
                address=key, before=before.get(key), after=after.get(key)) for key in changed[:1]]))
            print('DEMO_TRACE ' + json.dumps(EVENTS[-1]), file=sys.stderr, flush=True)
        return result

    HostService.complete_response = complete
    return runtime.host_server()


def run(source, output):
    from dbshield.channel import ClientChannel
    from dbshield.cprf_adapter import TableNotAuthorized
    from lake import Lake, ObjectHandle, LocalFileBlobStore
    from lake.tabular import parse_template

    template = json.loads((source / 'template.json').read_text())
    extracted = json.loads((source / 'extracted-tables.json').read_text())
    provenance = json.loads((source / 'result.json').read_text())['images']
    schemas, domains, grants = parse_template(template)
    # Each run gets fresh keys, counters and ciphertext. Never overwrite evidence.
    output.mkdir(parents=True, exist_ok=False)
    (output / 'recovered').mkdir()
    manifest = output / 'demo.manifest.template'
    manifest.write_text((ROOT / 'deploy/gramine/runtime.manifest.template').read_text().replace(
        '/app/deploy/gramine/runtime.py', '/app/examples/demo_images.py'))
    original_run = subprocess.run

    def manifest_run(args, **kwargs):
        if args[0] == 'gramine-manifest':
            args = [str(manifest) if a.endswith('/runtime.manifest.template') else
                    a + '|' + str(Path(__file__).resolve()) if a.startswith('-Dtrusted_files=') else a
                    for a in args]
        return original_run(args, **kwargs)

    original_call = ClientChannel.call

    def client_call(self, operation, **payload):
        result = original_call(self, operation, **payload)
        emit('Client.' + operation, dict(request=payload, response=result))
        return result

    result = dict(mode='gramine-direct', host_storage='memory', images={}, checks={})
    with patch.object(subprocess, 'run', manifest_run), patch.object(ClientChannel, 'call', client_call):
        with runtime.DirectRuntime(output=output / 'runtime', passphrase=PASSWORD,
                schemas=list(schemas.values()), domains=domains, clients=grants,
                host_argv=[sys.executable, '-B', str(Path(__file__).resolve()), '--host']) as rt:
            a, b = rt.client('A'), rt.client('B')
            result['processes'] = rt.process_info()
            assert result['processes']['enclave']['gramine_pal']
            assert not result['processes']['host']['gramine_pal']
            emit('Manager.Setup', dict(template=template, initial_status=rt.initial_status), limit=1)
            app = Lake(output / 'lake', PASSWORD)
            app.attach_session(a, schemas.values(), domains)
            original_insert = a.insert

            def lake_first(table, rows):
                for row in rows:
                    number = row['lake_row_id']
                    stored = app.rows.read(table.table_id, number)
                    assert stored['record'] == {c: v for c, v in row.items() if c != 'lake_row_id'}
                    emit('Lake.before_P1', dict(table=table.table_name, row=row, stored=stored,
                        ciphertext=Path(app.blobs._path(app.rows.key(table.table_id, number))).read_bytes()), limit=6)
                return original_insert(table, rows)

            with patch.object(a, 'insert', lake_first):
                for name, records in extracted.items():
                    info = provenance[name]
                    image = source / 'originals' / info['source_image']
                    raw = image.read_bytes()
                    assert hashlib.sha256(raw).hexdigest() == info['original_sha256']
                    first = app.ingest(name, records[0], [image], client=a, commit=False)
                    receipts = [first]
                    obj = first['objects'][0]
                    handle = ObjectHandle(bytes.fromhex(obj['object_id']), obj['version'], b'',
                                          obj['plaintext_len'], bytes.fromhex(obj['source_sha256']))
                    if len(records) > 1:
                        receipts.extend(app.batch_ingest(name, [(r, [handle]) for r in records[1:]],
                                                         client=a, commit=False)['items'])
                    rows = a.query_range(schemas[name], 'id', 1, len(records))
                    assert sorted(({c: v for c, v in row.items() if c != 'lake_row_id'} for row in rows),
                                  key=lambda r: r['id']) == records
                    for receipt in receipts:
                        assert app.get_object(name, obj['object_id'], lake_row_id=receipt['lake_row_id'], client=a) == raw
                    recovered = app.get_object(name, obj['object_id'], lake_row_id=first['lake_row_id'], client=a)
                    (output / 'recovered' / image.name).write_bytes(recovered)
                    key = LocalFileBlobStore.make_key(schemas[name].table_id, handle.object_id, handle.version)
                    result['images'][name] = dict(source_image=image.name, sha256=hashlib.sha256(raw).hexdigest(),
                        file_ciphertext=brief(Path(app.blobs._path(key)).read_bytes()), receipts=receipts, query_rows=rows)
            assert len(a.query_equal(schemas['ticket'], 'ticket_code', 901016)) == 1
            assert sorted(r['amount'] for r in a.query_range(schemas['meals'], 'amount', 20000, 50000)) == [27500, 46000]
            result['aggregate'] = a.query_sql('SELECT COUNT(*) AS n, SUM(amount) AS total FROM meals')
            assert result['aggregate'] == dict(n=3, total=91000)
            assert len(b.query_range(schemas['meals'], 'id', 1, 3)) == 3
            ticket = result['images']['ticket']['receipts'][0]
            for name, operation in (
                ('unauthorized_image_rejected', lambda: app.get_object('ticket', ticket['objects'][0]['object_id'],
                    lake_row_id=ticket['lake_row_id'], client=b)),
                ('unauthorized_query_rejected_by_worker', lambda: b._channel.call('query',
                    table_id=schemas['ticket'].table_id.hex(), seq_u=b.seq_u+1, column='id', lo=1, hi=1, f=1))):
                try:
                    operation()
                except TableNotAuthorized:
                    result['checks'][name] = True
                else:
                    raise AssertionError(name)
            status = rt.status()
            EVENTS.extend(status.pop('demo_trace'))
            result['status'] = status
            assert status['pending_updates'] == 0 and not status['counter_invariant_errors']
            assert len(app.blobs.list_keys()) == 11  # Four images plus seven encrypted Lake rows.
            rt.checkpoint(output / 'checkpoint')
        result['exit_codes'] = dict(host=rt.host_process.returncode, enclave=rt.process.returncode)
        with runtime.DirectRuntime(output=output / 'restart', passphrase=PASSWORD,
                checkpoint=output / 'checkpoint') as restored:
            a, b = restored.client('A'), restored.client('B')
            app = Lake(output / 'lake', PASSWORD)
            app.attach_session(a, schemas.values(), domains)
            for name, records in extracted.items():
                rows = a.query_sql('SELECT * FROM ' + name)
                assert sorted(({c: v for c, v in row.items() if c != 'lake_row_id'} for row in rows),
                              key=lambda row: row['id']) == records
                first = result['images'][name]['receipts'][0]
                raw = app.get_object(name, first['objects'][0]['object_id'],
                                     lake_row_id=first['lake_row_id'], client=a)
                assert hashlib.sha256(raw).hexdigest() == result['images'][name]['sha256']
            try:
                app.get_object('ticket', ticket['objects'][0]['object_id'],
                               lake_row_id=ticket['lake_row_id'], client=b)
            except TableNotAuthorized:
                result['checks']['restart_unauthorized_image_rejected'] = True
            else:
                raise AssertionError('restart accepted an unauthorized image read')
            result['checks']['restart_rows_and_images_match'] = True
            result['restart_processes'] = restored.process_info()
        result['restart_exit_codes'] = dict(host=restored.host_process.returncode,
                                           enclave=restored.process.returncode)
    for line in (output / 'runtime/host.stderr').read_text().splitlines():
        if line.startswith('DEMO_TRACE '):
            EVENTS.append(json.loads(line.removeprefix('DEMO_TRACE ')))
    result['checks'].update(seven_rows_match=True, four_images_byte_identical=True,
                            four_image_objects_and_seven_reference_rows=True)
    (output / 'protocol-trace.json').write_text(json.dumps(EVENTS, indent=2, ensure_ascii=False))
    (output / 'result.json').write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print(json.dumps(dict(output=str(output), checks=result['checks'], exit_codes=result['exit_codes']), indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT / 'evidence/images-four-20261025')
    parser.add_argument('--output', type=Path, default=ROOT / 'logs' / ('images-demo-' + time.strftime('%Y%m%d-%H%M%S')))
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--host', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        raise SystemExit(worker())
    if args.host:
        raise SystemExit(host())
    run(args.source.resolve(), args.output.resolve())
