"""Diagnostic-only entry point; call the original runtime with timed wrappers."""
from pathlib import Path
from contextlib import contextmanager
import json
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'project')]
from benchmark_support import Timings
from deploy.gramine import runtime


@contextmanager
def diagnostic_launch(output):
    """Change only the diagnostic entry point and trust its two explicit files."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    template = ROOT/'deploy/gramine/runtime.manifest.template'
    generated = output/'diagnostic.manifest.template'
    text = template.read_text()
    entry = '"/app/deploy/gramine/runtime.py"'
    if text.count(entry) != 1:
        raise ValueError('runtime manifest entry changed; review diagnostic adapter')
    generated.write_text(text.replace(entry, '"/app/tests/profile_runtime.py"'))
    run = subprocess.run
    def manifest_command(args, *pos, **kw):
        if args[0] == 'gramine-manifest':
            args = [str(generated) if arg == str(template) else arg for arg in args]
            files = '|'.join(str(Path(__file__).with_name(name)) for name in
                             ('profile_runtime.py', 'benchmark_support.py'))
            args = [arg+'|'+files if arg.startswith('-Dtrusted_files=') else arg for arg in args]
        return run(args, *pos, **kw)
    with patch.object(subprocess, 'run', side_effect=manifest_command):
        yield [sys.executable, '-B', str(Path(__file__).resolve()), '--host']


def install_worker(timing):
    from dbshield import channel, edb_block, p1p2, query
    from dbshield.roles import Enclave
    from dbshield.split import RemoteHost
    timing.wrap(p1p2, 'enclave_accept_p1', 'Enclave.P1')
    timing.wrap(p1p2, 'enclave_p2_maintain', 'Enclave.P2')
    timing.wrap(Enclave, 'node_states', 'Enclave.node_states')
    timing.wrap(edb_block, 'index_entries', 'Enclave.index_entries')
    timing.wrap(query, 'execute', 'Enclave.query_plan')
    timing.wrap(query, 'compute', 'Enclave.compute')
    timing.wrap(Enclave, '_decrypt_row', 'Enclave.decrypt_row')
    timing.wrap(Enclave, 'process_block_entries', 'Enclave.filter_rows')
    timing.wrap(RemoteHost, 'call', lambda self, op, *a, **k: 'HostRPC.' + op)
    original = channel._serve
    query_timings = []

    class TimedLock:
        def __init__(self, lock, connection, identity):
            self.lock = lock
            self.connection = connection
            self.identity = identity
        def __enter__(self):
            began = time.perf_counter()
            with timing.span('Enclave.lock_wait'):
                self.lock.acquire()
            self.acquired = time.perf_counter()
            self.wait_s = self.acquired - began
            self.span = timing.span('Enclave.lock_held')
            self.span.__enter__()
            return self
        def __exit__(self, *exc):
            try:
                self.span.__exit__(*exc)
            finally:
                held_s = time.perf_counter() - self.acquired
                if self.connection.operation in ('query', 'query_plan'):
                    query_timings.append(dict(client_id=self.identity, seq_u=self.connection.sequence,
                        operation=self.connection.operation, wait_s=self.wait_s, service_s=held_s,
                        succeeded=exc[0] is None))
                self.lock.release()

    class ObservedConnection:
        """Keep only public routing/sequence metadata, never query values or answers."""
        def __init__(self, connection):
            self.connection = connection
        def __getattr__(self, name):
            return getattr(self.connection, name)
        def recv_bytes(self, *args):
            raw = self.connection.recv_bytes(*args)
            message = json.loads(raw.decode())
            self.operation, self.sequence = message.get('operation'), message.get('seq_u')
            return raw

    def serve(connection, tables, lock, identity):
        observed = ObservedConnection(connection)
        return original(observed, tables, TimedLock(lock, observed, identity), identity)
    channel._serve = serve
    # Export counters only over the diagnostic Manager control response. Worker
    # stderr is not used as a reliable lifecycle boundary under Gramine.
    original_send = runtime.PipeConnection.send
    def send_summary(self, document):
        if isinstance(document.get('result'), dict) and 'counters' in document['result']:
            document = dict(document, result=dict(document['result'], test_diagnostic_timing=timing.report(),
                                                 test_query_timings=list(query_timings)))
        return original_send(self, document)
    runtime.PipeConnection.send = send_summary


def install_host(timing):
    from dbshield.split import HostService
    from dbshield.roles import Host
    from dbshield import edb_block
    timing.wrap(Host, 'fetch_rows_by_token', 'Host.SCEMM_search')
    timing.wrap(edb_block, 'index_entries', 'Host.rebuild_encode')
    from dbshield.pg_backend import PgBackend, PgBlockStore, PgEMM
    timing.wrap(HostService, 'handle', lambda self, req: 'Host.' + req['op'])
    timing.wrap(HostService, 'complete_response', 'Host.after_delivery')
    timing.wrap(PgBlockStore, 'put_many', 'PostgreSQL.blocks_bulk')
    timing.wrap(PgBlockStore, 'put_items', 'PostgreSQL.blocks_stream')
    timing.wrap(PgBlockStore, 'get', 'PostgreSQL.header_get')
    timing.wrap(PgBlockStore, 'get_many', 'PostgreSQL.entries_get')
    timing.wrap(PgBlockStore, 'delete_many', 'PostgreSQL.blocks_delete')
    timing.wrap(PgEMM, 'put_many', 'PostgreSQL.rows_bulk')
    timing.wrap(PgBackend, 'release_snapshot', 'PostgreSQL.release_commit')
    timing.wrap(PgBackend, 'fetchmany', 'PostgreSQL.select_sql')
    timing.wrap(PgBackend, '_fetch_reader', 'PostgreSQL.select_sql_parallel')
    original_stats = HostService.rpc_stats
    def stats(self, request):
        return dict(original_stats(self, request), test_host_timing=timing.report())
    HostService.rpc_stats = stats


def install_client(timing):
    from dbshield import p1p2
    from dbshield.channel import ClientChannel
    from dbshield.multiclient import MultiClient
    from lake.reference_flow import ReferenceFlow
    from lake.rows import LakeRows
    timing.wrap(ReferenceFlow, '_prepare_ingest', 'Lake.prepare')
    timing.wrap(ReferenceFlow, '_submit_ingest', 'Lake.submit')
    timing.wrap(ReferenceFlow, '_write_files', 'Lake.file_references')
    timing.wrap(ReferenceFlow, '_authenticated_file_metadata', 'Lake.authenticate_file')
    timing.wrap(LakeRows, 'put', 'Lake.encrypt_write_reference')
    timing.wrap(MultiClient, 'insert_batch', 'Client.insert_batch')
    timing.wrap(p1p2, 'client_submit_p1', 'Client.P1')
    timing.wrap(ClientChannel, 'call', lambda self, op, **k: 'ClientRPC.' + op)


if __name__ == '__main__':
    timing = Timings()
    if sys.argv[1:] == ['--worker']:
        install_worker(timing)
        run = runtime.worker
    elif sys.argv[1:] == ['--host']:
        install_host(timing)
        run = runtime.host_server
    else:
        raise SystemExit('Use --worker or --host in the diagnostic driver')
    try:
        code = run()
    finally:
        print('DBSHIELD_TIMING ' + json.dumps(timing.report(), sort_keys=True), file=sys.stderr, flush=True)
    raise SystemExit(code)
