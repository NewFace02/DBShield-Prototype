"""Run existing Enclave code in Gramine Direct with a native external Host.

Only deployment glue lives here. Existing ClientChannel, RemoteHost, HostService,
P1/P2 and query implementations are reused unchanged. Manager bootstrap uses
anonymous pipes under the same trusted-OS development assumption as the SDK;
this test does not implement SGX provisioning, RA-TLS or hardware isolation.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve()
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]


class PipeConnection:
    """The SDK's existing length-framed session over anonymous process pipes."""
    def __init__(self, reader, writer, close_writer=False):
        self.reader, self.writer, self.close_writer = reader, writer, close_writer

    def send_bytes(self, data):
        self.writer.write(len(data).to_bytes(4, 'big') + data)
        self.writer.flush()

    def read(self, count):
        data = bytearray()
        while len(data) < count:
            part = self.reader.read(count - len(data))
            if not part:
                raise EOFError('session closed')
            data.extend(part)
        return bytes(data)

    def recv_bytes(self, maximum=16 * 1024 * 1024):
        header = self.read(4)
        size = int.from_bytes(header, 'big')
        if size > maximum:
            if header == b'Erro':
                raise RuntimeError((header + self.reader.readline(2048)).decode(errors='replace').strip())
            raise ValueError('invalid session header: ' + repr(header))
        return self.read(size)

    def close(self):
        if self.close_writer and not self.writer.closed:
            self.writer.close()


class ExternalHostTransport:
    """RemoteHost's existing transport extension point; no internal child."""
    def __init__(self, port):
        self.port = port

    def start(self):
        self.socket = socket.create_connection(('127.0.0.1', self.port), timeout=30)
        self.reader = self.socket.makefile('rb')
        self.writer = self.socket.makefile('wb')

    def request(self, request):
        from dbshield.split import _read_frame, _write_frame
        _write_frame(self.writer, request)
        result = _read_frame(self.reader)
        if result is None:
            raise EOFError('native Host closed')
        return result

    def close(self):
        self.writer.close()
        self.reader.close()
        self.socket.close()


def host_server():
    from dbshield.split import serve_host
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(90)
        print(json.dumps(dict(port=listener.getsockname()[1], pid=os.getpid())), flush=True)
        connection, _ = listener.accept()
        with connection, connection.makefile('rb') as reader, connection.makefile('wb') as writer:
            return serve_host(reader, writer)


def worker(port):
    from dbshield.channel import _serve
    from dbshield.domain import AttributeDomain
    from dbshield.roles import Enclave, Schema
    from dbshield.split import RemoteHost, deserialize_public_state
    from lake.persist import _deserialize_trusted
    import coincurve
    session = PipeConnection(sys.stdin.buffer, sys.stdout.buffer)
    bootstrap = json.loads(session.recv_bytes())
    schema = Schema(bootstrap['table'], tuple(bootstrap['columns']), bootstrap['primary_key'])
    domains = {name: AttributeDomain(name, 0, 255) for name in schema.columns}
    public = deserialize_public_state(bootstrap['public'])
    secret = _deserialize_trusted(bootstrap['trusted'], schema, domains)
    enclave = Enclave(secret, domains=domains)
    enclave._table_enclaves = {schema.table_id: enclave}
    host = RemoteHost(public, transport=ExternalHostTransport(port))
    del bootstrap
    table = SimpleNamespace(enclave=enclave, host=host, schema=schema, table_id=schema.table_id)
    try:
        _serve(session, {schema.table_id: table}, threading.RLock(), 'reader')
        try:
            (ROOT / 'README.md').read_bytes()
            unlisted_file_blocked = False
        except PermissionError:
            unlisted_file_blocked = True
        report = dict(counter=enclave.counter, host_stats=host.stats(),
                      unlisted_file_blocked=unlisted_file_blocked,
                      coincurve=coincurve.__version__, enclave_source=enclave.__class__.__module__,
                      enclave_source_sha256=hashlib.sha256((ROOT / 'project/dbshield/roles.py').read_bytes()).hexdigest())
        # Administrative smoke diagnostics after the SDK session has ended.
        session.send_bytes(json.dumps(report).encode())
    finally:
        host.close()
    return 0


def trusted_dependencies():
    paths = [Path(sys.executable).resolve(), Path(sysconfig.get_path('stdlib')),
             ROOT / 'project', ROOT / 'lake', Path(__file__).parent]
    for name in ('coincurve', 'cryptography', 'cffi', '_cffi_backend', 'pycparser'):
        spec = importlib.util.find_spec(name)
        if spec is None:
            raise RuntimeError('Missing dependency: ' + name)
        paths.append(Path(spec.origin).parent if spec.submodule_search_locations else Path(spec.origin))
    # Native extension dependencies outside the selected Gramine libc runtime.
    for path in list(paths):
        candidates = list(path.rglob('*.so')) if path.is_dir() else [path]
        for candidate in candidates:
            if candidate.suffix != '.so' and candidate != Path(sys.executable).resolve():
                continue
            p = subprocess.run(['ldd', str(candidate)], capture_output=True, text=True)
            for line in p.stdout.splitlines():
                fields = line.split()
                if '=>' in fields:
                    library = fields[fields.index('=>') + 1]
                    if library.startswith('/') and Path(library).name.startswith(('libgcc_s', 'libffi', 'libstdc++', 'libpython')):
                        paths.append(Path(library))
    return sorted({str(p) + ('/' if p.is_dir() else '') for p in paths})


def run_queries(client, schema):
    rows = [{'id': 13, 'value': 42}, {'id': 14, 'value': 55}]
    receipt = client.insert(schema, rows)
    assert receipt.committed and receipt.updates == len(rows)
    assert sorted(client.query_range(schema, 'value', 40, 60),
                  key=lambda row: row['id']) == rows
    aggregate = client.query_sql(
        'SELECT count(*) AS n, sum(value) AS total '
        'FROM direct_observations WHERE value BETWEEN 40 AND 60')
    assert aggregate == {'n': 2, 'total': 97}
    client.insert(schema, [{'id': 15, 'value': 42}])
    assert {row['id'] for row in client.query_equal(schema, 'value', 42)} == {13, 15}
    return aggregate


def worker_command(native, port, folder):
    if native:
        return [sys.executable, '-B', str(SCRIPT), '--worker', str(port)]

    base = Path(folder) / 'dbshield'
    args = ['gramine-manifest', '-Dhost_port=' + str(port),
            '-Dpython_executable=' + str(Path(sys.executable).resolve()),
            '-Dpython_stdlib=' + sysconfig.get_path('stdlib'),
            '-Dsite_packages=' + sysconfig.get_path('purelib'),
            '-Dproject_root=' + str(ROOT),
            '-Dtrusted_files=' + '|'.join(trusted_dependencies()),
            str(SCRIPT.with_name('direct.manifest.template')), str(base) + '.manifest']
    return subprocess.run(args, capture_output=True, text=True, timeout=120), base


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def launch(native, output):
    if sys.version_info[:2] != (3, 9):
        raise RuntimeError('This deployment manifest currently targets the verified Python 3.9 runtime')
    from dbshield.channel import ClientChannel
    from dbshield.domain import AttributeDomain
    from dbshield.multiclient import setup_database
    from dbshield.roles import Schema
    from dbshield.split import serialize_public_state
    from lake.persist import _serialize_trusted
    output.mkdir(parents=True, exist_ok=True)
    schema = Schema('direct_observations', ('id', 'value'), 'id')
    domains = {c: AttributeDomain(c, 0, 255) for c in schema.columns}
    manager = setup_database([schema], clients={'reader': [schema]}, domains=domains)
    client = manager.client('reader')
    client._channel.close()  # Replace only the demo endpoint, before any request.
    world = manager.table(schema)
    bootstrap = dict(table=schema.table_name, columns=schema.columns, primary_key=schema.primary_key,
                     public=serialize_public_state(world.public), trusted=_serialize_trusted(world.secret))
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUNBUFFERED='1')
    host_log = (output / 'host.stderr').open('w', encoding='utf-8')
    worker_log = (output / 'worker.stderr').open('w', encoding='utf-8')
    host_process = subprocess.Popen([sys.executable, '-B', str(SCRIPT), '--host'],
        stdout=subprocess.PIPE, stderr=host_log, env=env)
    process = None
    started = time.monotonic()
    try:
        address = json.loads(host_process.stdout.readline())
        with tempfile.TemporaryDirectory(prefix='dbshield-direct-', dir='/tmp') as folder:
            command = worker_command(native, address['port'], folder)
            if native:
                argv = command
            else:
                rendered, base = command
                (output / 'manifest-generation.log').write_text(rendered.stdout + rendered.stderr, encoding='utf-8')
                if rendered.returncode:
                    raise RuntimeError('Manifest generation failed; inspect manifest-generation.log')
                import shutil
                shutil.copy2(str(base) + '.manifest', output / 'dbshield.manifest')
                argv = ['gramine-direct', str(base)]
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=worker_log, env=env)
            connection = PipeConnection(process.stdout, process.stdin, close_writer=True)
            connection.send_bytes(json.dumps(bootstrap).encode())
            del bootstrap
            client._channel = ClientChannel(connection)
            aggregate = run_queries(client, schema)
            worker_maps = Path('/proc/' + str(process.pid) + '/maps').read_text()
            host_maps = Path('/proc/' + str(host_process.pid) + '/maps').read_text()
            worker_image = os.readlink('/proc/' + str(process.pid) + '/exe')
            host_image = os.readlink('/proc/' + str(host_process.pid) + '/exe')
            # The official `loader` entry is a symlink to this ELF image.
            assert worker_image.endswith('/gramine/direct/libpal.so') == (not native)
            assert '/gramine/' not in host_image and '/gramine/direct/libpal.so' not in host_maps
            client.close()
            result = json.loads(connection.recv_bytes())
            code = process.wait(timeout=30)
            host_code = host_process.wait(timeout=30)
            assert code == 0 and host_code == 0 and result['counter'] == 2
            assert result['unlisted_file_blocked'] == (not native)
            assert result['host_stats']['edb_rows'] == 0 and result['host_stats']['index_keys'] == 0
            result.update(ok=True, mode='native' if native else 'gramine-direct', hardware_tee=False,
                trusted_os_development_bootstrap=True, remote_attestation=False,
                client_pid=os.getpid(), host_pid=host_process.pid, enclave_pid=process.pid,
                enclave_executable=worker_image, host_executable=host_image,
                gramine_pal_in_enclave_maps='/gramine/direct/libpal.so' in worker_maps,
                host_outside_gramine=True, enclave_inside_gramine=not native,
                separate_processes=host_process.pid != process.pid, inserted=3,
                range_query_matches=True, aggregate=aggregate, append_after_rebuild_matches=True,
                duration_s=round(time.monotonic() - started, 3), platform=platform.platform())
            (output / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
            print(json.dumps(result, indent=2))
    finally:
        try:
            manager.close()
        except (BrokenPipeError, OSError):
            pass
        for p in (process, host_process):
            stop_process(p)
        host_log.close()
        worker_log.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--worker', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--native', action='store_true', help='Use identical native worker as a control')
    parser.add_argument('--output', type=Path, default=ROOT / 'logs/gramine-direct')
    args = parser.parse_args()
    if args.host:
        return host_server()
    if args.worker is not None:
        return worker(args.worker)
    return launch(args.native, args.output)


if __name__ == '__main__':
    raise SystemExit(main())
