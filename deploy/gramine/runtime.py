"""Gramine runtime; Host stays outside the worker in both Direct and SGX modes.

Manager control uses anonymous pipes; each Client has a separate, identity-bound
local session using the existing SDK protocol. Host runs natively and alone
receives the PostgreSQL DSN. The SGX launcher does not provide attested secret
provisioning or an authenticated network service.

Checkpoints are administrative, quiescent snapshots. Trusted state is encrypted
inside the worker before it leaves; Client credentials are saved separately.
No crash consistency, rollback protection or distributed transaction is implied.
"""
from pathlib import Path
from contextlib import contextmanager, ExitStack
import argparse
import copy
import dataclasses
import importlib.util
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]
CHECKPOINT_AAD = b'DBShield-Gramine-Development-Checkpoint-v1'


class PipeConnection:
    def __init__(self, reader, writer, timeout=None):
        self.reader, self.writer, self.timeout = reader, writer, timeout

    def send_bytes(self, data):
        self.writer.write(len(data).to_bytes(4, 'big') + data)
        self.writer.flush()

    def _read(self, count):
        result = bytearray()
        while len(result) < count:
            if self.timeout is not None and not select.select([self.reader], [], [], self.timeout)[0]:
                raise TimeoutError('runtime control channel timed out; inspect worker.stderr')
            part = os.read(self.reader.fileno(), min(count - len(result), 1 << 20))
            if not part:
                raise EOFError('runtime control channel closed; inspect worker.stderr')
            result.extend(part)
        return bytes(result)

    def recv_bytes(self, maximum=256 << 20):
        size = int.from_bytes(self._read(4), 'big')
        if not 0 < size <= maximum:
            raise ValueError('invalid runtime frame size')
        return self._read(size)

    def send(self, document):
        self.send_bytes(json.dumps(document).encode())

    def recv(self):
        return json.loads(self.recv_bytes())


class ExternalHostTransport:
    def __init__(self, port):
        self.port = port

    def start(self):
        self.socket = socket.create_connection(('127.0.0.1', self.port), timeout=30)
        self.socket.settimeout(None)
        self.reader, self.writer = self.socket.makefile('rb'), self.socket.makefile('wb')

    def request(self, request):
        from dbshield.split import _read_frame, _write_frame
        _write_frame(self.writer, request)
        reply = _read_frame(self.reader)
        if reply is None:
            raise EOFError('external Host closed')
        return reply

    def close(self):
        self.writer.close()
        self.reader.close()
        self.socket.close()


def host_server():
    from dbshield.split import serve_host
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(180)
        print(json.dumps(dict(port=listener.getsockname()[1], pid=os.getpid())), flush=True)
        connection, _ = listener.accept()
        with connection, connection.makefile('rb') as reader, connection.makefile('wb') as writer:
            return serve_host(reader, writer)


def _seal(document, passphrase):
    from lake.persist import derive_trusted_key
    from primitive import crypto
    salt = os.urandom(16)
    key = derive_trusted_key(passphrase, salt)
    return salt + crypto.sym_encrypt(key, json.dumps(document, sort_keys=True).encode(), aad=CHECKPOINT_AAD)


def _unseal(data, passphrase):
    from lake.persist import derive_trusted_key
    from primitive import crypto
    key = derive_trusted_key(passphrase, data[:16])
    return json.loads(crypto.sym_decrypt(key, data[16:], aad=CHECKPOINT_AAD))


def worker():
    from dbshield.channel import _JsonConnection, _serve
    from dbshield.multiclient import TableWorld
    from dbshield.roles import Enclave
    from dbshield.split import HostProcessError, RemoteHost, deserialize_public_state
    from dbshield.p1p2 import check_counter_invariant
    from lake.persist import _de_domain, _de_schema, _deserialize_trusted, _serialize_trusted
    control = PipeConnection(sys.stdin.buffer, sys.stdout.buffer)
    bootstrap = control.recv()
    passphrase = bytes.fromhex(bootstrap['passphrase'])
    restoring = 'sealed' in bootstrap
    if restoring:
        from cryptography.exceptions import InvalidTag
        try:
            document = _unseal(bytes.fromhex(bootstrap['sealed']), passphrase)
        except InvalidTag:
            # Send a bounded Manager error before Gramine's process-exit
            # diagnostics; never fall back to Setup or an empty database.
            control.send(dict(ok=False, error='checkpoint authentication failed'))
            return 2
    else:
        document = bootstrap['initial']
    schemas = [_de_schema(s) for s in document['schemas']]
    domains = {bytes.fromhex(t): {c: _de_domain(d) for c, d in ds.items()}
               for t, ds in document['domains'].items()}
    base = _deserialize_trusted(document['trusted'], schemas[0], domains[schemas[0].table_id])
    if {s.table_id: s for s in schemas} != base.schemas:
        raise ValueError('checkpoint schemas disagree with authenticated protocol state')
    public = deserialize_public_state(bootstrap['public'])
    try:
        host = RemoteHost(public, transport=ExternalHostTransport(bootstrap['host_port']),
                          initialize=not restoring)
    except HostProcessError as exc:
        control.send(dict(ok=False, error=str(exc)))
        return 2
    if host.info['storage'] != bootstrap['storage']:
        raise ValueError('Host backend differs from configured backend')
    if bootstrap['storage'] == 'postgresql' and host.info['namespace'] != bootstrap['namespace']:
        raise ValueError('Host PostgreSQL namespace mismatch')
    worlds = {}
    for schema in schemas:
        secret = copy.copy(base)
        secret.schema = schema
        secret.keys = dataclasses.replace(base.keys, col_keys=dict(base.sigma[schema.table_id]))
        view = copy.copy(public)
        view.schema = schema
        enclave = Enclave(secret, domains=domains[schema.table_id])
        worlds[schema.table_id] = TableWorld(schema, view, secret, enclave, host, None)
    for world in worlds.values():
        world.enclave._table_enclaves = {t: w.enclave for t, w in worlds.items()}
    first = next(iter(worlds.values()))
    problems = check_counter_invariant(first.enclave, host)
    if problems:
        raise ValueError('checkpoint counter mismatch: ' + ';'.join(problems))
    # Identity is fixed by Manager bootstrap and the accepted endpoint, never
    # read from a Client request. Direct still trusts the local OS/loopback.
    identities = bootstrap['clients']
    if set(identities) != set(base.uc):
        raise ValueError('Client roster differs from authenticated state')
    # Manager supplies only grant identifiers, derived from its capabilities.
    # No Client F1 secrets or expected-f map enter the worker.
    grants = {cid: frozenset(bytes.fromhex(t) for t in tids) for cid, tids in identities.items()}
    if any(not tids or not tids.issubset(worlds) for tids in grants.values()):
        raise ValueError('invalid Manager session table grant')
    expected_rows = None
    if restoring and bootstrap['storage'] == 'postgresql':
        expected_rows = document.get('emm_rows', bootstrap['public'].get('storage_stats', {}).get('emm'))
    del bootstrap, document, secret, base, public, view

    def status():
        state = first.secret
        return dict(counters={w.schema.table_name: w.enclave.counter for w in worlds.values()},
                    pending_updates=len(state.pending_updates), host=host.stats(),
                    counter_invariant_errors=check_counter_invariant(first.enclave, host),
                    trusted_state_bytes=state.trusted_bytes(),
                    trusted_fields=sorted(vars(state)), enclave_fields=sorted(vars(first.enclave)),
                    checkpoint_fields=sorted(_serialize_trusted(state)))

    initial_status = status()
    if expected_rows is not None and expected_rows != initial_status['host']['emm']:
        host.close()
        control.send(dict(ok=False, error='PostgreSQL row count differs from the checkpoint'))
        return 2

    lock = threading.RLock()
    threads, listeners = [], []
    ports = {}

    def serve(listener, identity):
        try:
            connection, _ = listener.accept()
            _serve(_JsonConnection(connection), {t: worlds[t] for t in grants[identity]}, lock, identity)
        finally:
            listener.close()

    for identity in identities:
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(180)
        ports[identity] = listener.getsockname()[1]
        thread = threading.Thread(target=serve, args=(listener, identity), daemon=True)
        listeners.append(listener)
        threads.append(thread)
        thread.start()

    try:
        control.send(dict(ok=True, ports=ports, status=initial_status))
        while True:
            message = control.recv()
            operation = message.get('operation')
            try:
                with lock:
                    if operation == 'status':
                        result = status()
                    elif operation == 'checkpoint':
                        # Authenticated application state; no row/answer mirror.
                        from lake.persist import _ser_schema, _ser_domain
                        saved = dict(schemas=[_ser_schema(s) for s in schemas],
                            domains={t.hex(): {c: _ser_domain(d) for c, d in ds.items()}
                                     for t, ds in domains.items()}, trusted=_serialize_trusted(first.secret))
                        snapshot_status = status()
                        if host.info['storage'] == 'postgresql':
                            saved['emm_rows'] = snapshot_status['host']['emm']
                        result = dict(sealed=_seal(saved, passphrase).hex(),
                                      public=host.call('dump_public')['public'], status=snapshot_status)
                        del saved
                    elif operation == 'shutdown':
                        if any(t.is_alive() for t in threads):
                            raise RuntimeError('close Client sessions before shutdown')
                        control.send(dict(ok=True, result={}))
                        break
                    else:
                        raise ValueError('unsupported Manager control operation')
                control.send(dict(ok=True, result=result))
                del result
            except Exception as exc:
                control.send(dict(ok=False, error=type(exc).__name__ + ': ' + str(exc)))
    finally:
        for listener in listeners:
            listener.close()
        host.close()
    return 0


def trusted_dependencies():
    paths = [Path(sys.executable).resolve(), Path(sysconfig.get_path('stdlib')),
             ROOT / 'project/dbshield', ROOT / 'project/primitive', ROOT / 'lake', Path(__file__).resolve()]
    for name in ('coincurve', 'cryptography', 'cffi', '_cffi_backend', 'pycparser'):
        spec = importlib.util.find_spec(name)
        if spec is None:
            raise RuntimeError('Missing dependency: ' + name)
        paths.append(Path(spec.origin).parent if spec.submodule_search_locations else Path(spec.origin))
    for path in list(paths):
        candidates = list(path.rglob('*.so')) if path.is_dir() else [path]
        for candidate in candidates:
            if candidate.suffix != '.so' and candidate != Path(sys.executable).resolve():
                continue
            p = subprocess.run(['ldd', str(candidate)], capture_output=True, text=True, timeout=30)
            for line in p.stdout.splitlines():
                fields = line.split()
                if '=>' in fields:
                    library = fields[fields.index('=>') + 1]
                    if library.startswith('/') and Path(library).name.startswith(('libgcc_s', 'libffi', 'libstdc++', 'libpython', 'libcrypto')):
                        paths.append(Path(library))
    return sorted({str(p) + ('/' if p.is_dir() else '') for p in paths})


def client_from_bundle(bundle, channel):
    from dbshield.cprf_adapter import F1, TableRegistry
    from dbshield.multiclient import MultiClient
    from dbshield.roles import Client, ClientState, Schema
    f1, registry = F1(), TableRegistry()
    for tid in bundle['table_order']:
        registry.register(bytes.fromhex(tid))
    capability = f1.import_capability(bundle['capability'], registry)
    sequence = [int(bundle['seq_u'])]
    views = {}
    for desc in bundle['schemas']:
        schema = Schema(desc['table_name'], tuple(desc['columns']), desc['primary_key'])
        state = ClientState(schema.table_name, schema.columns, schema.primary_key, capability)
        client = Client(state, client_id=bundle['client_id'], seq=sequence)
        client._bind_f1(f1, registry)
        views[schema.table_id] = client
    return MultiClient(bundle['client_id'], capability, views, sequence, channel)


class DirectRuntime:
    """Manager launcher. Ordinary callers receive only client(id).

    open(checkpoint=...) manages restore/create and saving on close. The low-level
    constructor retains explicit checkpoint/close behavior for existing callers.
    PG state remains in its original namespace; no power-loss recovery is implied.
    """
    def __init__(self, *, output, passphrase, schemas=None, clients=None, domains=None,
                 pg_dsn=None, pg_namespace=None, checkpoint=None, native=False,
                 sgx_key=None, host_argv=None):
        from dbshield.multiclient import setup_database
        from dbshield.split import serialize_public_state
        from lake.persist import _ser_schema, _ser_domain, _serialize_trusted
        from lake.multi_persist import _unseal as unseal_credentials
        if sys.platform != 'linux' or sys.version_info[:2] != (3, 9):
            raise RuntimeError('Direct runtime currently requires Linux Python 3.9')
        if not isinstance(passphrase, bytes) or len(passphrase) < 8:
            raise ValueError('Manager checkpoint passphrase must be at least 8 bytes')
        if bool(pg_dsn) != bool(pg_namespace):
            raise ValueError('PostgreSQL requires an explicit DSN and isolated namespace')
        if native and sgx_key is not None:
            raise ValueError('native and SGX modes are mutually exclusive')
        if sgx_key is not None:
            sgx_key = Path(sgx_key).expanduser().resolve()
            if not sgx_key.is_file():
                raise FileNotFoundError('Gramine SGX signing key not found: ' + str(sgx_key))
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.native, self.sgx_key, self.passphrase = native, sgx_key, passphrase
        self.namespace = pg_namespace
        self.storage = 'postgresql' if pg_dsn else 'memory'
        if checkpoint is not None and any(v is not None for v in (schemas, clients, domains)):
            raise ValueError('restore uses authenticated checkpoint configuration; create a new database to change domains')
        self.sessions = {}
        self._manager_lock = threading.RLock()
        self._closed = False
        self._save_path = None
        self._saved_status = None
        self.process = self.host_process = None
        self._logs = []
        if checkpoint is not None:
            folder = Path(checkpoint)
            metadata = json.loads((folder / 'runtime.json').read_text())
            if metadata['format'] != 1 or metadata['storage'] != self.storage or metadata['namespace'] != pg_namespace:
                raise ValueError('checkpoint runtime/backend mismatch')
            bundles = unseal_credentials(folder / 'clients.bin', passphrase, b'DBShieldRuntimeClients1')
            bootstrap = dict(sealed=(folder / 'enclave.bin').read_bytes().hex(),
                             public=json.loads((folder / 'public.json').read_text()))
        else:
            manager = setup_database(schemas, clients=clients, domains=domains)
            first = next(iter(manager.tables.values()))
            bundles = {}
            for cid, cap in manager.clients.items():
                bundles[cid] = dict(client_id=cid, seq_u=0, capability=manager.f1.export_capability(cap),
                    table_order=[t.hex() for t in manager.tables],
                    schemas=[dict(table_name=w.schema.table_name, columns=w.schema.columns,
                                  primary_key=w.schema.primary_key)
                             for t, w in manager.tables.items() if t in cap.authorized_table_ids()])
            bootstrap = dict(public=serialize_public_state(first.public), initial=dict(
                schemas=[_ser_schema(w.schema) for w in manager.tables.values()],
                domains={t.hex(): {c: _ser_domain(d) for c, d in w.enclave.domains.items()}
                         for t, w in manager.tables.items()}, trusted=_serialize_trusted(first.secret)))
            manager.close()
            del manager, first
        grants = {}
        for cid, bundle in bundles.items():
            credential = client_from_bundle(bundle, None)
            grants[cid] = [tid.hex() for tid in credential._cap.authorized_table_ids()]
        del credential
        bootstrap.update(passphrase=passphrase.hex(), clients=grants,
                         storage=self.storage, namespace=pg_namespace)
        self._temporary = tempfile.TemporaryDirectory(prefix='dbshield-runtime-', dir='/tmp')
        try:
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONUNBUFFERED='1')
            # The ordinary Host must not inherit the Manager's CLI password.
            env.pop('DBSHIELD_INPUT_PASSWORD', None)
            # Never let a caller's inherited DSN silently change memory mode.
            env.pop('DBSHIELD_PG_DSN', None)
            env.pop('DBSHIELD_PG_NAMESPACE', None)
            host_env = dict(env)
            if pg_dsn:
                host_env.update(DBSHIELD_PG_DSN=pg_dsn, DBSHIELD_PG_NAMESPACE=pg_namespace)
            host_log = (self.output / 'host.stderr').open('w')
            self._logs.append(host_log)
            argv = host_argv or [sys.executable, '-B', str(Path(__file__).resolve()), '--host']
            self.host_process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=host_log,
                                                 env=host_env, start_new_session=True)
            if not select.select([self.host_process.stdout], [], [], 30)[0]:
                raise TimeoutError('Host startup timed out')
            address = json.loads(self.host_process.stdout.readline())
            bootstrap['host_port'] = address['port']
            if native:
                argv = [sys.executable, '-B', str(Path(__file__).resolve()), '--worker']
            else:
                base = Path(self._temporary.name) / 'dbshield'
                args = ['gramine-manifest', '-Dpython_executable=' + str(Path(sys.executable).resolve()),
                        '-Dpython_stdlib=' + sysconfig.get_path('stdlib'),
                        '-Dsite_packages=' + sysconfig.get_path('purelib'), '-Dproject_root=' + str(ROOT),
                        '-Dtrusted_files=' + '|'.join(trusted_dependencies()),
                        str(Path(__file__).with_name('runtime.manifest.template')), str(base) + '.manifest']
                result = subprocess.run(args, capture_output=True, text=True, timeout=120)
                (self.output / 'manifest-generation.log').write_text(result.stdout + result.stderr)
                if result.returncode:
                    raise RuntimeError('manifest generation failed')
                if sgx_key is not None:
                    signed = subprocess.run([
                        'gramine-sgx-sign', '--manifest', str(base) + '.manifest',
                        '--output', str(base) + '.manifest.sgx', '--key', str(sgx_key)],
                        capture_output=True, text=True, timeout=300)
                    (self.output / 'manifest-signing.log').write_text(signed.stdout + signed.stderr)
                    if signed.returncode:
                        raise RuntimeError('SGX manifest signing failed')
                    shutil.copy2(str(base) + '.manifest.sgx', self.output / 'dbshield.manifest.sgx')
                    shutil.copy2(str(base) + '.sig', self.output / 'dbshield.sig')
                    argv = ['gramine-sgx', str(base)]
                else:
                    shutil.copy2(str(base) + '.manifest', self.output / 'dbshield.manifest')
                    argv = ['gramine-direct', str(base)]
            worker_log = (self.output / 'worker.stderr').open('w')
            self._logs.append(worker_log)
            self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=worker_log, env=env, start_new_session=True)
            self.control = PipeConnection(self.process.stdout, self.process.stdin, timeout=900)
            self.control.send(bootstrap)
            del bootstrap
            ready = self.control.recv()
            if not ready['ok']:
                raise RuntimeError(ready.get('error', 'worker startup failed'))
            self.initial_status = ready['status']
            from dbshield.channel import _JsonConnection, ClientChannel
            for cid, port in ready['ports'].items():
                connection = socket.create_connection(('127.0.0.1', port), timeout=30)
                connection.settimeout(None)
                self.sessions[cid] = client_from_bundle(bundles[cid], ClientChannel(_JsonConnection(connection)))
            del bundles
        except BaseException:
            self.close(graceful=False)
            raise

    @classmethod
    def open(cls, *, checkpoint, **options):
        """Open persisted state, or create once from supplied Setup configuration.

        An existing but damaged/incomplete checkpoint fails; never rerun Setup.
        Schemas/clients/domains are creation-only when using this managed entry.
        """
        folder = Path(checkpoint).resolve()
        if folder.exists():
            for key in ('schemas', 'clients', 'domains'):
                options.pop(key, None)
            options['checkpoint'] = folder
        elif options.get('schemas') is None:
            raise FileNotFoundError('checkpoint does not exist; explicit Setup configuration is required')
        runtime = cls(**options)
        runtime._save_path = folder
        return runtime

    def client(self, identity):
        return self.sessions[identity]

    def _control(self, operation):
        with self._manager_lock:
            if self._closed:
                raise RuntimeError('runtime is closed')
            self.control.send(dict(operation=operation))
            reply = self.control.recv()
            if not reply['ok']:
                raise RuntimeError(reply['error'])
            return reply['result']

    def status(self):
        return self._control('status')

    def process_info(self):
        def info(process):
            maps = Path('/proc/%s/maps' % process.pid).read_text()
            return dict(pid=process.pid, executable=os.readlink('/proc/%s/exe' % process.pid),
                        gramine_pal=any('/gramine/' + mode + '/libpal.so' in maps
                                        for mode in ('direct', 'sgx')))
        return dict(manager_pid=os.getpid(), host=info(self.host_process), enclave=info(self.process),
                    mode='native' if self.native else 'gramine-sgx' if self.sgx_key else 'gramine-direct',
                    hardware_tee=bool(self.sgx_key),
                    remote_attestation=False, trusted_os_transport=True)

    @contextmanager
    def _quiescent(self, *, stopping=False):
        with self._manager_lock, ExitStack() as locks:
            clients = list(self.sessions.values())
            if stopping:
                for client in clients:
                    client._stopping.set()
            # Wait for whole SDK operations, including P1 preparation/retries.
            for client in clients:
                locks.enter_context(client._operation_lock)
            yield

    def checkpoint(self, folder):
        from lake.persist import _atomic_write
        from lake.multi_persist import _seal as seal_credentials
        folder = Path(folder)
        with self._quiescent(), ExitStack() as locks:
            for client in self.sessions.values():
                locks.enter_context(client._channel._lock)
            result = self._control('checkpoint')
            if result['status']['pending_updates'] or result['status']['counter_invariant_errors']:
                raise RuntimeError('cannot checkpoint pending or inconsistent protocol state')
            _atomic_write(str(folder / 'enclave.bin'), bytes.fromhex(result['sealed']))
            _atomic_write(str(folder / 'public.json'), json.dumps(result['public'], sort_keys=True).encode())
            seal_credentials(folder / 'clients.bin', {cid: c.credential_bundle() for cid, c in self.sessions.items()},
                             self.passphrase, b'DBShieldRuntimeClients1')
            _atomic_write(str(folder / 'runtime.json'), json.dumps(dict(format=1, storage=self.storage,
                          namespace=self.namespace), sort_keys=True).encode())
            return result['status']

    def stop(self, folder=None):
        """Refuse new operations, drain, save, then exit. Save failure stays retryable."""
        folder = self._save_path if folder is None else folder
        if folder is None:
            raise ValueError('stop requires a checkpoint path; use open() or stop(path)')
        with self._quiescent(stopping=True):
            if self._closed:
                return self._saved_status
            try:
                self._saved_status = self.checkpoint(folder)
            except Exception as exc:
                raise RuntimeError('checkpoint failed; runtime remains paused and alive; '
                                   'fix storage and retry stop() before shutdown') from exc
            self._close(graceful=True)
            return self._saved_status

    def close(self, graceful=True):
        if graceful and self._save_path is not None:
            return self.stop()
        if graceful:
            with self._quiescent(stopping=True):
                return self._close(graceful=True)
        with self._manager_lock:
            return self._close(graceful=False)

    def _close(self, graceful):
        if self._closed:
            return
        error = None
        for client in self.sessions.values():
            try:
                client.close()
            except OSError:
                pass
        self.sessions.clear()
        if graceful and self.process is not None and self.process.poll() is None:
            # EOF reaches the existing SDK session threads before shutdown.
            import time
            for attempt in range(50):
                try:
                    self._control('shutdown')
                    break
                except RuntimeError as exc:
                    if 'close Client sessions' not in str(exc):
                        error = exc
                        break
                    time.sleep(0.02)
            try:
                code = self.process.wait(timeout=30)
                host_code = self.host_process.wait(timeout=30)
                if code or host_code:
                    error = RuntimeError('runtime exited unsuccessfully')
            except subprocess.TimeoutExpired as exc:
                error = exc
        for process in (self.process, self.host_process):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if process is not None:
                for stream in (process.stdin, process.stdout):
                    if stream is not None:
                        stream.close()
        for log in self._logs:
            log.close()
        self._temporary.cleanup()
        self._closed = True
        if error:
            raise error

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        try:
            self.close(graceful=self._save_path is not None or kind is None)
        except BaseException as exc:
            # A leaving context has no retry loop. Release processes, but never
            # swallow the save failure or claim a successful shutdown.
            self.close(graceful=False)
            if self._save_path is not None:
                raise RuntimeError('managed shutdown failed; processes released; '
                                   'safe saved exit was not confirmed') from exc
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', action='store_true')
    parser.add_argument('--worker', action='store_true')
    args = parser.parse_args()
    if args.host:
        return host_server()
    if args.worker:
        return worker()
    parser.error('Import DirectRuntime from the application; --host/--worker are internal entry points')


if __name__ == '__main__':
    raise SystemExit(main())
