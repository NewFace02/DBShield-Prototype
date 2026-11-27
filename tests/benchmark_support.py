"""Test-only private PostgreSQL and aggregate wall-time instrumentation."""
from contextlib import contextmanager, nullcontext
from functools import wraps
from pathlib import Path
from getpass import getuser
import shlex
import subprocess
import tempfile
import threading
import time


@contextmanager
def private_postgres(prefix='dbshield-multi-', root=None, *, state_dir=None):
    from psycopg2.extensions import make_dsn

    if root is None:
        if state_dir is not None:
            state_dir = Path(state_dir).expanduser().resolve()
            state_dir.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix=prefix, dir=state_dir))
        sockets = tempfile.TemporaryDirectory(prefix='dbshield-pg-', dir='/tmp')
    else:
        # Existing callers reconnect to a persistent cluster using its root socket.
        root = Path(root).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
        sockets = nullcontext(root)
    binary = Path(subprocess.check_output(['pg_config', '--bindir'], text=True).strip())
    cluster = root / 'pgdata'
    with sockets as socket_dir:
        if not cluster.exists():
            with (root/'pg-init.log').open('w') as log:
                subprocess.run([str(binary/'initdb'), '-D', str(cluster), '--auth-local=peer',
                                '--auth-host=reject', '--no-locale'], check=True, stdout=log, stderr=subprocess.STDOUT)
        ctl = [str(binary/'pg_ctl'), '-D', str(cluster)]
        subprocess.run(ctl + ['-l', str(root/'postgres.log'),
                       '-o', f"-k {shlex.quote(str(socket_dir))} -p 55432 -c listen_addresses=''", '-w', 'start'],
                       check=True, stdout=subprocess.DEVNULL)
        try:
            yield root, make_dsn(host=str(socket_dir), port=55432, dbname='postgres', user=getuser())
        finally:
            subprocess.run(ctl + ['-m', 'fast', '-w', 'stop'], check=True, stdout=subprocess.DEVNULL)


class Timings:
    """Per-thread stacks: inclusive/exclusive times are not blindly additive.

    No arguments, return values, record data or cryptographic keys are recorded.
    This class is installed only by the separate diagnostic entry points.
    """
    def __init__(self):
        self.local = threading.local()
        self.rows = []
        self.guard = threading.Lock()

    def stack(self):
        if not hasattr(self.local, 'stack'):
            self.local.stack = []
            self.local.stats = {}
            with self.guard:
                self.rows.append(self.local.stats)
        return self.local.stack

    @contextmanager
    def span(self, name):
        stack = self.stack()
        frame = [time.perf_counter(), 0.0]
        stack.append(frame)
        try:
            yield
        finally:
            elapsed = time.perf_counter() - frame[0]
            stack.pop()
            if stack:
                stack[-1][1] += elapsed
            stats = self.local.stats.setdefault(name, [0, 0.0, 0.0])
            stats[0] += 1
            stats[1] += elapsed
            stats[2] += elapsed - frame[1]

    def wrap(self, owner, name, label):
        original = getattr(owner, name)
        @wraps(original)
        def timed(*args, **kwargs):
            key = label(*args, **kwargs) if callable(label) else label
            with self.span(key):
                return original(*args, **kwargs)
        setattr(owner, name, timed)

    def report(self):
        result = {}
        for stats in self.rows:
            for name, (count, inclusive, exclusive) in stats.items():
                item = result.setdefault(name, dict(calls=0, inclusive_s=0.0, exclusive_s=0.0))
                item['calls'] += count
                item['inclusive_s'] += inclusive
                item['exclusive_s'] += exclusive
        return result
