"""Test-only private PostgreSQL and aggregate wall-time instrumentation."""
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
import os
import subprocess
import tempfile
import threading
import time


@contextmanager
def private_postgres(prefix='dbshield-multi-', root=None):
    # Keep stopped encrypted state for inspection, as the other scale drivers do.
    # root=... reuses a persistent cluster so a checkpoint can be resumed later.
    root = Path(root) if root else Path(tempfile.mkdtemp(prefix=prefix, dir='/tmp'))
    root.mkdir(parents=True, exist_ok=True)
    binary = Path(subprocess.check_output(['pg_config', '--bindir'], text=True).strip())
    cluster = root / 'pgdata'
    if not cluster.exists():
        with (root/'pg-init.log').open('w') as log:
            subprocess.run([str(binary/'initdb'), '-D', str(cluster), '--auth-local=peer',
                            '--auth-host=reject', '--no-locale'], check=True, stdout=log, stderr=subprocess.STDOUT)
    subprocess.run([str(binary/'pg_ctl'), '-D', str(cluster), '-l', str(root/'postgres.log'),
                    '-o', f"-k {root} -p 55432 -c listen_addresses=''", '-w', 'start'],
                   check=True, stdout=subprocess.DEVNULL)
    try:
        yield root, f'host={root} port=55432 dbname=postgres user={os.environ.get("USER", "lenovo")}'
    finally:
        subprocess.run([str(binary/'pg_ctl'), '-D', str(cluster), '-m', 'fast', '-w', 'stop'],
                       check=True, stdout=subprocess.DEVNULL)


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
