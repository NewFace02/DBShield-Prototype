"""Isolated benchmark state and aggregate wall-time instrumentation."""
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
import tempfile
import threading
import time


@contextmanager
def benchmark_state(prefix='dbshield-bench-', root=None, *, state_dir=None):
    if root is not None:
        root = Path(root).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
        yield root
        return
    if state_dir is not None:
        state_dir = Path(state_dir).expanduser().resolve()
        state_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=prefix, dir=state_dir) as folder:
        yield Path(folder)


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
