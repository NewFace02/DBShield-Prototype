"""Test-only Host observer: record operation counts/shapes, never alter replies.

No plaintext oracle, secret keys or expected results are supplied to this process.
Only aggregate observations are written; request/response payloads are not logged.
"""
from pathlib import Path
import collections
import json
import socket
import sys
import os

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]
from dbshield.split import HostService, _read_frame, _write_frame


def main():
    output = Path(sys.argv[1])
    counts = collections.Counter()
    fields = collections.defaultdict(set)
    forbidden = collections.Counter()
    report = dict(host_pid=os.getpid(), requests=0, responses=0,
                  test_passphrase_in_host_environment=any(name in os.environ for name in
                      ('DBSHIELD_SCALE_PASSPHRASE', 'DBSHIELD_PERF_PASSPHRASE')))
    service = HostService()
    prohibited = {'record', 'record_id', 'rho', 'seq_u', 'predicates', 'queries',
                  'sk_db', 'secret_keys', 'pending_updates', 'k_C', 'expected', 'answer'}

    def visit(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key in prohibited:
                    forbidden[key] += 1
                visit(value)
        elif isinstance(obj, list):
            for item in obj:
                visit(item)

    def save():
        report.update(operations=dict(counts), request_fields={k: sorted(v) for k, v in fields.items()},
                      forbidden_plaintext_fields=dict(forbidden))
        temporary = output.with_suffix('.tmp')
        temporary.write_text(json.dumps(report, indent=2))
        os.replace(temporary, output)

    try:
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(180)
            print(json.dumps(dict(port=listener.getsockname()[1], pid=os.getpid())), flush=True)
            connection, _ = listener.accept()
            with connection, connection.makefile('rb') as reader, connection.makefile('wb') as writer:
                while True:
                    request = _read_frame(reader)
                    if request is None:
                        break
                    op = request.get('op', '?')
                    counts[op] += 1
                    fields[op].update(request)
                    visit(request)
                    report['requests'] += 1
                    # Exactly the production HostService dispatch/delivery path.
                    response = service.handle(request)
                    if op == 'stats':
                        save()
                    try:
                        _write_frame(writer, response)
                        report['responses'] += 1
                    finally:
                        service.complete_response()
    finally:
        save()
        if service.backend is not None:
            service.backend.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
