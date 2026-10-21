"""Small, real prototype demo; synthetic input and oracle stay in this script."""
from pathlib import Path
import hashlib
import json
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT)]
from env_check import ensure_import_paths
ensure_import_paths()
import lake
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema


def main():
    schema = lake.reference_schema(Schema('observations', ('id', 'value'), 'id'))
    domains = lake.reference_domains({c: AttributeDomain(c, 0, 255) for c in ('id', 'value')})
    db = setup_database([schema], clients={'reader': [schema]}, domains=domains, remote=True)
    with tempfile.TemporaryDirectory(prefix='dbshield-demo-') as folder:
        app = lake.Lake(folder, b'synthetic-demo-checkpoint-password')
        app.attach_database(db)
        try:
            client = db.client('reader')
            raw = b'Synthetic sample file for the DBShield prototype.'
            receipt = app.batch_ingest('observations', [({'id': 13, 'value': 42}, [raw]),
                                                       ({'id': 14, 'value': 55}, [])], client=client)
            rows = app.query('observations', 'value', 'between', lower=40, upper=60, client=client)
            assert {r['metadata']['id'] for r in rows} == {13, 14}
            selected = next(r for r in rows if r['metadata']['id'] == 13)
            data = app.get_object('observations', selected['objects'][0]['object_id'],
                                  lake_row_id=selected['lake_row_id'], client=client)
            assert data == raw
            aggregate = client.query_sql('SELECT count(*) AS n, sum(value) AS total '
                                         'FROM observations WHERE value BETWEEN 40 AND 60')
            assert aggregate == {'n': 2, 'total': 97}
            app.close()
        finally:
            db.close()
        restored = lake.Lake(folder, b'synthetic-demo-checkpoint-password', split_host=True)
        try:
            again = restored.query('observations', 'id', '=', 13, client=restored._db.client('reader'))
            assert [r['metadata'] for r in again] == [{'id': 13, 'value': 42}]
        finally:
            restored._db.close()
        print(json.dumps({'stage': 'prototype', 'inserted': receipt['records'],
                          'committed_batches': receipt['c_T_after'],
                          'query_rows': [r['metadata'] for r in rows], 'aggregate': aggregate,
                          'raw_file_sha256_matches': hashlib.sha256(data).digest() == hashlib.sha256(raw).digest(),
                          'restart_query_matches': True, 'real_remote_host': True,
                          'hardware_tee': False}, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
