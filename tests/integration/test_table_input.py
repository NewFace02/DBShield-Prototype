"""Small input-boundary and actual Direct roundtrip checks."""
import copy
import base64
import io
import json
import os
import select
import signal
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]
from lake import Lake
from lake.tabular import parse_template, csv_batches, jsonl_batches
from lake.blobstore import BlobCorrupted
from dbshield.cprf_adapter import TableNotAuthorized


class TableInputTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads((ROOT / 'examples/tables/template.json').read_text())

    def test_short_commands_keep_explicit_identity_and_stable_root(self):
        from manage import parse_args
        with patch.dict(os.environ, {}, clear=True):
            args = parse_args(['query', 'SELECT * FROM people', '--client', 'A'])
        self.assertEqual(args.root, ROOT / 'state')
        self.assertEqual(args.sql, 'SELECT * FROM people')
        self.assertEqual(args.client, 'A')
        with patch.dict(os.environ, DBSHIELD_HOME='/tmp/env-db'):
            self.assertEqual(parse_args(['init', 'template.json']).root, Path('/tmp/env-db'))
            args = parse_args(['--root', '/tmp/explicit-db', 'init', 'template.json'])
            self.assertEqual(args.root, Path('/tmp/explicit-db'))
        with patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit) as rejected:
            parse_args(['query', 'SELECT * FROM people'])
        self.assertEqual(rejected.exception.code, 2)

    @unittest.skipUnless(os.environ.get('DBSHIELD_TEST_DIRECT') == '1', 'explicit real Direct run')
    def test_cli_signal_stop_and_failed_save(self):
        with tempfile.TemporaryDirectory(prefix='cli-stop-') as folder:
            root = Path(folder)
            env = dict(os.environ, DBSHIELD_INPUT_PASSWORD='cli-stop-test-password')
            command = [sys.executable, '-B', str(ROOT/'manage.py'), '--root', str(root/'db')]

            def run(*args):
                result = subprocess.run(command + list(args), env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Checkpoint saved; runtime stopped.', result.stderr)
                return json.loads(result.stdout)

            run('init', str(ROOT/'examples/tables/template.json'))
            recovered = []
            for signum, fail_save in ((signal.SIGTERM, False), (signal.SIGINT, False), (signal.SIGTERM, True)):
                csv = root/'input.csv'
                base = 1000 if fail_save else len(recovered)
                csv.write_text('id,age\n' + ''.join('%s,22\n' % i for i in range(base, base + 32)))
                checkpoint = root/'db/checkpoint'
                with subprocess.Popen(command + ['import', 'people', '--client', 'A',
                                      '--csv', str(csv), '--batch', '1'], env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                      start_new_session=True) as process:
                    try:
                        self.assertTrue(select.select([process.stdout], [], [], 120)[0])
                        first = process.stdout.readline()
                        self.assertEqual(json.loads(first)['completed'], 1)
                        if fail_save:
                            checkpoint.chmod(0o500)  # Real filesystem failure, after restore completed.
                        # Terminal Ctrl+C reaches the whole foreground group.
                        if signum == signal.SIGINT:
                            os.killpg(process.pid, signum)
                        else:
                            process.send_signal(signum)
                        tail, errors = process.communicate(timeout=120)
                    finally:
                        checkpoint.chmod(0o700)
                        if process.poll() is None:
                            process.kill()
                            process.wait()
                progress = [json.loads(line) for line in (first + tail).splitlines()]
                if fail_save:
                    self.assertNotEqual(process.returncode, 0)
                    self.assertIn('checkpoint failed', errors)
                    self.assertNotIn('Checkpoint saved; runtime stopped.', errors)
                else:
                    self.assertEqual(process.returncode, 128 + signum, errors)
                    self.assertIn('Checkpoint saved; runtime stopped.', errors)
                    self.assertLess(progress[-1]['completed'], 32)
                    recovered.extend(range(base, base + progress[-1]['completed']))
                rows = run('query', 'SELECT * FROM people', '--client', 'A')
                self.assertEqual(sorted(row['id'] for row in rows), recovered)
                print('CLI_STOP ' + json.dumps(dict(signal=signum, save_failure_injected=fail_save,
                      returncode=process.returncode, committed_before_stop=progress[-1]['completed'],
                      restored_rows=len(rows))), flush=True)

    def test_invalid_templates(self):
        for change in ('type', 'range', 'grant', 'reserved'):
            doc = copy.deepcopy(self.document)
            col = doc['tables'][0]['columns'][1]
            if change == 'type': col['type'] = 'string'
            if change == 'range': col['max'] = 150
            if change == 'grant': doc['clients']['A'] = ['missing']
            if change == 'reserved': col['name'] = 'lake_row_id'
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse_template(doc)

    def test_csv_boundary(self):
        schemas, domains, _ = parse_template(self.document)
        schema = schemas['people']
        def decode(text):
            return list(csv_batches(io.StringIO(text), schema, domains[schema.table_id], 1))
        self.assertEqual(len(decode('age,id\n22,4294967295\n20,1\n')), 2)
        for text in ('id,age\n1,256\n', 'id,age\n1,22.5\n', 'id,age\n1,\n',
                     'id,age,age\n1,2,3\n', 'id\n1\n', 'id,age\n1,2,3\n'):
            with self.subTest(text=text), self.assertRaises(ValueError): decode(text)

    def test_file_manifest_boundary(self):
        schemas, domains, _ = parse_template(self.document)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'object.unknown').write_bytes(bytes(range(256)))
            def decode(item):
                return list(jsonl_batches(io.StringIO(json.dumps(item)), domains[schemas['people'].table_id],
                                          base_dir=root))
            good = dict(metadata=dict(id=1, age=22), files=['object.unknown'])
            self.assertEqual(decode(good), [[(good['metadata'], [root/'object.unknown'])]])
            for bad in (dict(good, files='object.unknown'), dict(good, files=['missing']),
                        dict(good, metadata=dict(id=1, age=True)),
                        dict(good, metadata=dict(id=1, age=22, lake_row_id=7))):
                with self.subTest(item=bad), self.assertRaises(ValueError): decode(bad)

    @unittest.skipUnless(os.environ.get('DBSHIELD_TEST_DIRECT') == '1', 'explicit actual Direct run')
    def test_direct_different_schemas_permissions_and_restart(self):
        from deploy.gramine.runtime import DirectRuntime
        # Same column name, different domains must remain separate after restore.
        self.document['tables'][1]['columns'][1] = dict(name='age', type='integer', min=256, max=511)
        schemas, domains, grants = parse_template(self.document)
        with tempfile.TemporaryDirectory(dir='/tmp') as folder:
            root = Path(folder)
            password = b'input-test-password'
            # Valid PNG and opaque binary: no extension-specific parsing or conversion.
            originals = [base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwC'
                                         'AAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII='),
                         bytes(range(256)) * 17]
            paths = [root/'pixel.png', root/'raw.custom']
            for path, data in zip(paths, originals): path.write_bytes(data)
            uploaded = None
            with DirectRuntime(output=root/'first', passphrase=password,
                               schemas=list(schemas.values()), domains=domains, clients=grants) as runtime:
                a = runtime.client('A')
                app = Lake(str(root/'lake'), password)
                app.attach_session(a, list(schemas.values()), domains)
                for name, value in (('people', 22), ('orders', 300)):
                    schema = schemas[name]
                    batches = csv_batches(io.StringIO(f'id,age\n1,{value}\n'), schema, domains[schema.table_id])
                    if name == 'people':
                        manifest = dict(metadata=dict(id=1, age=value), files=[p.name for p in paths])
                        batches = jsonl_batches(io.StringIO(json.dumps(manifest)), domains[schema.table_id], base_dir=root)
                    insert = a.insert
                    def verify_lake_first(table, records):
                        for record in records:
                            number = record['lake_row_id']
                            original = {k:v for k,v in record.items() if k != 'lake_row_id'}
                            self.assertEqual(app.rows.read(table.table_id, number)['record'], original)
                            key = app.rows.key(table.table_id, number)
                            raw = Path(app.blobs._path(key)).read_bytes()
                            self.assertNotIn(b'"record":', raw)
                            for obj, original in zip(app.rows.get(table.table_id, number), originals):
                                key = app.blobs.make_key(table.table_id, bytes.fromhex(obj['object_id']), obj['version'])
                                self.assertEqual(app.blobs.get(key), original)
                                self.assertNotIn(original, Path(app.blobs._path(key)).read_bytes())
                        return insert(table, records)
                    with patch.object(a, 'insert', side_effect=verify_lake_first):
                        for batch in batches: app.batch_ingest(name, batch, client=a, commit=False)
                    answer = app.query(name, 'age', 'eq', value, client=a)
                    self.assertEqual(answer[0]['metadata'], dict(id=1, age=value))
                    number = answer[0]['lake_row_id']
                    self.assertEqual(app.rows.read(schema.table_id, number)['record'], dict(id=1, age=value))
                    if name == 'people':
                        uploaded = answer[0]
                        self.assertEqual(len(uploaded['objects']), 2)
                        for obj, original in zip(uploaded['objects'], originals):
                            self.assertEqual(app.get_object(name, obj['object_id'], lake_row_id=number, client=a), original)
                        with self.assertRaises(TableNotAuthorized):
                            app.get_object(name, uploaded['objects'][0]['object_id'],
                                           lake_row_id=number, client=runtime.client('B'))
                with self.assertRaises(TableNotAuthorized):
                    runtime.client('B').query_equal(schemas['people'], 'id', 1)
                self.assertEqual(runtime.client('B').query_equal(schemas['orders'], 'age', 300)[0]['age'], 300)
                runtime.checkpoint(root/'saved')
            with DirectRuntime(output=root/'second', passphrase=password, checkpoint=root/'saved') as runtime:
                app = Lake(str(root/'lake'), password)
                app.attach_session(runtime.client('A'), list(schemas.values()), domains)
                for name, value in (('people', 22), ('orders', 300)):
                    rows = runtime.client('A').query_equal(schemas[name], 'age', value)
                    self.assertEqual([(r['id'], r['age']) for r in rows], [(1, value)])
                    self.assertEqual(app.query(name, 'age', 'eq', value)[0]['metadata'], dict(id=1, age=value))
                with self.assertRaises(TableNotAuthorized):
                    runtime.client('B').query_equal(schemas['people'], 'id', 1)
                for obj, original in zip(uploaded['objects'], originals):
                    self.assertEqual(app.get_object('people', obj['object_id'], lake_row_id=uploaded['lake_row_id'],
                                                    client=runtime.client('A')), original)
                obj = uploaded['objects'][0]
                key = app.blobs.make_key(schemas['people'].table_id, bytes.fromhex(obj['object_id']), obj['version'])
                path = Path(app.blobs._path(key))
                damaged = bytearray(path.read_bytes())
                damaged[-1] ^= 1
                path.write_bytes(damaged)
                with self.assertRaises(BlobCorrupted):
                    app.get_object('people', obj['object_id'], lake_row_id=uploaded['lake_row_id'], client=runtime.client('A'))

    @unittest.skipUnless(os.environ.get('DBSHIELD_TEST_DIRECT') == '1', 'explicit actual Direct run')
    def test_cli_file_roundtrip(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as folder:
            root = Path(folder)
            payload = bytes(range(256)) * 5
            (root/'original.anything').write_bytes(payload)
            (root/'metadata.json').write_text(json.dumps(dict(id=1, age=22)))
            (root/'records.jsonl').write_text(json.dumps(dict(metadata=dict(id=2, age=23), files=['original.anything'])))
            (root/'rows.csv').write_text('id,age\n3,24\n')
            env = dict(os.environ, DBSHIELD_INPUT_PASSWORD='cli-file-test-password', DBSHIELD_HOME=str(root/'db'))
            def run(*args, success=True):
                result = subprocess.run([sys.executable, '-B', str(ROOT/'manage.py'),
                                         *map(str, args)],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=120)
                if success:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    return json.loads(result.stdout)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('TableNotAuthorized', result.stderr)
            run('init', ROOT/'examples/tables/template.json')
            receipt = run('import', 'people', '--client', 'A', '--metadata', root/'metadata.json',
                          '--file', 'original.anything')['items'][0]
            second = run('import', 'people', '--client', 'A', '--records', root/'records.jsonl')['items'][0]
            self.assertNotEqual(receipt['lake_row_id'], second['lake_row_id'])
            self.assertEqual(run('import', 'people', '--client', 'A', '--csv', root/'rows.csv')['completed'], 1)
            rows = run('query', 'SELECT * FROM people', '--client', 'A')
            self.assertEqual(sorted((r['id'], r['age']) for r in rows), [(1, 22), (2, 23), (3, 24)])
            self.assertIn(receipt['lake_row_id'], [r['lake_row_id'] for r in rows])
            arguments = ['people', '--lake-row-id', receipt['lake_row_id'],
                         '--object-id', receipt['objects'][0]['object_id']]
            run('download', '--client', 'A', *arguments, '--output', root/'recovered')
            self.assertEqual((root/'recovered').read_bytes(), payload)
            run('download', '--client', 'B', *arguments, '--output', root/'denied', success=False)
            self.assertFalse((root/'denied').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
