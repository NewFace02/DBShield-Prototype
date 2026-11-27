"""Regression test for decimal templates, ingestion, queries, and restore."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


PROJECT = Path(__file__).resolve().parents[1]


def run(folder):
    def create(name, data):
        path = folder / name
        path.write_text(data, encoding='utf-8')
        return path

    def manage(*args, succeeds=True):
        command = [sys.executable, '-B', str(PROJECT / 'manage.py'),
                   '--root', str(folder / 'state'), *map(str, args)]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60,
                                env=dict(os.environ, DBSHIELD_INPUT_PASSWORD='decimal-test-password'))
        if not succeeds:
            assert result.returncode, result.stdout
            return result.stderr
        assert result.returncode == 0, result.stderr
        return [json.loads(line) for line in result.stdout.splitlines()]

    def query(sql):
        return manage('query', sql, '--client', 'A')[0]

    key = dict(name='id', type='integer', min=0, max=4294967295)
    temperature = dict(name='temperature', type='decimal', scale=3, min='-5', max=60.0)
    weight = dict(name='weight', type='integer', min=0, max=7)
    reference = dict(temperature, scale=2, index='equality')
    template = dict(tables=[
        dict(name='observations', primary_key='id', columns=[key, temperature, weight]),
        dict(name='reference_points', primary_key='id', columns=[key, reference]),
    ], clients={'A': ['observations', 'reference_points'], 'B': ['reference_points']})
    manage('init', create('template.json', json.dumps(template)))
    manage('import', 'observations', '--client', 'A', '--csv',
           create('rows.csv', 'id,temperature,weight\n1,18.625,2\n2,-1.250,3\n'))
    manage('import', 'observations', '--client', 'A', '--metadata',
           create('one.json', '{"id":3,"temperature":18.625,"weight":4}'))
    manage('import', 'observations', '--client', 'A', '--records', create(
        'rows.jsonl', '{"metadata":{"id":4,"temperature":60,"weight":1}}\n'
        '{"metadata":{"id":5,"temperature":0.000,"weight":1}}\n'))
    manage('import', 'reference_points', '--client', 'A', '--csv',
           create('reference.csv', 'id,temperature\n10,-1.25\n11,18.62\n'))

    rows = query('SELECT id, temperature AS temp FROM observations WHERE temperature = 18.625')
    assert sorted((row['id'], row['temp']) for row in rows) == [(1, '18.625'), (3, '18.625')]
    stats = query('SELECT COUNT(*) AS n, SUM(temperature) AS total, AVG(temperature) AS mean, '
                  'MIN(temperature) AS low, MAX(temperature) AS high FROM observations '
                  'WHERE temperature BETWEEN -1.250 AND 18.625 AND temperature > -1.250')
    assert stats == dict(n=3, total='37.250', mean='12.41666666666666666666666667',
                         low='0.000', high='18.625'), stats
    assert query('SELECT SUM(temperature * weight) AS total FROM observations') == {'total': '168.000'}
    groups = query('SELECT temperature, COUNT(*) AS n FROM observations '
                   'WHERE temperature >= 18.625 GROUP BY temperature')
    assert sorted((row['temperature'], row['n']) for row in groups) == [('18.625', 2), ('60.000', 1)]
    assert query('SELECT observations.id AS id FROM observations JOIN reference_points '
                 'ON observations.temperature = reference_points.temperature') == [{'id': 2}]
    assert query('SELECT temperature FROM reference_points WHERE temperature = -1.25') == [
        {'temperature': '-1.25'}]
    assert query('SELECT SUM(temperature) AS total FROM observations WHERE temperature < -5') == {
        'total': None}
    assert query('SELECT SUM(weight) AS total FROM observations WHERE id = 1') == {'total': 2}
    assert 'decimal places' in manage('query', 'SELECT id FROM observations WHERE temperature = 18.6251',
                                      '--client', 'A', succeeds=False)
    assert 'unauthorized' in manage('query', 'SELECT * FROM observations', '--client', 'B', succeeds=False)
    for value, reason in [('18.6251', 'decimal places'), ('60.001', 'outside the domain'),
                          ('NaN', 'must be finite')]:
        path = create('bad.csv', f'id,temperature,weight\n6,{value},1\n')
        error = manage('import', 'observations', '--client', 'A', '--csv', path, succeeds=False)
        assert reason in error, error
    assert query('SELECT COUNT(*) AS n FROM observations') == {'n': 5}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='dbshield-decimal-') as directory:
        run(Path(directory))
    print('Decimal ingestion, queries, authorization and checkpoint restore passed.')
