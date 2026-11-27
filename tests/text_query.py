"""Exercise text queries through the Manager, including encrypted Lake references."""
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

    def manage(*args, error=None):
        command = [sys.executable, '-B', str(PROJECT / 'manage.py'),
                   '--root', str(folder / 'state'), *map(str, args)]
        result = subprocess.run(command, text=True, encoding='utf-8', capture_output=True, timeout=60,
                                env=dict(os.environ, DBSHIELD_INPUT_PASSWORD='text-test-password'))
        if error:
            assert result.returncode and error in result.stderr, result.stderr
            return
        assert result.returncode == 0, result.stderr
        return [json.loads(line) for line in result.stdout.splitlines()]

    def query(sql, client='A', error=None):
        result = manage('query', sql, '--client', client, error=error)
        return result[0] if result is not None else None

    key = dict(name='id', type='integer', min=0, max=4294967295)
    station = dict(name='station_name', type='text', max_bytes=255)
    temperature = dict(name='temperature', type='decimal', min='-5', max='60', scale=3)
    template = dict(tables=[
        dict(name='observations', primary_key='id', columns=[key, station, temperature]),
        dict(name='stations', primary_key='id', columns=[key, station]),
    ], clients={'A': ['observations', 'stations'], 'B': ['stations']})
    manage('init', create('template.json', json.dumps(template)))
    manage('import', 'observations', '--client', 'A', '--csv', create(
        'observations.csv', 'id,station_name,temperature\n1,青岛站,18.625\n2,青岛站南,18.624\n'
        "3,O'Brien,-1.250\n4,,0\n5,NORTH,0\n"))
    limit = '港' * 85
    manage('import', 'observations', '--client', 'A', '--records', create(
        'records.jsonl', json.dumps({'metadata':dict(id=6, station_name=limit, temperature=0)})+'\n'))
    manage('import', 'stations', '--client', 'A', '--csv', create(
        'stations.csv', 'id,station_name\n1,青岛站\n2,north\n'))
    attached = create('source.txt', '原始观测\n')
    receipt = manage('import', 'observations', '--client', 'A', '--metadata', create(
        'metadata.json', '{"id":7,"station_name":"青岛站","temperature":12.500}'),
        '--file', attached)[-1]['items'][0]

    rows = query("SELECT id, station_name, temperature, lake_row_id FROM observations "
                 "WHERE station_name = '青岛站' AND temperature BETWEEN 12.500 AND 18.625")
    assert sorted((r['id'], r['station_name'], r['temperature']) for r in rows) == [
        (1, '青岛站', '18.625'), (7, '青岛站', '12.500')]
    row_id = next(r['lake_row_id'] for r in rows if r['id'] == 7)
    original = folder / 'recovered.txt'
    manage('download', 'observations', '--client', 'A', '--lake-row-id', row_id,
           '--object-id', receipt['objects'][0]['object_id'], '--output', original)
    assert original.read_bytes() == attached.read_bytes()
    assert query("SELECT id FROM observations WHERE station_name = 'O''Brien'") == [{'id': 3}]
    assert query("SELECT id FROM observations WHERE station_name = ''") == [{'id': 4}]
    assert query("SELECT id FROM observations WHERE station_name = 'north'") == []
    assert query(f"SELECT id FROM observations WHERE station_name = '{limit}'") == [{'id': 6}]
    joined = query('SELECT observations.id AS id FROM observations JOIN stations '
                   'ON observations.station_name = stations.station_name')
    assert sorted(r['id'] for r in joined) == [1, 7]
    assert query("SELECT station_name, COUNT(*) AS n FROM observations "
                 "WHERE station_name = '青岛站' GROUP BY station_name") == [{'station_name': '青岛站', 'n': 2}]
    query("SELECT id FROM observations WHERE station_name > '青岛站'", error='equality only')
    query('SELECT SUM(station_name) FROM observations', error='requires a numeric column')
    query("SELECT id FROM observations WHERE station_name = '青岛站'", client='B', error='unauthorized')
    manage('import', 'observations', '--client', 'A', '--csv', create(
        'too-long.csv', f'id,station_name,temperature\n8,{limit}X,0\n'), error='exceeds 255 UTF-8 bytes')
    assert query('SELECT COUNT(*) AS n FROM observations') == {'n': 7}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='dbshield-text-') as directory:
        run(Path(directory))
    print('Exact UTF-8 text queries, authorization, attachment retrieval and restart passed.')
