"""Local walkthrough of the real DBShield protocol on public Argo observations."""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'project')]

from dbshield import edb_block, p1p2, query, roles
from dbshield.codec import H1
from dbshield.domain import AttributeDomain
from argo_input import observation, pressure, read_observations, scaled_number
from postgres import PostgresBackend

PRESSURE = 'pressure_centi_dbar'
TEMP = 'temperature_milli_c'
SCHEMA = roles.Schema('argo', ('record_id', PRESSURE, TEMP), 'record_id')
DOMAINS = {
    'record_id': AttributeDomain('record_id', 0, (1 << 32) - 1, indexed=False),
    PRESSURE: AttributeDomain(PRESSURE, 0, (1 << 21) - 1),
    TEMP: AttributeDomain(TEMP, -3000, -3000 + (1 << 16) - 1, indexed=False, filterable=False),
}
INITIAL_SAMPLE = ((8400, 25788), (9500, 25467), (10400, 25183),
                  (11400, 24908), (12500, 24445), (13400, 24089))  # 6902746_prof.nc
AGGREGATES = {'count': 'COUNT(*)', **{op: f'{op.upper()}(temperature)' for op in ('avg', 'sum', 'min', 'max')}}
MAX_REQUEST_BYTES = 1024 * 1024


def display(row):
    return dict(record_id=row['record_id'], pressure=row[PRESSURE] / 100, temperature=row[TEMP] / 1000)


def pressure_interval(node):
    return [node.lo / 100, node.hi / 100]


def references(store, addresses):
    return [dict(store=store, address=address.hex()) for address in addresses]


class Trace:
    def __init__(self):
        self.events = []
        self.phase = 'update'
        self.headers = {}
        self.emm_by_rid = {}
        self.predicate = None
        self.rebuild_at = None

    def begin(self, phase):
        self.phase, self.events = phase, []
        self.rebuild_at = None
        self.emm_by_rid.clear()

    def add(self, role, title, detail, fields, refs=(), *, snapshot='before', rebuild=False):
        if rebuild and self.rebuild_at is None:
            self.rebuild_at = len(self.events)
        self.events.append(dict(phase=self.phase, role=role, title=title, detail=detail,
                                fields=fields, refs=list(refs), snapshot=snapshot))


class TracedStore:
    def __init__(self, store, name, trace):
        self.store, self.name, self.trace = store, name, trace
        self.addresses = set()

    def __getattr__(self, name):
        return getattr(self.store, name)

    def put(self, address, value):
        self.store.put(address, value)
        self.addresses.add(address)

    def put_many(self, updates):
        self.store.put_many(updates)
        self.addresses.update(updates)

    def get(self, address):
        value = self.store.get(address)
        self.read_event([address], [] if value is None else [address])
        return value

    def get_many(self, addresses):
        addresses = list(addresses)
        values = self.store.get_many(addresses)
        self.read_event(addresses, values)
        return values

    def read_event(self, addresses, hits):
        if self.trace.phase != 'query' or not addresses:
            return
        fields = {'查找地址': [a.hex() for a in addresses], '找到的键值数': len(hits)}
        self.trace.add('Host', f'读取 PostgreSQL · {self.name}', '按不透明地址取回密文。',
                       fields, references(self.name, hits))

    def delete_consumed(self, addresses):
        self.store.delete_consumed(addresses)
        self.addresses.difference_update(addresses)
        self.trace.add('Host', '重建 · 删除旧索引键', '已读取的旧索引键在重建事务中移除。',
                       {'删除的键值数': len(set(addresses))}, references(self.name, dict.fromkeys(addresses)), rebuild=True)

    def put_rebuilt(self, make_items):
        updates = dict(make_items())
        self.store.put_rebuilt(updates.items)
        self.addresses.update(updates)
        self.trace.add('Host', '重建 · 写回融合块', '按当前轮次写入块头和重建后的索引条目。',
                       {'写回键值数': len(updates), '融合标志': 0}, references(self.name, updates), snapshot='after', rebuild=True)

    def snapshot(self):
        stored = self.store.get_many(self.addresses)
        if self.name == 'EMM':
            return [dict(address=a.hex(), value=e.hex(), kind='行密文') for a, e in sorted(stored.items())]
        headers = self.trace.headers
        # Keep only states of live headers, including newly fused blocks.
        for address in headers.keys() - stored.keys():
            del headers[address]
        rows = []
        for address, value in sorted(stored.items()):
            row = dict(address=address.hex(), value=value.hex(), kind='索引条目')
            if address in headers:
                state, write_round = headers[address]
                count, flag = edb_block.decrypt_header(state, value)
                packed = edb_block.entry_addresses(state, 1, count)
                width = edb_block.H1_LEN
                members = [packed[i:i + width].hex() for i in range(0, len(packed), width)]
                row.update(kind='块头', block=dict(round=write_round, flag=flag, members=members))
            rows.append(row)
        return rows


class TracedEnclave(roles.Enclave):
    def __init__(self, secret, trace):
        super().__init__(secret, domains=DOMAINS)
        self.trace = trace

    def prepare_insert(self, record, *, record_id):
        update = super().prepare_insert(record, record_id=record_id)
        trace = self.trace
        kv = update.host_update
        path = DOMAINS[PRESSURE].path(record[PRESSURE])
        trace.add('Enclave', f'P1 · 加密观测 #{record["record_id"]}',
                  'Sym.Enc 加密观测行，SCEMM.UpdToken 生成行令牌和 EMM 键值。',
                  {'输入': display(record), '压力 BRC 路径（dbar）': list(map(pressure_interval, path)),
                   'rtk': update.row_token.hex(), 'EMM 地址 u': kv.u.hex(), 'EMM 载荷 e': kv.e.hex()},
                  references('EMM', [kv.u]))
        return update

    def node_states(self, nodes, c, f=None):
        states = super().node_states(nodes, c, f)
        groups, refs = [], []
        for (column, node), state in zip(nodes, states):
            header = edb_block.block_address(state)
            entries = nodes[column, node]
            addresses = [edb_block.entry_address(state, i) for i in range(1, len(entries) + 1)]
            self.trace.headers[header] = (state, c)
            groups.append({'列': '压力（dbar）' if column == self.schema.column_id(PRESSURE) else 'record_id',
                           'BRC 节点': pressure_interval(node) if hasattr(node, 'lo') else '等值',
                           'st': state.hex(), '块头 u': header.hex(), '条目数 t': len(entries),
                           '索引条目地址': [a.hex() for a in addresses]})
            refs.extend([header, *addresses])
        self.trace.add('Enclave', f'P2 · 计算第 {c} 轮索引',
                       '按索引节点归组。对每个节点求轮次状态，再派生块头和索引条目的地址。',
                       {'更新轮次': c, '节点数': len(groups), '实际节点和地址': groups}, references('EDB', refs))
        return states

    def issue_range_token(self, column, lo, hi, *, f=None):
        token = super().issue_range_token(column, lo, hi, f=f)
        domain = DOMAINS[column]
        cover = {'记录 ID': lo}
        if domain.indexed:
            cover = {'压力区间（dbar）': [lo / 100, hi / 100],
                     'BRC 根区间（dbar）': pressure_interval(domain.brc_domain.root),
                     'BRC 区间（dbar）': list(map(pressure_interval, domain.cover(lo, hi)))}
        cover['qtk 能力'] = [{'c': cap.c, '计数器区间和种子': [(n.lo, n.hi, n.seed.hex()) for n in cap.ck.nodes]}
                           for cap in token.capabilities]
        self.trace.add('Enclave', '校验条件并生成 qtk',
                       '根据查询条件选择索引节点，为 Host 生成按更新轮次受限的查询能力。', cover)
        return token

    def _decrypt_row(self, envelope, expected_rid=None):
        row = super()._decrypt_row(envelope, expected_rid)
        address = self.trace.emm_by_rid[expected_rid]
        self.trace.add('Enclave', f'解密并校验观测 #{row["record_id"]}',
                       '用行加密密钥解开内层信封，核对 rid 绑定，再检查查询条件。',
                       {'内层信封': envelope.hex(), '明文': display(row),
                        '满足 WHERE': query.matches(row, self.trace.predicate)}, references('EMM', [address]))
        return row


class TracedHost(roles.Host):
    def __init__(self, public, f2, trace):
        super().__init__(public, self)
        self.f2, self.trace = f2, trace

    def report_states(self, rounds, states):
        addresses = [edb_block.block_address(state) for state in states]
        self.trace.headers.update((u, (s, j)) for j, s, u in zip(rounds, states, addresses))
        self.trace.add('Host', '从 qtk 派生索引地址',
                       '执行 F2.Eval(ck, j)，再计算块头地址 u = H1(st || 0)。',
                       {'计算结果': [{'轮次 j': j, 'st': s.hex(), 'u': u.hex()}
                                    for j, s, u in zip(rounds, states, addresses)]}, references('EDB', addresses))

    def eval_constrained(self, cap, j):
        state = self.f2.eval_constrained(cap, j)
        self.report_states([j], [state])
        return state

    def eval_constrained_window(self, cap, first, last):
        states = self.f2.eval_constrained_window(cap, first, last)
        self.report_states(range(last, first - 1, -1), states)
        return states

    def search_pages(self, token):
        with closing(super().search_pages(token)) as pages:
            for entries, envelopes in pages:
                rows, addresses = [], []
                for entry in entries:
                    address = H1(entry.rtk)
                    addresses.append(address)
                    self.trace.emm_by_rid[entry.rid] = address
                    rows.append(dict(op=entry.op, rid=entry.rid.hex(), rtk=entry.rtk.hex(),
                                     u=address.hex(), envelope=envelopes[entry.rtk].hex()))
                self.trace.add('Host', '解析索引并交付行密文',
                               '从 EDB 条目取得行令牌，按 u = H1(rtk) 查 EMM。去掉外层掩码后，行内容仍是密文。',
                               {'行引用和内层密文': rows}, references('EMM', addresses))
                yield entries, envelopes


def query_options(payload):
    result = payload['result']
    if result not in (*AGGREGATES, 'rows', 'count_avg'):
        raise ValueError('请选择有效的查询结果类型。')
    field = payload['filter']
    if field == 'pressure_range':
        low, high = pressure(payload['low'], allow_zero=True), pressure(payload['high'], allow_zero=True)
        if low > high:
            raise ValueError('压力下界不能大于上界。')
        return (PRESSURE, 'between', low, high), dict(result=result, low=low / 100, high=high / 100)
    if field == 'pressure_equal':
        value = pressure(payload['pressure'])
        return (PRESSURE, '=', value), dict(result=result, pressure=value / 100)
    if field == 'record_id':
        value = scaled_number(payload['record_id'], 1, DOMAINS['record_id'].hi, 1, '记录 ID')
        return ('record_id', '=', value), dict(result=result, record_id=value)
    raise ValueError('请选择有效的查询条件。')


class Demo:
    def __init__(self, backend):
        self.trace = Trace()
        public, secret, client_state = roles.setup(SCHEMA)
        self.edb = public.blocks = TracedStore(backend.block_store(secret.stamp), 'EDB', self.trace)
        self.emm = public.emm = TracedStore(backend.emm(), 'EMM', self.trace)
        self.enclave = TracedEnclave(secret, self.trace)
        self.host = TracedHost(public, secret.f2, self.trace)
        self.client = roles.Client(client_state)
        self.client._bind_f1(public.f1_instance, public.table_registry)
        self.rows = []
        self.append_batch(INITIAL_SAMPLE[:3], '6902746_prof.nc')
        self.append_batch(INITIAL_SAMPLE[3:], '6902746_prof.nc')
        self.new_refs = []
        self.state = self.view({'kind': None}, self.snapshot())

    def snapshot(self):
        return dict(EDB=self.edb.snapshot(), EMM=self.emm.snapshot())

    def view(self, latest, storage, storage_after=None):
        return dict(backend='PostgreSQL', rows=list(self.rows), events=self.trace.events,
                    storage=storage, storage_after=storage_after, new_refs=self.new_refs, latest=latest)

    def append_batch(self, values, source):
        first = len(self.rows) + 1
        batch = [{'record_id': i, PRESSURE: p, TEMP: t} for i, (p, t) in enumerate(values, first)]
        old_edb, old_emm = self.edb.addresses.copy(), self.emm.addresses.copy()
        self.trace.add('Client', '提交观测', '客户端提交一批观测行。', {'来源': source, '观测': list(map(display, batch))})
        try:
            report = p1p2.batch_insert(self.client, self.host, self.enclave, batch)
        except Exception:
            self.edb.addresses, self.emm.addresses = old_edb, old_emm
            raise
        added = (references('EDB', sorted(self.edb.addresses - old_edb)) +
                 references('EMM', sorted(self.emm.addresses - old_emm)))
        self.rows.extend(map(display, batch))
        self.trace.add('Host', f'提交第 {report.write_round} 轮密文', '已写入 PostgreSQL。',
                       {'EDB 新键值数': report.blocks_written, 'EMM 新行数': report.updates}, added)
        return added

    def upload(self, payload):
        mode = payload['mode']
        if mode == 'manual':
            values = [observation(payload['pressure'], payload['temperature'])]
            source = '手动录入'
        elif mode == 'table':
            source = payload['filename']
            values = read_observations(source, payload['content'])
        else:
            raise ValueError('请选择上传观测表或手动录入。')
        self.trace.begin('update')
        self.new_refs = self.append_batch(values, source)
        self.state = self.view(dict(kind='update', added=len(values), source=source), self.snapshot())
        return self.state

    def run_query(self, payload):
        where, options = query_options(payload)
        column, operator, *args = where
        operation = options['result']
        aggregates = None if operation == 'rows' else {'count': ('count', '*')}
        if operation not in ('rows', 'count'):
            aggregates['value'] = ('avg' if operation == 'count_avg' else operation, TEMP)
        projection = '*' if operation == 'rows' else ', '.join(AGGREGATES[op] for op, _ in aggregates.values())
        column_name = 'pressure' if column == PRESSURE else column
        values = [format(Decimal(arg) / 100, 'f') for arg in args] if column == PRESSURE else args
        predicate = f'{column_name} BETWEEN {values[0]} AND {values[1]}' if operator == 'between' else f'{column_name} = {values[0]}'
        before = self.snapshot()
        trace = self.trace
        trace.begin('query')
        trace.predicate = dict(column=column, op=operator, args=args)
        trace.add('Client', '提交查询', '客户端提交所选条件和结果类型。',
                  {'查询条件（压力 dbar、温度 °C）': f'SELECT {projection} FROM argo WHERE {predicate}'})
        compute, decrypt_header = query.compute, edb_block.decrypt_header

        def decrypt_header_traced(state, header):
            count, flag = decrypt_header(state, header)
            trace.add('Host', '解开 EDB 块头', '用 H3(st) 派生块头密钥。', {'条目数 t': count, '融合标志': flag},
                      references('EDB', [edb_block.block_address(state)]))
            return count, flag

        def compute_traced(plan, rows, domains):
            result = compute(plan, rows, domains)
            matched = next(iter(rows.values()))
            fields = {'命中记录 ID': [r['record_id'] for r in matched]}
            if operation != 'rows':
                fields.update(self.result_summary(operation, result))
                if operation in ('avg', 'count_avg', 'sum'):
                    fields['温度合计（°C）'] = sum(r[TEMP] for r in matched) / 1000
            trace.add('Enclave', '生成结果' if operation == 'rows' else '计算聚合结果',
                      '对通过条件校验的观测生成结果。', fields)
            return result

        with patch.object(query, 'compute', compute_traced), patch.object(edb_block, 'decrypt_header', decrypt_header_traced):
            result = self.client.query(self.enclave, self.host, where=[where], aggregates=aggregates)
        summary = self.result_summary(operation, result)
        trace.add('Client', '收到查询结果', '查询结果已返回客户端。', summary)
        rebuild = None
        if trace.rebuild_at is not None:
            rebuild = dict(step=trace.rebuild_at, new_refs=self.new_refs)
            self.new_refs = []
        self.state = self.view(dict(kind='query', **options, **summary), before, self.snapshot())
        if rebuild is not None:
            self.state['rebuild'] = rebuild
        return self.state

    @staticmethod
    def result_summary(operation, result):
        if operation == 'rows':
            return dict(count=len(result), rows=sorted(map(display, result), key=lambda row: row['record_id']))
        value = result.get('value')
        if operation == 'count':
            value = result['count']
        elif value is not None:
            value /= 1000
        return dict(count=result['count'], value=value)


class Handler(BaseHTTPRequestHandler):
    timeout = 3

    def local_request(self):
        hostname = self.headers.get('Host', '').split(':', 1)[0].lower()
        if hostname in ('127.0.0.1', 'localhost'):
            return True
        self.send_error(403)
        return False

    def reply(self, value, status=200):
        data = json.dumps(value, ensure_ascii=False).encode()
        self.respond(data, 'application/json; charset=utf-8', status)

    def respond(self, data, mime, status=200):
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.local_request():
            return
        if self.path == '/':
            self.respond(Path(__file__).with_name('index.html').read_bytes(), 'text/html; charset=utf-8')
        elif self.path == '/example.csv':
            self.respond(Path(__file__).with_name('argo_observations.csv').read_bytes(), 'text/csv; charset=utf-8')
        elif self.path == '/api/config':
            self.reply(self.server.demo.state)
        else:
            self.send_error(404)

    def do_POST(self):
        if not self.local_request():
            return
        handler = {'/api/upload': self.server.demo.upload, '/api/query': self.server.demo.run_query}.get(self.path)
        if handler is None:
            self.send_error(404)
            return
        if self.headers.get_content_type() != 'application/json':
            self.send_error(415)
            return
        try:
            length = int(self.headers.get('Content-Length', 0))
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise ValueError('请求为空或文件过大。')
            payload = json.loads(self.rfile.read(length))
            result = handler(payload)
        except (ValueError, TypeError, KeyError) as exc:
            self.reply({'error': str(exc)}, 400)
            return
        except Exception as exc:
            self.log_error('%s', exc)
            self.reply({'error': '演示执行失败，请查看启动终端的错误信息。'}, 500)
            return
        self.reply(result)


@contextmanager
def demo_postgres():
    dsn = os.environ.get('DBSHIELD_DEMO_PG_DSN')
    if dsn:
        yield dsn
        return
    binaries = Path(subprocess.check_output(['pg_config', '--bindir'], text=True).strip())
    with TemporaryDirectory(prefix='dbshield-ui-') as directory:
        state = Path(directory)
        data = state / 'data'
        ctl = [str(binaries / 'pg_ctl'), '-D', str(data), '-w']
        subprocess.run([str(binaries / 'initdb'), '-D', str(data), '--auth=trust', '--no-locale', '-E', 'UTF8'],
                       stdout=subprocess.DEVNULL, check=True)
        options = f'-k {shlex.quote(directory)} -p 55432 -c listen_addresses='
        subprocess.run([*ctl, '-l', str(state / 'postgres.log'), '-o', options, 'start'], check=True)
        try:
            yield f"host='{directory}' port=55432 dbname=postgres"
        finally:
            subprocess.run([*ctl, '-m', 'fast', 'stop'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8766)
    args = parser.parse_args()
    with demo_postgres() as dsn, closing(PostgresBackend(dsn)) as backend, HTTPServer(('127.0.0.1', args.port), Handler) as server:
        server.demo = Demo(backend)
        print(f'DBShield demo: http://127.0.0.1:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
