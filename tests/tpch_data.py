"""DBGEN LINEITEM projection and integer-encoded Q6; no precomputed revenue."""
from datetime import date
from decimal import Decimal
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3

from lake.rows import ROW_COLUMN
from lake.tabular import parse_template


LINEITEM_TEMPLATE = Path(__file__).resolve().parents[1] / 'benchmarks/templates/lineitem.json'
Q6_WHERE = 'l_shipdate >= 731 AND l_shipdate < 1096 AND l_discount BETWEEN 5 AND 7 AND l_quantity < 24'
Q6_SELECT = 'SUM(l_extendedprice * l_discount) AS revenue'

def load_lineitem_template():
    return parse_template(json.loads(LINEITEM_TEMPLATE.read_text(encoding='utf-8-sig')))

def qualifies(row):
    return 731 <= row['l_shipdate'] < 1096 and 5 <= row['l_discount'] <= 7 and row['l_quantity'] < 24

def plaintext_sql(rows, select=Q6_SELECT, where=Q6_WHERE):
    schemas, _, _ = load_lineitem_template()
    columns = [c for c in schemas['lineitem'].columns if c != ROW_COLUMN]
    with sqlite3.connect(':memory:') as db:
        db.execute('CREATE TABLE lineitem ('+', '.join(f'"{c}" INTEGER NOT NULL' for c in columns)+')')
        marks = ','.join('?' for _ in columns)
        db.executemany(f'INSERT INTO lineitem VALUES ({marks})', (tuple(r[c] for c in columns) for r in rows))
        cursor=db.execute('SELECT '+select+' FROM lineitem'+(' WHERE '+where if where else ''))
        return dict(zip((c[0] for c in cursor.description),cursor.fetchone()))

def prepare_data(directory, records):
    schemas, table_domains, _ = load_lineitem_template()
    domains = table_domains[schemas['lineitem'].table_id]
    business = {c:d for c,d in domains.items() if c != ROW_COLUMN}
    source=directory/'lineitem.tbl'
    rows=[]; originals={}
    def exact(text, scale):
        value=Decimal(text)*scale
        if value != value.to_integral_value(): raise ValueError('inexact fixed-point input')
        return int(value)
    with source.open('rb') as stream:
        for raw in itertools.islice(stream,records):
            f=raw.decode('ascii').rstrip('\n').split('|')
            rid=int(f[0])*8+int(f[3])
            if not 1 <= int(f[3]) <= 7 or rid in originals: raise ValueError('invalid LINEITEM key')
            rows.append(dict(record_id=rid, l_shipdate=(date.fromisoformat(f[10])-date(1992,1,1)).days,
                             l_discount=exact(f[6],100), l_quantity=exact(f[4],1),
                             l_extendedprice=exact(f[5],100)))
            originals[rid]=raw
    rows.sort(key=lambda r:r['record_id'])
    if len(rows)!=records: raise ValueError('not enough distinct LINEITEM rows')
    for r in rows:
        for c,d in business.items(): d.check_value(r[c])
    metadata=dict(dataset='TPC-H DBGEN 2.17.2 LINEITEM Q6 subset',official_tpch=False,
        columns_bits={c:(d.size-1).bit_length() for c,d in business.items()},
        price_unit='cent',discount_unit='percent',revenue_divisor=10000,
        date_epoch='1992-01-01',primary_key='orderkey * 8 + linenumber',
        non_range_columns=[c for c,d in domains.items() if not d.indexed],
        selected_observations_sha256=hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest())
    return [dict(path=str(source),sha256=hashlib.sha256(source.read_bytes()).hexdigest())],rows,metadata,originals
