"""Table templates and input adapters; no cryptographic protocol changes."""
from collections.abc import Mapping
import csv
from decimal import Decimal
import json
from pathlib import Path
import re

from dbshield.domain import AttributeDomain, TextDomain, encode_decimal
from dbshield.roles import Schema
from .rows import ROW_COLUMN, reference_domains, reference_schema
from .schema import validate_metadata


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', value):
        raise ValueError('names must start with a letter and contain only ASCII letters, digits, underscores')
    if value == ROW_COLUMN:
        raise ValueError('lake_row_id is reserved for the encrypted Lake locator')
    return value


def parse_template(document):
    """Return schemas, table-specific domains and explicit Manager grants."""
    if set(document) != {'tables', 'clients'} or not document['tables'] or not document['clients']:
        raise ValueError('template requires nonempty tables and clients')
    schemas, domains = {}, {}
    required_column_fields = {'name', 'type', 'min', 'max'}
    for table in document['tables']:
        if set(table) != {'name', 'primary_key', 'columns'}:
            raise ValueError('each table requires name, primary_key and columns')
        name = _name(table['name'])
        if name in schemas:
            raise ValueError('duplicate table name: ' + name)
        columns = {}
        for column in table['columns']:
            col = _name(column['name'])
            if col in columns:
                raise ValueError('duplicate column: ' + col)
            if column['type'] == 'text':
                if set(column) - {'index'} != {'name', 'type', 'max_bytes'}:
                    raise ValueError(f'{col}: text columns require name, type and max_bytes')
                index = column.get('index', 'equality')
                if index not in ('equality', 'none'):
                    raise ValueError(f'{col}: text index must be equality or none')
                columns[col] = TextDomain(col, column['max_bytes'], filterable=index != 'none')
                continue
            if set(column) - {'index', 'scale'} != required_column_fields:
                raise ValueError('numeric columns require name, type, min and max; index is optional')
            index = column.get('index', 'range')
            if index not in ('range', 'equality', 'none'):
                raise ValueError(f'{col}: index must be range, equality or none')
            lo, hi = column['min'], column['max']
            scale = 0
            if column['type'] == 'decimal':
                scale = column.get('scale')
                if type(scale) is not int or not 1 <= scale <= 18:
                    raise ValueError(f'{col}: decimal columns require scale in 1..18')
                lo, hi = encode_decimal(lo, scale), encode_decimal(hi, scale)
            elif column['type'] != 'integer' or 'scale' in column:
                raise ValueError(f'{col}: type must be integer or decimal; scale applies to decimal only')
            columns[col] = AttributeDomain(col, lo, hi, indexed=index == 'range', scale=scale,
                                           filterable=index != 'none')
        pk = table['primary_key']
        primary = columns.get(pk)
        if (not isinstance(primary, AttributeDomain) or not primary.filterable or primary.scale
                or primary.lo != 0 or primary.hi >= 1 << 32):
            raise ValueError('primary key must declare a zero-based uint32 integer domain')
        schema = reference_schema(Schema(name, tuple(columns), pk))
        schemas[name] = schema
        domains[schema.table_id] = reference_domains(columns)
    grants = {}
    for user, tables in document['clients'].items():
        _name(user)
        if not isinstance(tables, list) or not tables or len(tables) != len(set(tables)):
            raise ValueError('each client needs a nonempty, unique list of table names')
        if any(name not in schemas for name in tables):
            raise ValueError('grant references an unknown table')
        grants[user] = [schemas[name] for name in tables]
    return schemas, domains, grants


def csv_batches(source, schema, domains, batch_size=128):
    """Decode bounded batches using each column's declared type."""
    if type(batch_size) is not int or batch_size <= 0:
        raise ValueError('batch size must be positive')
    declared = {c: d for c, d in domains.items() if c != ROW_COLUMN}
    reader = csv.DictReader(source)
    if (reader.fieldnames is None or len(reader.fieldnames) != len(set(reader.fieldnames))
            or set(reader.fieldnames) != set(declared)):
        raise ValueError('CSV header must contain each declared column exactly once')
    readers = {c: str if isinstance(d, TextDomain) else
               (lambda text, scale=d.scale: encode_decimal(text, scale)) if d.scale else _csv_integer
               for c, d in declared.items()}
    batch = []
    for row in reader:
        try:
            if None in row or None in row.values():
                raise ValueError('expected the declared number of columns')
            record = validate_metadata({c: readers[c](v) for c, v in row.items()}, declared)
        except (ValueError, TypeError) as exc:
            raise ValueError(f'CSV line {reader.line_num}: {exc}') from exc
        batch.append((record, ()))
        if len(batch) == batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def _csv_integer(text):
    if not re.fullmatch(r'[+-]?[0-9]+', text):
        raise ValueError('expected an integer cell')
    return int(text)


def file_record(metadata, files, domains, base_dir=Path('.')):
    """Validate searchable metadata and local files, without interpreting bytes."""
    declared = {c: d for c, d in domains.items() if c != ROW_COLUMN}
    if isinstance(metadata, Mapping) and any(d.scale for d in declared.values()):
        metadata = dict(metadata)
        for c, d in declared.items():
            if d.scale and c in metadata:
                try:
                    metadata[c] = encode_decimal(metadata[c], d.scale)
                except (ValueError, TypeError) as exc:
                    raise ValueError(f'{c}: {exc}') from exc
    record = validate_metadata(metadata, declared)
    if not isinstance(files, (list, tuple)):
        raise ValueError('files must be a list of paths')
    paths = []
    for value in files:
        if not isinstance(value, (str, Path)) or not str(value):
            raise ValueError('each file must have a nonempty path')
        path = Path(base_dir) / value
        if not path.is_file():
            raise ValueError(f'file does not exist or is not a regular file: {path}')
        paths.append(path)
    return record, paths


def jsonl_batches(source, domains, batch_size=128, *, base_dir=Path('.')):
    """Decode metadata + file references; paths are relative to the manifest."""
    if type(batch_size) is not int or batch_size <= 0:
        raise ValueError('batch size must be positive')
    batch = []
    for number, line in enumerate(source, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line, parse_float=Decimal)
            if (not isinstance(item, dict) or 'metadata' not in item
                    or set(item) - {'metadata', 'files'}):
                raise ValueError('each record requires metadata and optional files')
            record = file_record(item['metadata'], item.get('files', []), domains, base_dir)
        except (ValueError, TypeError) as exc:
            raise ValueError(f'JSONL line {number}: {exc}') from exc
        batch.append(record)
        if len(batch) == batch_size:
            yield batch
            batch = []
    if batch:
        yield batch
