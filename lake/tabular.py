"""Table templates and input adapters; no cryptographic protocol changes."""
import csv
import json
from pathlib import Path
import re

from dbshield.domain import AttributeDomain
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
            if (set(column) - {'index'} != required_column_fields
                    or column['type'] != 'integer'):
                raise ValueError('columns require name, type=integer, min and max; index is optional')
            col = _name(column['name'])
            if col in columns:
                raise ValueError('duplicate column: ' + col)
            index = column.get('index', 'range')
            if index not in ('range', 'equality'):
                raise ValueError(f'{col}: index must be range or equality')
            columns[col] = AttributeDomain(col, column['min'], column['max'], indexed=index == 'range')
        pk = table['primary_key']
        if pk not in columns or (columns[pk].lo, columns[pk].hi) != (0, (1 << 32)-1):
            raise ValueError('primary key must declare the uint32 integer domain 0..4294967295')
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
    """Decode bounded batches. No coercion of decimals/nulls or retained answers."""
    if type(batch_size) is not int or batch_size <= 0:
        raise ValueError('batch size must be positive')
    declared = {c: d for c, d in domains.items() if c != ROW_COLUMN}
    reader = csv.DictReader(source)
    if (reader.fieldnames is None or len(reader.fieldnames) != len(set(reader.fieldnames))
            or set(reader.fieldnames) != set(declared)):
        raise ValueError('CSV header must contain each declared column exactly once')
    batch = []
    for row in reader:
        try:
            if None in row or any(v is None or not re.fullmatch(r'[+-]?[0-9]+', v) for v in row.values()):
                raise ValueError('expected integer cells and the declared number of columns')
            record = validate_metadata({c: int(v) for c, v in row.items()}, declared)
        except (ValueError, TypeError) as exc:
            raise ValueError(f'CSV line {reader.line_num}: {exc}') from exc
        batch.append((record, ()))
        if len(batch) == batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def file_record(metadata, files, domains, base_dir=Path('.')):
    """Validate searchable metadata and local files, without interpreting bytes."""
    record = validate_metadata(metadata, {c: d for c, d in domains.items() if c != ROW_COLUMN})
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
            item = json.loads(line)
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
