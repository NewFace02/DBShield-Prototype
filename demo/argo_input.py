"""Parse preprocessed Argo observations in their original physical units."""

import csv
from decimal import Decimal, InvalidOperation
import io
import json
from pathlib import Path


MAX_IMPORT_ROWS = 128


def scaled_number(value, minimum, maximum, scale, label):
    try:
        number = Decimal(str(value))
        if number.is_finite() and minimum <= number <= maximum:
            scaled = number * scale
            if scaled == scaled.to_integral_value():
                return int(scaled)
    except (InvalidOperation, ValueError):
        pass
    raise ValueError(f'{label}须在 {minimum} 至 {maximum} 之间，并符合输入格式。')


def pressure(value, *, allow_zero=False):
    encoded = scaled_number(value, 0, 12000, 100, '压力（dbar）')
    if not encoded and not allow_zero:
        raise ValueError('压力必须大于 0 dbar。')
    return encoded


def observation(p, t):
    return pressure(p), scaled_number(t, -3, 41, 1000, '温度（°C）')


def read_observations(filename, content):
    suffix = Path(filename).suffix.lower()
    if not isinstance(content, str):
        raise ValueError('请上传 UTF-8 格式的 CSV 或 JSON 文件。')
    content = content.lstrip('\ufeff')
    if suffix == '.csv':
        rows = csv.DictReader(io.StringIO(content, newline=''), strict=True)
    elif suffix == '.json':
        rows = json.loads(content, parse_float=Decimal)
        if not isinstance(rows, list):
            raise ValueError('JSON 须为数组，每个对象代表一条观测。')
    else:
        raise ValueError('请选择 CSV 或 JSON 格式的观测表。')

    values = []
    try:
        for i, row in enumerate(rows, 1):
            if i > MAX_IMPORT_ROWS:
                raise ValueError(f'每次最多上传 {MAX_IMPORT_ROWS} 条观测，请拆分文件。')
            if not isinstance(row, dict) or not {'pressure_dbar', 'temperature_c'} <= row.keys():
                raise ValueError(f'第 {i} 条观测缺少 pressure_dbar 或 temperature_c 字段。')
            if None in row:
                raise ValueError(f'第 {i} 条观测的列数超过了 CSV 表头。')
            try:
                values.append(observation(row['pressure_dbar'], row['temperature_c']))
            except ValueError as exc:
                raise ValueError(f'第 {i} 条观测：{exc}') from exc
    except csv.Error as exc:
        raise ValueError(f'CSV 格式有误：{exc}') from exc
    if not values:
        raise ValueError('文件中没有观测记录。')
    return values
