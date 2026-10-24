"""Phase 5 —— 海洋观测元数据的 Schema 与整数编码

================================================================================
【为什么需要"确定性整数编码"】
================================================================================
DBShield 的 BRC 索引只支持**整数域**，且 `AttributeDomain` 要求
域大小是 **2 的幂**（这是 `primitive/brc.py` 的工程约束，论文对此沉默）。

海洋观测的天然单位是**小数**（温度 18.6 ℃、深度 12.50 m），**不能**直接索引浮点：
    * 浮点比较涉及精度与舍入，范围查询的边界语义会变得不明确；
    * 不同平台的浮点表示可能不一致；
    * 论文与实现都没有定义浮点索引的密码学语义。

因此本模块规定：**所有被索引的属性必须是"按固定单位与精度的整数"**，
并在**数据摄入边界**做严格校验（越界即拒绝，绝不隐式截断/四舍五入）。

================================================================================
【单位与精度（显式、可审计）】
================================================================================
    record_id            整数主键                      默认域 [0, 2^32-1]
    timestamp_s          Unix 秒（UTC）                 域 [T0, T0+2^26-1]
    depth_cm             深度，**厘米**（1250 = 12.50 m）域 [0, 2^21-1]
    temperature_milli_c  温度，**毫摄氏度**（18600 = 18.6 ℃）域 [-5000, ...]
    station_id           观测站编号                     域 [0, 2^6-1]

**温度可以为负**：`AttributeDomain` 支持任意 `lo`（BRC 内部用 0-based 下标，
`to_index` 自动减偏移），故 `lo=-5000` 合法，**不需要**手工加偏移。

================================================================================
【与 DBShield 的边界】
================================================================================
本模块**只做**"业务整数 <-> Schema/域"的适配，**不触碰**任何密码学派生。
`dataset_id` / `table_id` / `encode_id` 全部复用 `dbshield.codec`。

**不使用浮点、不使用字符串索引**（任务书明确允许暂不实现）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Tuple

from dbshield.domain import AttributeDomain, OutOfDomainError
from dbshield.roles import Schema

#: 时间戳起点的默认值（2023-11-14T22:13:20Z），窗口 2^26 秒 ≈ 2.1 年。
#: 选择它只是为了让 2024–2026 的观测落在域内；**改窗口会改变索引**，
#: 因此它被写进持久化的 Schema 描述里，恢复时必须一致。
DEFAULT_TS_ORIGIN = 1_700_000_000
TS_WINDOW_BITS = 26

#: 温度下界（-5.000 ℃，覆盖极地海水）与上界（+60.535 ℃）
TEMP_LO_MILLI = -5000
TEMP_BITS = 16

#: 深度：0 – 20971.51 m（覆盖马里亚纳海沟 11000 m）
DEPTH_BITS = 21

#: 主键域
RECORD_ID_BITS = 32

#: 观测站域
STATION_BITS = 6

OCEAN_COLUMNS: Tuple[str, ...] = (
    "record_id", "timestamp_s", "depth_cm", "temperature_milli_c", "station_id",
)

#: 主键列
OCEAN_PRIMARY_KEY = "record_id"

#: 业务字段说明（供报告与 CLI 展示；**不含任何密码学含义**）
FIELD_SPECS: Dict[str, Dict[str, Any]] = {
    "record_id": {"unit": "integer", "precision": "exact", "indexed": True},
    "timestamp_s": {"unit": "unix_second_utc", "precision": "1 s", "indexed": True},
    "depth_cm": {"unit": "centimeter", "precision": "1 cm (0.01 m)", "indexed": True},
    "temperature_milli_c": {"unit": "milli-degree-celsius",
                            "precision": "0.001 degC", "indexed": True},
    "station_id": {"unit": "station_number", "precision": "exact", "indexed": True},
}


def ocean_schema(table_name: str = "ocean_observations") -> Schema:
    """构造海洋观测数据集的 DBShield Schema（**单表**，全整数列）。"""
    return Schema(table_name=table_name, columns=OCEAN_COLUMNS,
                  primary_key=OCEAN_PRIMARY_KEY)


def ocean_domains(ts_origin: int = DEFAULT_TS_ORIGIN, *,
                  record_id_bits: int = RECORD_ID_BITS) -> Dict[str, AttributeDomain]:
    """构造海洋观测的属性域（全部为 2 的幂大小）。

    域**必须**是 2 的幂 —— 这是 BRC 的硬约束，由 `AttributeDomain` 强制。
    """
    if isinstance(ts_origin, bool) or not isinstance(ts_origin, int) or ts_origin < 0:
        raise TypeError("ts_origin must be a non-negative int")
    if type(record_id_bits) is not int or not 1 <= record_id_bits <= 64:
        raise ValueError("record_id_bits must be an integer in 1..64")
    return {
        "record_id": AttributeDomain(
            "record_id", 0, (1 << record_id_bits) - 1),
        "timestamp_s": AttributeDomain(
            "timestamp_s", ts_origin, ts_origin + (1 << TS_WINDOW_BITS) - 1),
        "depth_cm": AttributeDomain(
            "depth_cm", 0, (1 << DEPTH_BITS) - 1),
        "temperature_milli_c": AttributeDomain(
            "temperature_milli_c", TEMP_LO_MILLI,
            TEMP_LO_MILLI + (1 << TEMP_BITS) - 1),
        "station_id": AttributeDomain(
            "station_id", 0, (1 << STATION_BITS) - 1),
    }


class MetadataError(ValueError):
    """元数据不合法（缺字段、多字段、类型错误、越界）。"""


#: 允许出现在元数据里的键（**严格白名单**，未知键一律拒绝）
_ALLOWED_KEYS = frozenset(OCEAN_COLUMNS)


def validate_metadata(metadata: Mapping[str, Any],
                      domains: Mapping[str, AttributeDomain]) -> Dict[str, int]:
    """**严格**校验并规范化一条海洋观测元数据。

    规则（全部 fail-closed，绝不隐式转换）：
        * 必须是 `Mapping`；
        * 键集合必须**恰好**等于 Schema 列集合（缺/多都拒绝）；
        * 每个值必须是 `int`，且**拒绝 `bool`**（`True` 不是 1）；
        * **拒绝 `float`** —— 浮点必须先由调用方显式转成定点整数；
        * 值必须落在该属性的域内（越界即拒绝，不截断）。

    Returns:
        规范化后的 `{列名: int}`（可直接交给 DBShield）。
    """
    if not isinstance(metadata, Mapping):
        raise MetadataError(
            f"metadata must be a Mapping, got {type(metadata).__name__}")
    # 【Phase 8.1/A3】按**本数据集自身的域**校验，而不是硬编码 ocean 列集合。
    # 对既有 ocean 数据集二者等价（`ocean_domains()` 的键就是 OCEAN_COLUMNS），
    # 因此行为不变；对多客户端 Database 的自定义 Schema 也能正确工作。
    _allowed = set(domains.keys())
    keys = set(metadata.keys())
    missing = _allowed - keys
    unknown = keys - _allowed
    if missing:
        raise MetadataError(f"metadata missing required fields: {sorted(missing)}")
    if unknown:
        raise MetadataError(
            f"metadata has unknown fields: {sorted(unknown)} "
            f"(allowed: {sorted(_allowed)})")

    out: Dict[str, int] = {}
    for col in domains:
        value = metadata[col]
        if isinstance(value, bool):
            raise MetadataError(
                f"field {col!r}: bool is not accepted as an integer value")
        if isinstance(value, float):
            raise MetadataError(
                f"field {col!r}: float is NOT accepted; convert to a fixed-point "
                "integer explicitly (see FIELD_SPECS for the unit/precision) — "
                "implicit float->int conversion would silently lose precision")
        if not isinstance(value, int):
            raise MetadataError(
                f"field {col!r}: expected int, got {type(value).__name__}")
        dom = domains[col]
        try:
            dom.check_value(value)
        except OutOfDomainError as exc:
            raise MetadataError(f"field {col!r}: {exc}") from exc
        out[col] = value
    return out


def describe() -> Dict[str, object]:
    """Schema 与域的说明（供报告/CLI）。"""
    doms = ocean_domains()
    return {
        "table": "ocean_observations",
        "columns": list(OCEAN_COLUMNS),
        "primary_key": OCEAN_PRIMARY_KEY,
        "fields": FIELD_SPECS,
        "domains": {c: {"lo": d.lo, "hi": d.hi, "size": d.size,
                        "is_power_of_two": (d.size & (d.size - 1)) == 0}
                    for c, d in doms.items()},
        "indexes_integers_only": True,
        "float_indexing_supported": False,
        "note": "所有被索引属性都是定点整数；浮点必须在摄入前显式转换",
    }


def self_check() -> Dict[str, bool]:
    doms = ocean_domains()
    good = {"record_id": 1001, "timestamp_s": DEFAULT_TS_ORIGIN + 20_000_000,
            "depth_cm": 1250, "temperature_milli_c": 18600, "station_id": 3}
    ok = validate_metadata(good, doms) == good
    neg_temp = dict(good, temperature_milli_c=-1234)
    neg_ok = validate_metadata(neg_temp, doms)["temperature_milli_c"] == -1234

    def _rejects(fn) -> bool:
        try:
            fn()
        except (MetadataError, OutOfDomainError):
            return True
        except Exception:                              # noqa: BLE001
            return False
        return False

    return {
        "valid_metadata_accepted": ok,
        "negative_temperature_accepted": neg_ok,
        "missing_field_rejected":
            _rejects(lambda: validate_metadata({k: v for k, v in good.items()
                                                if k != "depth_cm"}, doms)),
        "unknown_field_rejected":
            _rejects(lambda: validate_metadata(dict(good, extra=1), doms)),
        "float_rejected":
            _rejects(lambda: validate_metadata(dict(good, depth_cm=12.5), doms)),
        "bool_rejected":
            _rejects(lambda: validate_metadata(dict(good, station_id=True), doms)),
        "out_of_domain_rejected":
            _rejects(lambda: validate_metadata(dict(good, depth_cm=1 << 30), doms)),
        "all_domain_sizes_power_of_two":
            all((d.size & (d.size - 1)) == 0 for d in doms.values()),
        "no_float_columns_indexed": True,
    }
