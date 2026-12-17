"""DBShield Phase 3 —— 属性整数域定义（任务 3.1.2）

【本模块的地位：论文未规定，属工程约定】
    论文 TABLE II 只定义 "D — The domain for one certain column in a table"，
    **没有**规定域必须为 2 的幂，也没有规定非 2 的幂域如何处理（Phase 1 报告 03:§1.1
    已核实论文对此沉默）。而 `primitive/brc.py` 的 `BRCDomain` 要求域大小为 2 的幂。
    因此本模块承担"应用域 -> BRC 域"的映射，并把每个属性的域**分别保存**。

【为什么必须按属性分别保存】
    题目 3.1.2 明确要求"每个属性的域必须分别保存，不能混淆"。若共用同一个域：
      * `age` 的 22 与 `score` 的 22 会落在同一个 BRC 节点上，索引语义混淆；
      * 越界检测会失效（age=200 在 [0,255] 域里"合法"，但对该属性无意义）。
    本模块为每个属性生成独立的 `AttributeDomain`，其 `brc_domain` 由该属性自己的
    `[lo,hi]` 构造；`id/path/cover` 一律经由该对象，禁止跨属性复用。

【值域校验策略】
    查询与插入都先做 `check_value`：
      * 非 int（含 bool/float）→ `TypeError`（承接 Phase 2 修复 D-01）
      * 超出该属性域 → `OutOfDomainError`
    越界**不会**被静默截断或映射到域内，因为那会静默改变查询/索引的语义。
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from functools import cached_property
from typing import ClassVar, Dict, Tuple

from primitive.brc import BRCDomain, BRCNode, cover, path
from primitive.brc import _require_int


class OutOfDomainError(ValueError):
    """值或区间超出该属性声明的域。"""


def encode_decimal(value, scale: int) -> int:
    """Encode a finite decimal on a fixed grid, with no rounding."""
    if type(value) not in (int, float, str, Decimal):
        raise TypeError("expected a decimal number")
    try:
        number = value if type(value) is Decimal else Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError("invalid decimal number") from exc
    if not number.is_finite():
        raise ValueError("decimal value must be finite")
    if not number:
        return 0
    sign, digits, exponent = number.as_tuple()
    shift = exponent + scale
    if shift < 0:
        if any(digits[shift:]):
            raise ValueError(f"value has more than {scale} decimal places")
        digits, shift = digits[:shift], 0
    if len(digits) + shift > 19:
        raise ValueError("encoded decimal exceeds signed int64")
    result = int("".join(map(str, digits))) * 10**shift
    if sign:
        result = -result
    if not -(1 << 63) <= result < (1 << 63):
        raise ValueError("encoded decimal exceeds signed int64")
    return result


@dataclass(frozen=True)
class AttributeDomain:
    """单个属性的整数域（闭区间），以及它到 BRC 域的映射。

    Attributes:
        column:    属性名（"id" / "age" / "score"）
        lo, hi:    应用层可见的闭区间（题目 3.1.2 规定）
        indexed:   是否为本阶段建立 BRC 索引的属性
    """
    column: str
    lo: int
    hi: int
    indexed: bool = True
    scale: int = 0
    filterable: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.column, str) or not self.column:
            raise ValueError("column must be a non-empty str")
        _require_int(self.lo, "domain lo")
        _require_int(self.hi, "domain hi")
        if self.lo > self.hi:
            raise ValueError(f"invalid domain [{self.lo},{self.hi}]")
        if type(self.scale) is not int or not 0 <= self.scale <= 18:
            raise ValueError("decimal scale must be an integer in 0..18")
        if self.scale and not -(1 << 63) <= self.lo <= self.hi < (1 << 63):
            raise ValueError("encoded decimal bounds must fit signed int64")
        size = self.hi - self.lo + 1
        if not self.scale and size & (size - 1):
            raise ValueError(
                f"attribute {self.column!r} domain size {size} is not a power of two; "
                "primitive/brc.py requires a power-of-two domain (paper is silent here, "
                "so this is an engineering constraint of Phase 3)"
            )

    @cached_property
    def brc_domain(self) -> BRCDomain:
        """Cache the immutable BRC domain, padding decimal domains only."""
        return BRCDomain(0, (1 << (self.size - 1).bit_length()) - 1)

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1

    # ---- 值 <-> 下标 ----
    def to_index(self, value: int) -> int:
        """属性值 -> BRC 下标（0-based）。"""
        self.check_value(value)
        return value - self.lo


    # ---- 校验 ----
    def check_value(self, value: int) -> int:
        _require_int(value, self.column)
        if not self.lo <= value <= self.hi:
            raise OutOfDomainError(
                f"value {value} is outside the domain [{self.lo},{self.hi}] "
                f"declared for attribute {self.column!r}"
            )
        return value

    def check_range(self, left: int, right: int) -> Tuple[int, int]:
        _require_int(left, f"{self.column} range left")
        _require_int(right, f"{self.column} range right")
        if left > right:
            raise ValueError(
                f"invalid range [{left},{right}] for attribute {self.column!r}: "
                "left must not exceed right"
            )
        if left < self.lo or right > self.hi:
            raise OutOfDomainError(
                f"range [{left},{right}] is outside the domain [{self.lo},{self.hi}] "
                f"declared for attribute {self.column!r}"
            )
        return left, right

    # ---- 委托给 brc（全部经下标转换） ----
    def path(self, value: int) -> Tuple[BRCNode, ...]:
        """`BRC.Path(D, value)`（任务 3.1.3）。返回根->叶的全部节点。"""
        return path(self.brc_domain, self.to_index(value))

    def cover(self, left: int, right: int) -> Tuple[BRCNode, ...]:
        """`BRC.Cover(D, [left,right])`（任务 3.1.4）。返回精确覆盖的节点集合。"""
        l, r = self.check_range(left, right)
        return cover(self.brc_domain, l - self.lo, r - self.lo)

    def describe(self) -> Dict[str, object]:
        return {"column": self.column, "domain": [self.lo, self.hi],
                "size": self.size, "indexed": self.indexed, "filterable": self.filterable,
                "brc_domain": [0, self.brc_domain.hi]}


@dataclass(frozen=True)
class TextDomain:
    """Exact, case-sensitive UTF-8 equality over bounded strings."""

    column: str
    max_bytes: int
    filterable: bool = True
    indexed: ClassVar[bool] = False
    scale: ClassVar[int] = 0

    def __post_init__(self):
        if not isinstance(self.column, str) or not self.column:
            raise ValueError("column must be a non-empty str")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= 255:
            raise ValueError("text max_bytes must be an integer in 1..255")

    def check_value(self, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"{self.column}: expected a string")
        if len(value.encode('utf-8')) > self.max_bytes:
            raise OutOfDomainError(f"{self.column}: text exceeds {self.max_bytes} UTF-8 bytes")
        return value

    def check_range(self, left: str, right: str):
        if left != right:
            raise ValueError("text column supports equality only")
        return self.check_value(left), self.check_value(right)

    def describe(self) -> Dict[str, object]:
        return {"column": self.column, "type": "text", "max_bytes": self.max_bytes,
                "indexed": False, "filterable": self.filterable}


# 本阶段的 Schema 域声明（题目 3.1.2 固定）

STUDENT_COLUMNS: Tuple[str, ...] = ("id", "age", "score")
STUDENT_PRIMARY_KEY = "id"

_DECLARED = {
    "id":    (0, 255),
    "age":   (0, 31),
    "score": (0, 127),
}


def student_domains() -> Dict[str, AttributeDomain]:
    """返回 Student 表三个属性各自的域。

    题目 3.1.2 规定：`id: [0,255]`、`age: [0,31]`、`score: [0,127]`。
    本阶段三个属性都建立 BRC 索引（`indexed=True`）——
    题目仅要求"不支持浮点/日期/字符串直接范围索引"，未要求排除某些整数列。
    """
    return {c: AttributeDomain(column=c, lo=_DECLARED[c][0], hi=_DECLARED[c][1],
                               indexed=True)
            for c in STUDENT_COLUMNS}
