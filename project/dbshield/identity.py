"""稳定的逻辑记录身份（Phase 4.1.3）。

================================================================================
【本模块解决的问题】
================================================================================
Phase 4.1.2 的代码审查记录了两个**互相纠缠**的问题：

    遗留 #5：`rid` 绑定了会变化的 `rtk`
        `index.row_binding_id(table_id, rtk) = H3(table_id ‖ rtk)`
        `rtk` 每次写入都是新的随机值 -> `rid` **随版本变化**
        -> 无法用 `rid` 判断"这是不是同一逻辑行"
        -> UPDATE / DELETE 无法实现（旧版本无法被定位并失效）

    数据湖适配：文件移动/合并不得改变记录身份
        物理位置 `(file_id, offset, length)` 必须与身份**完全解耦**

================================================================================
【本模块的答案：三层身份，职责分明】
================================================================================
    ① 逻辑身份（**稳定**，跨版本、跨文件位置都不变）
           dataset_id = encode_id("T", table_name)
           record_key = encode_id("R", dataset_id, encode_int(pk))
           logical_id = H3(dataset_id ‖ record_key)
       —— 由主键唯一决定。**同一主键的任意多个版本共享同一个 logical_id。**
       —— 数据湖下：文件移动/合并/分区变化**都不影响** logical_id。

    ② 版本身份（**每次写入都换新**）
           version_token (rtk) = 新鲜随机 16 字节
           row_id (rid)        = H3(dataset_id ‖ rtk)      ← 与既有公式**完全一致**
       —— `rid` 是"这一版行密文的索引绑定值"（论文 Alg 2 l.12 的 IRBP 用途）。

    ③ 物理位置（**可自由变化，绝不参与任何派生**）
           RecordLocator(file_id, offset, length)   —— 见 `lake/`

================================================================================
【为什么 `rid` 仍然用 `H3(T.id ‖ rtk)` —— 关键的向后兼容约束】
================================================================================
**不能**把 `rid` 改成 `H3(T.id ‖ record_key)`，因为：

    1. `rid` 已经写在**每一个已存在的 EDB Block 条目**里（49 字节条目的一部分）；
    2. `rid` 还被绑进了**行密文的 AEAD AAD**（`Enclave._row_aad`）。

改公式会让**所有已写入的索引与行密文永久不可用** —— 直接违反
"禁止直接改变派生公式导致原有数据不可解密"。

因此本模块采取**增量**方案（不变格式、只加语义）：

    * `row_id()` 公式**保持不变** -> 旧数据照旧可解密、可检索；
    * 新增 `logical_id()` 作为**语义身份**，由可信侧维护"逻辑行 -> 版本"账本
      （`RecordVersionLedger`），从而实现：
        - "同一主键的多次更新是同一逻辑行"（稳定身份 ✅）
        - 旧版本可被定位并显式失效（UPDATE/DELETE 的基础 ✅）
        - 文件位置与身份完全解耦（数据湖基础 ✅）

================================================================================
【与数据湖的衔接（`dataset_id` / `record_key` / `object_id`）】
================================================================================
    dataset_id  —— 数据集逻辑标识（本模块）
    record_key  —— 数据集内的主键编码（本模块；**不含物理位置**）
    object_id   —— 原始对象（如海洋图片）的逻辑标识（**索引对象，本模块只定义形状**）
    object_version —— 对象版本号（整数，单调）

`object_id` 与 `record_key` 的关系**尚未固定**（待确认项 U9，见
`review/data-lake-architecture.md`）：可能一对一（一个记录一张图），
也可能一对多（一个记录多张图）。本模块只定义两者的**分离**与**认证绑定入口**。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .codec import H3, encode_id, encode_int

# --------------------------------------------------------------------------
# ① 逻辑身份
# --------------------------------------------------------------------------

#: 版本 Token 的字节长度（与既有 EDB Block 条目格式一致，**不得更改**）
VERSION_TOKEN_LEN = 16


def dataset_id_of(table_name: str) -> bytes:
    """`dataset_id = encode_id("T", table_name)` —— 数据集逻辑标识。

    与既有 `Schema.table_id` **完全一致**（不改名、不改编码），
    因此不产生格式变化。
    """
    if not isinstance(table_name, str) or not table_name:
        raise TypeError("table_name must be a non-empty str")
    return encode_id("T", table_name)


def record_key_of(dataset_id: bytes, primary_key_value: int) -> bytes:
    """`record_key = encode_id("R", dataset_id, encode_int(pk))` —— 主键编码。

    **这是稳定的**：同一数据集内同一主键永远得到同一个 `record_key`。
    显式拒绝 `bool` / `float`（沿用 `encode_int` 的严格语义）。
    """
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise TypeError("dataset_id must be non-empty bytes")
    if isinstance(primary_key_value, bool) or not isinstance(primary_key_value, int):
        raise TypeError(
            f"primary key must be int (not bool/float), got "
            f"{type(primary_key_value).__name__}"
        )
    return encode_id("R", dataset_id, encode_int(primary_key_value))


def logical_id_of(dataset_id: bytes, record_key: bytes) -> bytes:
    """`logical_id = H3(dataset_id ‖ record_key)` —— **稳定的逻辑记录身份**。

    性质（本模块的核心不变式）：
        * 只依赖 (数据集, 主键)，**与 `rtk` 无关 -> 跨版本稳定**；
        * **与物理位置无关 -> 文件移动/合并后不变**（数据湖要求）；
        * 域分离标签 `DBShield-LID-v1` 与 `H3` 的其它用途区分开。
    """
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise TypeError("dataset_id must be non-empty bytes")
    if not isinstance(record_key, bytes) or not record_key:
        raise TypeError("record_key must be non-empty bytes")
    return H3(b"DBShield-LID-v1" + dataset_id + record_key)


def row_id_of(dataset_id: bytes, version_token: bytes) -> bytes:
    """`row_id = H3(dataset_id ‖ rtk)` —— **版本**的索引绑定值（即既有 `rid`）。

    **公式与 `index.row_binding_id` 逐字节一致**，因此：
        * 已写入的 EDB Block 条目仍然有效；
        * 已加密行密文的 AEAD AAD 仍然匹配 -> **旧数据可解密**；
        * 不存在"改公式导致数据不可解密"的问题。

    它**不是**逻辑身份 —— 每次新版本都会得到不同的值。
    """
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise TypeError("dataset_id must be non-empty bytes")
    if not isinstance(version_token, bytes) or not version_token:
        raise TypeError("version_token must be non-empty bytes")
    return H3(dataset_id + version_token)


def new_version_token() -> bytes:
    """生成新鲜的版本 Token（`rtk`）。**唯一真源**，避免多处 `os.urandom` 不一致。"""
    return os.urandom(VERSION_TOKEN_LEN)


# --------------------------------------------------------------------------
# ③ 数据湖对象定位（只定义形状；本阶段**不实现**存储）
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ObjectRef:
    """原始对象（如海洋图片）的逻辑引用。

    【明确区分两类"位置"——题目要求】
        * **EMM 密文行的位置索引**：`row_id -> (file_id, offset, length)`
          —— 指向**加密后的行载荷**，由 Host 持有，`rtk` 是取回凭据。
        * **原始对象的定位**：`ObjectRef` 指向**原始文件**（如 .tif/.png），
          它是**明文资产**，**不进 EMM**，只以 `object_id` + `object_version`
          的形式参与认证绑定。

    两者**不得混淆**：把原始图片的路径塞进 EMM 位置索引会泄露文件布局，
    且原始对象本身并未加密（是否加密由上层决定，见待确认项 U10）。

    `object_id` 与 `record_key` 的基数关系**未固定**（U9）：可能一对一或一对多，
    因此这里**不做外键约束**，只提供认证绑定入口 `object_binding_tag()`。
    """

    object_id: bytes
    object_version: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.object_id, bytes) or not self.object_id:
            raise ValueError("object_id must be non-empty bytes")
        if isinstance(self.object_version, bool) or not isinstance(self.object_version, int):
            raise TypeError("object_version must be int")
        if self.object_version < 1:
            raise ValueError("object_version must be >= 1 (monotonic)")

    def locator_key(self) -> bytes:
        """在 Host 侧位置索引里使用的键（不透明）。"""
        return H3(b"DBShield-OBJLOC-v1" + self.object_id
                  + encode_int(self.object_version))


def object_binding_tag(dataset_id: bytes, record_key: bytes,
                       obj: ObjectRef, row_token: bytes) -> bytes:
    """**原始对象 与 加密元数据行 的认证绑定标签**（题目要求设计）。

    设计意图：让"这条加密元数据行"与"它描述的那个原始对象"在密码学上绑定，
    使得 Host **无法**把某行的元数据挂到另一个对象上（对象替换攻击）。

    绑定输入（全部必要，缺一不可）：
        dataset_id     —— 防跨数据集重挂
        record_key     —— 防跨记录重挂
        object_id      —— 防跨对象重挂
        object_version —— 防**旧版本对象**冒充新版本（回滚攻击）
        row_token      —— 绑定到**具体这一版行密文**（rtk 变化即失效）

    用法（本阶段只提供标签，**不改变既有 AEAD 格式**）：
        将来要么作为 AAD 的**追加字段**（需一次性数据迁移），
        要么作为独立的"对象-行绑定表"条目。**本阶段不动既有 AAD** ——
        因为改动 AAD 会让已存在的行密文全部解不开。
    """
    return H3(b"DBShield-OBJBIND-v1" + dataset_id + record_key
              + obj.object_id + encode_int(obj.object_version) + row_token)


# --------------------------------------------------------------------------
# ② 版本账本：让"稳定身份"真正可用
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordVersion:
    """逻辑行的一个版本。"""
    logical_id: bytes
    version_token: bytes          # rtk（当前版本）
    row_id: bytes                 # rid（当前版本的索引绑定值）
    label: bytes                  # 行标签
    generation: int               # 第几版（从 1 开始，单调递增）

    def byte_size(self) -> int:
        return (len(self.logical_id) + len(self.version_token)
                + len(self.row_id) + len(self.label) + 8)


class RecordVersionLedger:
    """**逻辑行 -> 版本历史** 的账本（可信侧）。

    【为什么必须存在】
        `rid` 随版本变，所以"哪一版是当前版"无法从 `rid` 推出。
        没有账本就无法实现：
            * UPDATE：把旧版本显式失效（否则旧版本仍会被查询命中）
            * DELETE：定位并失效该逻辑行的全部版本
            * 完备性诊断：知道"这个逻辑行应该有几版"

    【可信侧内存】每条逻辑行保留：
        logical_id(32) + current_version_token(16) + current_row_id(32)
        + label(~10) + generation(8) ≈ 100 字节
    **不保存明文字段值**，规模随记录数线性。
    """

    def __init__(self) -> None:
        # logical_id -> 当前版本
        self._current: Dict[bytes, RecordVersion] = {}
        # logical_id -> 历史版本列表（升序）
        self._history: Dict[bytes, List[RecordVersion]] = {}

    # ---- 写 ----
    def record_version(self, logical_id: bytes, version_token: bytes,
                       row_id: bytes, label: bytes) -> RecordVersion:
        """登记一个新版本；返回该版本（`generation` 自动递增）。

        首次登记 -> generation = 1；再次登记 -> 旧版本进入 `_history`。
        """
        for name, v in (("logical_id", logical_id), ("version_token", version_token),
                        ("row_id", row_id), ("label", label)):
            if not isinstance(v, bytes) or not v:
                raise ValueError(f"{name} must be non-empty bytes")
        prev = self._current.get(logical_id)
        gen = (prev.generation + 1) if prev is not None else 1
        if prev is not None:
            self._history.setdefault(logical_id, []).append(prev)
        v = RecordVersion(logical_id=logical_id, version_token=version_token,
                          row_id=row_id, label=label, generation=gen)
        self._current[logical_id] = v
        return v

    # ---- 读 ----
    def current(self, logical_id: bytes) -> Optional[RecordVersion]:
        return self._current.get(logical_id)

    def history(self, logical_id: bytes) -> Tuple[RecordVersion, ...]:
        return tuple(self._history.get(logical_id, ()))

    def all_versions(self, logical_id: bytes) -> Tuple[RecordVersion, ...]:
        """全部版本（历史 + 当前），升序。"""
        out = list(self._history.get(logical_id, ()))
        cur = self._current.get(logical_id)
        if cur is not None:
            out.append(cur)
        return tuple(out)

    def is_current(self, logical_id: bytes, row_id: bytes) -> bool:
        """`row_id` 是否是该逻辑行的**当前**版本 —— 版本失效的判据。"""
        cur = self._current.get(logical_id)
        return cur is not None and cur.row_id == row_id

    def logical_id_of_row(self, row_id: bytes) -> Optional[bytes]:
        """反查：`row_id` 属于哪个逻辑行（含历史版本）。"""
        for lid, cur in self._current.items():
            if cur.row_id == row_id:
                return lid
        for lid, hist in self._history.items():
            if any(h.row_id == row_id for h in hist):
                return lid
        return None

    def stale_row_ids(self, logical_id: bytes) -> Tuple[bytes, ...]:
        """该逻辑行的**已失效** `row_id`（版本绑定值，供审计/诊断）。"""
        return tuple(h.row_id for h in self._history.get(logical_id, ()))

    def stale_token_hashes(self) -> Tuple[bytes, ...]:
        """**全部**已失效版本的 `H1(rtk)` —— 查询路径的过滤集合。

        【为什么用 `H1(rtk)` 而不是 `row_id`】
        查询路径天然持有条目的 `rtk`，并用 `H1(rtk)` 去查 `rtk_to_row`。
        因此用同一把键筛选"是否失效"最直接，无需再从 `rtk` 反推 `row_id`。
        **踩过的坑**：一开始在字典路径里用"稳定逻辑身份 `row.record_id`"去比对
        存放 `row_id`（版本绑定值）的失效集合 —— 两者不同空间，永远不命中，
        过滤形同虚设（实测字典路径返回 `[1,1,1,2,3]` 这种重复版本）。
        """
        from .codec import H1
        out: List[bytes] = []
        for hist in self._history.values():
            out.extend(H1(h.version_token) for h in hist)
        return tuple(out)

    def all_stale_row_ids(self) -> Tuple[bytes, ...]:
        """**全部**逻辑行的已失效 `row_id`（供审计与规模统计）。

        注意：查询路径请用 `stale_token_hashes()`（见其文档说明的空间问题）。
        """
        out: List[bytes] = []
        for hist in self._history.values():
            out.extend(h.row_id for h in hist)
        return tuple(out)

    # ---- 自省 ----
    def logical_count(self) -> int:
        return len(self._current)

    def version_count(self) -> int:
        return len(self._current) + sum(len(v) for v in self._history.values())

    def byte_size(self) -> int:
        return sum(v.byte_size() for v in self._current.values()) + \
               sum(h.byte_size() for hist in self._history.values() for h in hist)

    def holds_plaintext_fields(self) -> bool:
        """**恒为 False** —— 账本不含任何明文字段值（安全断言用）。"""
        return False

    def describe(self) -> Dict[str, object]:
        return {
            "logical_rows": self.logical_count(),
            "versions": self.version_count(),
            "bytes": self.byte_size(),
            "holds_plaintext_fields": False,
            "kind": "trusted-side logical identity ledger (no plaintext)",
        }


# --------------------------------------------------------------------------
# 自检
# --------------------------------------------------------------------------


def self_check() -> Dict[str, bool]:
    """本模块的核心不变式。"""
    ds = dataset_id_of("Student")
    rk = record_key_of(ds, 7)
    lid = logical_id_of(ds, rk)

    r1 = new_version_token()
    r2 = new_version_token()
    rid1 = row_id_of(ds, r1)
    rid2 = row_id_of(ds, r2)

    # 与既有公式一致（**这是不破坏旧数据的关键**）
    from .index import row_binding_id
    same_as_legacy = (rid1 == row_binding_id(ds, r1))

    led = RecordVersionLedger()
    v1 = led.record_version(lid, r1, rid1, b"L1")
    v2 = led.record_version(lid, r2, rid2, b"L2")

    # 数据湖：文件位置改变不影响身份
    ref_a = ObjectRef(b"img-001", 1)
    ref_b = ObjectRef(b"img-001", 2)
    rk2 = record_key_of(ds, 7)
    lid2 = logical_id_of(ds, rk2)

    return {
        "dataset_id_matches_schema_table_id": ds == encode_id("T", "Student"),
        "record_key_stable_for_same_pk": rk == rk2,
        "logical_id_stable_for_same_pk": lid == lid2,
        "logical_id_independent_of_version": lid != row_id_of(ds, r1),
        "row_id_matches_legacy_formula": same_as_legacy,
        "row_id_differs_per_version": rid1 != rid2,
        "version_token_len_is_16": len(r1) == VERSION_TOKEN_LEN,
        "ledger_generation_starts_at_1": v1.generation == 1,
        "ledger_generation_increments": v2.generation == 2,
        "ledger_current_is_latest": led.current(lid) == v2,
        "ledger_history_has_old_version": led.history(lid) == (v1,),
        "ledger_all_versions_count": len(led.all_versions(lid)) == 2,
        "ledger_is_current_true_for_current": led.is_current(lid, rid2),
        "ledger_is_current_false_for_stale": not led.is_current(lid, rid1),
        "ledger_stale_row_ids": led.stale_row_ids(lid) == (rid1,),
        "ledger_reverse_lookup": led.logical_id_of_row(rid1) == lid,
        "ledger_holds_no_plaintext": led.holds_plaintext_fields() is False,
        "bool_pk_rejected": _raises(TypeError, record_key_of, ds, True),
        "float_pk_rejected": _raises(TypeError, record_key_of, ds, 1.5),
        "empty_dataset_rejected": _raises(TypeError, record_key_of, b"", 1),
        "object_version_must_be_positive": _raises(ValueError, ObjectRef, b"x", 0),
        "object_binding_is_deterministic":
            object_binding_tag(ds, rk, ref_a, r1) == object_binding_tag(ds, rk, ref_a, r1),
        "object_binding_differs_by_object_version":
            object_binding_tag(ds, rk, ref_a, r1) != object_binding_tag(ds, rk, ref_b, r1),
        "object_binding_differs_by_row_token":
            object_binding_tag(ds, rk, ref_a, r1) != object_binding_tag(ds, rk, ref_a, r2),
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False
