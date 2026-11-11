"""Node/record encodings and the legacy ColumnIndex persistence facade.

Current searches use constrained F2 capabilities and independent EDB blocks.
"""

from __future__ import annotations

from typing import Dict, List, Set

from .codec import H1, H3, encode_id


def node_id(col_id: bytes, node) -> bytes:
    """BRC 节点 -> 统一节点 ID（任务 3.1.3）。

    `node` 可以是 `BRCNode`，也可以是 `(lo, hi)` 二元组；两者指同一节点时
    必须得到**同一个** node_id（测试会断言这一点）。

    编码规则（`codec.encode_id`，种类前缀 "N" + 长度前缀，无歧义）：
        node_id = encode_id("N", col_id, lo, hi)

    把 `col_id` 拼进来是**必须**的：不同属性的域大小可能相同（例如两个都是
    32 的域），若 node_id 只含 (lo,hi)，两个属性的同一区间就会得到同一个 ID，
    造成索引混淆。题目 3.1.3 明确要求"节点 ID 应通过统一编码与表 ID、属性 ID 绑定"。
    """
    if not isinstance(col_id, bytes):
        raise TypeError("col_id must be bytes")
    if hasattr(node, "lo") and hasattr(node, "hi"):
        lo, hi = node.lo, node.hi
    else:
        lo, hi = node
    _require_index_int(lo, "node lo")
    _require_index_int(hi, "node hi")
    if lo > hi:
        raise ValueError(f"invalid node interval [{lo},{hi}]")
    return encode_id("N", col_id, lo, hi)


def _require_index_int(v, what: str) -> None:
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError(f"{what} must be int, got {type(v).__name__}")


def row_tag(r: bytes) -> bytes:
    """由行 Token r 派生 EDB 中使用的行标签（label）。"""
    if not isinstance(r, bytes):
        raise TypeError("row token must be bytes")
    return H1(r + b"row")


def row_binding_id(table_id: bytes, r: bytes) -> bytes:
    """确定性行标识 `rid = H3(T.id || r.id)`（论文 Alg 2 line 12 / Alg 4 line 20）。

    论文把行的 id 改写为二元组 `(rid, rtk)`：
        rid = H3(T.id || r.id)   —— 确定性、绑定到表，用于索引-行绑定（IRBP）
        rtk                      —— 新鲜随机的行 Token
    r.id 随认证加密行保存；解密后重新计算 rid，与候选索引条目核对。
    原始 r.id 不作为公开 AAD。rtk 参与 SCEMM 掩码与标签派生。
    """
    if not isinstance(table_id, bytes):
        raise TypeError("table_id must be bytes")
    if not isinstance(r, bytes):
        raise TypeError("record identifier must be bytes")
    return H3(table_id + r)


def make_label(r: bytes) -> bytes:
    """生成 EDB 中实际存储的行标签。"""
    return encode_id("L", row_tag(r))


class ColumnIndex:
    """EDB 的逻辑索引：keyword -> {label}。

    本对象**只存密态/不透明数据**，可以安全地放在 Host 侧：它不知道 keyword 的
    含义，也不知道 label 对应哪一行。题目要求"Host 维护 EDB"，因此该结构归属 Host。
    """

    def __init__(self) -> None:
        self._index: Dict[bytes, Set[bytes]] = {}

    def add(self, keyword: bytes, label: bytes) -> None:
        self._index.setdefault(keyword, set()).add(label)

    def __len__(self) -> int:
        return len(self._index)

    def keyword_count(self) -> int:
        return len(self._index)

    def to_dict(self) -> Dict[bytes, List[bytes]]:
        return {k: sorted(v) for k, v in self._index.items()}
