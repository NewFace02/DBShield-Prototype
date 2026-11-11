"""DBShield Phase 2 —— 统一编码与 Hash 角色模块（任务一.1 / 一.4）

【本模块的地位：工程选型，不是论文原始算法】
    论文只规定"三个 range 为 lambda 的安全 Hash：H1、H2、H3"（p.6 §V.A），
    并没有给出它们的构造。原始 `MyHash.py` 未包含在交付包中（Phase 1 报告 §2.1），
    其构造出自引用 [23]（不在工作区）。因此在 Phase 2 中我们**明确选定**以下
    构造并固定下来，作为整个原型的唯一 Hash 约定：

        H1(x) = SHA-256(b"DBShield-H1-v1" || x)                      -> 32B 定长
        H2(x) = SHAKE-256(b"DBShield-H2-v1" || x, 64B)               -> 可变长掩码流
        H3(x) = SHA-256(b"DBShield-H3-v1" || x)                      -> 32B 定长

    **互操作限制（必须记录）**：任何按论文引用 [23] 实现的对手方，其 H1/H2/H3
    与本文不同，因此**无法与本原型互操作**。若将来恢复原始定义，必须整体替换本
    模块并重新生成全部既存索引与密文——索引地址与掩码都依赖这些常量。

    与 `primitive/crypto.py` 的 `hash_bytes(domain, ...)` 关系：`crypto.hash_bytes`
    是通用的域分离 Hash，其域标记形如 `"DBShield-H1"`，**与本模块的三条构造
    实测不相等**（Phase 1 报告 §2.1 已验证）。本模块是 SCEMM 专用约定的唯一出口，
    其余组件需要 Hash 时一律经由本模块，避免出现第二套约定。

【ID 编码规则（任务一.4）】
    统一用 `encode_id(kind, parts)` 生成带类型前缀的长度前缀编码，避免不同种类的
    ID 在字节层面互相碰撞（例如表 ID 与列 ID 撞车）。所有 ID 都是 bytes：
        "T" 表 ID      encode_id("T", table_name)
        "C" 列 ID      encode_id("C", table_name, column_name)
        "R" 记录 ID    encode_id("R", table_id, primary_key)
        "N" 节点 ID    encode_id("N", column_id, lo, hi)
"""

from __future__ import annotations

import hashlib
from typing import Any

# 版本与长度常量（互操作的唯一真源）

HASH_VERSION = "v1"
H1_LEN = 32          # 与论文 "range 为 lambda" 一致，取 lambda = 256 bit
H3_LEN = 32
H2_STREAM_LEN = 64   # H2 每次展开的字节数，调用方按需截断

_DOMAIN_H1 = b"DBShield-H1-v1"
_DOMAIN_H2 = b"DBShield-H2-v1"
_DOMAIN_H3 = b"DBShield-H3-v1"


def _as_bytes(value: Any, what: str) -> bytes:
    """严格类型检查：只接受 bytes，拒绝 str/bytearray/memoryview。

    统一在此处做检查，避免各组件各自实现一套（Phase 1 报告 §3.2 的
    非整数输入问题正是"检查缺失 + 检查不一致"造成的）。
    """
    if not isinstance(value, bytes):
        raise TypeError(f"{what} must be bytes, got {type(value).__name__}")
    return value


# 论文三个 Hash 角色

def H1(x: bytes) -> bytes:
    """论文 H1（定长，range 为 lambda）。

    用途：SCEMM 存储地址 u = H1(r)，以及本原型的行标签派生。
    """
    return hashlib.sha256(_DOMAIN_H1 + _as_bytes(x, "H1 input")).digest()[:H1_LEN]


def H2(x: bytes) -> bytes:
    """论文 H2（可变长，用作掩码流）。

    `SCEMM._xor_stream` 以 H2(seed || 4 字节大端计数器) 逐块展开并截断，
    因此本函数每次必须返回**固定长度**的一块，由调用方拼接后截断。
    """
    return hashlib.shake_256(_DOMAIN_H2 + _as_bytes(x, "H2 input")).digest(H2_STREAM_LEN)


def H3(x: bytes) -> bytes:
    """论文 H3（定长，range 为 lambda）。

    用途（论文 Algorithm 4 l.20）：行标识 rid = H3(T.id || r.id)。
    Phase 1 报告指出 H3 在既有实现中**完全缺席**，本模块补齐。
    """
    return hashlib.sha256(_DOMAIN_H3 + _as_bytes(x, "H3 input")).digest()[:H3_LEN]


try:  # 批量形式的原生实现；回落路径逐条调用 H1/H2，字节完全一致。
    from primitive._ggm import h1_many as _h1_many, h2_xor_many as _h2_xor_many
except ImportError:  # pragma: no cover
    _h1_many = _h2_xor_many = None


def H1_many(prefix: bytes, start: int, count: int) -> bytes:
    """逐条 `H1(prefix || be32(start+i) || 0)` 的批量形式（32B/条）。"""
    prefix = _as_bytes(prefix, "H1 batch prefix")
    if _h1_many is not None:
        return _h1_many(_DOMAIN_H1 + prefix, start, count, b"\x00")
    return b"".join(H1(prefix + n.to_bytes(4, "big") + b"\x00")
                    for n in range(start, start + count))


def H2_xor_many(prefix: bytes, values: bytes, start: int, item_len: int) -> bytes:
    """逐条与 `H2(prefix || be32(start+i) || 1)` 的前 item_len 字节异或。"""
    prefix = _as_bytes(prefix, "H2 batch prefix")
    values = _as_bytes(values, "H2 batch values")
    if item_len <= 0 or len(values) % item_len:
        raise ValueError("invalid batch H2 item length")
    if _h2_xor_many is not None:
        return _h2_xor_many(_DOMAIN_H2 + prefix, values, start, item_len, b"\x01")
    out = bytearray(values)
    for index in range(len(values) // item_len):
        mask = H2(prefix + (start + index).to_bytes(4, "big") + b"\x01")
        base = index * item_len
        for offset in range(item_len):
            out[base + offset] ^= mask[offset]
    return bytes(out)


# ID 编码

def _lp(data: bytes) -> bytes:
    """长度前缀编码：4 字节大端长度 || 数据。

    长度前缀使拼接无歧义，因此 (`"a"`, `"bc"`) 与 (`"ab"`, `"c"`) 不会碰撞。
    """
    return len(data).to_bytes(4, "big") + data


def encode_str(value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"expected str, got {type(value).__name__}")
    if not value:
        raise ValueError("identifier string must not be empty")
    return value.encode("utf-8")


def encode_int(value: int) -> bytes:
    """有符号整数的无歧义编码。

    严格拒绝 bool 与 float（Phase 1 报告 §3.2：float 会被静默取整，
    导致授权集合被静默改变；bool 是 int 的子类，也会造成语义混淆）。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"expected int (not bool/float), got {type(value).__name__}={value!r}"
        )
    sign = b"\x00" if value >= 0 else b"\x01"
    magnitude = abs(value)
    size = max(1, (magnitude.bit_length() + 7) // 8)
    return sign + magnitude.to_bytes(size, "big")


def encode_id(kind: str, *parts: Any) -> bytes:
    """生成带种类前缀的 ID。

    kind 是单字符种类标签（"T"/"C"/"R"/"N"/"K" 等），parts 可为 str/int/bytes。
    不同 kind 的 ID 一定不同；同 kind 下由长度前缀保证拼接无歧义。
    """
    if not isinstance(kind, str) or len(kind) != 1:
        raise ValueError("kind must be a single-character string")
    body = b"".join(
        _lp(encode_str(p)) if isinstance(p, str)
        else _lp(encode_int(p)) if isinstance(p, int)
        else _lp(_as_bytes(p, "id part"))
        for p in parts
    )
    return kind.encode("ascii") + _lp(body)
