"""DBShield Hash 原语模块 —— SCEMM 专用的 H1/H2 出口（Phase 2 已统一）

【重要：本文件的历史与现状】
    本文件最初是 Phase 1 审计阶段的**重建桩**：原始 `MyHash.py` 未包含在交付包中，
    为了让 `SCEMM.py` 可以导入，当时按调用约定重建了一个最小实现。
    重建版本自己写了一对 H1/H2（带 `DBShield-H1-v1` 域标记、SHA-256/SHAKE-256），
    而 `crypto.py` 的 `hash_bytes` 用的是另一套域标记 —— Phase 1 报告 §2.1 指出
    这构成了**两套互不相容的 Hash 约定**（实测两个 H1 输出不相等）。

【Phase 2 的处理（任务一.1）】
    统一到**唯一真源** `dbshield/codec.py`：本文件现在只是转发，
    不再自己定义任何 Hash 构造。因此

        MyHash.H1(x)  ==  codec.H1(x)  ==  SHA-256(b"DBShield-H1-v1" || x)

    全链路（SCEMM 的地址/掩码 + Phase 2 的行标签/主体派生）使用**同一套**约定。

【互操作限制（必须如实记录，不得声称是论文原始实现）】
    论文只规定"三个 range 为 lambda 的安全 Hash：H1、H2、H3"（p.6 §V.A），
    **没有给出构造**；构造出自引用 [23]，不在本工作区。
    因此本文件的 H1/H2/H3 是**工程选型**，不是论文原始算法：

        H1(x) = SHA-256(b"DBShield-H1-v1" || x)                  -> 32B 定长
        H2(x) = SHAKE-256(b"DBShield-H2-v1" || x, 64B 一块)      -> 可变长掩码流
        H3(x) = SHA-256(b"DBShield-H3-v1" || x)                  -> 32B 定长

    任何按引用 [23] 实现的对手方**无法与本次实现互操作**。若日后恢复原始定义，
    必须整体替换并重新生成全部既存索引地址与掩码（地址 u=H1(r) 与掩码 H2(r)
    都直接依赖这两个常量）。

【与原语的关系】
    `SCEMM.py` 通过本模块取 H1/H2；`dbshield` 层通过 `codec` 取 H1/H2/H3。
    两者是同一个实现，不存在第二套约定。

【依赖方向说明】
    本文件位于 `primitive/` 包内，却引用 `dbshield.codec`（上层包），这是一处
    刻意的、有向的依赖：codec 是"协议常量的唯一定义处"。这样安排是为了避免
    把已发布的原语改动成两套定义并存的局面。若将来恢复原始 MyHash.py，
    应改为**反向**：由 primitive 定义、dbshield 转发。
"""

from __future__ import annotations

from typing import Any

# 唯一真源：Phase 2 的协议常量与 Hash 角色定义
from dbshield.codec import (
    H1 as _H1,
    H2 as _H2,
    H3 as _H3,
    H1_LEN,
    H2_STREAM_LEN,
    H3_LEN,
    HASH_VERSION,
)

__all__ = ["H1", "H2", "H3", "H1_OUT_LEN", "H2_BLOCK_LEN", "H3_OUT_LEN", "HASH_VERSION"]

# 兼容既有命名（SCEMM.py 只用 H1/H2；旧代码曾引用 *_LEN 常量）
H1_OUT_LEN = H1_LEN
H2_BLOCK_LEN = H2_STREAM_LEN
H3_OUT_LEN = H3_LEN


def H1(x: bytes) -> bytes:
    """定长 Hash，用作 SCEMM 存储地址 u = H1(r)。（转发到 dbshield.codec.H1）"""
    return _H1(x)


def H2(x: bytes) -> bytes:
    """可变长 Hash，用作掩码流；每次返回一块，由调用方拼接截断。（转发）"""
    return _H2(x)


def H3(x: bytes) -> bytes:
    """定长 Hash，用作行标识 rid = H3(T.id || r.id)。（转发，Phase 2 新增）"""
    return _H3(x)
