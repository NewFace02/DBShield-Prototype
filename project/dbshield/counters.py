"""DBShield Phase 4.1 —— 表级计数器 `TableCounter`

【本模块的地位：**整数模拟状态**，不是真实 SME 密文计数器】
    `c_T` 在这里是一个**普通 Python 整数**。它**不**是 `ct_DB`，**不**是 SME 密文，
    **不**包含任何随机因子。Phase 4.3 才会把真实 `ct_DB`/`cr` 接进来。
    **任何文档或报告都不得把本模块的状态称为"真实 SME 计数器"。**

【论文依据（Phase 4.0 报告 §1.1 / audit-paper 渲染页核对）】
    Alg 1 l.5   `Set c <- 0, (x,[x]) <- SME.Setup(1^λ);`
    Alg 1 l.10  `Set Sigma[T] = (Sigma_T, c);`
    Alg 2 l.43  `Set Sigma[T] = (Sigma_T, c + 1) for all T in DB_u;`   ← 唯一推进点
    Alg 3 l.17  `Compute ck^eta_c <- F2.Cons(k^eta, {1, ..., c});`      ← 查询上界 = c
    Alg 4 l.6   `... from F2.Eval(ck^eta_{c_i}, j), j in [1, c_i]`

【四条语义规则（Phase 4.0.1 §1.1 定稿，不得违反）】
    1. `c_T` **恒为已提交（confirmed）的 P2 批次数**；Setup 后为 **0**。
    2. 第 r 批在**提交前**用状态 `r = c_T + 1` 构建 EDB（`next_write_state`）。
    3. 该批**成功确认提交后** `c_T = r`（只有 `commit_batch` 能推进）。
    4. **查询只发放 `{1, ..., c_T}`** 的 F2 受限能力（`query_states`）——
       **绝不包含 `c_T + 1`**。理由见下。

【为什么查询上界必须是 `c_T` 而不是 `c_T + 1`（实测反例，Phase 4.0.1 §1.2）】
    `c_T = 0` 与"第 1 批已构建但未提交"可以同时存在（例如 ACK 未到）。
    此时若按 `c_T + 1 = 1` 发放能力，Host 就能读到**尚未提交**的索引状态：
    一旦该批回滚，Host 已看到一个"从未存在"过的状态 —— 一致性与前向隐私同时破坏。
    提交后 `c_T = 1`，查询 `{1}` 又能正确读到第 1 批。两者都满足的唯一口径是 `{1..c_T}`。

【上界：`c_T <= L - 1`】
    F2 的计数器域是 `L`（`cprf_adapter.COUNTER_SPACE = 2^16`），
    `F2.constrain_prefix` **拒绝 `c >= L`**（Phase 1 发现 D-05：`c = L` 会交出 F2 根密钥）。
    因此 `c_T <= L - 1`。
    **注意**：Phase 4.0 报告里出现的 `2^32` 是**未来扩容的设计余量**，
    **不得**与 F2 的实际上界 `L - 1` 混用（Phase 4.0.1 §1.5 已更正）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterator, List, Tuple

from .cprf_adapter import COUNTER_SPACE

# F2 可授权的最大轮次（= 最大可提交的 c_T）
MAX_C_T = COUNTER_SPACE - 1          # 2^16 - 1 = 65535


class CounterError(RuntimeError):
    """计数器语义被违反。"""


class CounterBoundError(CounterError):
    """超出 F2 轮次上界 `L - 1`。"""


@dataclass(frozen=True)
class TableCounter:
    """单张表的计数器 `Sigma[T].c`（论文记号）。

    **不可变**：任何"推进"都返回新对象，避免就地修改导致 Host 与 Enclave 失步。

    Attributes:
        c_T: 已提交的 P2 批次数。Setup 后为 0。
    """
    c_T: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.c_T, bool) or not isinstance(self.c_T, int):
            raise TypeError(f"c_T must be int, got {type(self.c_T).__name__}")
        if self.c_T < 0:
            raise ValueError(f"c_T must be >= 0, got {self.c_T}")
        if self.c_T > MAX_C_T:
            raise CounterBoundError(
                f"c_T={self.c_T} exceeds the F2 round bound L-1={MAX_C_T}; "
                "refusing (no silent wraparound). Note: L is the F2 counter domain "
                "size, NOT the 2^32 design margin mentioned in the Phase 4.0 report."
            )

    # ---- 写入 ----
    @property
    def next_write_state(self) -> int:
        """第 `r` 批构建 EDB 时要用的**状态号** `r = c_T + 1`（论文 Alg 2 l.32）。

        **这是"写入用"的状态号，绝不能当查询上界**（见模块文档）。
        """
        return self.c_T + 1

    # ---- 查询 ----
    @property
    def query_states(self) -> range:
        """查询可授权/可扫描的状态集合 `{1, ..., c_T}`（论文 Alg 3 l.17 / Alg 4 l.6）。

        `c_T = 0` 时返回**空 range** —— 这是正确行为，不是异常：
        此时没有任何已提交批次，查询**不应**扫描任何状态，
        **更不得**退化去申请 F2 全域或 `c = 0` 的空前缀能力。
        """
        return range(1, self.c_T + 1)

    @property
    def query_upper_bound(self) -> int:
        """发放 F2 受限能力时用的 `c` 参数 = `c_T`。

        若 `c_T == 0`，调用方**不应**发放任何能力（空集合）。
        本属性返回 0；`F2.constrain_prefix(k, 0)` 会**抛错**，
        因此调用方必须先检查 `has_committed_batches`。
        """
        return self.c_T

    @property
    def has_committed_batches(self) -> bool:
        """是否存在至少一个已提交批次（决定能否发放 F2 受限能力）。"""
        return self.c_T >= 1

    # ---- 推进（唯一入口） ----
    def commit_batch(self) -> "TableCounter":
        """把第 `next_write_state` 批标记为**已确认提交**，返回新的计数器。

        **唯一允许推进 `c_T` 的入口。** Query / P1 / Rebuilding **不得**调用。
        """
        nxt = self.c_T + 1
        if nxt > MAX_C_T:
            raise CounterBoundError(
                f"cannot commit batch {nxt}: would exceed L-1={MAX_C_T}. "
                "Re-key or re-initialize the F2 counter domain."
            )
        return TableCounter(c_T=nxt)

    # ---- 自省 ----
    def describe(self) -> Dict[str, object]:
        return {
            "kind": "INTEGER SIMULATION (NOT a real SME ciphertext counter)",
            "c_T": self.c_T,
            "next_write_state": self.next_write_state,
            "query_states": list(self.query_states),
            "max_c_T": MAX_C_T,
            "is_sme_ciphertext": False,
            "p1_p2_implemented": False,
        }

    def __repr__(self) -> str:
        return f"TableCounter(c_T={self.c_T}, simulation=True)"


# ==========================================================================
# 计数器集合：每张表一个独立计数器
# ==========================================================================

class CounterStore:
    """表级计数器集合：`table_id -> TableCounter`。

    **每张表独立**（题目要求"两张表各自维护独立计数器"）。
    同一张表内的**所有列共享同一个 `c_T`**（论文 `Sigma[T]` 是表级的），
    而各属性的索引秘密 `Sigma_T[att] = K1` 仍然是**独立**的（见 `SecretState.sigma`）。
    """

    def __init__(self, initial: Dict[bytes, TableCounter] | None = None) -> None:
        self._d: Dict[bytes, TableCounter] = dict(initial or {})

    def get(self, table_id: bytes) -> TableCounter:
        """取某表的计数器；未登记的表按 Setup 后初值 `c_T = 0` 处理。

        **不自动登记**（避免"读一下就创建"的隐式副作用）；`ensure` 用于显式登记。
        """
        if not isinstance(table_id, bytes) or not table_id:
            raise TypeError("table_id must be non-empty bytes")
        return self._d.get(table_id, TableCounter(c_T=0))

    def ensure(self, table_id: bytes, c_T: int = 0) -> TableCounter:
        """显式登记一张表的计数器（Setup 或迁移用）。"""
        if table_id not in self._d:
            self._d[table_id] = TableCounter(c_T=c_T)
        return self._d[table_id]

    def set(self, table_id: bytes, counter: TableCounter) -> None:
        """直接设置（**仅供迁移/测试**；正常路径请用 `commit_batch`）。"""
        if not isinstance(counter, TableCounter):
            raise TypeError("counter must be a TableCounter")
        self._d[table_id] = counter

    def commit_batch(self, table_id: bytes) -> TableCounter:
        """对某表执行一次**已确认提交**：`c_T -> c_T + 1`。

        **这是唯一允许推进 `c_T` 的路径**（Rebuilding/Query/P1 都不得调用）。
        """
        nxt = self.get(table_id).commit_batch()
        self._d[table_id] = nxt
        return nxt

    def table_ids(self) -> Tuple[bytes, ...]:
        return tuple(self._d.keys())

    def as_dict(self) -> Dict[bytes, int]:
        return {k: v.c_T for k, v in self._d.items()}

    def __len__(self) -> int:
        return len(self._d)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self._d)

    def describe(self) -> Dict[str, object]:
        return {
            "kind": "INTEGER SIMULATION (NOT real SME ciphertext counters)",
            "tables": len(self._d),
            "c_T": {k.hex(): v.c_T for k, v in self._d.items()},
            "max_c_T": MAX_C_T,
        }


def self_check() -> Dict[str, bool]:
    """`TableCounter` 的关键不变量（供测试与报告引用）。"""
    c0 = TableCounter(c_T=0)

    # 1. Setup 后 c_T = 0；查询集合为空
    empty_query = list(c0.query_states) == []

    # 2. 第一批构建用状态 1，提交后 c_T = 1
    build1 = c0.next_write_state == 1
    c1 = c0.commit_batch()
    after1 = c1.c_T == 1

    # 3. 提交后查询 {1} 恰好含状态 1（刚提交的批次可检索）
    query1 = list(c1.query_states) == [1]

    # 4. 第二批
    c2 = c1.commit_batch()
    after2 = c2.c_T == 2 and c2.next_write_state == 3
    query2 = list(c2.query_states) == [1, 2]

    # 5. 上界：c_T = L-1 时不可再提交
    at_max = TableCounter(c_T=MAX_C_T)
    bound_ok = _raises(CounterBoundError, at_max.commit_batch)
    construct_ok = _raises(CounterBoundError, TableCounter, MAX_C_T + 1)

    # 6. 不可变：commit 返回新对象，原对象不变
    immutable = c0.c_T == 0 and c1.c_T == 1 and c2.c_T == 2

    # 7. 负值/非整数被拒
    neg_ok = _raises(ValueError, TableCounter, -1)
    type_ok = _raises(TypeError, TableCounter, "1")
    bool_ok = _raises(TypeError, TableCounter, True)

    return {
        "setup_c_T_is_0": c0.c_T == 0,
        "empty_query_when_no_commits": empty_query,
        "first_write_state_is_1": build1,
        "after_first_commit_is_1": after1,
        "query_covers_committed_state_1": query1,
        "after_second_commit_is_2": after2,
        "query_covers_states_1_2": query2,
        "max_c_T_blocks_further_commit": bound_ok,
        "over_bound_construction_rejected": construct_ok,
        "immutable_commit": immutable,
        "negative_rejected": neg_ok,
        "non_int_rejected": type_ok,
        "bool_rejected": bool_ok,
        "describe_flags_not_sme": TableCounter().describe()["is_sme_ciphertext"] is False,
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False
