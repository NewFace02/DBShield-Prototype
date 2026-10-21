"""DBShield Phase 3 —— 单批次模拟状态（任务 3.2.4）

【本模块的地位：**显式的模拟**，不是协议执行结果】

    题目 3.2.4 明确要求：
        "Phase 3 不实现真正的 SME 计数器更新。可以使用显式命名的模拟批次状态
         `SimulationBatchState(c=1)`。用途仅限验证 EDB 构建与查询。**不得将其与
         真实的加密计数器、P1/P2 协议混淆。**"

    因此本模块的每一个对外符号都带 `Simulation` 前缀，并且：

      * **不**声称执行过 `SME.Init` / `SME.Enc` / `SME.Shift`；
      * **不**持有任何 SME 密文或随机因子；
      * **不**把 `c` 与论文的 `Sigma[T]=(Sigma_T,c)` 混为一谈——论文的 `c` 由
        Alg 2 l.43 在每轮 P2 之后 `c+1` 得到，本阶段**没有 P2**，`c` 是一个
        由调用方显式设定的模拟值；
      * 自检函数 `simulation_self_check()` 会把"哪些是真的、哪些是模拟的"
        逐条列出来，便于报告与审计引用。

【为什么第一批取 c=1】
    论文 Alg 3 l.17 约束 `{1,...,c}`、Alg 4 l.6 求值 `j in [1,c_i]`，
    Fig. 3 的列标为 `c_T = 1,2,3` —— 即计数器是 **1-based**。
    若第一批用 `c=0`，则 `{1..0}` 是空集，该批次的索引**任何查询都取不到**
    （Phase 1 报告 03:§1.2 指出的 off-by-one 风险）。因此本阶段固定第一批
    使用 `c = 1`，并用测试断言 `{1}` 前缀可以恢复它。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .cprf_adapter import COUNTER_SPACE, F2, MAX_COUNTER


class SimulationError(RuntimeError):
    """模拟批次状态被误用（例如把模拟值当作真实协议状态）。"""


@dataclass
class SimulationBatchState:
    """**模拟**的批次状态：仅用于验证 EDB 构建与查询。

    Attributes:
        c: 当前模拟轮次。Phase 3 固定为 **1**（第一批）。
        is_simulation: 恒为 True。任何把它当作真实计数器的地方都应据此拒绝。
        label: 人类可读的说明，出现在 repr 中，避免误读日志。
    """
    c: int = 1
    is_simulation: bool = True
    label: str = "Phase3-SimulatedBatch(not a real SME counter)"
    _history: List[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.c, int) or isinstance(self.c, bool):
            raise TypeError("simulated counter c must be int")
        if not 1 <= self.c <= MAX_COUNTER - 1:
            raise ValueError(
                f"simulated counter c={self.c} outside [1,{MAX_COUNTER - 1}]; "
                "c must be >= 1 (first batch is c=1, see module docstring) and "
                "< L (a full-domain prefix capability is refused)"
            )
        if not self.is_simulation:
            raise SimulationError(
                "SimulationBatchState must remain marked as a simulation; "
                "it must never be presented as a real SME counter"
            )
        self._history = [1]

    # ---- 只读视图 ----
    @property
    def completed_batches(self) -> Tuple[int, ...]:
        """已经"完成"的模拟批次下标（1-based），即 F2 的 `{1..c}`。"""
        return tuple(self._history)

    @property
    def counter_prefix(self) -> Tuple[int, ...]:
        """本批次对应的 `{1,...,c}`（论文 Alg 3 l.17 的约束集合）。"""
        return tuple(range(1, self.c + 1))

    # ---- 显式推进（仍属模拟） ----
    def simulate_next_batch(self) -> "SimulationBatchState":
        """模拟进入下一批次。

        **这不是 P2**：论文中 `c` 的自增发生在 Alg 2 l.43（P2 构建完 EDB' 之后），
        本方法只是为了让"多批次"的代码路径可测。返回**新的**对象，避免就地修改
        导致已发出的受限密钥与新状态不一致。
        """
        nxt = SimulationBatchState(c=self.c + 1)
        nxt._history = list(self._history) + [self.c + 1]
        return nxt

    def assert_is_simulation(self) -> None:
        if not self.is_simulation:
            raise SimulationError("batch state is not marked as a simulation")

    def describe(self) -> Dict[str, object]:
        return {
            "kind": "SIMULATION (NOT a real SME counter)",
            "c": self.c,
            "counter_prefix": list(self.counter_prefix),
            "counter_domain_L": COUNTER_SPACE,
            "real_sme_counter": False,
            "p1_p2_executed": False,
            "sigma_state_machine": False,
        }

    def __repr__(self) -> str:
        return f"SimulationBatchState(c={self.c}, simulation=True)"


def simulation_self_check() -> Dict[str, bool]:
    """逐条声明"哪些是真的、哪些是模拟的"，供报告引用。"""
    s = SimulationBatchState(c=1)
    nxt = s.simulate_next_batch()
    return {
        "first_batch_is_c1": s.c == 1,
        "c_ge_1_enforced": _raises(ValueError, SimulationBatchState, 0),
        "c_lt_L_enforced": _raises(ValueError, SimulationBatchState, MAX_COUNTER),
        "marked_as_simulation": s.is_simulation is True,
        "counter_prefix_is_1_to_c": s.counter_prefix == (1,),
        "next_batch_returns_new_object": nxt is not s and nxt.c == 2,
        "describe_flags_not_real": s.describe()["real_sme_counter"] is False,
        "no_sme_ciphertext_state": not any(
            "ct" == a or "sme" in a.lower() for a in vars(s)
        ),
    }


def _raises(exc, fn, *a) -> bool:
    try:
        fn(*a)
    except exc:
        return True
    except Exception:
        return False
    return False
