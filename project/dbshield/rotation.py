"""DBShield Phase 2 —— SME 密钥轮换与票据复用风险的处理方案（任务一.7）

Phase 1 报告 02:F1 / 02:F2 指出两个真实风险，Phase 2 必须给出**明确处理方案**，
而不是"不用就当作不存在"。本模块把方案固化为可测试的策略对象。

【风险 1（02:F1，MEDIUM）：票据池的密钥绑定是空洞的】
    `SMEPrecomputePool` 把**构造时**的注册表当作"当前注册表"传给 `finish_enc`，
    于是 `bound.compatible_with(current)` 恒为真。密钥轮换后（包括"因为泄露而轮换"），
    池子会继续用已吊销的密钥签发票据并产出密文，**全程不报错**，故障只在之后
    表现为错误的计数器值。

    处理方案（本原型采用"策略强制"而非"依赖使用者自觉"）：
      * Phase 2 **不使用** `SMEPrecomputePool`（等值查询路径不需要计数器盲更新）；
      * 若上层将来启用它，必须通过 `SmeRotationPolicy` 检查：① 注册表 epoch 与
        当前一致；② 池子是在当前 epoch 下填充的；任一条不满足即**拒绝使用**并
        要求重建池子（`clear()` 会作废池内票据）。

【风险 2（02:F2，LOW）：一次性票据可被"复活"】
    `SMEPrepared._used` / `_material` 是普通可写槽位，`_create` 也没有门禁，
    因此已消耗的票据可以被手工复活，掩码可被提前拷出；同一 r 被两批消息复用会
    泄露两批消息向量之差。模块自述的"本进程内误用防护"因此只是**约定**而非强制。

    处理方案：
      * Phase 2 **不复用、不复活**票据；每次加密批次使用新票据；
      * `PreparedConsumedError` 视为**编程错误信号**，不是安全边界；
      * 该风险属**继承限制**，已在限制清单中如实记录（不得声称已由原语保证）。

【本模块能证明什么、不能证明什么】
    能：在**本原型的调用边界**上强制"epoch 一致 + 池子未过期 + 票据只用一次"。
    不能：修复 `SMEPrepared` 内部的可写槽位——那属于原语层，Phase 2 只回避不冒充。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional


class StaleKeysError(RuntimeError):
    """密钥已轮换，但调用方仍持有旧 epoch 的密钥/票据/池子。"""


class TicketReuseError(RuntimeError):
    """同一票据被用于第二次加密（原语不做强制，本层强制）。"""


@dataclass
class SmeRotationPolicy:
    """SME 密钥轮换策略（Phase 2 显式状态）。

    Attributes:
        key_epoch: 当前生效的密钥世代。轮换即 +1，并使既有票据/池子失效。
        ticket_serial: 单调递增的票据序号，用于检测票据复用。
    """
    key_epoch: int = 0
    ticket_serial: int = 0
    _used_tickets: set = None

    def __post_init__(self) -> None:
        if self._used_tickets is None:
            self._used_tickets = set()

    # ---- 轮换 ----
    def rotate(self, reason: str = "manual") -> int:
        """执行一次密钥轮换：epoch +1，并作废所有既有票据记录。

        Returns:
            新的 key_epoch。

        【安全限制（必须如实说明）】本方法只**递增世代并作废票据**，
        **不会**重新加密既有的行与计数器——Phase 2 没有实现 re-encryption，
        Host 上按旧密钥写入的数据在轮换后无法被新密钥解开。
        也就是说本原型**尚不具备可用的密钥轮换能力**，只具备"轮换后不再
        误用旧密钥继续写入"的防护。
        """
        if not isinstance(reason, str) or not reason:
            raise ValueError("rotation reason must be a non-empty str")
        self.key_epoch += 1
        self._used_tickets.clear()
        return self.key_epoch

    # ---- 票据使用 ----
    def new_ticket_id(self) -> int:
        self.ticket_serial += 1
        return self.ticket_serial

    def mark_ticket_used(self, ticket_id: int) -> None:
        """登记票据已使用；重复登记即抛 `TicketReuseError`。"""
        if ticket_id in self._used_tickets:
            raise TicketReuseError(
                f"ticket {ticket_id} was already consumed; reusing one r across "
                "two batches leaks the difference of the message vectors"
            )
        self._used_tickets.add(ticket_id)

    # ---- 使用前检查 ----
    def assert_usable(self, *, holder_epoch: int, pool_epoch: Optional[int] = None,
                      what: str = "key material") -> None:
        """使用任何 SME 密钥/票据/池子前的统一检查。

        Args:
            holder_epoch: 待使用的密钥/票据所属世代。
            pool_epoch:   若使用票据池，池子填充时的世代。
            what:         出错信息中的人类可读名称。
        """
        if not isinstance(holder_epoch, int) or isinstance(holder_epoch, bool):
            raise TypeError("holder_epoch must be int")
        if holder_epoch != self.key_epoch:
            raise StaleKeysError(
                f"{what} belongs to key epoch {holder_epoch}, current epoch is "
                f"{self.key_epoch}; keys were rotated (possibly because they leaked) "
                f"— rebuild the material instead of using it"
            )
        if pool_epoch is not None and pool_epoch != self.key_epoch:
            raise StaleKeysError(
                f"precompute pool was filled under epoch {pool_epoch}, current is "
                f"{self.key_epoch}; discard the pool (SMEPrecomputePool.clear) and refill"
            )

    def status(self) -> Dict[str, Any]:
        return {
            "key_epoch": self.key_epoch,
            "ticket_serial": self.ticket_serial,
            "tickets_used": len(self._used_tickets),
            "phase2_uses_sme_pool": False,
            "rotation_supported": False,
            "note": "Phase 2 无 re-encryption；轮换只阻止继续误用旧密钥",
        }


# ----------------------------------------------------------------------
# 自检：证明策略确实拦住了两类风险
# ----------------------------------------------------------------------

def self_check() -> Dict[str, bool]:
    """返回策略是否按预期拦截风险（供测试调用）。"""
    results: Dict[str, bool] = {}

    p = SmeRotationPolicy()
    # 1) 同世代可用
    try:
        p.assert_usable(holder_epoch=0, what="ticket")
        results["same_epoch_ok"] = True
    except Exception:
        results["same_epoch_ok"] = False

    # 2) 轮换后旧世代被拒（对应 02:F1 的静默失效）
    p.rotate("key leaked")
    try:
        p.assert_usable(holder_epoch=0, what="ticket")
        results["stale_epoch_rejected"] = False
    except StaleKeysError:
        results["stale_epoch_rejected"] = True

    # 3) 过期票据池被拒
    try:
        p.assert_usable(holder_epoch=1, pool_epoch=0, what="pool")
        results["stale_pool_rejected"] = False
    except StaleKeysError:
        results["stale_pool_rejected"] = True

    # 4) 票据复用被拒（对应 02:F2）
    t = p.new_ticket_id()
    p.mark_ticket_used(t)
    try:
        p.mark_ticket_used(t)
        results["ticket_reuse_rejected"] = False
    except TicketReuseError:
        results["ticket_reuse_rejected"] = True

    return results
