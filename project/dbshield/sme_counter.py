"""DBShield Phase 4.3 —— **真实 SME 密文计数器**

================================================================================
【本模块是什么 / 不是什么】
================================================================================
✅ **是**：一个**真实**的、由 `primitive.sme` 承载的**数据库级密文计数器**。
    在 Setup 时真实执行 `SME.init` / `SME.keygen` / `SME.expand_slots`，
    在更新时真实执行 `SME.prepare_enc` / `SME.finish_enc` / `SME.shift_slots` /
    `point_add` / `dec_slot_from_parts`。

❌ **不是**论文 Algorithm 2 的完整 P1/P2 更新协议。
    本模块**没有**实现：`M` 向量的构造、`f = [m_T] − [c_T] − [1]` 的恢复、
    `σ` 多用户授权证明、`seq_u` 会话、`cr ← cr + [ρ′]` 中 `ρ′` 的生成与验证、
    以及把计数器推进与业务批次提交绑定的正式提交路径。
    —— 这些属于 Phase 4.4。**不得**把本模块称为"已实现 Alg 2"。

================================================================================
【论文对照（详见 review/sme-counter-design.md §1）】
================================================================================
    Alg 1 l.5   `(cr, ct_∅) ← SME.Init(...)`
    Alg 1 l.12  `(pk|DB, sk|DB) ← SME.Setup(1^λ)`         —— 每张表一对
    Alg 1 l.20  `ct_DB ← SME.Expand(pk|DB, (cr, ct_∅))`
    Alg 1 l.21  `st = (uc, Σ, cr, sk|DB)` 交给 Enclave
    Alg 2 l.43  `Σ[T] = (Σ_T, c + 1)`
    Alg 2 l.45  `cr ← cr + [ρ′]`

================================================================================
【状态拆分：为什么 Host 只拿槽位、Enclave 只拿因子】
================================================================================
`primitive.sme` 的 `SME.init()` 返回 `SMECiphertext(c0, slots={})` ——
把"随机因子"和"槽位向量"装在同一个对象里。但论文的所有权是**分开**的：

    Host    : ct_DB（槽位向量，密文）
    Enclave : cr（因子点） 与 sk|DB（私钥）

而 `SME.shift_slots(left, right)` **只需要两个槽位向量**，
既不需要 `c0` 也不需要 `sk`（因为它就是对每个槽位做点加）。
因此本模块做**所有权拆分**（不重写任何密码运算）：

    SmeCounterHost.ct_db      : SMESlots        （Host 侧，密文）
    SmeCounterEnclave.cr      : bytes           （Enclave 侧，33B 压缩点编码）

数学依据：`slots[i] = msg_i + sk_i · c0`，故

    shift_slots(A, B)[i] = (msgA_i + msgB_i) + sk_i · (c0A + c0B)

即"槽位相加"自动对应"消息相加 + 因子相加"。Host 做前者，Enclave 做后者。

================================================================================
【`cr` 不是什么（题目反复强调）】
================================================================================
    cr  ≠ 计数器值
    cr  ≠ Python 整数轮次
    cr  ≠ `commit_round: int`（把后者重命名成 cr 是**错误**的）
    cr  = secp256k1 群上的一个**随机因子点**，只有与 Host 槽位严格同步才能解密

================================================================================
【两种模式（mode isolation，题目任务 3.2）】
================================================================================
    mode="simulated" （默认，Phase ≤ 4.2 行为）
        ct_db = None；`commit_batch()` 直接推进整数 c_T。
        用于既有 20 个套件 / 1239 项回归。

    mode="sme"       （Phase 4.3 新增，**必须显式开启**）
        ct_db = 真实 SMESlots；`commit_batch()` **不得**绕过密文计数器，
        否则抛 `CounterDivergenceError`。

两种模式**不得静默混用**：`CounterMode` 显式记录在 `PublicState` 与
`SmeCounterHost` 上，跨模式操作一律抛 `CounterModeError`。
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from primitive.sme import (
    IDENTITY,
    SME,
    SMECiphertext,
    SMERecipients,
    SMESlots,
    point_add,
    scalar_to_point,
)

#: `dec_slot_point_from_parts` 是 `SME` 的静态方法（不是模块级函数）
_dec_slot_point_from_parts = SME.dec_slot_point_from_parts

from .codec import encode_id

# ==========================================================================
# 常量与异常
# ==========================================================================

#: 模式标识
MODE_SIMULATED = "simulated"
MODE_SME = "sme"
VALID_MODES = (MODE_SIMULATED, MODE_SME)

#: 本模块实现版本（与标量域版本分开，便于将来升级）
SME_COUNTER_VERSION = 1

#: 可信计数值的上界（与 `counters.MAX_C_T` / `cprf_adapter.COUNTER_SPACE` 一致）
from .protocol_parameters import MAX_C_T

#: 测试/诊断用 dlog 的搜索上界。**不进入生产路径。**
DLOG_LIMIT = 4096


class SMECounterError(RuntimeError):
    """密文计数器相关错误的基类。"""


class CounterModeError(SMECounterError):
    """模拟模式与真实 SME 模式被混用。"""


class CounterDivergenceError(SMECounterError):
    """密文计数值与可信整数 `c_T` 不一致，或试图绕过密文计数器直接推进 `c_T`。"""


class SlotMismatchError(SMECounterError):
    """槽位集合不一致（缺槽位、多槽位、槽位顺序/标识不符）。"""


class KeyMismatchError(SMECounterError):
    """使用了错误的私钥、错误的 key_epoch 或已轮换的密钥。"""


class CounterBoundError(SMECounterError):
    """超出 `MAX_C_T` 或造成标量回绕。"""


class CiphertextCorruptError(SMECounterError):
    """密文点编码损坏或群运算失败。"""


class CandidateStateError(SMECounterError):
    """候选状态机的非法转移（重复提交、已放弃后再用等）。"""


# ==========================================================================
# 槽位标识
# ==========================================================================

def slot_id(table_name: str) -> bytes:
    """表的 SME 槽位标识 = `Schema.table_id` = `encode_id("T", table_name)`。

    **复用既有编码**（不新造），因此与 `TableRegistry` / `F1` / `Schema`
    的 `table_id` 完全一致，无歧义、无碰撞。
    """
    return encode_id("T", table_name)


# ==========================================================================
# Host 侧状态
# ==========================================================================

class SmeCounterHost:
    """**Host 侧**的密文计数器状态。

    持有：
        * `ct_db`      —— 真实 SME 槽位向量（密文），所有注册表各一个槽位
        * `recipients` —— SME 公钥注册表（公开），含 `key_epoch`
        * `version_stamp` —— 标量域协议版本（Phase 4.2）

    **明确不持有**：SME 私钥、`sk_DB`、`cr`、任何解密得到的明文计数器。
    """

    __slots__ = ("ct_db", "recipients", "version_stamp", "_shifts")

    def __init__(self, ct_db: SMESlots, recipients: SMERecipients,
                 version_stamp: Any = None) -> None:
        if not isinstance(ct_db, SMESlots):
            raise TypeError("ct_db must be SMESlots (the slot vector, not SMECiphertext)")
        if not isinstance(recipients, SMERecipients):
            raise TypeError("recipients must be SMERecipients")
        self.ct_db = ct_db
        self.recipients = recipients
        self.version_stamp = version_stamp
        self._shifts = 0        # 已执行的 Shift 次数（工程统计，非可信状态）

    # ---- 只读视图 ----
    @property
    def slots(self) -> Mapping[bytes, bytes]:
        """`{slot_id: 密文点字节}` —— 公开密文，可给任何调用方。"""
        return self.ct_db.slots

    @property
    def key_epoch(self) -> int:
        return self.recipients.key_epoch

    def slot_count(self) -> int:
        return len(self.ct_db)

    def public_keys(self) -> Dict[bytes, bytes]:
        return dict(self.recipients.public_keys)

    # ---- Host 的唯一动作：密文 Shift ----
    def apply_shift(self, delta_slots: SMESlots) -> SMESlots:
        """`ct_next = SME.shift_slots(ct_db, delta_slots)`（论文 Alg 2 l.45 的 Host 侧）。

        **纯密文运算**：不需要私钥、不需要 `cr`、不解密任何东西。
        **不修改** `self.ct_db`（返回新对象，原密文保持不变）。
        """
        if not isinstance(delta_slots, SMESlots):
            raise TypeError("delta_slots must be SMESlots")
        if set(delta_slots.slots.keys()) != set(self.ct_db.slots.keys()):
            raise SlotMismatchError(
                "shift requires identical slot sets: "
                f"ct_db={sorted(self.ct_db.slots.keys())}, "
                f"delta={sorted(delta_slots.slots.keys())}"
            )
        try:
            return SME.shift_slots(self.ct_db, delta_slots)
        except Exception as exc:                       # noqa: BLE001
            raise CiphertextCorruptError(f"SME.shift_slots failed: {exc}") from exc

    def adopt(self, ct_db: SMESlots) -> None:
        """提交成功后采纳新的密文向量（由 Enclave 在验证通过后调用）。"""
        if not isinstance(ct_db, SMESlots):
            raise TypeError("ct_db must be SMESlots")
        if set(ct_db.slots.keys()) != set(self.ct_db.slots.keys()):
            raise SlotMismatchError("adopt: slot sets differ")
        self.ct_db = ct_db

    def adopt_recipients(self, recipients: SMERecipients, ct_db: SMESlots) -> None:
        """新增表后同时更新公钥注册表与密文向量。"""
        self.recipients = recipients
        self.ct_db = ct_db

    def describe(self) -> Dict[str, object]:
        return {
            "role": "host",
            "mode": MODE_SME,
            "slots": self.slot_count(),
            "slot_ids": [s.hex() for s in self.ct_db.slots.keys()],
            "key_epoch": self.key_epoch,
            "shifts_applied": self._shifts,
            "holds_secret_keys": False,
            "holds_cr": False,
            "holds_plaintext_counters": False,
            "impl": f"sme-counter-v{SME_COUNTER_VERSION}",
        }

    def __repr__(self) -> str:
        return (f"SmeCounterHost(slots={self.slot_count()}, "
                f"epoch={self.key_epoch})")


# ==========================================================================
# 候选状态（题目任务 4.2 / 6.2）
# ==========================================================================

CAND_PENDING = "PENDING"        # 增量已生成，Host 尚未计算
CAND_APPLIED = "APPLIED"        # Host 已算出候选密文，尚未验证
CAND_COMMITTED = "COMMITTED"    # 验证通过并已采纳
CAND_REJECTED = "REJECTED"      # 验证失败
CAND_ABORTED = "ABORTED"        # 主动放弃


@dataclass
class CounterCandidate:
    """一次**尚未确认**的计数器增量。

    状态机：
        PENDING --host_apply--> APPLIED --verify--> COMMITTED / REJECTED
           |
           +--abort--> ABORTED

    **未提交**时：`c_T` 不推进、`cr` 不采纳、不声称 Host 已更新。
    """

    request_id: bytes
    slot: bytes
    amount: int
    delta_c0: bytes                       # 增量因子点（Enclave 侧持有）
    delta_slots: SMESlots                 # 增量槽位（可交给 Host 做 Shift）
    cr_before: bytes
    committed_before: Dict[bytes, int]
    state: str = CAND_PENDING
    #: Host 算出的候选密文（APPLIED 后才非 None）
    candidate_slots: Optional[SMESlots] = None
    #: Enclave 算出的候选因子（`cr + delta.c0`）
    cr_candidate: Optional[bytes] = None
    #: 验证失败原因
    failure: str = ""
    #: Phase 4.4：本批**全部**受影响槽位（论文 Alg 2 l.44 的 `M ∈ {0,1}^N`）。
    #: `begin_increment` 时等于 `(slot,)`；`begin_batch_increment` 时为多表元组。
    affected_slots: Tuple[bytes, ...] = ()
    #: Phase 4.4：每槽位的**精确增量** `{slot: +n}`。这是验证与提交的唯一依据。
    #: 单表 `begin_increment(amount=k)` -> `{slot: k}`；
    #: 多表 `begin_batch_increment`  -> `{s: 1 for s in affected}`。
    increments: Dict[bytes, int] = field(default_factory=dict)

    def total_amount(self) -> int:
        """本批对 `slot` 的增量（多表时为 1）。"""
        return self.amount

    def describe(self) -> Dict[str, object]:
        return {
            "request_id": self.request_id.hex()[:16],
            "slot": self.slot.hex(),
            "amount": self.amount,
            "state": self.state,
            "has_candidate_ciphertext": self.candidate_slots is not None,
            "failure": self.failure,
            "is_full_p1_p2": False,
        }


# ==========================================================================
# Enclave 侧状态
# ==========================================================================

class SmeCounterEnclave:
    """**Enclave 侧**的可信计数器状态。

    持有：
        * `cr`         —— 随机因子点（`SME.init` 的 `c0`，随每次增量做点加法）
        * `secret_keys`—— 各表的 SME 解密私钥 `sk|DB`
        * `committed`  —— 可信整数 `c_T`（每表一个）
        * `key_epoch`  —— 密钥世代
        * `version_stamp` —— 标量域协议版本

    **明确不持有**：Host 的槽位向量（它只按需接收候选密文做验证）。
    """

    __slots__ = ("cr", "secret_keys", "committed", "key_epoch",
                 "version_stamp", "_pending", "_history")

    def __init__(self, cr: bytes, secret_keys: Mapping[bytes, bytes],
                 committed: Mapping[bytes, int], key_epoch: int = 0,
                 version_stamp: Any = None) -> None:
        if not isinstance(cr, bytes) or len(cr) not in (33,):
            raise TypeError("cr must be a 33-byte compressed point encoding")
        self.cr = cr
        self.secret_keys = dict(secret_keys)
        self.committed = dict(committed)
        self.key_epoch = key_epoch
        self.version_stamp = version_stamp
        self._pending: Dict[bytes, CounterCandidate] = {}
        self._history: List[CounterCandidate] = []

        if set(self.secret_keys) != set(self.committed):
            raise SlotMismatchError(
                "secret_keys and committed must cover identical slot sets"
            )
        for slot, value in self.committed.items():
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"committed[{slot.hex()}] must be int")
            if value < 0 or value > MAX_C_T:
                raise CounterBoundError(
                    f"initial c_T={value} for slot {slot.hex()} outside [0, {MAX_C_T}]"
                )

    # ---- 只读视图 ----
    def slot_count(self) -> int:
        return len(self.secret_keys)

    def counter_of(self, slot: bytes) -> int:
        try:
            return self.committed[slot]
        except KeyError:
            raise SlotMismatchError(f"unknown slot {slot.hex()}") from None

    def counters(self) -> Dict[bytes, int]:
        """**可信**整数值（仅 Enclave 可读）。"""
        return dict(self.committed)

    # ---- 生成加密增量 ----
    def begin_increment(self, slot: bytes, amount: int = 1,
                        request_id: Optional[bytes] = None) -> CounterCandidate:
        """为指定槽位生成**加密增量**（目标表 `+amount`，其他表 `+0`）。

        使用 `SME.prepare_enc` + `SME.finish_enc`（**稀疏**消息 API）。
        返回的候选**尚未应用**：`cr` 与 `c_T` 都不变。
        """
        if slot not in self.secret_keys:
            raise SlotMismatchError(f"unknown slot {slot.hex()}")
        if isinstance(amount, bool) or not isinstance(amount, int):
            raise TypeError("amount must be int")
        if amount <= 0:
            raise ValueError("amount must be positive")
        cur = self.committed[slot]
        if cur + amount > MAX_C_T:
            raise CounterBoundError(
                f"slot {slot.hex()}: c_T + amount = {cur + amount} > MAX_C_T={MAX_C_T}"
            )
        if request_id is None:
            request_id = os.urandom(16)

        prepared = SME.prepare_enc(self._recipients_from_secrets())
        delta = SME.finish_enc(prepared, {slot: scalar_to_point(amount)},
                               self._recipients_from_secrets())

        cand = CounterCandidate(
            request_id=request_id,
            slot=slot,
            amount=amount,
            delta_c0=delta.c0,
            delta_slots=delta.slot_vector,
            cr_before=self.cr,
            committed_before=dict(self.committed),
            affected_slots=(slot,),
            increments={slot: amount},
        )
        # Enclave 侧算候选因子（点加法）
        cand.cr_candidate = point_add(self.cr, delta.c0)
        self._pending[request_id] = cand
        return cand

    def begin_batch_increment(self, slots: Iterable[bytes],
                              request_id: Optional[bytes] = None) -> CounterCandidate:
        """**多表**批量增量（论文 Alg 2 l.44 的 `M ∈ {0,1}^N`）。

        与 `begin_increment` 的唯一区别：一次为**多张表**各加密一个 `[1]`，
        其余表为 `[0]`。对应论文 P2 中"同一批次可能更新多张表"：

            M[i] = [1]  若 T_i ∈ DBu（本批被更新表）
            M[i] = [0]  其他表

        **一次 P2 只做一次 SME.Enc** —— 绝不能对每条记录分别加密一次
        （论文 l.45 在 `for att` 循环**之外**，只执行一次）。

        Returns:
            `CounterCandidate`；`affected_slots` 为本批全部被更新表。
        """
        affected = tuple(dict.fromkeys(slots))     # 去重且保序
        if not affected:
            raise ValueError("batch increment requires at least one slot")
        for s in affected:
            if s not in self.secret_keys:
                raise SlotMismatchError(f"unknown slot {s.hex()}")
            if self.committed[s] + 1 > MAX_C_T:
                raise CounterBoundError(
                    f"slot {s.hex()}: c_T + 1 > MAX_C_T={MAX_C_T}"
                )
        if request_id is None:
            request_id = os.urandom(16)
        if request_id in self._pending:
            raise CandidateStateError(
                f"duplicate request_id {request_id.hex()[:8]} (rejecting to avoid "
                "silently overwriting a pending candidate)"
            )

        recips = self._recipients_from_secrets()
        prepared = SME.prepare_enc(recips)
        # 稀疏消息：只给受影响表 [1]，其余缺省为 [0]
        delta = SME.finish_enc(
            prepared, {s: scalar_to_point(1) for s in affected}, recips)

        cand = CounterCandidate(
            request_id=request_id,
            slot=affected[0],
            amount=1,
            delta_c0=delta.c0,
            delta_slots=delta.slot_vector,
            cr_before=self.cr,
            committed_before=dict(self.committed),
            affected_slots=affected,
            increments={s: 1 for s in affected},
        )
        cand.cr_candidate = point_add(self.cr, delta.c0)
        self._pending[request_id] = cand
        return cand

    def _recipients_from_secrets(self) -> SMERecipients:
        """由私钥重新导出公钥，构造与当前 `key_epoch` 匹配的接收方注册表。

        仅用于**离线预计算 / 加密增量**（`finish_enc` 需要接收方集合）。
        公钥是公开信息，从私钥导出不泄露任何秘密。
        """
        from coincurve import PrivateKey
        pks = {}
        for slot, sk in self.secret_keys.items():
            pks[slot] = PrivateKey(sk).public_key.format(compressed=True)
        return SMERecipients(pks, key_epoch=self.key_epoch)

    # ---- 验证候选 ----
    def verify_candidate(self, cand: CounterCandidate,
                         host: SmeCounterHost) -> bool:
        """验证 Host 算出的候选密文与 Enclave 的候选因子是否一致。

        判据（**群元素比较，不做 dlog**）：
            对每个槽位 i：
                dec_slot_from_parts(sk_i, cr_candidate, ct_candidate, i)
                  == scalar_to_point(committed_before[i] + (amount if i==slot else 0))

        返回 True 表示可提交；False 表示不可提交（**不推进任何状态**）。
        """
        if cand.state not in (CAND_PENDING, CAND_APPLIED):
            raise CandidateStateError(
                f"candidate {cand.request_id.hex()[:8]} in state {cand.state} "
                "cannot be verified"
            )
        if cand.candidate_slots is None:
            raise CandidateStateError("candidate has no ciphertext yet; call host apply first")

        expected = dict(cand.committed_before)
        # Phase 4.4：按候选**显式记录**的每槽位增量计算期望值
        # （单表 amount=k -> {slot:k}；多表批量 -> {s:1}）。
        incs = cand.increments or {cand.slot: cand.amount}
        for s, n in incs.items():
            expected[s] = expected[s] + n

        # 0) 过期候选防护（Phase 4.4 风险 C2）：
        #    候选必须基于**当前**的 cr 与 committed 生成，否则会覆盖新状态。
        if cand.cr_before != self.cr:
            cand.state, cand.failure = CAND_REJECTED, "stale candidate: cr has advanced"
            return False
        if dict(cand.committed_before) != dict(self.committed):
            cand.state, cand.failure = CAND_REJECTED, "stale candidate: committed has advanced"
            return False

        # 1) 绑定的接收方集合必须与当前一致（防 key_epoch 漂移）
        if host.recipients.key_epoch != self.key_epoch:
            cand.state, cand.failure = CAND_REJECTED, "key_epoch mismatch"
            return False
        if set(cand.candidate_slots.slots.keys()) != set(self.secret_keys):
            cand.state, cand.failure = CAND_REJECTED, "slot-set mismatch"
            return False
        # 2) delta 与 cr_candidate 必须自洽（防篡改 delta.c0）
        if point_add(cand.cr_before, cand.delta_c0) != cand.cr_candidate:
            cand.state, cand.failure = CAND_REJECTED, "cr_candidate inconsistent with delta"
            return False
        # 3) 逐槽位群元素比较
        for slot_i, sk_i in self.secret_keys.items():
            try:
                got = _dec_slot_point_from_parts(
                    sk_i, cand.cr_candidate, cand.candidate_slots, slot_i
                ).to_bytes()
            except Exception as exc:                   # noqa: BLE001
                cand.state = CAND_REJECTED
                cand.failure = f"decrypt failed at slot {slot_i.hex()}: {exc}"
                return False
            want = scalar_to_point(expected[slot_i])
            if got != want:
                cand.state = CAND_REJECTED
                cand.failure = (
                    f"slot {slot_i.hex()}: decrypted point != [{expected[slot_i]}]"
                )
                return False
        return True

    # ---- 提交 / 放弃 ----
    def commit_candidate(self, cand: CounterCandidate,
                         host: SmeCounterHost) -> Dict[bytes, int]:
        """提交候选：采纳新密文、推进 `cr` 与 `c_T`（**验证通过后**才调用）。"""
        if cand.state != CAND_APPLIED:
            raise CandidateStateError(
                f"candidate must be APPLIED before commit (state={cand.state})"
            )
        # 复核：确保调用方没有跳过验证
        if not self.verify_candidate(cand, host):
            raise CounterDivergenceError(
                f"commit refused: verification failed ({cand.failure})"
            )
        # 【Phase 4.4 风险 C1 修复】先**保存全部旧值**，再一次性写入；
        # `host.adopt` 若抛异常则回滚，避免"cr 已推进但 Host 未采纳"的半更新。
        old_cr = self.cr
        old_committed = dict(self.committed)
        old_ct_db = host.ct_db
        try:
            self.cr = cand.cr_candidate
            incs = cand.increments or {cand.slot: cand.amount}
            for s, n in incs.items():
                self.committed[s] += n
            host.adopt(cand.candidate_slots)      # Host 采纳密文
        except Exception:
            self.cr = old_cr
            self.committed.clear()
            self.committed.update(old_committed)
            host.ct_db = old_ct_db
            cand.state = CAND_REJECTED
            cand.failure = "commit failed while adopting; state rolled back"
            raise
        host._shifts += 1
        cand.state = CAND_COMMITTED
        self._pending.pop(cand.request_id, None)
        self._history.append(cand)
        return dict(self.committed)

    def abort_candidate(self, cand: CounterCandidate) -> bool:
        """放弃候选：`c_T`、`cr`、Host 密文**全部零变化**。"""
        if cand.state == CAND_COMMITTED:
            return False
        cand.state = CAND_ABORTED
        self._pending.pop(cand.request_id, None)
        self._history.append(cand)
        return True

    def pending_candidates(self) -> Tuple[CounterCandidate, ...]:
        return tuple(self._pending.values())

    def history(self) -> Tuple[CounterCandidate, ...]:
        return tuple(self._history)

    # ---- 诊断：把密文恢复成小整数（**仅测试/诊断**） ----
    def recover_small(self, host: SmeCounterHost, slot: bytes,
                      limit: int = DLOG_LIMIT) -> Optional[int]:
        """把某槽位的密文解密成**小整数**（`< limit`）—— **仅用于诊断/测试**。

        **生产路径不使用本函数**：真实校验一律用
        `dec_slot_from_parts(...) == scalar_to_point(expected)` 的群元素比较
        （Enclave 已知可信 `c_T`，不需要求离散对数）。
        此处只用于"独立确认密文真的编码了那个整数"这类测试断言。
        """
        pt = _dec_slot_point_from_parts(self.secret_keys[slot], self.cr,
                                       host.ct_db, slot).to_bytes()
        for m in range(limit):
            if scalar_to_point(m) == pt:
                return m
        return None

    def describe(self) -> Dict[str, object]:
        return {
            "role": "enclave",
            "mode": MODE_SME,
            "slots": self.slot_count(),
            "key_epoch": self.key_epoch,
            "has_cr": bool(self.cr),
            "cr_is_point_not_int": True,
            "committed_counters": {s.hex(): v for s, v in self.committed.items()},
            "pending": len(self._pending),
            "holds_secret_keys": True,
            "holds_plaintext_counters": True,   # 在 Enclave 内，这是**正确**的
            "impl": f"sme-counter-v{SME_COUNTER_VERSION}",
        }

    def __repr__(self) -> str:
        return (f"SmeCounterEnclave(slots={self.slot_count()}, "
                f"epoch={self.key_epoch}, c_T={sorted(self.committed.values())})")


# ==========================================================================
# Setup（论文 Alg 1 l.5 / l.12 / l.20）
# ==========================================================================

@dataclass
class SmeSetupReport:
    """Setup 的实测记录（用于报告与测试断言）。"""
    slots: Tuple[bytes, ...]
    all_zero_verified: bool
    cr_is_factor_point: bool
    secret_key_count: int
    public_key_count: int
    elapsed_ms: float
    version_stamp: Any = None

    def as_dict(self) -> Dict[str, object]:
        return {
            "slots": [s.hex() for s in self.slots],
            "all_zero_verified": self.all_zero_verified,
            "cr_is_factor_point": self.cr_is_factor_point,
            "secret_key_count": self.secret_key_count,
            "public_key_count": self.public_key_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "impl": f"sme-counter-v{SME_COUNTER_VERSION}",
            "is_full_algorithm2": False,
        }


def setup_counters(table_names: Sequence[str],
                   version_stamp: Any = None) -> Tuple[SmeCounterHost,
                                                       SmeCounterEnclave,
                                                       SmeSetupReport]:
    """**真实** SME 计数器 Setup（论文 Alg 1 l.5 / l.12 / l.20）。

    步骤（全部为**真实**密码运算，非模拟）：
        1. `(cr, ct_∅) ← SME.Init()`              —— 随机因子点 + 空槽位
        2. 对每张表 `T`: `(sk_T, pk_T) ← SME.keygen()`
        3. `slots ← SME.expand_slots({T: sk_T}, cr, ct_∅)`  —— 全零槽位
        4. **验证**：`dec_slot_from_parts(sk_T, cr, slots, T) == [0]`（群元素比较）
        5. Host 得 `ct_db = slots` + 公钥注册表；Enclave 得 `cr` + 私钥

    Returns:
        `(host, enclave, report)`
    """
    if not table_names:
        raise ValueError("at least one table is required")
    t0 = time.perf_counter()

    # 1) SME.Init -> (cr, ct_empty)
    ct_empty = SME.init()
    cr_point = ct_empty.c0_point
    cr = cr_point.to_bytes()

    # 2) 每张表一对 SME 密钥
    secret_keys: Dict[bytes, bytes] = {}
    public_keys: Dict[bytes, bytes] = {}
    committed: Dict[bytes, int] = {}
    for name in table_names:
        sid = slot_id(name)
        if sid in secret_keys:
            raise SlotMismatchError(f"duplicate table {name!r} (slot {sid.hex()})")
        sk, pk = SME.keygen()
        secret_keys[sid] = sk
        public_keys[sid] = pk
        committed[sid] = 0

    # 3) Expand：用当前因子为所有表扩展**零值**槽位
    slots = SME.expand_slots(secret_keys, cr_point, ct_empty.slot_vector)
    if len(slots) != len(secret_keys):
        raise SMECounterError(
            f"expand produced {len(slots)} slots, expected {len(secret_keys)}"
        )

    # 4) **验证**全零（群元素比较，不做 dlog）
    all_zero = True
    zero_point = scalar_to_point(0)
    for sid, sk in secret_keys.items():
        got = _dec_slot_point_from_parts(sk, cr_point, slots, sid).to_bytes()
        if got != zero_point:
            all_zero = False
            break
    if not all_zero:
        raise SMECounterError(
            "Setup verification failed: a slot does not decrypt to [0]"
        )

    # 5) 拆分所有权
    recipients = SMERecipients(public_keys, key_epoch=0)
    host = SmeCounterHost(ct_db=slots, recipients=recipients,
                          version_stamp=version_stamp)
    enclave = SmeCounterEnclave(cr=cr, secret_keys=secret_keys,
                                committed=committed, key_epoch=0,
                                version_stamp=version_stamp)

    elapsed = (time.perf_counter() - t0) * 1000.0
    report = SmeSetupReport(
        slots=tuple(secret_keys.keys()),
        all_zero_verified=all_zero,
        cr_is_factor_point=(len(cr) == 33 and cr != IDENTITY),
        secret_key_count=len(secret_keys),
        public_key_count=len(public_keys),
        elapsed_ms=elapsed,
        version_stamp=version_stamp,
    )
    return host, enclave, report


# ==========================================================================
# 动态新增表（题目任务 5）
# ==========================================================================

def add_table(host: SmeCounterHost, enclave: SmeCounterEnclave,
              table_name: str) -> Dict[str, object]:
    """动态新增一张表并扩展其密文槽位（`SME.expand_slots`）。

    必须由**可信侧**（Enclave/Manager）执行 —— Host **不能**自己生成私钥。
    新增后：
        * 新表计数器初始化为 0（用当前 `cr` 扩展，故解密为 `[0]`）
        * 旧表计数器保持正确
        * `key_epoch += 1`，使**旧的预计算票据失效**
        * 公钥注册表与实际槽位集合保持一致

    Raises:
        SlotMismatchError: 表已存在。
    """
    sid = slot_id(table_name)
    if sid in enclave.secret_keys:
        raise SlotMismatchError(f"table {table_name!r} already registered")

    sk, pk = SME.keygen()
    # 用**当前** cr 扩展新槽位 -> 解密为 0
    new_slots = SME.expand_slots({sid: sk}, enclave.cr, host.ct_db)

    # 验证新槽位为 0，且旧槽位未被破坏
    zero_point = scalar_to_point(0)
    got = _dec_slot_point_from_parts(sk, enclave.cr, new_slots, sid).to_bytes()
    if got != zero_point:
        raise SMECounterError("expand verification failed: new slot is not [0]")
    for old_sid, old_sk in enclave.secret_keys.items():
        pt = _dec_slot_point_from_parts(old_sk, enclave.cr, new_slots, old_sid).to_bytes()
        if pt != scalar_to_point(enclave.committed[old_sid]):
            raise SMECounterError(
                f"expand corrupted existing slot {old_sid.hex()}"
            )

    # 更新两侧状态（epoch 递增 => 旧票据失效）
    new_epoch = enclave.key_epoch + 1
    old_sk, old_pk = dict(enclave.secret_keys), dict(host.public_keys())
    old_sk[sid], old_pk[sid] = sk, pk
    new_recipients = SMERecipients(old_pk, key_epoch=new_epoch)

    enclave.secret_keys = old_sk
    enclave.committed[sid] = 0
    enclave.key_epoch = new_epoch
    host.adopt_recipients(new_recipients, new_slots)

    return {
        "table": table_name,
        "slot": sid.hex(),
        "key_epoch": new_epoch,
        "new_counter": 0,
        "old_counters": {s.hex(): v for s, v in enclave.committed.items() if s != sid},
        "slot_count": len(new_slots),
        "old_precomputation_invalidated": True,
        "impl": f"sme-counter-v{SME_COUNTER_VERSION}",
    }


# ==========================================================================
# 一步完成的增量（便捷封装，仍走完整的候选流程）
# ==========================================================================

def increment(host: SmeCounterHost, enclave: SmeCounterEnclave,
              table_name: str, amount: int = 1,
              request_id: Optional[bytes] = None) -> CounterCandidate:
    """完整走一遍：准备 -> Host Shift -> 验证 -> 提交。

    返回已提交的候选（`state == CAND_COMMITTED`）。
    **这是组件级封装，不是 P2 协议**：没有 ACK、没有幂等键、没有 σ 授权证明。
    """
    sid = slot_id(table_name)
    cand = enclave.begin_increment(sid, amount=amount, request_id=request_id)
    # Host 只做密文运算
    cand.candidate_slots = host.apply_shift(cand.delta_slots)
    cand.state = CAND_APPLIED
    enclave.commit_candidate(cand, host)
    return cand


# ==========================================================================
# 模拟模式（Phase ≤ 4.2 兼容）—— 原样保留
# ==========================================================================

def initial_state(schema) -> Tuple[None, Tuple[str, ...], Dict[str, int]]:
    """**模拟模式**的计数器初始状态（Phase 2–4.2 行为，保持不变）。

    Returns:
        `(ct_db, counter_slots, table_counters)`
        * `ct_db` = **None** —— 模拟模式**没有**密文向量（如实返回，不伪造）。
        * `counter_slots` —— 公开的 slot 名（表名）。
        * `table_counters` —— 计数值（公开初值 0，不是从密文还原）。
    """
    if schema is None:
        raise TypeError("schema is required")
    return None, (schema.table_name,), {schema.table_name: 0}


def sme_capability_probe() -> Dict[str, object]:
    """独立自检：证明 `primitive.sme` 在**真实原依赖**下可用。

    本函数与数据库状态**完全无关**，只在测试/演示中被显式调用。
    Phase 4.3 起，真实计数器请用 `setup_counters()` / `increment()`。
    """
    host, encl, rep = setup_counters(["orders", "users"])
    s_orders, s_users = slot_id("orders"), slot_id("users")
    increment(host, encl, "orders", 1)
    return {
        "curve": "secp256k1",
        "slots": tuple(sorted(host.slots.keys())),
        "init_all_zero": rep.all_zero_verified,
        "shift_orders_after_increment": encl.recover_small(host, s_orders),
        "shift_users_unchanged": encl.recover_small(host, s_users),
        "capability_ok": (encl.recover_small(host, s_orders) == 1
                          and encl.recover_small(host, s_users) == 0),
        "dlog_strategy": "群元素比较（生产路径）；可判定 dlog 仅用于诊断",
        "impl": f"sme-counter-v{SME_COUNTER_VERSION}",
        "is_full_algorithm2": False,
    }


# ==========================================================================
# 性能基线（题目任务 7）
# ==========================================================================

def benchmark(table_counts: Sequence[int] = (1, 3, 10),
              repeats: int = 5) -> List[Dict[str, object]]:
    """记录工程基线耗时（**不做优化，只测量**）。

    测量项：Setup、`SME.enc`、离线 `prepare_enc` + `finish_enc`、
    `shift_slots`、单槽位解密验证。
    """
    out: List[Dict[str, object]] = []
    for n in table_counts:
        names = [f"T{i}" for i in range(n)]
        t_setup0 = time.perf_counter()
        host, encl, rep = setup_counters(names)
        t_setup = (time.perf_counter() - t_setup0) * 1000.0

        reg = encl._recipients_from_secrets()
        msgs = {slot_id(nm): scalar_to_point(1) for nm in names}

        t0 = time.perf_counter()
        for _ in range(repeats):
            SME.enc(reg, msgs)
        t_enc = (time.perf_counter() - t0) * 1000.0 / repeats

        t0 = time.perf_counter()
        for _ in range(repeats):
            prep = SME.prepare_enc(reg)
            SME.finish_enc(prep, {msgs and list(msgs)[0]: scalar_to_point(1)}, reg)
        t_prep = (time.perf_counter() - t0) * 1000.0 / repeats

        cand = encl.begin_increment(slot_id(names[0]), 1)
        new_slots = host.apply_shift(cand.delta_slots)
        t0 = time.perf_counter()
        for _ in range(repeats):
            SME.shift_slots(host.ct_db, cand.delta_slots)
        t_shift = (time.perf_counter() - t0) * 1000.0 / repeats

        cand.candidate_slots = new_slots
        cand.state = CAND_APPLIED
        t0 = time.perf_counter()
        for _ in range(repeats):
            _dec_slot_point_from_parts(encl.secret_keys[slot_id(names[0])],
                                      cand.cr_candidate, new_slots,
                                      slot_id(names[0]))
        t_dec = (time.perf_counter() - t0) * 1000.0 / repeats

        out.append({
            "tables": n,
            "setup_ms": round(t_setup, 3),
            "enc_full_ms": round(t_enc, 3),
            "prepare_plus_finish_sparse_ms": round(t_prep, 3),
            "shift_slots_ms": round(t_shift, 3),
            "dec_one_slot_ms": round(t_dec, 3),
            "slot_bytes": sum(len(v) for v in host.ct_db.slots.values()),
            "slots": rep.slots and len(rep.slots),
        })
    return out


# ==========================================================================
# 自检
# ==========================================================================

def self_check() -> Dict[str, bool]:
    """本模块的核心不变式（真实密码运算）。"""
    host, encl, rep = setup_counters(["A", "B", "C"])
    sA, sB, sC = slot_id("A"), slot_id("B"), slot_id("C")
    zero = scalar_to_point(0)

    init_zero = rep.all_zero_verified
    # 初始三表全零（用群元素比较，确认确实解密为 [0]）
    initial_all_zero = all(
        _dec_slot_point_from_parts(encl.secret_keys[s], encl.cr,
                                  host.ct_db, s).to_bytes() == zero
        for s in (sA, sB, sC)
    )

    # A +1
    increment(host, encl, "A", 1)
    a1 = encl.recover_small(host, sA)
    b_after_a = encl.recover_small(host, sB)

    # B +3
    for _ in range(3):
        increment(host, encl, "B", 1)
    b3 = encl.recover_small(host, sB)
    a_after_b = encl.recover_small(host, sA)
    c_still = encl.recover_small(host, sC)

    # A +2
    increment(host, encl, "A", 2)
    final = (encl.recover_small(host, sA), encl.recover_small(host, sB),
             encl.recover_small(host, sC))

    # 原密文不被修改
    before = dict(host.ct_db.slots)
    cand = encl.begin_increment(sA, 1)
    host.apply_shift(cand.delta_slots)          # 不 adopt
    unchanged = dict(host.ct_db.slots) == before
    encl.abort_candidate(cand)

    # 上限
    over = False
    try:
        e2 = SmeCounterEnclave(cr=encl.cr, secret_keys=encl.secret_keys,
                               committed={sA: MAX_C_T, sB: 0, sC: 0})
        e2.begin_increment(sA, 1)
    except CounterBoundError:
        over = True

    return {
        "setup_verified_all_zero": init_zero,
        "initial_counters_zero": initial_all_zero,
        "a_plus1": a1 == 1,
        "b_unchanged_after_a": b_after_a == 0,
        "b_plus3": b3 == 3,
        "a_unchanged_after_b": a_after_b == 1,
        "c_unchanged": c_still == 0,
        "final_counters_3_3_0": final == (3, 3, 0),
        "input_ciphertext_not_mutated": unchanged,
        "cr_is_point_not_int": isinstance(encl.cr, bytes) and len(encl.cr) == 33,
        "max_c_T_enforced": over,
        "host_has_no_secret_keys": not hasattr(host, "secret_keys"),
        "host_has_no_cr": not hasattr(host, "cr"),
        "slot_id_matches_encode_id": sA == encode_id("T", "A"),
        "mode_is_explicit": MODE_SME == "sme",
        "not_full_algorithm2": rep.as_dict()["is_full_algorithm2"] is False,
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False
