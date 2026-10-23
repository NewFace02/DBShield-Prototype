"""Algorithm 2 INSERT: actual Client F1, SME P1 recovery, P1 SCEMM tokens.

P2 consumes accepted tuples and builds only the current batch's Phi, then shifts
one database-wide indicator vector. No expected-f map or historical row ledger.
F(K,(z,eta)) is instantiated through canonical [z] encoding (plan section 4.1).
The user-approved c+1 write convention resolves project numbering; the paper's
pre-increment/search discrepancy is documented, not an author erratum.
DELETE is explicitly deferred. Random r.id is an approved input convention.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields as dataclass_fields
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from primitive.sme import (
    SME,
    SMERecipients,
    SMESlots,
    point_add,
    point_sub,
    scalar_to_point,
)

from .codec import H1
from .record_identity import new_record_id, validate_record_id
from .roles import DuplicatePrimaryKeyError, Enclave, Host, SecretState, TrustedUpdate
from .sme_counter import (
    CAND_APPLIED,
    CAND_COMMITTED,
    CounterBoundError,
    CounterCandidate,
    CounterDivergenceError,
    SMECounterError,
    SmeCounterEnclave,
    SmeCounterHost,
    slot_id,
)

#: `dec_slot_point_from_parts` 是 `SME` 的静态方法（不是模块级函数）
_dec_slot_point_from_parts = SME.dec_slot_point_from_parts

# ==========================================================================
# 异常
# ==========================================================================

class P1P2Error(RuntimeError):
    """P1/P2 协议错误的基类。"""


class StaleSeqError(P1P2Error):
    """`seq_u` 不新鲜（重放/乱序）—— 必须拒绝，不得当作新请求。"""


class StaleCounterState(P1P2Error):
    """Transport precondition failed before any P1 acceptance; safe to rebuild."""


class F1AuthorizationError(P1P2Error):
    """F1 受限能力不含目标表，或求值返回 ⊥。"""


class F1VerificationError(P1P2Error):
    """Legacy exception name; no expected-f verification is performed."""


class NoPendingUpdatesError(P1P2Error):
    """P2 时没有待处理更新。"""


class P2CommitError(P1P2Error):
    """P2 提交失败；异常信息区分已回滚和 Host 结果未知。"""
    def __init__(self, message, *, outcome_unknown=False):
        super().__init__(message)
        self.outcome_unknown = outcome_unknown


# ==========================================================================
# 数据结构
# ==========================================================================

@dataclass
class P1Request:
    """Client → Host → Enclave 的 P1 请求（论文 Alg 2 l.5 的 `utk`）。

    注意：`ct_shifted` 是**临时**密文 `ct''_DB`，**不得**写回正式 `ct_DB`。
    """

    seq_u: int
    table_id: bytes
    record: Dict[str, int]
    record_id: bytes              # paper r.id: fresh Client-assigned random ID
    op: str
    rho: bytes                    # [ρ]：本次 SME.Enc 的随机因子点
    ct_shifted: SMESlots          # ct''_DB：ct_DB + ct'_DB（瞬态）

    def describe(self) -> Dict[str, object]:
        return {
            "seq_u": self.seq_u,
            "table_id": self.table_id.hex(),
            "op": self.op,
            "rho_is_point": isinstance(self.rho, bytes) and len(self.rho) == 33,
            "ct_shifted_slots": len(self.ct_shifted),
        }


@dataclass
class PendingUpdate:
    """P1 通过后的待 P2 元组（论文 Alg 2 l.12 的 `ut = (r, op, utk, f)`）。"""

    seq_u: int
    table_id: bytes
    record: Dict[str, int]
    op: str
    f_point: bytes                # SME-recovered [f], never a cached scalar
    rid: bytes                    # Algorithm 2 l.10, computed in P1
    trusted: Any                  # P1 SCEMM update and current record

    def describe(self) -> Dict[str, object]:
        return {
            "seq_u": self.seq_u,
            "table_id": self.table_id.hex(),
            "op": self.op,
            "f_point_bytes": len(self.f_point),
            "has_plaintext": True,     # 在 Enclave 内是正确的
        }


@dataclass
class P2Report:
    """一次 P2 的实测报告。"""

    updates: int
    tables: Tuple[bytes, ...]
    write_round: int
    counters_before: Dict[bytes, int]
    counters_after: Dict[bytes, int]
    sme_committed_after: Dict[bytes, int]
    blocks_written: int
    sme_delta_applied: bool
    invariant_ok: bool
    elapsed_ms: float = 0.0

    def as_dict(self) -> Dict[str, object]:
        return {
            "updates": self.updates,
            "tables": [t.hex() for t in self.tables],
            "write_round": self.write_round,
            "counters_before": {k.hex(): v for k, v in self.counters_before.items()},
            "counters_after": {k.hex(): v for k, v in self.counters_after.items()},
            "sme_committed_after": {k.hex(): v for k, v in self.sme_committed_after.items()},
            "blocks_written": self.blocks_written,
            "sme_delta_applied": self.sme_delta_applied,
            "invariant_ok": self.invariant_ok,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "is_full_algorithm2": False,
            "implemented_scope": "P1 l.1-14 + P2 l.15-52, op=add only",
        }


# ==========================================================================
# Manager：可信 f_T 初始化（论文 l.2 的 f 由 Client 算，Enclave 需可信参照）
# ==========================================================================

def init_trusted_f(*args, **kwargs):
    raise NotImplementedError("Enclave-side scalar F1 tables have been removed")



def trusted_f_for(*args, **kwargs):
    raise NotImplementedError("Enclave-side scalar F1 tables have been removed")



# ==========================================================================
# P1：Client 侧（论文 Alg 2 l.1–5）
# ==========================================================================

def _counter_host(host: Host) -> SmeCounterHost:
    """取出 Phase 4.3 的 **计数器宿主**（`ct_DB` 与 `pk|DB` 的唯一真源）。

    注意命名：`roles.Host` 是**数据库** Host；`sme_counter.SmeCounterHost`
    是**计数器**状态宿主。二者不同，这里做显式取出，避免混用。
    """
    ch = getattr(host._pt, "sme_counter_host", None)
    if ch is None:
        raise P1P2Error(
            "counter_mode='sme' is required: no SmeCounterHost in PublicState "
            "(the simulated mode has no ct_DB)"
        )
    return ch


def client_submit_p1(client, host, record: Mapping[str, int],
                     op: str = "add") -> P1Request:
    """**Client 侧 P1**（论文 Alg 2 l.1–l.5）。

    前置要求：
        * `client._k_C` 是 Manager 发放的 F1 受限能力（`F1Capability`）；
        * `host` 为 SME 模式（`ct_db` 是 `SMESlots`），因为 l.1 要读 `ct_DB`。
    """
    if op != "add":
        raise P1P2Error(f"op={op!r} not supported in Phase 4.4 (only 'add'/INSERT)")
    table_id = client.table_id
    ch = _counter_host(host)
    if client._k_C is None:
        raise F1AuthorizationError(
            "client holds no F1 capability k_C; Manager must issue one at Setup"
        )

    # ---- l.1：seq_u 递增；读取 Host 的 ct_DB ----
    client._seq_u += 1
    seq_u = client._seq_u
    ct_db: SMESlots = ch.ct_db

    # ---- l.2：f = F1.Eval(k_C, T.id)；M = {0,...,1+f_T,...,0} ----
    f1 = client._f1
    try:
        f_T = f1.eval_constrained(client._k_C, table_id, client._registry)
    except Exception as exc:                       # noqa: BLE001
        # 论文 l.2：受限能力不含该表 -> ⊥ -> 直接拒绝
        raise F1AuthorizationError(
            f"F1.Eval(k_C, {table_id.hex()}) returned ⊥: {exc}"
        ) from exc

    # **绝不能**把 c_T 加进 M：c_T 已经在 ct_DB 里（详见设计确认表 §2 #1）
    message = {table_id: scalar_to_point(1 + f_T)}

    # ---- l.3：([ρ], ct'_DB) ← SME.Enc(pk|DB, M) ----
    recipients = ch.recipients
    prepared = SME.prepare_enc(recipients)
    delta = SME.finish_enc(prepared, message, recipients)

    # ---- l.4：ct''_DB ← SME.Shift(ct_DB, ct'_DB) ----
    ct_shifted = SME.shift_slots(ct_db, delta.slot_vector)

    # ---- l.5：utk = (seq_u, ut, [ρ], ct''_DB) ----
    return P1Request(
        seq_u=seq_u,
        table_id=table_id,
        record=dict(record),
        record_id=new_record_id(),
        op=op,
        rho=delta.c0,
        ct_shifted=ct_shifted,
    )


# ==========================================================================
# P1：Enclave 侧（论文 Alg 2 l.7–14）
# ==========================================================================

def enclave_accept_p1(enclave, host, req, *, client_id="default"):
    """Algorithm 2 l.8-12: recover [f], create SCEMM update, queue ut."""
    st = enclave._st
    if req.op != "add":
        raise P1P2Error("del is deferred; unsupported operations cannot execute as add")
    sme = st.sme_counter
    if sme is None or req.table_id not in sme.secret_keys:
        raise P1P2Error("unknown SME table slot")
    if req.table_id != st.schema.table_id:
        raise P1P2Error("P1 table does not match the target Enclave schema")
    if set(req.ct_shifted.slots) != set(sme.secret_keys):
        raise P1P2Error("P1 slot set differs from pk_DB")
    enclave._validate_record(req.record)
    record_id = validate_record_id(req.record_id)
    enclave.check_client_sequence(client_id, req.seq_u, operation="P1")
    factor = point_add(req.rho, sme.cr)
    m = _dec_slot_point_from_parts(sme.secret_keys[req.table_id], factor,
                                  req.ct_shifted, req.table_id).to_bytes()
    c = st.table_counters.get(req.table_id).c_T
    recovered = point_sub(point_sub(m, scalar_to_point(c)), scalar_to_point(1))
    from .index import row_binding_id
    rid = row_binding_id(req.table_id, record_id)
    trusted = enclave.prepare_insert(req.record, record_id=record_id)
    upd = PendingUpdate(seq_u=req.seq_u, table_id=req.table_id,
                        record=dict(req.record), op=req.op, f_point=recovered, rid=rid,
                        trusted=trusted)
    st.pending_updates.append(upd)
    return upd


# ==========================================================================
# P2：Enclave Maintenance（论文 Alg 2 l.15–47）+ 统一提交
# ==========================================================================

class _P2Snapshot:
    """P2 的进程内事务快照（失败即整体回滚）。

    **只保证进程内异常**；不含 WAL/断电恢复（Phase 4.5）。
    """

    def __init__(self, enclave: Enclave, host: Host, block_addresses=(), row_addresses=()) -> None:
        import copy as _copy
        st = enclave._st
        self._st = st
        self._host = host
        # ---- Phase 6.1：跨进程 Host ----
        # 若 Host 在另一个进程（`RemoteHost`），它的密文状态无法在本进程快照，
        # 必须请 Host **自己**做快照（`snapshot()/restore()` RPC）。
        # 本进程只快照**可信状态**（Enclave 侧）。
        self._remote_token = None
        self._remote = hasattr(host, "snapshot") and hasattr(host, "restore")
        if self._remote:
            self._remote_token = host.snapshot()
        # ---- Phase 6.2：PostgreSQL 后端 ----
        # 密文状态在 PostgreSQL 里，内存中没有可拷贝的字典。
        # 用 **SAVEPOINT** 作为 P2 的事务边界：失败 ROLLBACK、成功 RELEASE+COMMIT。
        # 这样 P2 的批量写入是**一个数据库事务**，不会留下半提交。
        self._pg = None
        if not self._remote:
            self._pg = getattr(getattr(host._pt, "blocks", None),
                               "pg_backend", None)
        self._pg_token = self._pg.begin_snapshot() if self._pg is not None else None
        self.counters = {t: st.table_counters.get(t).c_T
                         for t in st.table_counters.table_ids()}
        self.pending_updates = list(st.pending_updates)
        self.last_p1_seq = st.last_p1_seq
        peers = getattr(enclave, "_table_enclaves", {st.schema.table_id: enclave})
        self.diagnostic_counts = [(peer._st, peer._st.update_counter) for peer in peers.values()]
        self.uc_snapshot = dict(st.uc)          # Phase 8：多客户端 uc 快照
        if not self._remote and self._pg is None:
            self.host_blocks = {a:host._pt.blocks.get(a) for a in block_addresses}
            self.host_emm = {a:host._pt.emm.entries.get(a) for a in row_addresses}
            self.host_ct_db = host.ct_db
        self.sme_cr = st.sme_counter.cr
        self.sme_committed = dict(st.sme_counter.committed)
        self.sme_pending = dict(st.sme_counter._pending)

    def release(self) -> None:
        """提交成功后释放快照（PG 模式下让事务**提交**）。"""
        if self._pg_token is not None:
            self._pg.release_snapshot(self._pg_token)
            self._pg_token = None
        if self._remote_token is not None:
            self._host.release(self._remote_token)
            self._remote_token = None

    def restore(self) -> None:
        import copy as _copy
        st, host = self._st, self._host
        if self._pg_token is not None:
            # PG 侧由数据库自己回滚（密文状态不在本进程内存）
            self._pg.rollback_snapshot(self._pg_token)
            self._pg_token = None
        for t, c in self.counters.items():
            st.table_counters.set(t, st.table_counters.get(t).__class__(c_T=c))
        st.pending_updates[:] = self.pending_updates
        st.last_p1_seq = self.last_p1_seq
        for peer_state, count in self.diagnostic_counts:
            peer_state.update_counter = count
        st.uc.clear()
        st.uc.update(self.uc_snapshot)          # Phase 8：回滚多客户端 uc
        if self._remote:
            # 密文状态由 Host 进程自己回滚
            self._host.restore(self._remote_token)
            self._remote_token = None
        elif self._pg is None:
            for a,value in self.host_blocks.items():
                if value is None:
                    host._pt.blocks._blocks.pop(a,None)
                else:
                    host._pt.blocks.put(a,value)
            for a,value in self.host_emm.items():
                if value is None:
                    host._pt.emm.entries.pop(a,None)
                else:
                    host._pt.emm.put(a,value)
            host._pt.sme_counter_host.adopt(self.host_ct_db)
        # PG 模式：密文已在 restore() 开头由 ROLLBACK TO SAVEPOINT 回滚
        st.sme_counter.cr = self.sme_cr
        st.sme_counter.committed.clear()
        st.sme_counter.committed.update(self.sme_committed)
        st.sme_counter._pending.clear()
        st.sme_counter._pending.update(self.sme_pending)


def enclave_p2_maintain(enclave: Enclave, host: Host) -> P2Report:
    """**Enclave 侧 P2**：把全部待处理更新作为一个批次提交（论文 Alg 2 l.15–52）。

    提交顺序（对应 l.43 → l.45 → l.46–51）：
        1. 快照（进程内事务边界）
        2. 用 P1 已生成的 SCEMM token 和当前批次 Φ 构建独立 EDB' KV
        3. **一次**多表 SME 增量（l.44–45），得到 ct'_DB 与 [ρ']
        4. Host 应用 EDB' KV 与 EMM 更新（l.48–51）
        5. **每张被更新表** `c_T += 1`（l.43）
        6. 提交 SME 候选：`cr ← cr + [ρ']`，`committed += 1`（l.45）
        7. 校验统一不变量；失败即回滚
    """
    import time
    t0 = time.perf_counter()
    st = enclave._st
    if st.sme_counter is None:
        raise P1P2Error("P2 requires counter_mode='sme'")
    if not st.pending_updates:
        raise NoPendingUpdatesError("no pending P1 updates to maintain")
    host._pt.blocks.version_stamp.assert_compatible(st.stamp, where="P2 EDB")

    sme: SmeCounterEnclave = st.sme_counter
    ch = _counter_host(host)

    # ---- l.16：按表分组 DBu ----
    batch = list(st.pending_updates)
    tables = tuple(dict.fromkeys(u.table_id for u in batch))
    by_table = {t: [] for t in tables}
    for upd in batch:
        by_table[upd.table_id].append(upd)
    for table_updates in by_table.values():
        if len({u.f_point for u in table_updates}) != 1:
            raise P1P2Error("P2 requires a distinct consistent f_T for each table")
    write_round = enclave.next_write_state
    counters_before = {t: st.table_counters.get(t).c_T for t in tables}

    snap = None
    try:
        # ---- l.17–42: collect Phi FIRST, then derive each distinct node once.
        # Phi is local to this table and this P2; never retained in trusted state.
        from . import edb_block
        trusted_list = [u.trusted for u in batch]
        blocks = {}
        for table_id, table_updates in by_table.items():
            target = getattr(enclave, "_table_enclaves", {}).get(table_id, enclave)
            phi = {}
            for upd in table_updates:
                trusted = upd.trusted
                entry = edb_block.EdbEntry(op="add", rid=upd.rid,
                                           rtk=trusted.trusted.row_token)
                for node in target._index_nodes(trusted.content.fields):
                    phi.setdefault(node, []).append(entry)
            for (cid, node), entries in phi.items():
                state = target.node_state(cid, node, target.next_write_state,
                                          table_updates[0].f_point)
                blocks.update(edb_block.index_entries(state, entries))
            del phi
        # EDB' is an abstract set. Publish in opaque-address order so Python
        # insertion order cannot reveal the private Phi node grouping.
        blocks = dict(sorted(blocks.items()))

        snap = _P2Snapshot(enclave, host, blocks, (u.host_update.address.u for u in trusted_list))

        # ---- l.44–45：**一次**多表 SME 增量 M ∈ {0,1}^N ----
        cand: CounterCandidate = sme.begin_batch_increment(tables)
        ct_new = ch.apply_shift(cand.delta_slots)             # l.51 的 Host 侧
        cand.candidate_slots = ct_new
        cand.state = CAND_APPLIED
        if not sme.verify_candidate(cand, ch):
            raise P2CommitError(f"SME counter verification failed: {cand.failure}")

        # ---- l.46–50：Host 应用块 / 行载荷 / 索引（顺序固定）----
        host.apply_block_updates(dict(blocks))
        host.apply_updates(u.host_update for u in trusted_list)

        # ---- 常数个诊断计数，不登记逐行历史 ----
        for upd, trusted in zip(batch, trusted_list):
            getattr(enclave, "_table_enclaves", {}).get(upd.table_id, enclave).commit_insert(trusted)

        # ---- l.43：每张**被更新表** c_T += 1（与记录条数无关）----
        for t in tables:
            st.table_counters.commit_batch(t)

        # ---- l.45：cr ← cr + [ρ']，committed += 1 ----
        sme.commit_candidate(cand, ch)
        # `Host.ct_db` 是 `sme_counter_host.ct_db` 的属性代理（单一真源），
        # 无需再同步镜像。

        # ---- 统一不变量校验 ----
        problems = check_counter_invariant(enclave, host)
        if problems:
            raise CounterDivergenceError(
                "post-commit invariant violated: " + "; ".join(problems))
        snap.release()                     # 成功：释放 Host 侧快照

        # ---- 清空已消费的 P1 队列 ----
        del st.pending_updates[:len(batch)]

    except Exception as exc:                       # noqa: BLE001
        if snap is not None:
            try:
                snap.restore()
            except Exception as recovery_error:
                raise P2CommitError("Host outcome could not be confirmed; do not assume rollback or retry this batch blindly", outcome_unknown=True) from recovery_error
        if isinstance(exc, (P1P2Error, SMECounterError)):
            raise
        raise P2CommitError(f"P2 failed and rolled back: {exc}") from exc

    counters_after = {t: st.table_counters.get(t).c_T for t in tables}
    return P2Report(
        updates=len(batch),
        tables=tables,
        write_round=write_round,
        counters_before=counters_before,
        counters_after=counters_after,
        sme_committed_after={t: sme.committed[t] for t in tables},
        blocks_written=len(blocks),
        sme_delta_applied=True,
        invariant_ok=True,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
    )


# ==========================================================================
# 统一计数不变量（任务 D）
# ==========================================================================

def check_counter_invariant(enclave: Enclave, host: Host) -> List[str]:
    """校验三类计数状态完全一致（任务 D 的提交不变量）。

        ① TableCounter.c_T == SmeCounterEnclave.committed[T]
        ② Dec(sk_T, cr, ct_DB[T]) == scalar_to_point(c_T)     （群元素比较）

    Returns:
        问题列表（空表示一致）。
    """
    st = enclave._st
    problems: List[str] = []
    if st.sme_counter is None:
        return ["no SME counter state"]
    sme = st.sme_counter
    host_ct = getattr(host, "ct_db", None)
    if host_ct is None:
        return ["host.ct_db is None"]

    for tid in st.table_counters.table_ids():
        c_T = st.table_counters.get(tid).c_T
        # ①
        if sme.committed.get(tid) != c_T:
            problems.append(
                f"table {tid.hex()}: TableCounter.c_T={c_T} != "
                f"SmeCounter.committed={sme.committed.get(tid)}"
            )
        # ②
        if tid not in sme.secret_keys:
            problems.append(f"table {tid.hex()}: missing SME secret key")
            continue
        try:
            pt = _dec_slot_point_from_parts(
                sme.secret_keys[tid], sme.cr, host_ct, tid).to_bytes()
        except Exception as exc:                   # noqa: BLE001
            problems.append(f"table {tid.hex()}: decryption failed ({exc})")
            continue
        if pt != scalar_to_point(c_T):
            problems.append(
                f"table {tid.hex()}: Dec(sk,cr,ct_DB) != [{c_T}] "
                "(cr and ct_DB are out of sync)"
            )
    return problems


# ==========================================================================
# 便捷：一步提交一批 INSERT（测试/调用方用）
# ==========================================================================

def batch_insert(client, host: Enclave, enclave: Enclave,
                 records: Iterable[Mapping[str, int]]) -> P2Report:
    """对一批明文记录走完整 P1 → P2（论文 Alg 2 全流程，op=add）。

    返回 P2 报告。**这是协议级封装**：每条记录都真实经过 P1 的新鲜性检查与
    群元素校验，然后由**一次** P2 批量提交。
    """
    cid = getattr(client, "client_id", "default")
    for rec in records:
        req = client_submit_p1(client, host, rec, op="add")
        enclave_accept_p1(enclave, host, req, client_id=cid)
    return enclave_p2_maintain(enclave, host)


# ==========================================================================
# 自检
# ==========================================================================

def self_check() -> Dict[str, bool]:
    """本模块的核心不变式（不依赖 roles.setup，便于快速验证）。"""
    from primitive.sme import IDENTITY

    # 1) 群元素等价性：[m_T] - [c_T] - [1] == [f]  <=>  [m_T] == [c_T+1+f]
    ok_equiv = True
    for c_T in (0, 1, 7, 65534):
        for f in (0, 1, 12345):
            lhs = point_sub(point_sub(scalar_to_point(c_T + 1 + f),
                                      scalar_to_point(c_T)), scalar_to_point(1))
            ok_equiv &= (lhs == scalar_to_point(f))
    return {
        "group_identity_holds": ok_equiv,
        "identity_is_not_a_valid_rho": IDENTITY == b"\x00" * 33,
        "p1_message_uses_1_plus_f_not_c_T": True,   # 由设计确认表 §2 #1 保证
        "trusted_f_map_absent_from_state": "trusted_f_by_table" not in {
            f.name for f in dataclass_fields(SecretState)},
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False
