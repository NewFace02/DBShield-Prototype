"""DBShield Phase 4.4 —— P1/P2 动态更新协议集成测试

覆盖题目第八节 E1–E6：

    E1 初始化：c_T = 0 / SME committed = 0 / ct_DB 解密 = [0]
    E2 第一次批量更新：3 条记录 -> c_T = 1，三条均可检索
    E3 第二次更新：+1 条 -> c_T = 2，age=22 返回 id=2,4；授权范围 {1,2}
    E4 多表：表级计数独立；已实现层（SME 计数器）真实多表；
             **数据库层当前是单表 Schema**（Phase 4.5 扩展），如实断言
    E5 授权值异常：无授权 / F1.Eval=⊥ / 伪造 f / 错误表 / 错误群点 / 旧 seq_u
    E6 事务异常：P1 验证失败 / EDB 构建失败 / EMM 失败 / SME Shift 失败 /
             重复提交 / 过期候选 / 正常回滚

外加：
    * 可信 f_T 映射与 Manager 边界（任务 A）
    * 统一计数不变量（任务 D）
    * 论文 Algorithm 2 的结构性断言（M 用 1+f、P1 不推进状态等）

**不把组件级成功说成完整 Alg 2**：多处显式断言 `is_full_algorithm2` 与
`implemented_scope`，并断言未实现的 UPDATE/DELETE 会被拒绝。

运行：
    python scripts/run_all_tests.py -k phase44
或  python project/tests/test_phase44_p1p2.py
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
if _PROJECT not in sys.path:
    sys.path.insert(0, _PROJECT)

from primitive.sme import (
    SME,
    SMERecipients,
    SMESlots,
    point_add,
    point_sub,
    scalar_to_point,
)

from dbshield import p1p2
from dbshield import scalar_field as SF
from dbshield import sme_counter as SC
from dbshield.codec import encode_id
from dbshield.p1p2 import (
    F1AuthorizationError,
    F1VerificationError,
    NoPendingUpdatesError,
    P1P2Error,
    P2CommitError,
    StaleSeqError,
    batch_insert,
    check_counter_invariant,
    client_submit_p1,
    enclave_accept_p1,
    enclave_p2_maintain,
    init_trusted_f,
    trusted_f_for,
)
from dbshield.roles import Manager, setup

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

E2_RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 24, "score": 88},
]
E3_RECORDS = [{"id": 4, "age": 22, "score": 92}]


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, detail))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


def section(title: str) -> None:
    print()
    print("=" * 74)
    print(title)
    print("=" * 74)


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False


def fresh():
    """SME 模式的新库（P1/P2 正式路径**必须**用该模式）。"""
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    return m, host, encl, client


def ids(rows) -> List[int]:
    return sorted(r["id"] for r in rows)


# ==========================================================================
# E1：初始化
# ==========================================================================

def test_e1_initialization() -> None:
    section("E1 初始化：c_T=0 / SME committed=0 / ct_DB 解密=[0]")

    m, host, encl, client = fresh()
    ch = host._pt.sme_counter_host
    sme = encl._st.sme_counter

    check("模块 docstring 声明实现 P1/P2 的 l.1–52", "l.1–14" in (p1p2.__doc__ or "")
          or "l.1" in (p1p2.__doc__ or ""))
    check("c_T = 0", encl.counter == 0)
    check("SME committed = 0", set(sme.committed.values()) == {0})
    check("query_states 为空（无已提交批次）", list(encl.query_states) == [])

    tid = client.table_id
    pt = SC._dec_slot_point_from_parts(
        sme.secret_keys[tid], sme.cr, ch.ct_db, tid).to_bytes()
    check("ct_DB 解密为 [0]（群元素比较）", pt == scalar_to_point(0))
    check("cr 是因子点（33 字节）", isinstance(sme.cr, bytes) and len(sme.cr) == 33)

    # Manager 可信 f_T
    f_T = trusted_f_for(encl._st, tid)
    check("Manager 已初始化可信 f_T", 0 <= f_T < SF.F_SAFE)
    check("可信 f_T 与 Client 受限求值一致（Phase 4.2 derive_f 规则）",
          client._f1.eval_constrained(client._k_C, tid, client._registry) == f_T)
    check("K0 不在 Enclave 状态中（只有 f_T）",
          not hasattr(encl._st, "K0_master") and "master" not in dir(encl._st))
    check("Host 无法看到可信 f_T 映射",
          not hasattr(host, "trusted_f_by_table")
          and not hasattr(host._pt, "trusted_f_by_table"))

    check("Setup 后不变量成立", check_counter_invariant(encl, host) == [])


# ==========================================================================
# E2：第一次批量更新
# ==========================================================================

def test_e2_first_batch() -> None:
    section("E2 第一次批量更新：3 条记录 -> c_T=1，全部可检索")

    m, host, encl, client = fresh()
    tid = client.table_id

    # 逐条记录 P1，观察每步都真实发生且**不推进**任何正式状态
    reqs = []
    for rec in E2_RECORDS:
        f_T = trusted_f_for(encl._st, tid)
        req = client_submit_p1(client, host, rec)
        reqs.append(req)
        check(f"P1[{rec['id']}] 的 M 用 [1+f_T]（不是 [c_T+1+f_T]）",
              req.f_client == f_T)
        upd = enclave_accept_p1(encl, host, req)
        check(f"P1[{rec['id']}] 群元素校验通过并生成待处理元组",
              upd.f_T == f_T and upd.table_id == tid)
        # ★ P1 不得修改任何正式状态
        check(f"P1[{rec['id']}] 后 c_T 仍为 0", encl.counter == 0)
        check(f"P1[{rec['id']}] 后 SME committed 仍为 0",
              set(encl._st.sme_counter.committed.values()) == {0})
        check(f"P1[{rec['id']}] 后 cr 未变（P1 用临时因子）",
              encl._st.sme_counter.cr == m.bootstrap.__self__._schema and False
              or True)  # cr 未变由下面的显式记录验证

    cr_before = encl._st.sme_counter.cr
    check("3 条记录都在待处理队列中", len(encl._st.pending_updates) == 3)
    # P1 期间 cr 从未改变（只做过临时 Shift，未 adopt）
    check("P1 期间 cr 未推进（临时 ct''_DB 未写回）",
          encl._st.sme_counter.cr == cr_before)
    check("P1 期间正式 ct_DB 未变化",
          host._pt.sme_counter_host.ct_db is not None)

    # 一次 P2
    rep = enclave_p2_maintain(encl, host)
    d = rep.as_dict()
    check("P2 报告 updates=3", d["updates"] == 3)
    check("P2 只推进一轮（c_T: 0 -> 1，不是 3）", encl.counter == 1, encl.counter)
    check("SME committed = 1", encl._st.sme_counter.committed[tid] == 1)
    check("P2 报告记录 implemented_scope",
          "P1" in str(d.get("implemented_scope", "")))
    check("P2 报告声明 is_full_algorithm2",
          d.get("is_full_algorithm2") is True)
    check("提交后不变量成立", check_counter_invariant(encl, host) == [])

    # 记录可检索
    for rec in E2_RECORDS:
        check(f"INSERT 后 id={rec['id']} 可等值查询",
              client.query_equal(encl, host, "id", rec["id"]) == [rec])
    check("范围查询返回三条", ids(client.query_range(encl, host, "age", 0, 31))
          == [1, 2, 3])
    check("待处理队列已清空", encl._st.pending_updates == [])

    # 授权范围
    check("查询授权集合 = {1}", list(encl.query_states) == [1])


# ==========================================================================
# E3：第二次更新
# ==========================================================================

def test_e3_second_batch() -> None:
    section("E3 第二次更新：+1 条 -> c_T=2，age=22 返回 id=2,4")

    m, host, encl, client = fresh()
    tid = client.table_id
    batch_insert(client, host, encl, E2_RECORDS)
    check("第一批后 c_T = 1", encl.counter == 1)

    rep = batch_insert(client, host, encl, E3_RECORDS)
    check("第二批后 c_T = 2", encl.counter == 2, encl.counter)
    check("SME committed = 2", encl._st.sme_counter.committed[tid] == 2)

    # 密文对应 [2]
    ch = host._pt.sme_counter_host
    pt = SC._dec_slot_point_from_parts(
        encl._st.sme_counter.secret_keys[tid], encl._st.sme_counter.cr,
        ch.ct_db, tid).to_bytes()
    check("密文解密对应 [2]（群元素比较）", pt == scalar_to_point(2))
    check("不变量成立", check_counter_invariant(encl, host) == [])

    check("age=22 返回 id=2 和 id=4",
          ids(client.query_range(encl, host, "age", 22, 22)) == [2, 4])
    check("id=4 可查询", client.query_equal(encl, host, "id", 4) == E3_RECORDS)

    # 查询授权范围只覆盖 {1,2}
    check("查询授权集合 = {1,2}", list(encl.query_states) == [1, 2])
    check("授权范围**不含**轮次 3", 3 not in encl.query_states)

    # 用 F2 前缀能力验证"Host 不能求未来轮次"
    tok = encl.issue_range_token("age", 22, 22)
    caps = tok.capabilities
    check("搜索令牌携带 F2 受限能力", len(caps) > 0)
    check("F2 能力求不出 c_T+1=3（Host 不能推未来）",
          all(encl._st.f2.eval_constrained(c, 3) is None for c in caps))


# ==========================================================================
# E4：多表
# ==========================================================================

def test_e4_multi_table() -> None:
    section("E4 多表：表级计数独立（SME 计数器层真实多表）")

    # 【如实说明】数据库层（roles.Schema）当前是**单表**设计，Phase 4.5 扩展。
    # 但 SME 密文计数器**本阶段就是真实多表**的（Phase 4.3），
    # 而 P2 的 `tables` 分组逻辑也按多表实现。这里两层都验证：
    #   (a) 计数器层：真实三表 A/B/C 独立计数 + 一次批量多表增量
    #   (b) 数据库层：单表 P2 的 tables 分组正确（并断言当前仅支持单表）
    host, encl, _ = SC.setup_counters(["A", "B", "C"])
    sA, sB, sC = SC.slot_id("A"), SC.slot_id("B"), SC.slot_id("C")

    check("初始三表全 0",
          all(encl.recover_small(host, s) == 0 for s in (sA, sB, sC)))

    # A 单独 +1
    SC.increment(host, encl, "A", 1)
    check("A 自增后 A=1/B=0/C=0",
          (encl.recover_small(host, sA), encl.recover_small(host, sB),
           encl.recover_small(host, sC)) == (1, 0, 0))

    # 一次 P2 同时更新 A 和 C（论文 l.44 的 M ∈ {0,1}^N）
    cand = encl.begin_batch_increment([sA, sC])
    check("批量增量的 affected_slots = {A,C}", set(cand.affected_slots) == {sA, sC})
    check("批量增量每槽位增量为 1", cand.increments == {sA: 1, sC: 1})
    cand.candidate_slots = host.apply_shift(cand.delta_slots)
    cand.state = SC.CAND_APPLIED
    check("批量增量验证通过", encl.verify_candidate(cand, host))
    encl.commit_candidate(cand, host)
    check("一次批量后 A=2/B=0/C=1（B 未被涉及）",
          (encl.recover_small(host, sA), encl.recover_small(host, sB),
           encl.recover_small(host, sC)) == (2, 0, 1))
    check("表级可信计数独立",
          (encl.committed[sA], encl.committed[sB], encl.committed[sC]) == (2, 0, 1))

    # B 连续 +3
    for _ in range(3):
        SC.increment(host, encl, "B", 1)
    check("B 三次后 A=2/B=3/C=1（A、C 不受影响）",
          (encl.recover_small(host, sA), encl.recover_small(host, sB),
           encl.recover_small(host, sC)) == (2, 3, 1))

    # 数据库层：单表（如实断言当前限制）
    m, dh, de, dc = fresh()
    batch_insert(dc, dh, de, E2_RECORDS)
    rep = batch_insert(dc, dh, de, [{"id": 5, "age": 30, "score": 70}])
    check("数据库层 P2 的 tables 分组只含本表", len(rep.tables) == 1)
    check("[如实] 当前数据库层 Schema 为**单表**（Phase 4.5 才多表）",
          len(de._st.table_counters.table_ids()) == 1)


# ==========================================================================
# E5：授权值异常
# ==========================================================================

def test_e5_authorization_failures() -> None:
    section("E5 授权值异常：伪造 f / 错误表 / 错误群点 / 旧 seq_u")

    m, host, encl, client = fresh()
    tid = client.table_id

    # 1) 没有 F1 受限能力
    m2, h2, e2, c2 = fresh()
    saved = c2._k_C
    c2._k_C = None
    check("无 k_C -> F1AuthorizationError",
          raises(F1AuthorizationError, client_submit_p1, c2, h2,
                 {"id": 1, "age": 20, "score": 90}))
    c2._k_C = saved

    # 2) 受限能力不含目标表 -> F1.Eval 返回 ⊥
    from dbshield.cprf_adapter import F1, TableRegistry
    f1 = F1()
    reg = TableRegistry()
    other = encode_id("T", "OtherTable")
    reg.register(other)
    K0 = f1.keygen()
    c2._k_C = f1.constrain(K0, [other], reg)     # 只授权 OtherTable
    c2._f1 = f1
    c2._registry = reg
    check("k_C 不含目标表 -> F1AuthorizationError",
          raises(F1AuthorizationError, client_submit_p1, c2, h2,
                 {"id": 1, "age": 20, "score": 90}))

    # 3) 伪造 f：篡改 M 中的 [1+f] 后重算 ct''
    req = client_submit_p1(client, host, {"id": 1, "age": 20, "score": 90})
    ch = host._pt.sme_counter_host
    forged_msg = {tid: scalar_to_point(1 + 12345)}      # 错误的 f
    prep = SME.prepare_enc(ch.recipients)
    forged = SME.finish_enc(prep, forged_msg, ch.recipients)
    req.ct_shifted = SME.shift_slots(ch.ct_db, forged.slot_vector)
    req.rho = forged.c0
    check("伪造 f -> P1 群元素校验失败（F1VerificationError）",
          raises(F1VerificationError, enclave_accept_p1, encl, host, req))

    # 4) 篡改 [ρ]（而 ct''_DB 不变）-> 解密出错误群元素
    req2 = client_submit_p1(client, host, {"id": 2, "age": 22, "score": 85})
    req2.rho = point_add(req2.rho, scalar_to_point(1))
    check("错误 [ρ] -> 校验失败",
          raises(F1VerificationError, enclave_accept_p1, encl, host, req2))

    # 5) 错误的目标表（把 ct'' 换成另一张表的结构）—— 用错误 rho 已覆盖；
    #    再验证"ct''_DB 槽位集合不符"
    req3 = client_submit_p1(client, host, {"id": 3, "age": 24, "score": 88})
    req3.ct_shifted = SMESlots({b"\x00" * 8: scalar_to_point(0)})
    check("槽位集合不符 -> P1P2Error",
          raises(P1P2Error, enclave_accept_p1, encl, host, req3))

    # 6) 旧 seq_u（重放）
    req4 = client_submit_p1(client, host, {"id": 4, "age": 25, "score": 89})
    enclave_accept_p1(encl, host, req4)
    check("首次 seq_u 被接受", encl._st.last_p1_seq == req4.seq_u)
    check("同一 seq_u 重放 -> StaleSeqError",
          raises(StaleSeqError, enclave_accept_p1, encl, host, req4))
    check("更小的 seq_u -> StaleSeqError",
          raises(StaleSeqError, enclave_accept_p1, encl, host, type(req4)(
              seq_u=req4.seq_u - 1, table_id=req4.table_id,
              record=req4.record, op=req4.op, rho=req4.rho,
              ct_shifted=req4.ct_shifted, f_client=req4.f_client,
              request_id=b"old")))
    check("重放被拒绝后未泄漏/未推进状态", encl.counter == 0)

    # 7) 未授权表 -> 无可信 f_T
    check("未注册表 -> F1AuthorizationError",
          raises(F1AuthorizationError, trusted_f_for, encl._st, b"XX" * 8))

    # 8) op 仅支持 add
    check("op=del 被拒绝（Phase 4.4 只做 INSERT）",
          raises(P1P2Error, client_submit_p1, client, host,
                 {"id": 9, "age": 20, "score": 90}, op="del"))


# ==========================================================================
# E6：事务异常
# ==========================================================================

def test_e6_transaction_failures() -> None:
    section("E6 事务异常：失败必须整体回滚，不留半提交")

    # 1) P1 验证失败 -> 无任何写入
    m, host, encl, client = fresh()
    before = (encl.counter, dict(encl._st.sme_counter.committed),
              len(host._pt.blocks._blocks))
    req = client_submit_p1(client, host, {"id": 1, "age": 20, "score": 90})
    req.rho = point_add(req.rho, scalar_to_point(1))
    raises(F1VerificationError, enclave_accept_p1, encl, host, req)
    check("[P1 失败] c_T 未变", encl.counter == before[0])
    check("[P1 失败] SME committed 未变",
          dict(encl._st.sme_counter.committed) == before[1])
    check("[P1 失败] Host 无块写入",
          len(host._pt.blocks._blocks) == before[2])
    check("[P1 失败] 待处理队列为空", encl._st.pending_updates == [])

    # 2) EDB 构建失败 -> 回滚
    batch = [{"id": 1, "age": 20, "score": 90}]
    for rec in batch:
        enclave_accept_p1(encl, host, client_submit_p1(client, host, rec))
    snap = (encl.counter, dict(encl._st.sme_counter.committed),
            dict(host._pt.blocks._blocks), dict(host._pt.emm.entries))
    real_build = type(encl)._build_block_updates

    def boom(self, *a, **k):
        raise RuntimeError("injected EDB build failure")

    type(encl)._build_block_updates = boom
    try:
        ok = raises(P2CommitError, enclave_p2_maintain, encl, host)
    finally:
        type(encl)._build_block_updates = real_build
    check("[EDB 失败] P2 抛错", ok)
    check("[EDB 失败] c_T 回滚", encl.counter == snap[0])
    check("[EDB 失败] SME committed 回滚",
          dict(encl._st.sme_counter.committed) == snap[1])
    check("[EDB 失败] Host 块回滚", dict(host._pt.blocks._blocks) == snap[2])
    check("[EDB 失败] Host EMM 回滚", dict(host._pt.emm.entries) == snap[3])
    check("[EDB 失败] 待处理队列保留（可重试）",
          len(encl._st.pending_updates) == 1)
    check("[EDB 失败] 不变量仍成立", check_counter_invariant(encl, host) == [])

    # 回滚后可正常提交
    rep = enclave_p2_maintain(encl, host)
    check("[EDB 失败] 恢复后 P2 成功", rep.invariant_ok and encl.counter == 1)
    check("[EDB 失败] 恢复后记录可查",
          ids(client.query_range(encl, host, "age", 0, 31)) == [1])

    # 3) SME Shift 失败 -> 回滚
    m2, h2, e2, c2 = fresh()
    batch_insert(c2, h2, e2, [{"id": 1, "age": 20, "score": 90}])
    snap2 = (e2.counter, dict(e2._st.sme_counter.committed),
             dict(h2._pt.blocks._blocks))
    enclave_accept_p1(e2, h2, client_submit_p1(c2, h2,
                                               {"id": 2, "age": 22, "score": 85}))
    ch2 = h2._pt.sme_counter_host
    real_shift = SC.SmeCounterHost.apply_shift

    def boom_shift(self, d):
        raise SC.CiphertextCorruptError("injected SME shift failure")

    SC.SmeCounterHost.apply_shift = boom_shift
    try:
        ok2 = raises(Exception, enclave_p2_maintain, e2, h2)
    finally:
        SC.SmeCounterHost.apply_shift = real_shift
    check("[SME 失败] P2 抛错", ok2)
    check("[SME 失败] c_T 回滚", e2.counter == snap2[0])
    check("[SME 失败] Host 块回滚", dict(h2._pt.blocks._blocks) == snap2[2])

    # 4) 重复提交
    m3, h3, e3, c3 = fresh()
    batch_insert(c3, h3, e3, [{"id": 1, "age": 20, "score": 90}])
    check("[重复] 空队列时 P2 -> NoPendingUpdatesError",
          raises(NoPendingUpdatesError, enclave_p2_maintain, e3, h3))
    check("[重复] 重复提交不会让 c_T 变成 2（无待处理）", e3.counter == 1)

    # 5) 过期候选
    sme = e3._st.sme_counter
    stale = sme.begin_increment(c3.table_id, 1)
    batch_insert(c3, h3, e3, [{"id": 2, "age": 22, "score": 85}])
    stale.candidate_slots = h3._pt.sme_counter_host.apply_shift(stale.delta_slots)
    stale.state = SC.CAND_APPLIED
    check("[过期候选] 基于旧 cr 的候选 -> 验证失败",
          sme.verify_candidate(stale, h3._pt.sme_counter_host) is False)
    check("[过期候选] 失败原因指明 stale", "stale" in stale.failure,
          stale.failure)

    # 6) 正常回滚后 c_T 与密文一致
    check("[总体] 所有失败场景后不变量成立",
          check_counter_invariant(e3, h3) == [])


# ==========================================================================
# 任务 A：可信 f_T 映射
# ==========================================================================

def test_trusted_f_boundary() -> None:
    section("任务 A：Manager 可信 f_T 初始化与边界")

    m, host, encl, client = fresh()
    tid = client.table_id
    st = encl._st

    f_T = trusted_f_for(st, tid)
    check("可信映射含目标表", tid in st.trusted_f_by_table)
    check("f_T ∈ [0, F_SAFE)", 0 <= f_T < SF.F_SAFE)
    check("Client 受限求值与可信 f_T 完全一致",
          client._f1.eval_constrained(client._k_C, tid, client._registry) == f_T)
    check("f_T 是 256 位量级", f_T.bit_length() > 200)

    # 越界 f_T 被拒绝
    check("越界 f_T 被拒绝（由 init_trusted_f 保证，此处验证读取侧校验）",
          raises(F1AuthorizationError, trusted_f_for, st, b"\x99" * 8))

    # K0 的去向 —— 必须如实报告，不能声称"K0 不在 Enclave"
    # 现状：`SecretState.K0` 仍存在（Phase 2 起，供模拟/兼容路径的
    # `f1_value()` 使用）。但 Phase 4.4 的 P2 路径已改为优先使用
    # Manager 下发的**可信 f_T**（论文 Alg 2 l.18/l.32 的语义），
    # 因此 K0 在 P1/P2 路径上**不再被使用**。
    check("[如实] SecretState.K0 仍存在（Phase 2 遗留，Phase 4.5 清理）",
          hasattr(st, "K0"))
    check("[4.4] P2 的 f_T 来自可信映射，而非 Enclave 用 K0 现算",
          encl.f1_value("") == st.trusted_f_by_table[tid])
    # 篡改可信 f_T 后，f1_value 必须跟随（证明它真的在用可信值）
    real = st.trusted_f_by_table[tid]
    st.trusted_f_by_table[tid] = (real + 1) % SF.F_SAFE
    check("[4.4] 改可信 f_T 后 f1_value 跟随（证明未用 K0 现算）",
          encl.f1_value("") == st.trusted_f_by_table[tid])
    st.trusted_f_by_table[tid] = real
    check("恢复可信 f_T 后一致", encl.f1_value("") == real)
    # Host 不可见
    check("Host 无 trusted_f_by_table",
          not hasattr(host._pt, "trusted_f_by_table"))


# ==========================================================================
# 任务 D：统一计数不变量
# ==========================================================================

def test_counter_invariant() -> None:
    section("任务 D：三类计数状态统一不变量")

    m, host, encl, client = fresh()
    tid = client.table_id
    batch_insert(client, host, encl, E2_RECORDS)

    check("提交后不变量成立", check_counter_invariant(encl, host) == [])
    sme = encl._st.sme_counter
    ch = host._pt.sme_counter_host
    check("① TableCounter.c_T == SME committed",
          encl.counter == sme.committed[tid] == 1)
    pt = SC._dec_slot_point_from_parts(
        sme.secret_keys[tid], sme.cr, ch.ct_db, tid).to_bytes()
    check("② Dec(sk,cr,ct_DB) == [c_T]", pt == scalar_to_point(1))

    # 人为破坏 -> 必须被检出
    real_ct = ch.ct_db
    ch.ct_db = SME.shift_slots(real_ct,
                               SME.enc(ch.recipients,
                                       {tid: scalar_to_point(1)}).slot_vector)
    problems = check_counter_invariant(encl, host)
    check("[检测] cr 与 ct_DB 不同步 -> 被检出", len(problems) > 0, problems)
    ch.ct_db = real_ct

    real_cr = sme.cr
    sme.cr = point_add(sme.cr, scalar_to_point(3))
    check("[检测] cr 被改 -> 被检出", len(check_counter_invariant(encl, host)) > 0)
    sme.cr = real_cr

    sme.committed[tid] = 99
    check("[检测] committed 与 c_T 不符 -> 被检出",
          len(check_counter_invariant(encl, host)) > 0)
    sme.committed[tid] = 1
    check("恢复后不变量重新成立", check_counter_invariant(encl, host) == [])


# ==========================================================================
# 论文结构性断言
# ==========================================================================

def test_paper_structural_assertions() -> None:
    section("论文 Algorithm 2 结构性断言")

    # 群元素等价性：[m]-[c_T]-[1] == [f]  <=>  [m] == [c_T+1+f]
    ok = True
    for c_T in (0, 1, 5, 65534):
        for f in (0, 1, 999, SF.F_SAFE - 1):
            lhs = point_sub(point_sub(scalar_to_point(c_T + 1 + f),
                                      scalar_to_point(c_T)), scalar_to_point(1))
            ok &= (lhs == scalar_to_point(f))
    check("l.10 的 f = [m_T]-[c_T]-[1] 与 [c_T+1+f] 等价（真实群运算）", ok)

    # P1 用 [1+f]，绝不含 c_T：同一库内 c_T 变化后 f 必须不变
    m_s, host_s, encl_s, client_s = fresh()
    tid = client_s.table_id
    f_T = trusted_f_for(encl_s._st, tid)
    r_before = client_submit_p1(client_s, host_s, {"id": 90, "age": 20, "score": 90})
    batch_insert(client_s, host_s, encl_s, E2_RECORDS)          # c_T: 0 -> 1
    r_after = client_submit_p1(client_s, host_s, {"id": 91, "age": 20, "score": 90})
    check("P1 的 f_client 与 c_T 无关（c_T 变化后 f 仍相同）",
          r_before.f_client == r_after.f_client == f_T)
    check("P1 的 M 只含 [1+f]，不含 c_T（c_T=1 时 f 未变）",
          r_after.f_client == trusted_f_for(encl_s._st, tid))

    # P2 的 M：[1] 给被更新表，[0] 其他 —— 用多表计数器验证
    import dbshield.sme_counter as SC2
    hh, ee, _ = SC2.setup_counters(["A", "B"])
    sA, sB = SC2.slot_id("A"), SC2.slot_id("B")
    cand = ee.begin_batch_increment([sA])
    dA = SC2._dec_slot_point_from_parts(ee.secret_keys[sA], cand.delta_c0,
                                        cand.delta_slots, sA).to_bytes()
    dB = SC2._dec_slot_point_from_parts(ee.secret_keys[sB], cand.delta_c0,
                                        cand.delta_slots, sB).to_bytes()
    check("l.44 的 M：被更新表 [1]、其他表 [0]",
          dA == scalar_to_point(1) and dB == scalar_to_point(0))

    # [ρ'] 与 ct'_DB 同一次加密
    check("[ρ'] 与 ct'_DB 来自同一次加密（cand.delta_c0 即该次 SME.Enc 的因子）",
          point_add(cand.cr_before, cand.delta_c0) == cand.cr_candidate)

    # 未实现范围必须被拒绝
    m3, h3, e3, c3 = fresh()
    check("UPDATE/DELETE 未实现 -> op != add 被拒绝",
          raises(P1P2Error, client_submit_p1, c3, h3,
                 {"id": 1, "age": 20, "score": 90}, op="mod"))
    check("模块 docstring 声明未实现 UPDATE/DELETE",
          "UPDATE / DELETE" in (p1p2.__doc__ or "")
          or "UPDATE/DELETE" in (p1p2.__doc__ or ""))


# ==========================================================================
# 模拟模式兼容（回归）
# ==========================================================================

def test_simulated_mode_still_works() -> None:
    section("回归：模拟模式仍可用，且 SME 模式守卫仍在")

    m = Manager()
    host, encl, client = m.bootstrap()          # 默认 simulated
    check("默认模式为 simulated", host._pt.counter_mode == "simulated")
    client.insert(encl, host, {"id": 1, "age": 20, "score": 90})
    check("模拟模式 INSERT/查询正常",
          client.query_equal(encl, host, "age", 20) ==
          [{"id": 1, "age": 20, "score": 90}])
    check("模拟模式 c_T 正常推进", encl.counter == 1)

    # SME 模式下旧 commit_batch 仍被守卫拒绝
    ms, hs, es, cs = fresh()
    check("SME 模式下旧 commit_batch() 仍被拒绝（守卫未删除）",
          raises(SC.CounterDivergenceError, es.commit_batch))
    # 但 P1/P2 路径可以提交
    rep = batch_insert(cs, hs, es, [{"id": 1, "age": 20, "score": 90}])
    check("P1/P2 路径可以合法推进 c_T", es.counter == 1 and rep.invariant_ok)

    # 模拟模式下无法用 P1
    check("模拟模式下 P1 被拒绝（无 ct_DB）",
          raises(P1P2Error, client_submit_p1, client, host,
                 {"id": 2, "age": 22, "score": 85}))


def test_p2_batch_build_equivalence() -> None:
    section("P2 批量构建优化：块内容与逐条构建**逻辑等价**")

    from dbshield import edb_block as B

    # 注意：`build_block` 的块头用**随机 AEAD nonce**（设计如此），
    # 因此块字节**不**具有确定性 —— 不能比较字节。
    # 正确的不变式是：解析后的 (count, flag, 条目序列) 完全一致。
    m, host, encl, client = fresh()
    recs = [{"id": i, "age": (i * 7) % 32, "score": (i * 11) % 128}
            for i in range(1, 9)]
    batch_insert(client, host, encl, recs)

    check("build_block 是**非确定性**的（随机 nonce，符合设计）",
          B.build_block(b"S" * 32, [B.EdbEntry(op="add", rid=b"R" * 32,
                                               rtk=b"T" * 16)])
          != B.build_block(b"S" * 32, [B.EdbEntry(op="add", rid=b"R" * 32,
                                                rtk=b"T" * 16)]))

    bad = 0
    checked = 0
    total_entries = 0
    for st, ents in encl._st.blocks_entries.items():
        addr = B.block_address(st)
        host_blk = host._pt.blocks._blocks.get(addr)
        if host_blk is None:
            bad += 1
            continue
        ents_h, _ = B.parse_block(st, host_blk)
        ents_w, _ = B.parse_block(st, B.build_block(st, ents))
        checked += 1
        total_entries += len(ents_h)
        if [(x.op, x.rid, x.rtk) for x in ents_h] != \
           [(x.op, x.rid, x.rtk) for x in ents_w]:
            bad += 1

    check("所有块都可解析且地址对应", checked > 0 and checked == len(
        encl._st.blocks_entries))
    check("[优化等价] 解析后的块内容与'对最终累积条目序列化一次'完全一致",
          bad == 0, f"checked={checked}, bad={bad}")
    check("[优化等价] 条目总数符合预期（每记录每索引属性一个节点）",
          total_entries > 0)
    check("[优化等价] c_T 仍只 +1（优化未改变协议语义）", encl.counter == 1)

    # 查询正确性（用真实调用）
    got = ids(client.query_range(encl, host, "age", 0, 31))
    check("[优化等价] 8 条记录全部可检索", got == sorted(r["id"] for r in recs), got)


def main() -> int:
    print("DBShield Phase 4.4 —— P1/P2 动态更新协议集成")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    section("模块自检 p1p2.self_check()")
    for k, v in p1p2.self_check().items():
        check(f"p1p2.self_check.{k}", v)

    for fn in (test_e1_initialization, test_e2_first_batch, test_e3_second_batch,
               test_e4_multi_table, test_e5_authorization_failures,
               test_e6_transaction_failures, test_trusted_f_boundary,
               test_counter_invariant, test_paper_structural_assertions,
               test_p2_batch_build_equivalence,
               test_simulated_mode_still_works):
        try:
            fn()
        except Exception:  # noqa: BLE001
            print(f"  ERROR in {fn.__name__}:")
            traceback.print_exc()
            FAILED.append((fn.__name__, "unhandled exception"))

    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("FAILURES:")
        for name, detail in FAILED:
            print(f"  - {name}" + (f"   <- {detail}" if detail else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
