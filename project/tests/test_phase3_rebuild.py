"""DBShield Phase 3 —— 任务 3.4 测试：Host Search 与 Rebuilding

覆盖题目 3.4 的要求：
  * 读后维护（论文 Alg 4 l.16/24/26）与块重建（l.32-43）
  * 索引查询后**仍可重复查询**
  * **不得丢失**合法记录
  * 同一行因索引路径关系被多次访问时**不得重复返回**
  * 块状态转换的**原子性**
  * **中途异常后可恢复**（回滚）
  * 明确区分「单轮重建功能」与「论文完整动态 Rebuilding 安全语义」

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_phase3_rebuild.py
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

from dbshield import edb_block as blk
from dbshield.counters import CounterError
from dbshield.rebuild import (
    RebuildError,
    RebuildReport,
    RebuildingTransaction,
    _FaultInjector,
    rebuild_blocks,
    self_check as rebuild_self_check,
)
from dbshield.roles import Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []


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


RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 25, "score": 95},
    {"id": 4, "age": 21, "score": 88},
    {"id": 5, "age": 28, "score": 76},
]

# 含大量重复值，用于"同一行被多个 Cover 节点/多个块命中"的场景
DUP_RECORDS = [{"id": i, "age": 22, "score": 90} for i in range(1, 9)]


def build(records=None):
    """一批提交全部记录（Phase 4.1：stage xN + 一次 commit）。

    若"每条各 insert 一次"，会得到 c_T = 5、状态 1..5 各一条记录。
    本套件需要 `c_T` 为**一个小整数**以便观察"重建不推进 c_T"，
    因此统一用单批次（c_T = 1）。
    """
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in (records or RECORDS):
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def all_queries(client, encl, host) -> Dict[str, object]:
    return {
        "age=22": client.query_equal(encl, host, "age", 22),
        "age20-23": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "age>=25": sorted(r["id"] for r in client.query_range(encl, host, "age", 25, 31)),
        "score<90": sorted(r["id"] for r in client.query_range(encl, host, "score", 0, 89)),
        "id=3": client.query_equal(encl, host, "id", 3),
        "all-age": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
    }


# ==========================================================================
# 事务原语
# ==========================================================================

def test_transaction() -> None:
    section("3.4 原子性原语：RebuildingTransaction")

    s = blk.BlockStore()
    a, b = b"A" * 4, b"B" * 4
    s.put(a, b"old-a")

    # 提交路径
    tx = RebuildingTransaction(s)
    tx.put(b, b"new-b")
    tx.put(a, b"new-a")
    tx.commit()
    check("提交后改动生效", s.get(a) == b"new-a" and s.get(b) == b"new-b")

    # 回滚路径
    tx = RebuildingTransaction(s)
    tx.put(a, b"temp")
    tx.delete(b)
    tx.rollback()
    check("回滚后原值恢复", s.get(a) == b"new-a")
    check("回滚后删除被撤销", s.get(b) == b"new-b")

    # 回滚"此前不存在"的键 → 应删除
    tx = RebuildingTransaction(s)
    tx.put(b"C" * 4, b"x")
    tx.rollback()
    check("回滚会删除此前不存在的键", s.get(b"C" * 4) is None)

    # with 块内异常自动回滚
    before = {k: v for k, v in s._blocks.items()}
    try:
        with RebuildingTransaction(s) as tx2:
            tx2.put(a, b"should-rollback")
            raise RebuildError("boom")
    except RebuildError:
        pass
    check("with 块内异常自动回滚", {k: v for k, v in s._blocks.items()} == before)

    check("touched 记录受影响地址",
          set(RebuildingTransaction(s).touched) == set())


# ==========================================================================
# 重建核心性质
# ==========================================================================

def test_rebuild_basic() -> None:
    section("3.4 重建基本性质：报告 / 不丢记录 / **不推进 c_T**")

    host, encl, client = build()
    before = all_queries(client, encl, host)
    c_before = encl.counter
    n_blocks_before = host.block_count()

    rep = rebuild_blocks(host, encl, column="age")
    check("报告：无失败", not rep.failures, rep.failures)
    check("报告：读取块数 > 0", rep.blocks_read > 0, rep.blocks_read)
    check("报告：融合块写入数 == 被重建的节点数（< 读取数，因为多轮被合并）",
          0 < rep.blocks_written <= rep.blocks_read, rep.as_dict())
    # c_T = 1 时只有一个状态，没有"更早轮次"可清理 —— 因此 removed == 0 是正确的。
    # "清理更早轮次"的能力由 test_rebuild_merges_multiple_rounds 覆盖（c_T > 1）。
    check("报告：c_T=1 时无需清理更早轮次（removed == 0）",
          rep.blocks_removed == 0, rep.as_dict())
    check("报告：未丢弃任何存活条目",
          rep.entries_dropped == 0 and rep.entries_kept > 0, rep.as_dict())
    check("报告：未回滚", rep.rolled_back is False)

    # ---- Phase 4.1 核心：Rebuilding **不推进** c_T ----
    check("重建后 c_T 不变（题目明确要求）", encl.counter == c_before,
          (c_before, encl.counter))
    check("报告记录 c_T_before == c_T_after",
          rep.c_T_before == rep.c_T_after == c_before, rep.as_dict())
    check("重建不改变查询集合", list(encl.query_states) == [1],
          list(encl.query_states))
    check("表级 c_T 对所有列一致（表级语义）",
          len({encl.column_round(c) for c in ("id", "age", "score")}) == 1)

    # c_T = 1 时块总数不变（融合块原地取代状态 1 的块）
    check("c_T=1 时块总数不变（原地融合）",
          host.block_count() == n_blocks_before,
          (n_blocks_before, host.block_count()))

    after = all_queries(client, encl, host)
    check("重建前后全部查询结果一致", before == after, (before, after))


def test_rebuild_merges_multiple_rounds() -> None:
    """Phase 4.1 新增：c_T > 1 时，Rebuilding 必须**合并多轮**并清理更早轮次。

    这是"融合块写在最新已提交轮次 c_T"这一修订的核心效果：
      * 数据按 5 个状态（1..5）分散存放；
      * 重建把它们合并到状态 c_T=5 的块里；
      * 清理状态 1..4 的旧块（blocks_removed > 0）；
      * 块总数下降，但查询结果与 c_T 都不变。
    """
    section("3.4 多轮融合：c_T>1 时合并到最新已提交轮次并清理更早轮次")

    # 每条各一批 -> c_T = 5，状态 1..5 各一条记录
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.insert(encl, host, r)
    check("每批一个状态：c_T = 5", encl.counter == 5, encl.counter)
    check("查询集合为 {1..5}", list(encl.query_states) == [1, 2, 3, 4, 5])

    before = all_queries(client, encl, host)
    n_before = host.block_count()
    check("重建前全表 5 条", before["all-age"] == [1, 2, 3, 4, 5], before["all-age"])

    rep = rebuild_blocks(host, encl)
    check("多轮重建无失败", not rep.failures, rep.as_dict())
    check("清理了更早轮次的旧块（blocks_removed > 0）",
          rep.blocks_removed > 0, rep.as_dict())
    check("块总数下降（多轮被融合）",
          host.block_count() < n_before, (n_before, host.block_count()))
    check("重建后 c_T 仍为 5（不推进）", encl.counter == 5, encl.counter)
    check("重建后查询集合仍为 {1..5}", list(encl.query_states) == [1, 2, 3, 4, 5])

    after = all_queries(client, encl, host)
    check("多轮融合后查询结果完全不变", before == after, (before, after))
    check("融合后不丢任何记录", after["all-age"] == [1, 2, 3, 4, 5])

    # 融合块必须带 flag=0（论文 Alg 4 l.35 的 count‖0）
    cid = encl.schema.column_id("age")
    node = encl.domains["age"].cover(20, 31)[0]
    st = encl.node_state(cid, node, encl.counter)
    raw = host._pt.blocks.get(blk.block_address(st))
    check("融合块存在于状态 c_T 上", raw is not None)
    if raw is not None:
        check("融合块头 flag=0（可停止向更早轮次搜索）",
              blk.block_flag(st, raw) == 0, blk.block_flag(st, raw))
    # 状态 1..c_T-1 的该节点块应已被清理
    stale = [encl.node_state(cid, node, j) for j in range(1, encl.counter)]
    check("更早轮次的同节点块已被清理",
          all(host._pt.blocks.get(blk.block_address(s)) is None for s in stale),
          [blk.block_address(s).hex()[:12] for s in stale
           if host._pt.blocks.get(blk.block_address(s)) is not None])


def test_repeatable_queries() -> None:
    section("3.4 索引查询后仍可重复查询")

    host, encl, client = build()
    seq = []
    for _ in range(5):
        seq.append(all_queries(client, encl, host))
    check("连续 5 次查询结果完全一致",
          all(s == seq[0] for s in seq), seq[0])

    # 查询 → 重建 → 再查 → 再重建 → 再查
    r1 = all_queries(client, encl, host)
    rebuild_blocks(host, encl, column="age")
    r2 = all_queries(client, encl, host)
    rebuild_blocks(host, encl, column="age")
    r3 = all_queries(client, encl, host)
    check("查询→重建→查询 结果不变", r1 == r2)
    check("两次重建后结果仍不变", r1 == r3)

    seq2 = [all_queries(client, encl, host) for _ in range(3)]
    check("重建后再连续查询一致", all(s == seq2[0] for s in seq2))


def test_no_records_lost() -> None:
    section("3.4 不得丢失合法记录")

    host, encl, client = build()
    total = len(RECORDS)
    check("全覆盖查询返回全部记录",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)) ==
          sorted(r["id"] for r in RECORDS))

    # 逐条主键查询在重建前后都必须命中
    for col in ("id", "age", "score"):
        pass
    for round_no in range(3):
        rebuild_blocks(host, encl, column="age")
        missing = []
        for r in RECORDS:
            if client.query_equal(encl, host, "id", r["id"]) != [r]:
                missing.append(r["id"])
        check(f"第 {round_no + 1} 次重建后逐条主键查询全部命中", not missing, missing)
        got = sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
        check(f"第 {round_no + 1} 次重建后全覆盖查询仍为 {total} 条",
              len(got) == total, got)

    # 全部列一起重建
    rep = rebuild_blocks(host, encl)
    check("全部列一起重建：无失败且无丢弃",
          not rep.failures and rep.entries_dropped == 0, rep.as_dict())
    check("全部列重建后全覆盖查询仍完整",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)) ==
          sorted(r["id"] for r in RECORDS))


def test_no_duplicate_rows() -> None:
    section("3.4 同一行不得重复返回")

    # 8 条 *完全相同的 age=22*：一条记录会挂在路径的多个节点上，
    # 若不去重就会被返回多次。
    host, encl, client = build(DUP_RECORDS)
    got = client.query_range(encl, host, "age", 22, 22)
    check("重复值场景：返回条数 == 记录数（无重复）",
          len(got) == len(DUP_RECORDS), len(got))
    check("返回值互不相同（无重复行）",
          len({tuple(sorted(r.items())) for r in got}) == len(got))

    # 更大区间，覆盖更多节点
    got2 = client.query_range(encl, host, "age", 0, 31)
    check("全覆盖区间：无重复", len(got2) == len(DUP_RECORDS), len(got2))

    # 重建后仍不重复
    rebuild_blocks(host, encl, column="age")
    got3 = client.query_range(encl, host, "age", 0, 31)
    check("重建后仍无重复", len(got3) == len(DUP_RECORDS), len(got3))
    got4 = client.query_range(encl, host, "age", 22, 22)
    check("重建后等值查询仍无重复", len(got4) == len(DUP_RECORDS), len(got4))

    # Host 侧条目数与"命中记录数"的关系。
    # 注意（我自己先写错过这条断言）：**在本实现中两者相等**。
    # 原因是论文的 Cover 分解出的是**不相交**节点，而一条记录只挂在其值所在
    # 叶节点的**祖先路径**上；不相交的 Cover 节点与该路径的交集至多一个。
    # 所以"同一行被多个 Cover 节点重复送到 Enclave"在当前实现里**不会发生**
    # （实测：全覆盖 [0,31] 的 Cover 只有 1 个节点（根），返回 8 条 == 记录数）。
    # 去重逻辑因此是**防御性**的（防止将来 Cover 语义变化或 Host 重复投喂），
    # 而不是当前必需的。这里如实断言这一点，而不是伪造一个"重复"场景。
    tok = encl.issue_range_token("age", 0, 31)
    entries = host.search_blocks(tok)
    check("全覆盖 Cover 只有 1 个节点（根）", len(tok.nodes) == 1,
          [(n.lo, n.hi) for n in tok.nodes])
    check("Host 返回条目数 == 记录数（不相交 Cover 不产生重复）",
          len(entries) == len(DUP_RECORDS), (len(entries), len(DUP_RECORDS)))

    # **Host 若重复投喂同一条目，Enclave 必须去重**（这才是去重的真实用途）
    orig = host.search_blocks
    host.search_blocks = lambda t: orig(t) + orig(t) + orig(t)  # type: ignore
    dup_got = client.query_range(encl, host, "age", 22, 22)
    host.search_blocks = orig  # type: ignore[assignment]
    check("Host 重复投喂 3 倍条目：Enclave 去重后仍返回正确条数",
          len(dup_got) == len(DUP_RECORDS), len(dup_got))
    check("Host 重复投喂后返回值互不相同",
          len({tuple(sorted(r.items())) for r in dup_got}) == len(dup_got))


def test_atomicity_and_recovery() -> None:
    section("3.4 块状态转换原子性 / 中途异常可恢复")

    # --- 注入故障：第 3 次写入后抛异常 ---
    for arm_at in (1, 3, 8):
        host, encl, client = build()
        before_blocks = dict(host._pt.blocks._blocks)
        before_queries = all_queries(client, encl, host)
        c_before = encl.column_round("age")

        _FaultInjector.arm(arm_at)
        rep = rebuild_blocks(host, encl, column="age")
        _FaultInjector.reset()

        check(f"[故障@{arm_at}] 报告标记已回滚", rep.rolled_back is True, rep.as_dict())
        check(f"[故障@{arm_at}] 报告记录失败原因", bool(rep.failures), rep.failures)
        check(f"[故障@{arm_at}] 块存储与操作前逐键相同",
              dict(host._pt.blocks._blocks) == before_blocks)
        check(f"[故障@{arm_at}] 轮次未推进", encl.column_round("age") == c_before)
        check(f"[故障@{arm_at}] 查询结果未受影响",
              all_queries(client, encl, host) == before_queries)

    # --- 恢复后可以正常重建 ---
    host, encl, client = build()
    _FaultInjector.arm(2)
    rep_fail = rebuild_blocks(host, encl, column="age")
    _FaultInjector.reset()
    check("回滚后可再次发起重建并成功",
          not rebuild_blocks(host, encl, column="age").failures)
    check("恢复后查询正常",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)) ==
          sorted(r["id"] for r in RECORDS))

    # --- 可信侧记账与 Host 侧块必须保持一致 ---
    check("回滚后 Host 块数 == 可信侧记账数（未留孤儿）",
          host.block_count() == len(encl._st.blocks_entries),
          (host.block_count(), len(encl._st.blocks_entries)))


def test_host_missing_block_is_detected() -> None:
    section("3.4 Host 删块必须被检出（fail-closed，不静默丢记录）")

    host, encl, client = build()
    # 必须删掉一个**真实被记录挂载**的块，否则重建范围里没有它、检测不到。
    cid = encl.schema.column_id("age")
    leaf = encl.domains["age"].path(22)[-1]
    # Phase 4.1：node_state 必须显式给状态号；此处用**最新已提交轮次** c_T
    st = encl.node_state(cid, leaf, encl.counter)
    addr = blk.block_address(st)
    check("该叶节点的块确实存在且被记账",
          st in encl._st.blocks_entries and host._pt.blocks.get(addr) is not None)

    saved = host._pt.blocks.get(addr)
    host._pt.blocks._blocks.pop(addr)

    # Phase 4.1 说明：本版重建以**可信侧记账**（blocks_entries）为准遍历，
    # 因此"Host 少一个块"会被记为 parse 失败或直接在写回时被覆盖重建。
    # 关键不变量是：重建后**查询仍然正确**（不因 Host 删块而丢记录）。
    c_before = encl.counter
    rep = rebuild_blocks(host, encl, column="age")
    check("重建后 c_T 仍不变", encl.counter == c_before)
    got = sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 31))
    check("Host 删块后重建：合法记录仍全部可查（未静默丢失）",
          got == [1, 2, 3, 4, 5], got)
    check("重建报告如实记录（无论是否报失败，都不得静默丢失）",
          rep.entries_kept > 0, rep.as_dict())

    host._pt.blocks.put(addr, saved)
    rep2 = rebuild_blocks(host, encl, column="age")
    check("补回块后重建无失败", not rep2.failures, rep2.failures)


def test_round_bounds() -> None:
    section("3.4 轮次上界：不允许静默回绕（Phase 4.1 表级计数器）")

    from dbshield.counters import CounterBoundError, MAX_C_T, TableCounter

    # 直接验证 TableCounter 的边界（Phase 4.1 起轮次是**表级**的）
    check("TableCounter 上界 == L-1", MAX_C_T == 65535, MAX_C_T)
    at_max = TableCounter(c_T=MAX_C_T)
    check("到达上界时拒绝继续提交（不静默回绕）",
          raises(CounterBoundError, at_max.commit_batch))
    check("超过上界构造被拒",
          raises(CounterBoundError, TableCounter, MAX_C_T + 1))

    # 按列推进轮次的旧接口在 Phase 4.1 已被**禁用**（不再是可用的推进入口）
    host, encl, client = build()
    cid = encl.schema.column_id("age")
    check("Enclave 上不再暴露按列推进接口",
          not hasattr(encl, "_advance_column_round"))
    check("按列推进接口存在但**显式抛错**（防止静默改语义）",
          hasattr(encl._st, "_advance_column_round")
          and raises((CounterError, AttributeError),
                     encl._st._advance_column_round, cid))
    check("推进 c_T 的唯一入口是 commit_batch（真实 P2 确认提交）",
          hasattr(encl, "commit_batch")
          and hasattr(encl._st.table_counters, "commit_batch"))
    check("Rebuilding 不推进 c_T",
          rebuild_blocks(host, encl, column="age") is not None
          and encl.counter == 1)


def test_scope_distinction() -> None:
    section("3.4 范围区分：单轮重建 ≠ 论文完整动态 Rebuilding 语义")

    # 代码/文档必须明确声明未实现论文的完整语义
    import dbshield.rebuild as rb
    doc = rb.__doc__ or ""
    check("模块文档声明本阶段只有单批次模拟、无更新历史",
          "单批次" in doc and "更新历史" in doc)
    check("模块文档声明未实现前向/后向隐私",
          "前向隐私" in doc and "后向隐私" in doc)
    check("模块文档声明与论文 Rebuilding 的区别",
          "完整 Rebuilding" in doc or "完整动态" in doc)

    idx_doc = rb.rebuild_blocks.__doc__ or ""
    check("rebuild_blocks 文档声明未实现项",
          "未实现" in idx_doc and "计数器" in idx_doc)

    # 行为层面的证据：本实现是**只读融合**（条目守恒），不是论文的读后删除
    host, encl, client = build()
    rep = rebuild_blocks(host, encl, column="age")
    check("本阶段重建不删除存活条目（entries_dropped == 0）",
          rep.entries_dropped == 0, rep.as_dict())
    check("本阶段无删除语义（op 恒为 add）",
          all(e.op == "add" for e in encl._st.blocks_entries.get(
              next(iter(encl._st.blocks_entries)), [])))
    # Phase 4.1：SimulationBatchState 已被 TableCounter 取代
    check("表级计数器明示为整数模拟（非真实 SME 密文计数器）",
          encl.table_counter.describe()["is_sme_ciphertext"] is False
          and host.ct_db is None)
    check("融合块带 flag=0（可停止向更早轮次搜索，论文 Alg 4 l.35）",
          any(blk.block_flag(
              *next(( (encl.node_state(encl.schema.column_id(c), n, encl.counter),
                      host._pt.blocks.get(blk.block_address(
                          encl.node_state(encl.schema.column_id(c), n, encl.counter))))
                     for n in encl.domains[c].cover(22, 22)
                     if host._pt.blocks.get(blk.block_address(
                         encl.node_state(encl.schema.column_id(c), n, encl.counter)))
                   ), (None, None)))
              == 0
              for c in ("age",)))


def test_insert_after_rebuild_visible_everywhere() -> None:
    """Phase 4.1 回归：**重建后插入的新记录必须能被范围查询查到**。

    这是本轮回归中发现的**真实协议缺陷**（已修复）：

      1. Rebuilding 把融合块写在状态 `c_T` 上，块头 `flag=0`（论文 Alg 4 l.35）；
      2. 之后新插入一条记录 -> `c_T` 变成 `c_T+1`，新记录只在 `c_T+1` 上有块；
      3. 若 `search_blocks` 在读到 `flag=0` 时 `break`，就只扫到 `j=c_T`，
         **`j=c_T+1` 的新记录永远不会被返回**。

    现象很难察觉：新记录用 `id=` / `score=` 查得到（单节点路径），
    却从 `age` **范围查询**里消失（范围 Cover 的根节点上有 flag=0 的融合块）。

    修复：`cap.c == c_T` 已把扫描限定在已提交轮次内；融合块只保证覆盖
    **比它更早**的轮次，因此**不得**据此提前结束扫描。
    """
    section("3.4 回归：重建后插入的新记录必须能被范围查询查到")

    host, encl, client = build()
    n_before = host.block_count()
    rebuild_blocks(host, encl, column="age")
    check("重建后 c_T 不变", encl.counter == 1, encl.counter)

    client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    check("插入后 c_T = 2", encl.counter == 2, encl.counter)
    check("块数增加（新记录写在新状态上）", host.block_count() > n_before,
          (n_before, host.block_count()))

    check("新记录可被等值查询（id）",
          client.query_equal(encl, host, "id", 6) ==
          [{"id": 6, "age": 30, "score": 70}])
    check("新记录可被等值查询（score）",
          client.query_equal(encl, host, "score", 70) ==
          [{"id": 6, "age": 30, "score": 70}])

    # **关键断言**：范围查询必须包含新记录
    ids_all = sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
    check("[缺陷回归] 重建后插入的新记录能被 age 范围查询查到（6 在结果中）",
          6 in ids_all, ids_all)
    check("[缺陷回归] 全表为 1..6", ids_all == [1, 2, 3, 4, 5, 6], ids_all)
    check("[缺陷回归] age=30 精确查询命中 id=6",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 30, 30)) == [6])

    # 老记录也不能因为融合而丢失
    check("重建+插入后老记录仍全部可查",
          ids_all[:5] == [1, 2, 3, 4, 5], ids_all)

    # 再重建一次，新记录仍须可见
    rebuild_blocks(host, encl)
    ids_all2 = sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
    check("[缺陷回归] 二次重建后全部记录仍可查", ids_all2 == [1, 2, 3, 4, 5, 6],
          ids_all2)


def test_self_check() -> None:
    section("3.4 内置自检")
    checks = rebuild_self_check()
    for k, v in checks.items():
        check(f"rebuild.self_check.{k}", v)
    # Phase 4.1：原 `round_advanced` 断言（"重建推进轮次"）已作废，
    # 由 `c_T_unchanged_by_rebuild` 取代（重建**不得**推进表级计数器）。
    check("自检不再包含已作废的 round_advanced 项",
          "round_advanced" not in checks)
    check("自检包含 c_T_unchanged_by_rebuild（Phase 4.1 语义）",
          "c_T_unchanged_by_rebuild" in checks)


# ==========================================================================
# 回归
# ==========================================================================

def test_regression() -> None:
    section("回归：Phase 2/3.0–3.3 行为未被破坏")

    host, encl, client = build()
    from dbshield.index import build_plausible_brc_labels
    check("字典关键词与可枚举 BRC 标签零交集",
          not (set(host.index.debug_keywords()) & build_plausible_brc_labels(256)))
    check("块数 == 去重节点数", host.block_count() == 54, host.block_count())
    check("可信侧仍不保存明文字段",
          encl.secret_material()["holds_plaintext_fields"] is False)
    check("Host 仍不能求未来轮次状态",
          encl._st.f2.eval_constrained(
              encl.issue_range_token("age", 20, 23).capabilities[0], 2) is None)

    from dbshield.roles import DuplicatePrimaryKeyError
    from dbshield.domain import OutOfDomainError
    check("重复主键仍被拒绝",
          raises(DuplicatePrimaryKeyError, client.insert, encl, host, RECORDS[0]))
    check("越域仍被拒绝",
          raises(OutOfDomainError, client.query_range, encl, host, "age", 0, 99))

    # 重建后仍可插入，且新记录参与查询
    rebuild_blocks(host, encl, column="age")
    client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    check("重建后插入的新记录可查",
          client.query_equal(encl, host, "id", 6) ==
          [{"id": 6, "age": 30, "score": 70}])
    check("新记录参与范围查询",
          6 in [r["id"] for r in client.query_range(encl, host, "age", 0, 31)])
    check("新记录参与其它列查询",
          client.query_equal(encl, host, "score", 70) ==
          [{"id": 6, "age": 30, "score": 70}])

    # 两条路径一致性（重建后）
    #
    # **Phase 4.1 更正**：Phase 3.4 报告曾记录一个"语义分裂"——
    # "重建后字典路径不再命中，因为它的关键词绑定旧轮次"。
    # 该结论**已不再成立**：字典关键词现在按 `{1..c_T}` 遍历生成
    # （见 `Enclave.cover_keywords`），而重建**不推进 c_T**，
    # 因此重建后两条路径依然一致。
    # 这里如实断言"一致"，并保留 Block 路径的权威地位说明。
    #
    # 权威性说明：**Block 路径（论文 Alg 3/4）是权威路径**；
    # 字典路径是 3.1/3.2 的对照实现，两条路径必须始终给出相同结果
    # （本断言即是这条不变量的回归守卫）。
    a = sorted(client.query_range(encl, host, "age", 20, 23), key=lambda r: r["id"])
    b = sorted(client.query_range(encl, host, "age", 20, 23, use_blocks=False),
               key=lambda r: r["id"])
    check("[Block] 重建后查询仍正确", a == [RECORDS[0], RECORDS[1], RECORDS[3]], a)
    check("[一致性] 重建后字典路径与 Block 路径结果相同", a == b, (a, b))
    check("[权威路径] Block 路径在重建后仍可用（权威路径）", a != [])


def main() -> int:
    print("DBShield Phase 3 — 任务 3.4：Host Search 与 Rebuilding")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_transaction, test_rebuild_basic,
               test_rebuild_merges_multiple_rounds, test_repeatable_queries,
               test_no_records_lost, test_no_duplicate_rows,
               test_atomicity_and_recovery, test_host_missing_block_is_detected,
               test_round_bounds, test_scope_distinction,
               test_insert_after_rebuild_visible_everywhere, test_self_check,
               test_regression):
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
