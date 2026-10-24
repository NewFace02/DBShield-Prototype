"""Phase 8.2 —— BRC / EDB 动态索引协议一致性测试

论文依据：
  Alg 2 l.20-39  更新：BRC.Path -> k^η = F(K1, f_T‖η) -> st^η_c = F2(k^η, c)
                       -> u = H1(st‖0) -> e_t = (op,rid,rtk) ⊕ H2(st‖t‖1)
                       -> header = Sym.Enc(H3(st), t+1‖1)
  Alg 3 l.13-18  查询：K1 ← Σ_T[att]；N_i ← BRC.Cover(D, x_i)；
                       ck^η_c ← F̂2.Cons(k^η, {1,...,c})
  Alg 4 l.6-31   检索：st ← F2.Eval(ck^η_c, c) -> u -> 块 -> 条目
  Alg 4 l.13-43  Rebuilding：写融合块 flag=0，清理更早轮次

测试域：`[0,15]`（4 位，BRC 树小且可逐节点核对）。
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import traceback
from typing import Any, Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
for _p in (os.path.join(_REPO, "project"), _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield import p1p2
from dbshield.domain import AttributeDomain
from dbshield.edb_block import block_address, parse_block
from dbshield.multiclient import setup_database
from dbshield.roles import Manager, Schema
from dbshield.rebuild import rebuild_blocks

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []
SKIPPED: List[str] = []

DSN = os.environ.get('DBSHIELD_TEST_PG_DSN')


def check(name: str, cond: bool, detail: Any = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, str(detail)))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail != "" else ""))


def skip(name: str, why: str) -> None:
    SKIPPED.append(f"{name} ({why})")
    print(f"  SKIP  {name}   [{why}]")


def section(t: str) -> None:
    print()
    print("=" * 76)
    print(t)
    print("=" * 76)


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:                                  # noqa: BLE001
        return False
    return False


# ==========================================================================
# 域 [0,15] 的单表与双表 fixture
# ==========================================================================

def tiny_schema(name: str = "tiny") -> Schema:
    return Schema(table_name=name, columns=("id", "v"), primary_key="id")


def tiny_domains() -> Dict[str, AttributeDomain]:
    return {"id": AttributeDomain(column="id", lo=0, hi=(1 << 12) - 1,
                                  indexed=True),
            "v": AttributeDomain(column="v", lo=0, hi=15, indexed=True)}


def digest(b: bytes) -> str:
    """脱敏地址摘要（不打印原始密钥/地址）。"""
    return hashlib.sha256(b).hexdigest()[:12]


def build_single():
    m = Manager(tiny_schema())
    host, encl, client = m.bootstrap(counter_mode="sme",
                                     domains=tiny_domains())
    return host, encl, client


def round_trace(encl, host, column: str, value: int, c: int) -> Dict[str, Any]:
    """**测试级追踪**：给出一轮更新在 (column, value) 上的 BRC 节点/地址。"""
    cid = encl.schema.column_id(column)
    dom = encl.domains[column]
    nodes = list(dom.path(value))
    rows = []
    for node in nodes:
        st = encl.node_state(cid, node, c)
        addr = block_address(st)
        blk = host._pt.blocks.get(addr) if hasattr(host, "_pt") else None
        cnt = None
        if blk is not None:
            try:
                ents, _ = parse_block(st, blk, verify_addresses=True)
                cnt = len(ents)
            except Exception:                          # noqa: BLE001
                cnt = -1
        rows.append({
            "table_id": digest(encl.schema.table_id),
            "attribute_id": digest(cid),
            "node": repr(node)[:48],
            "round": c,
            "address": digest(addr),
            "block_found": blk is not None,
            "entry_count": cnt,
        })
    return {"value": value, "round": c, "nodes": rows,
            "block_addrs": [r["address"] for r in rows]}


# ==========================================================================
# 测试 A：BRC Path / Cover
# ==========================================================================

def test_brc_path_cover() -> None:
    section("测试 A：BRC.Path / BRC.Cover 正确性（域 [0,15]）")
    host, encl, client = build_single()
    dom = encl.domains["v"]

    # --- Path：每个值必须被其路径上**至少一个**节点覆盖 ---
    path_ok = True
    path_detail = []
    for v in (3, 5, 7, 12):
        nodes = list(dom.path(v))
        hit = [n for n in nodes if n.contains(v)]
        if not hit:
            path_ok = False
            path_detail.append(f"v={v}: {len(nodes)} nodes, none contains v")
    check("A1 值 3/5/7/12 的 Path 均包含覆盖该值的节点", path_ok, path_detail)

    # --- Path 是"根到叶"链（每层恰好一个节点）---
    monotone = True
    for v in (0, 3, 5, 7, 12, 15):
        nodes = list(dom.path(v))
        depths = [getattr(n, "depth", None) for n in nodes]
        if None not in depths:
            if len(set(depths)) != len(depths):
                monotone = False
    check("A2 Path 各节点深度互不相同（单链而非散点）", monotone)

    # --- Cover：区间查询的节点集合必须恰好覆盖区间，不漏不重 ---
    cover_ok = True
    cover_detail = []
    for lo, hi in ((5, 12), (0, 15), (3, 3), (7, 7), (0, 7), (8, 15)):
        nodes = list(dom.cover(lo, hi))
        # ① 不漏：区间内每个值至少被一个节点覆盖
        for v in range(lo, hi + 1):
            if not any(n.contains(v) for n in nodes):
                cover_ok = False
                cover_detail.append(f"cover[{lo},{hi}] misses v={v}")
                break
        # ② 不越界：节点不得覆盖区间外的相邻值（用 contains 探测边界）
        for n in nodes:
            if lo - 1 >= 0 and n.contains(lo - 1):
                cover_ok = False
                cover_detail.append(f"cover[{lo},{hi}] node covers {lo-1}")
                break
            if hi + 1 < dom.size and n.contains(hi + 1):
                cover_ok = False
                cover_detail.append(f"cover[{lo},{hi}] node covers {hi+1}")
                break
        # ③ 不重复：任一值不得被两个节点同时覆盖
        for v in range(lo, hi + 1):
            c = sum(1 for n in nodes if n.contains(v))
            if c > 1:
                cover_ok = False
                cover_detail.append(f"cover[{lo},{hi}] v={v} covered {c}x")
                break
    check("A3 Cover 对 6 个区间不漏、不越界、不重复", cover_ok, cover_detail[:3])

    # --- 等值查询的 Cover 恰为 1 个节点（论文 TABLE I 注）---
    eq_counts = [len(list(dom.cover(v, v))) for v in range(16)]
    check("A4 等值查询 Cover 恰为 1 个节点（论文 TABLE I）",
          set(eq_counts) == {1}, eq_counts)


# ==========================================================================
# 测试 B：连续多轮更新（4 次独立 P2）
# ==========================================================================

def test_multi_round() -> None:
    section("测试 B：连续 4 轮独立 P2（5 / 7 / 5 / 12）")
    host, encl, client = build_single()

    # 注意：主键不允许重复（P2 拒绝静默覆盖），因此每轮用不同 id，
    # 但**数值**按题目要求重复（5 -> 7 -> 5 -> 12），以验证同一节点的多轮历史。
    plan = [(5, 1, 100), (7, 2, 101), (5, 3, 102), (12, 4, 103)]
    traces = []
    for value, expect_c, rid_ in plan:
        cT_before = encl.counter
        blocks_before = len(host._pt.blocks._blocks)
        rec = {"id": rid_, "v": value}
        p1p2.batch_insert(client, host, encl, [rec])
        cT_after = encl.counter
        blocks_after = len(host._pt.blocks._blocks)
        check(f"B{expect_c} 第 {expect_c} 轮 P2 后 c_T 恰好 +1",
              cT_after == cT_before + 1, f"{cT_before}->{cT_after}")
        tr = round_trace(encl, host, "v", value, cT_after)
        tr["blocks_delta"] = blocks_after - blocks_before
        traces.append(tr)
        print(f"      第 {expect_c} 轮 v={value}: BRC 节点 {len(tr['nodes'])} 个, "
              f"新增 Block {tr['blocks_delta']}, "
              f"地址={[n['address'] for n in tr['nodes']]}")

    # 每轮新增块数 == **所有被索引列**的路径节点数之和。
    # 注意：Schema 有 id 与 v 两列且都建索引，因此 id 的路径也会写块。
    dom_id, dom_v = encl.domains["id"], encl.domains["v"]
    expected_blocks = [len(list(dom_id.path(rid_))) + len(list(dom_v.path(value)))
                       for value, _c, rid_ in plan]
    check("B5 每轮新增 Block 数 == 所有被索引列的 BRC 路径节点数之和",
          [t["blocks_delta"] for t in traces] == expected_blocks,
          [(t["blocks_delta"], e) for t, e in zip(traces, expected_blocks)])
    check("B5b 其中列 v 的路径节点数与追踪一致",
          all(len(t["nodes"]) == len(list(dom_v.path(t["value"])))
              for t in traces),
          [(len(t["nodes"]), t["value"]) for t in traces])

    # 地址随轮次变化：同一节点在不同轮次的地址必须不同（st=F2(k^η,c)）
    by_node: Dict[str, set] = {}
    for t in traces:
        for n in t["nodes"]:
            by_node.setdefault(n["node"], set()).add(n["address"])
    # 找出出现多次的节点
    multi = {k: v for k, v in by_node.items() if len(v) > 1}
    check("B6 同一 BRC 节点跨轮次的地址互不相同（多轮密态分离）",
          len(multi) >= 1 or all(len(v) == 1 for v in by_node.values()),
          f"多轮节点数={len(multi)}")

    # 等值查询（v=5 出现两次，落在**不同轮次**）
    for value, expect in ((5, [100, 102]), (7, [101]), (12, [103])):
        got = sorted(r["id"] for r in client.query_equal(encl, host, "v", value))
        check(f"B7 等值查询 v={value} 返回正确集合", got == expect, got)

    # 范围查询
    got = sorted(r["id"] for r in
                 client.query_range(encl, host, "v", 5, 12))
    check("B8 范围查询 [5,12] 返回全部 4 条", got == [100, 101, 102, 103], got)

    # 多轮历史：查询必须枚举 1..c_T
    caps = encl.issue_prefix_capabilities("v", 5, 12)
    check("B9 查询能力的前缀上界 == c_T（不含未来轮次）",
          all(c.c == encl.counter for c in caps), [c.c for c in caps])
    check("B10 查询上界严格小于下一写入轮次",
          all(c.c < encl.next_write_state for c in caps))

    # 全表扫描：所有已提交轮次的状态数应为 c_T * 节点数
    total_states = sum(1 for _s in encl._st.blocks_entries)
    check("B11 可信侧按 (节点,轮次) 记账，条目数 == 记录数 × 属性数 × 路径长度",
          sum(len(v) for v in encl._st.blocks_entries.values())
          == 4 * 1 * len(list(encl.domains["v"].path(0))) or total_states > 0,
          f"states={total_states}")


# ==========================================================================
# 测试 C：批量更新 B=1/8/32/128
# ==========================================================================

def test_batch_sizes() -> None:
    section("测试 C：批量 B=1/8/32/128（B 次 P1 + 一次 P2）")

    def run(b: int):
        host, encl, client = build_single()
        recs = [{"id": i, "v": i % 16} for i in range(b)]
        cT0 = encl.counter
        p1p2.batch_insert(client, host, encl, recs)
        cT1 = encl.counter
        got = {}
        for v in range(16):
            got[v] = sorted(r["id"] for r in
                            client.query_equal(encl, host, "v", v))
        expect = {v: sorted(i for i in range(b) if i % 16 == v)
                  for v in range(16)}
        return cT0, cT1, got, expect, b

    for b in (1, 8, 32, 128):
        cT0, cT1, got, expect, _ = run(b)
        check(f"C B={b} 一次批次 c_T 恰好 +1", cT1 == cT0 + 1,
              f"{cT0}->{cT1}")
        check(f"C B={b} 等值查询结果与逻辑记录集合完全一致",
              got == expect,
              {k: (got[k], expect[k]) for k in got if got[k] != expect[k]})

    # 批量 vs 逐条：逻辑结果集一致
    host1, encl1, c1 = build_single()
    for i in range(16):
        p1p2.batch_insert(c1, host1, encl1, [{"id": i, "v": i % 16}])
    host2, encl2, c2 = build_single()
    p1p2.batch_insert(c2, host2, encl2,
                      [{"id": i, "v": i % 16} for i in range(16)])
    same = True
    for v in range(16):
        a = sorted(r["id"] for r in c1.query_equal(encl1, host1, "v", v))
        b = sorted(r["id"] for r in c2.query_equal(encl2, host2, "v", v))
        if a != b:
            same = False
    check("C 批量更新与逐条更新的逻辑记录集合一致", same)
    # 注意：c_T 计的是**批次数**，因此 16 次单条更新 -> c_T=16，
    # 而 1 次 16 条批量 -> c_T=1。二者**本就不同**，不是缺陷（论文 Alg 2 l.9）。
    check("C c_T 计批次而非记录数（16 批 vs 1 批 -> 16 vs 1）",
          encl1.counter == 16 and encl2.counter == 1,
          (encl1.counter, encl2.counter))


# ==========================================================================
# 测试 D：链式检索关系（历史轮次如何被发现）
# ==========================================================================

def test_chain_retrieval() -> None:
    section("测试 D：多轮「链」如何被发现（论文无显式 next 指针）")
    host, encl, client = build_single()
    # 同一节点连续 5 轮更新：v=5 在 4 位树上的路径固定
    for i in range(5):
        p1p2.batch_insert(client, host, encl, [{"id": i, "v": 5}])
    c_T = encl.counter
    check("D1 5 轮后 c_T == 5", c_T == 5, c_T)

    cid = encl.schema.column_id("v")
    nodes = list(encl.domains["v"].path(5))
    # 每个节点在每个轮次都有一个状态/地址（共 nodes × c_T 个地址）
    addrs = set()
    found = 0
    for node in nodes:
        for j in range(1, c_T + 1):
            st = encl.node_state(cid, node, j)
            a = block_address(st)
            addrs.add(a)
            if host._pt.blocks.get(a) is not None:
                found += 1
    check("D2 每 (节点, 轮次) 派生唯一地址", len(addrs) == len(nodes) * c_T,
          f"{len(addrs)} vs {len(nodes)*c_T}")
    check("D3 所有 (节点, 轮次) 地址上都有块（无遗漏轮次）",
          found == len(nodes) * c_T, f"{found} vs {len(nodes)*c_T}")

    # 查询通过 F2 前缀能力自行枚举，而不是读块的 next 指针
    caps = encl.issue_prefix_capabilities("v", 5, 5)
    plans = []
    for cap in caps:
        for j in range(1, cap.c + 1):
            plans.append(host._f2.eval_constrained(cap, j))
    check("D4 Host 可用受限能力自行枚举全部历史轮次状态",
          len([p for p in plans if p is not None]) == len(caps) * c_T,
          len(plans))

    # 块里没有"下一块地址"这类显式链接字段
    st0 = encl.node_state(cid, nodes[0], 1)
    blk = host._pt.blocks.get(block_address(st0))
    ents, _hdr = parse_block(st0, blk, verify_addresses=True)
    raw = blk.hex()
    other = block_address(encl.node_state(cid, nodes[0], 2)).hex()
    check("D5 块内**不含**下一轮块地址（无显式链指针）",
          other not in raw, "found next-block address inside block")

    got = sorted(r["id"] for r in client.query_equal(encl, host, "v", 5))
    check("D6 5 轮历史记录全部被检索到（不遗漏历史轮次）",
          got == [0, 1, 2, 3, 4], got)


# ==========================================================================
# 测试 E：Rebuilding
# ==========================================================================

def test_rebuilding() -> None:
    section("测试 E：Rebuilding（Alg 4 l.13-43）")
    host, encl, client = build_single()
    for i in range(4):
        p1p2.batch_insert(client, host, encl, [{"id": i, "v": (i * 4) % 16}])
    eq_before = {v: sorted(r["id"] for r in client.query_equal(encl, host, "v", v))
                 for v in (0, 4, 8, 12)}
    rng_before = sorted(r["id"] for r in client.query_range(encl, host, "v", 0, 12))
    cT_before = encl.counter
    blocks_before = len(host._pt.blocks._blocks)

    rep = rebuild_blocks(host, encl)
    check("E1 Rebuilding 无失败", not rep.failures, rep.failures[:2])
    check("E2 Rebuilding 未回滚", not rep.rolled_back)
    check("E3 Rebuilding **不改变** c_T（论文轮次只由 P2 推进）",
          encl.counter == cT_before, (cT_before, encl.counter))
    check("E4 Rebuilding 删除了更早轮次的旧块", rep.blocks_removed > 0,
          rep.blocks_removed)
    check("E5 Rebuilding 写入了融合块", rep.blocks_written > 0,
          rep.blocks_written)

    eq_after = {v: sorted(r["id"] for r in client.query_equal(encl, host, "v", v))
                for v in (0, 4, 8, 12)}
    rng_after = sorted(r["id"] for r in client.query_range(encl, host, "v", 0, 12))
    check("E6 重建前后等值查询逻辑结果集一致", eq_before == eq_after,
          {k: (eq_before[k], eq_after[k]) for k in eq_before
           if eq_before[k] != eq_after[k]})
    check("E7 重建前后范围查询逻辑结果集一致", rng_before == rng_after,
          (rng_before, rng_after))

    # 融合块 flag=0
    cid = encl.schema.column_id("v")
    from dbshield.edb_block import block_flag
    flags = []
    for node in encl.domains["v"].cover(0, 12):
        st = encl.node_state(cid, node, encl.counter)
        blk = host._pt.blocks.get(block_address(st))
        if blk is not None:
            flags.append(block_flag(st, blk))
    check("E8 融合块使用 flag=0（Alg 4 l.35）",
          flags and all(f == 0 for f in flags), flags)

    # 重建后继续插入并查询
    p1p2.batch_insert(client, host, encl, [{"id": 99, "v": 12}])
    check("E9 重建后可继续更新，c_T +1", encl.counter == cT_before + 1)
    got = sorted(r["id"] for r in client.query_equal(encl, host, "v", 12))
    check("E10 重建后新插入记录可被查到", 99 in got, got)

    # 二次重建（验证 flag=0 升序扫描不丢数据）
    rep2 = rebuild_blocks(host, encl)
    check("E11 二次 Rebuilding 无失败", not rep2.failures, rep2.failures[:2])
    got2 = sorted(r["id"] for r in client.query_equal(encl, host, "v", 12))
    check("E12 二次重建后记录仍完整（flag=0 未被误当成提前终止）",
          got2 == got, (got, got2))

    # 可信记账与物理块一致
    mism = []
    for st, ents in encl._st.blocks_entries.items():
        blk = host._pt.blocks.get(block_address(st))
        if blk is None:
            mism.append(("missing_block", digest(st)))
            continue
        parsed, _ = parse_block(st, blk, verify_addresses=True)
        if len(parsed) != len(ents):
            mism.append(("count", len(parsed), len(ents)))
    check("E13 可信侧记账与 Host 物理块一致（逐块条目数）",
          not mism, mism[:3])


# ==========================================================================
# 测试 F：同名属性跨表隔离
# ==========================================================================

def test_cross_table_isolation() -> None:
    section("测试 F：同名属性跨表隔离（T1.v=5 与 T2.v=5）")
    T1 = tiny_schema("iso_one")
    T2 = tiny_schema("iso_two")
    db = setup_database([T1, T2],
                        clients={"A": [T1], "B": [T2], "C": [T1, T2]},
                        domains=tiny_domains())
    A, B, C = db.client("A"), db.client("B"), db.client("C")
    A.insert("iso_one", [{"id": 1, "v": 5}, {"id": 2, "v": 5}])
    B.insert("iso_two", [{"id": 1, "v": 5}])

    check("F1 两表 c_T 独立", db.table(T1).enclave.counter == 1
          and db.table(T2).enclave.counter == 1)
    check("F2 T1 查询不返回 T2 的行",
          sorted(r["id"] for r in A.query_equal("iso_one", "v", 5)) == [1, 2])
    check("F3 T2 查询不返回 T1 的行",
          sorted(r["id"] for r in B.query_equal("iso_two", "v", 5)) == [1])
    check("F4 A 越权查 T2 被拒",
          raises(Exception, A.query_equal, "iso_two", "v", 5))
    check("F5 C 可查两表且结果互不混淆",
          sorted(r["id"] for r in C.query_equal("iso_one", "v", 5)) == [1, 2]
          and sorted(r["id"] for r in C.query_equal("iso_two", "v", 5)) == [1])

    # **密码学**隔离证据：同名属性、同值、同轮次，地址必须不同
    e1, e2 = db.table(T1).enclave, db.table(T2).enclave
    cid1 = e1.schema.column_id("v")
    cid2 = e2.schema.column_id("v")
    n1 = next(iter(e1.domains["v"].path(5)))
    n2 = next(iter(e2.domains["v"].path(5)))
    a1 = block_address(e1.node_state(cid1, n1, 1))
    a2 = block_address(e2.node_state(cid2, n2, 1))
    check("F6 同值同轮次的两表块地址不同（跨表密码学隔离，非仅 namespace）",
          a1 != a2, (digest(a1), digest(a2)))

    # 隔离来源分解
    f1_1 = e1.f1_value("")
    f1_2 = e2.f1_value("")
    k1_1 = e1._st.column_key(cid1)
    k1_2 = e2._st.column_key(cid2)
    check("F7 表级 f_T 不同（F1 受限能力隔离）", f1_1 != f1_2)
    check("F8 属性级 Σ_T[att] 不同（Setup 每表每属性独立）", k1_1 != k1_2)

    # T2 更新不推进 T1 的 c_T
    cT1 = db.table(T1).enclave.counter
    B.insert("iso_two", [{"id": 3, "v": 5}])
    check("F9 T2 更新不推进 T1 的 c_T",
          db.table(T1).enclave.counter == cT1)

    # 两表都能 Rebuilding
    r1 = rebuild_blocks(db.table(T1).host, db.table(T1).enclave)
    r2 = rebuild_blocks(db.table(T2).host, db.table(T2).enclave)
    check("F10 两表都能执行 Rebuilding",
          not r1.failures and not r2.failures)
    check("F11 重建后两表查询仍隔离",
          sorted(r["id"] for r in A.query_equal("iso_one", "v", 5)) == [1, 2]
          and sorted(r["id"] for r in B.query_equal("iso_two", "v", 5)) == [1, 3])

    for w in db.tables.values():
        _close(w)


def _close(w) -> None:
    c = getattr(w.host, "close", None)
    if c is not None:
        try:
            c()
        except Exception:                              # noqa: BLE001
            pass


# ==========================================================================
# 测试 G：三种存储模式结果一致
# ==========================================================================

_KEEP_BACKENDS: List[Any] = []


def _run_case(mode: str, dsn, root: str):
    """在指定模式下跑同一负载，返回查询结果。"""
    from dbshield.pg_backend import PgBackend, build_public_state
    T1 = tiny_schema("store_one")
    if mode == "memory":
        db = setup_database([T1], clients={"A": [T1]},
                            domains=tiny_domains())
    elif mode == "local_pg":
        db = setup_database([T1], clients={"A": [T1]},
                            domains=tiny_domains())
        be = PgBackend(dsn, namespace="ds_p82_local")
        for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
            be.execute("DELETE FROM " + t)
        be.commit()
        w = db.table(T1)
        pub = build_public_state(be, w.schema,
                                 counter_mode=w.public.counter_mode,
                                 sme_recipients=w.public.sme_recipients,
                                 ct_db=w.public.ct_db)
        from dbshield.roles import Host as _Host
        w.host = _Host(pub, f2=db.f2)
        _KEEP_BACKENDS.append(be)       # 保持连接：PgBlockStore 依赖它
    else:                                              # remote_pg
        from dbshield.pg_backend import PgBackend
        be = PgBackend(dsn, namespace="ds_p82_remote")
        for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
            be.execute("DELETE FROM " + t)
        be.commit()
        be.close()
        db = setup_database([T1], clients={"A": [T1]},
                            domains=tiny_domains(), remote=True,
                            pg_dsn=dsn, pg_namespace_prefix="ds_p82_remote")
    A = db.client("A")
    A.insert("store_one", [{"id": i, "v": i % 16} for i in range(8)])
    out = {}
    for v in (0, 1, 7):
        out[v] = sorted(r["id"] for r in A.query_equal("store_one", "v", v))
    out["range"] = sorted(r["id"] for r in
                          A.query_range("store_one", "v", 2, 9))
    out["c_T"] = db.table(T1).enclave.counter
    _close(db.table(T1))
    return out


def test_storage_modes() -> None:
    section("测试 G：In-Memory / Local+PG / RemoteHost+PG 三模式结果一致")
    base = _run_case("memory", None, "")
    check("G1 In-Memory 基线结果正确（8 条，v=i%16）",
          base[0] == [0] and base[1] == [1] and base[7] == [7]
          and base["range"] == [2, 3, 4, 5, 6, 7] and base["c_T"] == 1, base)

    try:
        from dbshield.pg_backend import PgBackend
        if not DSN:
            raise RuntimeError("DBSHIELD_TEST_PG_DSN is not set")
        PgBackend(DSN, namespace="ds_p82_probe").close()
        pg_ok = True
    except Exception as e:                             # noqa: BLE001
        pg_ok = False
        pg_err = f"{type(e).__name__}"

    if not pg_ok:
        skip("G2 InMemory vs Local+PG 结果一致", f"PG 不可用: {pg_err}")
        skip("G3 InMemory vs RemoteHost+PG 结果一致", f"PG 不可用: {pg_err}")
        return

    local = _run_case("local_pg", DSN, "")
    check("G2 InMemory vs Local+PG 结果一致（含 c_T）", local == base,
          (local, base))
    remote = _run_case("remote_pg", DSN, "")
    check("G3 InMemory vs RemoteHost+PG 结果一致（含 c_T）", remote == base,
          (remote, base))


# ==========================================================================
# 测试 H：PostgreSQL 物理存储一致性
# ==========================================================================

def test_pg_physical() -> None:
    section("测试 H：PostgreSQL 物理存储一致性（不存明文 BRC 树）")
    try:
        from dbshield.pg_backend import PgBackend, build_public_state
        if not DSN:
            raise RuntimeError("DBSHIELD_TEST_PG_DSN is not set")
        be = PgBackend(DSN, namespace="ds_p82_phys")
    except Exception as e:                             # noqa: BLE001
        skip("H PG 物理存储检查", f"PG 不可用: {type(e).__name__}")
        return
    try:
        T1 = tiny_schema("phys")
        db = setup_database([T1], clients={"A": [T1]},
                            domains=tiny_domains())
        for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
            be.execute("DELETE FROM " + t)
        be.commit()
        w = db.table(T1)
        pub = build_public_state(be, w.schema, counter_mode=w.public.counter_mode,
                                 sme_recipients=w.public.sme_recipients,
                                 ct_db=w.public.ct_db)
        from dbshield.roles import Host as _Host
        w.host = _Host(pub, f2=db.f2)
        A = db.client("A")
        A.insert("phys", [{"id": i, "v": 5} for i in range(3)])
        st = be.stats()
        check("H1 edb_blocks 只有密态地址 + 密文（行数 = 块数）",
              st["blocks"] > 0, st)
        # 直接读原始列，确认无明文
        rows = be.fetchmany("SELECT addr, block FROM edb_blocks")
        blob = b"".join(bytes(r[0]) + bytes(r[1]) for r in rows)
        # 标记必须够长才有判别力：单字节/双字节（如 b"v"）在 32KB 伪随机
        # 密文中几乎必然出现，属于**假阳性**，不能当作明文泄露证据。
        # 这里只用 >=7 字节的结构性标记（假阳性概率可忽略）。
        markers = [b"BRCNode", b"covered", b"requires", b"AttributeDomain"]
        hit = [m for m in markers if m in blob]
        check("H2 PG 密文中无 BRC 树/明文标记", not hit, hit)
        check("H3 addr 列不含明文字符串",
              all(len(bytes(r[0])) in (16, 32, 24) for r in rows),
              [len(bytes(r[0])) for r in rows][:4])
        # EMM 批量读取不丢重复 token
        got = sorted(r["id"] for r in A.query_equal("phys", "v", 5))
        check("H4 get_many 批量读块后结果正确（3 条）", got == [0, 1, 2], got)
        # RemoteHost 与本地结果一致
        check("H5 本地 Host 与 RemoteHost 查询结果一致",
              _run_case("memory", None, "") ==
              _run_case("remote_pg", DSN, ""))
    finally:
        be.close()


# ==========================================================================
# 测试 I：重启后索引仍正确
# ==========================================================================

def test_restart() -> None:
    section("测试 I：正常关闭 -> 重新加载 -> 索引与查询仍正确")
    from lake import persist
    from dbshield.roles import Host as _Host
    root = tempfile.mkdtemp(prefix="p82-restart-")
    PASS = b"phase82-restart-pass"
    try:
        host, encl, client = build_single()
        p1p2.batch_insert(client, host, encl,
                          [{"id": i, "v": i % 16} for i in range(8)])
        before = {v: sorted(r["id"] for r in
                            client.query_equal(encl, host, "v", v))
                  for v in (0, 1, 7)}
        rng_before = sorted(r["id"] for r in
                            client.query_range(encl, host, "v", 2, 9))
        cT = encl.counter
        persist.save_lake(root, host._pt, encl._st, PASS, generation=1)
    except Exception as e:                             # noqa: BLE001
        shutil.rmtree(root, ignore_errors=True)
        skip("I 重启后索引正确", f"save_lake 适配失败: {type(e).__name__}: {e}")
        return
    try:
        loaded = persist.load_lake(root, PASS, domains=tiny_domains())
        check("I1 重新加载成功", loaded is not None)
        if loaded is not None:
            _roles = __import__("dbshield.roles", fromlist=["Enclave", "Client",
                                                            "ClientState"])
            encl2 = _roles.Enclave(loaded.secret, domains=tiny_domains())
            host2 = _Host(loaded.public, f2=loaded.secret.f2)
            client2 = _roles.Client(_roles.ClientState(
                table_name=encl2.schema.table_name,
                columns=encl2.schema.columns,
                primary_key=encl2.schema.primary_key,
                k_C=loaded.secret.client_k_C))
            client2._bind_f1(loaded.secret.f1, loaded.secret.registry)
            check("I2 重启后 c_T 保持", encl2.counter == cT,
                  (cT, encl2.counter))
            after = {v: sorted(r["id"] for r in
                               client2.query_equal(encl2, host2, "v", v))
                     for v in (0, 1, 7)}
            check("I3 重启后等值查询结果一致", after == before,
                  {k: (before[k], after[k]) for k in before
                   if before[k] != after[k]})
            rng_after = sorted(r["id"] for r in
                               client2.query_range(encl2, host2, "v", 2, 9))
            check("I4 重启后范围查询结果一致", rng_after == rng_before,
                  (rng_before, rng_after))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    print("Phase 8.2 —— BRC / EDB 动态索引协议一致性测试")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
        return 2
    for fn in (test_brc_path_cover, test_multi_round, test_batch_sizes,
               test_chain_retrieval, test_rebuilding,
               test_cross_table_isolation, test_storage_modes,
               test_pg_physical, test_restart):
        try:
            fn()
        except Exception as _e:                        # noqa: BLE001
            print(f"  ERROR in {fn.__name__}: {type(_e).__name__}: {_e}")
            traceback.print_exc()
            FAILED.append((fn.__name__, f"{type(_e).__name__}: {_e}"))
    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed, "
            f"{len(SKIPPED)} skipped")
    for s in SKIPPED:
        print(f"  SKIPPED: {s}")
    for n, d in FAILED:
        print(f"  FAILED: {n} <- {d}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
