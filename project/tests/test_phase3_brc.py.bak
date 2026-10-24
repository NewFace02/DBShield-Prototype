"""DBShield Phase 3 —— 任务 3.1 测试：BRC 数据与范围编码

覆盖题目 3.1 的全部要求：
  3.1.1 Student 五条初始记录
  3.1.2 三个属性域分别保存（id[0,255] / age[0,31] / score[0,127]）
  3.1.3 插入走 BRC.Path，路径上**每个节点**都建立索引项；节点 ID 与表/属性绑定
  3.1.4 查询走 BRC.Cover；覆盖完整区间、单点、跨子树、边界、非法区间、越域
  并额外断言：Host 可见关键词**不是**裸 BRC 节点标签、不含明文值、不跨列混淆

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_phase3_brc.py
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

from primitive.brc import BRCDomain, cover as brc_cover, path as brc_path
from dbshield.domain import (
    AttributeDomain,
    OutOfDomainError,
    STUDENT_COLUMNS,
    student_domains,
)
from dbshield.index import (
    build_plausible_brc_labels,
    encode_value,
    node_id,
    node_keyword,
)
from dbshield.roles import DuplicatePrimaryKeyError, Manager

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


def expect_raises(name: str, exc, fn, *a, **kw) -> None:
    try:
        fn(*a, **kw)
    except exc:
        check(name, True)
    except Exception as e:  # noqa: BLE001
        check(name, False, f"raised {type(e).__name__} instead of {exc.__name__}: {e}")
    else:
        check(name, False, "no exception raised")


# 题目 3.1.1 规定的初始数据
RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 25, "score": 95},
    {"id": 4, "age": 21, "score": 88},
    {"id": 5, "age": 28, "score": 76},
]


def build():
    """一批提交全部记录（Phase 4.1：`stage_insert` xN + 一次 `commit_batch`）。

    【为什么改】Phase 4.1 起 `c_T` 是**表级已提交批次数**，查询只扫描 `{1..c_T}`。
    若像 Phase 3 那样"每条各调一次 `insert`"，每条都会各自提交一次，
    得到 `c_T = 5`、状态 1..5 各一条记录 —— 于是关键词总数变成 5 倍
    （115 而非 54），"根节点命中全部 5 条"等断言随之失效。
    本函数恢复**一批**语义（5 条同处状态 1），与 Phase 3 的原始断言意图一致。
    """
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def in_memory(column: str, lo: int, hi: int) -> List[Dict[str, int]]:
    """明文基准：不经过任何加密/索引，直接筛选。"""
    return [r for r in RECORDS if lo <= r[column] <= hi]


# ==========================================================================
# 3.1.2 属性域
# ==========================================================================

def test_domains() -> None:
    section("3.1.2 属性域：三者分别保存且互不混淆")

    doms = student_domains()
    check("三个属性各自有域对象", set(doms) == set(STUDENT_COLUMNS), sorted(doms))
    check("id 域 = [0,255]", (doms["id"].lo, doms["id"].hi) == (0, 255))
    check("age 域 = [0,31]", (doms["age"].lo, doms["age"].hi) == (0, 31))
    check("score 域 = [0,127]", (doms["score"].lo, doms["score"].hi) == (0, 127))
    check("三个域的大小互不相同（256/32/128）",
          len({doms[c].size for c in doms}) == 3,
          {c: doms[c].size for c in doms})
    check("域对象是独立实例，不是同一个被复用",
          len({id(doms[c]) for c in doms}) == 3)

    # 越界必须报错，而不是被截断
    expect_raises("age=32 越域被拒绝", OutOfDomainError, doms["age"].check_value, 32)
    expect_raises("age=-1 越域被拒绝", OutOfDomainError, doms["age"].check_value, -1)
    expect_raises("score=128 越域被拒绝", OutOfDomainError, doms["score"].check_value, 128)
    expect_raises("id=256 越域被拒绝", OutOfDomainError, doms["id"].check_value, 256)
    # 注意：score=200 在 id 域里"合法"，但对 score 属性非法 —— 这正是"域必须分开"的意义
    check("score=200 对 id 域合法但对 score 域非法（证明域未被混淆）",
          doms["id"].check_value(200) == 200 and _raises(OutOfDomainError,
                                                         doms["score"].check_value, 200))

    # 非整数
    for bad in (True, 20.0, 20.5, "20", None):
        expect_raises(f"非整数 {bad!r} 被拒绝", TypeError, doms["age"].check_value, bad)

    # 非 2 的幂域必须被明确拒绝（论文对此沉默，是工程约束）
    expect_raises("非 2 的幂域被拒绝", ValueError,
                  AttributeDomain, "x", 0, 99)


def _raises(exc, fn, *a) -> bool:
    try:
        fn(*a)
    except exc:
        return True
    except Exception:
        return False
    return False


# ==========================================================================
# 3.1.3 Path
# ==========================================================================

def test_path() -> None:
    section("3.1.3 插入路径：BRC.Path 逐节点建索引")

    doms = student_domains()
    for col in STUDENT_COLUMNS:
        d = doms[col]
        # 与 primitive/brc 的 path 逐节点比对
        ok, leaf_ok, len_ok, nesting_ok = True, True, True, True
        for v in range(d.lo, d.hi + 1):
            p = d.path(v)
            expected = brc_path(d.brc_domain, v - d.lo)
            if [(n.lo, n.hi) for n in p] != [(n.lo, n.hi) for n in expected]:
                ok = False
            if len(p) != d.brc_domain.height + 1:
                len_ok = False
            if p[0] != d.brc_domain.root or not p[-1].is_leaf:
                leaf_ok = False
            if not all(p[-1].lo <= (v - d.lo) <= p[-1].hi for _ in [0]):
                leaf_ok = False
            for a, b in zip(p, p[1:]):
                if not (a.lo <= b.lo and b.hi <= a.hi):
                    nesting_ok = False
        check(f"{col}: Path 覆盖域内每个值且与 primitive.brc.path 一致", ok)
        check(f"{col}: Path 长度 = height+1 = {d.brc_domain.height + 1}", len_ok)
        check(f"{col}: Path 以根开始、以叶结束且叶区间含该值", leaf_ok)
        check(f"{col}: Path 逐层嵌套（祖先 -> 后代）", nesting_ok)


def test_path_inserts_every_node() -> None:
    section("3.1.3 索引项数量 = 路径上节点数（去重后）")

    host, encl, client = build()
    # 独立计算"应有多少个不同节点"
    expected = set()
    for r in RECORDS:
        for col in STUDENT_COLUMNS:
            dom = encl.domains[col]
            cid = encl.schema.column_id(col)
            for nd in dom.path(r[col]):
                expected.add(node_id(cid, nd))
    check("索引关键词数 == 去重后的节点总数",
          host.index.keyword_count() == len(expected),
          f"index={host.index.keyword_count()} expected={len(expected)}")
    check("节点总数远多于记录数（证明确实按路径逐节点挂载）",
          len(expected) > len(RECORDS) * 3, len(expected))

    # 根节点在每条记录之间共享 → 去重后一定小于朴素求和
    naive = sum(len(encl.domains[c].path(r[c]))
                for r in RECORDS for c in STUDENT_COLUMNS)
    check(f"朴素求和 {naive} > 去重后 {len(expected)}（根/祖先节点被共享）",
          naive > len(expected))

    # 每个属性的根节点关键词必须恰好对应 5 条记录。
    # 注意：Phase 3.2 起关键词由 st^eta_c 派生（不再是 K_col 直接键控），
    # 因此这里必须用 Enclave 的节点关键词接口，而不是 index.node_keyword 旧形式。
    #
    # 【Phase 4.1】关键词是在**写入状态** `k_T = c_T + 1` 上生成的，
    # 提交后 `c_T` 已 +1，故 `next_write_state` 变成 2 —— 必须用**提交时**的
    # 那个状态号（= 查询集合里的最后一个状态）才能查到。
    write_state = max(encl.query_states)
    for col in STUDENT_COLUMNS:
        cid = encl.schema.column_id(col)
        root = encl.domains[col].brc_domain.root
        kw = encl.node_keyword(cid, root, write_state)
        labels = host.index.lookup(kw)
        check(f"{col}: 根节点关键词命中全部 5 条记录", len(labels) == 5, len(labels))


# ==========================================================================
# 3.1.4 Cover
# ==========================================================================

def test_cover_exhaustive() -> None:
    section("3.1.4 查询覆盖：BRC.Cover 精确性（穷举）")

    for col in STUDENT_COLUMNS:
        d = student_domains()[col]
        bad_exact, bad_min, bad_order = [], [], []
        for lo in range(d.lo, d.hi + 1):
            for hi in range(lo, d.hi + 1):
                nodes = d.cover(lo, hi)
                # 精确：展开后必须恰好等于 [lo-offset, hi-offset]
                vals = []
                for n in nodes:
                    vals.extend(range(n.lo, n.hi + 1))
                if vals != list(range(lo - d.lo, hi - d.lo + 1)):
                    bad_exact.append((lo, hi))
                # 与 primitive.brc.cover 的基数一致（该函数已被 Phase 1 穷举证明最优）
                ref = brc_cover(d.brc_domain, lo - d.lo, hi - d.lo)
                if len(nodes) != len(ref):
                    bad_min.append((lo, hi, len(nodes), len(ref)))
                # 左到右有序且不相交
                for a, b in zip(nodes, nodes[1:]):
                    if not a.hi < b.lo:
                        bad_order.append((lo, hi))
        total = d.size * (d.size + 1) // 2
        check(f"{col}: 全部 {total} 个区间 Cover 精确", not bad_exact, bad_exact[:3])
        check(f"{col}: 全部区间 Cover 基数与 primitive.brc 一致（最小）",
              not bad_min, bad_min[:3])
        check(f"{col}: 覆盖节点左到右有序且互不相交", not bad_order, bad_order[:3])


def test_cover_edge_cases() -> None:
    section("3.1.4 边界情形：单点 / 全域 / 边界 / 非法 / 越域")

    d = student_domains()["age"]
    check("单点 Cover 恰好 1 个节点（论文 TABLE I: equality -> 1）",
          all(len(d.cover(v, v)) == 1 for v in range(d.lo, d.hi + 1)))
    check("全域 Cover 恰好 1 个节点（根）",
          len(d.cover(0, 31)) == 1 and d.cover(0, 31)[0] == d.brc_domain.root)
    check("左边界 [0,0] -> 1 个节点", len(d.cover(0, 0)) == 1)
    check("右边界 [31,31] -> 1 个节点", len(d.cover(31, 31)) == 1)
    check("[0,30] 跨多子树 -> 不多于对数上界",
          len(d.cover(0, 30)) <= 2 * d.brc_domain.height, len(d.cover(0, 30)))
    check("[1,30] 内部跨子树", len(d.cover(1, 30)) >= 2, len(d.cover(1, 30)))

    expect_raises("非法区间 [10,5] 被拒绝", ValueError, d.cover, 10, 5)
    expect_raises("越域 [0,32] 被拒绝", OutOfDomainError, d.cover, 0, 32)
    expect_raises("越域 [-1,5] 被拒绝", OutOfDomainError, d.cover, -1, 5)
    expect_raises("非整数区间被拒绝", TypeError, d.cover, 1.0, 5)


# ==========================================================================
# 3.1 端到端：五条查询语义 vs 明文基准
# ==========================================================================

def test_query_semantics_vs_plaintext() -> None:
    section("3.1/3.5 查询语义与明文基准一致")

    host, encl, client = build()

    cases = [
        ("age = 22",      lambda: client.query_equal(encl, host, "age", 22),
                          lambda: in_memory("age", 22, 22)),
        ("age BETWEEN 20 AND 23",
                          lambda: client.query_range(encl, host, "age", 20, 23),
                          lambda: in_memory("age", 20, 23)),
        ("age >= 25",     lambda: client.query_range(encl, host, "age", 25, 31),
                          lambda: in_memory("age", 25, 31)),
        ("score < 90",    lambda: client.query_range(encl, host, "score", 0, 89),
                          lambda: in_memory("score", 0, 89)),
        ("id = 3",        lambda: client.query_equal(encl, host, "id", 3),
                          lambda: in_memory("id", 3, 3)),
    ]
    for label, got_fn, want_fn in cases:
        got = sorted(got_fn(), key=lambda r: r["id"])
        want = sorted(want_fn(), key=lambda r: r["id"])
        check(f"{label} 与明文基准一致", got == want, f"got={got} want={want}")

    # 额外：全表、空结果、单点、边界
    extra = [
        ("age 全域 [0,31]",  client.query_range(encl, host, "age", 0, 31), RECORDS),
        ("score 全域",       client.query_range(encl, host, "score", 0, 127), RECORDS),
        ("id 全域",          client.query_range(encl, host, "id", 0, 255), RECORDS),
        ("age = 99 无结果",  client.query_range(encl, host, "age", 30, 30),
         in_memory("age", 30, 30)),
        ("score = 76 边界",  client.query_equal(encl, host, "score", 76),
         in_memory("score", 76, 76)),
        ("score = 127 边界", client.query_equal(encl, host, "score", 127), []),
    ]
    for label, got, want in extra:
        check(f"{label} 正确", sorted(got, key=lambda r: r["id"]) ==
              sorted(want, key=lambda r: r["id"]),
              f"got={got} want={want}")

    # 重复查询一致
    a = client.query_range(encl, host, "age", 20, 23)
    b = client.query_range(encl, host, "age", 20, 23)
    c = client.query_range(encl, host, "age", 20, 23)
    check("重复执行结果一致", a == b == c)

    # 范围查询不含越界记录
    got = client.query_range(encl, host, "age", 21, 25)
    check("范围查询不含超出范围的记录",
          all(21 <= r["age"] <= 25 for r in got) and
          sorted(r["id"] for r in got) == [2, 3, 4], got)


# ==========================================================================
# 安全性质
# ==========================================================================

def test_keywords_are_opaque() -> None:
    section("安全：Host 可见关键词不是裸 BRC 标签、不含明文值")

    host, encl, client = build()
    kws = list(host.index.debug_keywords())
    check("关键词全部为 32 字节定长", all(len(k) == 32 for k in kws))
    check("关键词数量 > 0", len(kws) > 0)

    # 禁止把 N[lo,hi] 当关键词（Phase 1 §2.3 的泄露模式）
    brc_labels = build_plausible_brc_labels(domain_size=256)
    check("与可枚举的裸 BRC 标签（N[lo,hi]）零交集", not (set(kws) & brc_labels))

    # 关键词不得包含明文数值的定长编码
    width_leak = [k for k in kws
                  for v in (1, 2, 3, 4, 5, 20, 21, 22, 25, 28, 76, 85, 88, 90, 95)
                  for w in (4, 8)
                  if v.to_bytes(w, "big") in k]
    check("不含明文数值的定长大端编码", not width_leak)

    # **不要**在 32 字节随机串里搜单字符 ASCII —— 那是无意义的断言：
    # 32 字节里期望出现约 8 个数字字符，因此任意给定数字"被包含"的概率约 8%，
    # 必然假阳性（实测 54 个关键词里 65 处单字符命中纯属偶然）。
    # 有意义的断言是下面两条：关键词既不**等于**任何明文编码，也不**可**由
    # 无密钥者计算出来。
    plaintext_encodings = set()
    for r in RECORDS:
        for col in STUDENT_COLUMNS:
            plaintext_encodings.add(encode_value(r[col]))
            plaintext_encodings.add(r[col].to_bytes(8, "big", signed=True))
            plaintext_encodings.add(str(r[col]).encode())
    check("关键词不等于任何明文的编码形式（值/8字节大端/ASCII）",
          not (set(kws) & plaintext_encodings))

    from dbshield.index import node_keyword as nk  # 仅用于对照旧形式
    # 无密钥者无法重算：用错误 K_col 派生的**旧形式**关键词必须与真实关键词零交集
    from primitive import crypto as _crypto
    wrong_key = _crypto.random_key(32)
    forged = set()
    for col in STUDENT_COLUMNS:
        cid = encl.schema.column_id(col)
        for v in range(0, 256):
            try:
                dom = encl.domains[col]
                if not (dom.lo <= v <= dom.hi):
                    continue
                for nd in dom.path(v):
                    forged.add(nk(wrong_key, cid, nd))
            except Exception:
                continue
    check("无 K_col 者无法重算任何关键词（错误密钥零交集）",
          not (forged & set(kws)), len(forged & set(kws)))

    # Phase 3.2 起还需验证：无 K1/k^eta 者无法重算 st 派生的关键词
    from dbshield.index import state_keyword as sk
    forged2 = {sk(_crypto.random_key(32)) for _ in range(200)}
    check("无 k^eta/K1 者无法重算 st 派生关键词（随机 st 零交集）",
          not (forged2 & set(kws)), len(forged2 & set(kws)))

    # 同一数值在不同属性上必须得到不同关键词（列域分离）
    m2 = Manager()
    h2, e2, c2 = m2.bootstrap()
    c2.insert(e2, h2, {"id": 22, "age": 22, "score": 22})
    kws2 = set(h2.index.debug_keywords())
    # id=22 / age=22 / score=22 的叶节点关键词必须互不相同
    from dbshield.index import node_keyword as nk
    leaves = set()
    for col in STUDENT_COLUMNS:
        cid = e2.schema.column_id(col)
        ck = e2._st.column_key(cid)
        for nd in e2.domains[col].path(22):
            leaves.add(nk(ck, cid, nd))
    check("同数值 22 在三个属性的叶节点关键词互不相同",
          len({nk(e2._st.column_key(e2.schema.column_id(c)), e2.schema.column_id(c),
                  e2.domains[c].path(22)[-1]) for c in STUDENT_COLUMNS}) == 3)

    # 跨 Setup 不可关联
    m3 = Manager()
    h3, e3, c3 = m3.bootstrap()
    for r in RECORDS:
        c3.insert(e3, h3, r)
    check("同一数据在不同 Setup 下关键词不同（不可跨库关联）",
          not (set(h3.index.debug_keywords()) & set(kws)))

    # 节点 ID 与表/属性绑定：不同属性的同一区间必须得到不同 node_id
    cid_age = encl.schema.column_id("age")
    cid_score = encl.schema.column_id("score")
    check("不同属性的同一 (lo,hi) 得到不同 node_id",
          node_id(cid_age, (0, 31)) != node_id(cid_score, (0, 31)))
    check("同一节点用 BRCNode 或 (lo,hi) 表示得到相同 node_id",
          node_id(cid_age, encl.domains["age"].brc_domain.root) ==
          node_id(cid_age, (0, 31)))


def test_host_cannot_read_values() -> None:
    section("安全：Host 侧字节流不含明文字段值")

    host, encl, client = build()
    blob = b""
    for label, env in host.edb.rows.items():
        blob += label + env
    for u, e in host.emm.entries.items():
        blob += u + e
    for kw in host.index.debug_keywords():
        blob += kw
    # 【Phase 4.1.2 修复：消除 flaky 断言】
    # 原断言把 `b"N["`（**2 字节**）直接在随机字节流里搜索：
    # blob 约 7.5 KB，而 2 字节串在随机数据中的出现概率约 1 - (1-2^-16)^7500 ≈ 11%，
    # 实测连跑 6 次就有 1 次误报（run 5）。这是**断言本身不严谨**，不是泄露。
    # 正确做法：搜索**完整的**裸 BRC 标签（如 `N[20,23]`），
    # 并加**反向有效性断言**证明检查不是在空转。
    from dbshield.index import build_plausible_brc_labels
    full_labels = build_plausible_brc_labels(256)
    check("完整 BRC 标签集合非空（检查不是在空转）", len(full_labels) > 0,
          len(full_labels))
    hits = [l for l in full_labels if l in blob]
    check("Host 字节流不含任何**完整**的裸 BRC 标签（如 N[20,23]）",
          not hits, hits[:3])
    check("反向有效性：完整标签在自身拼接串里确实可命中",
          any(l in b"".join(sorted(full_labels)) for l in full_labels))
    # 明文列名/表名（长度 ≥ 3，误报概率可忽略）
    for marker in (b"age", b"score", b"Student"):
        check(f"Host 字节流不含 {marker!r}", marker not in blob)

    int_leaks = [v for r in RECORDS for v in r.values()
                 if any(v.to_bytes(w, "big") in blob for w in (4, 8))]
    check("Host 字节流不含任何明文字段值的定长编码", not int_leaks, int_leaks)


def test_index_is_actually_used() -> None:
    section("安全：查询经过索引/EDB Block 而非全表遍历")

    host, encl, client = build()

    # Phase 3.3 默认走 EDB Block：统计 Host 返回的条目数
    fetched: List[int] = []
    orig_blocks = host.search_blocks

    def counting_blocks(token):
        entries = orig_blocks(token)
        fetched.append(len(entries))
        return entries

    host.search_blocks = counting_blocks  # type: ignore[assignment]
    client.query_range(encl, host, "age", 20, 23)
    check("[Block] 范围查询返回条目数 ≤ 命中行数", fetched[-1] <= 3, fetched)
    client.query_range(encl, host, "age", 30, 30)
    check("[Block] 空结果区间返回 0 个条目", fetched[-1] == 0, fetched)
    host.search_blocks = orig_blocks  # type: ignore[assignment]

    # 字典路径对照
    fetched2: List[int] = []
    orig_fetch = host.fetch_rows

    def counting(labels):
        rows = orig_fetch(labels)
        fetched2.append(len(rows))
        return rows

    host.fetch_rows = counting  # type: ignore[assignment]
    client.query_range(encl, host, "age", 20, 23, use_blocks=False)
    check("[字典] 取回行数 ≤ 命中行数", fetched2[-1] <= 3, fetched2)
    client.query_range(encl, host, "age", 30, 30, use_blocks=False)
    check("[字典] 空结果区间取回 0 行", fetched2[-1] == 0, fetched2)


# ==========================================================================
# 回归
# ==========================================================================

def test_regression() -> None:
    section("回归：Phase 2/3.0 行为未被破坏")

    # 重复主键仍被拒绝
    host, encl, client = build()
    expect_raises("重复主键仍被拒绝", DuplicatePrimaryKeyError,
                  client.insert, encl, host, {"id": 1, "age": 20, "score": 90})
    check("拒绝后索引关键词数不变", host.index.keyword_count() == 54,
          host.index.keyword_count())

    # 非整数插入/查询仍被拒绝
    expect_raises("查询拒绝 float", TypeError,
                  client.query_range, encl, host, "age", 20.0, 23)
    expect_raises("插入拒绝 float", TypeError,
                  client.insert, encl, host, {"id": 9, "age": 20.0, "score": 1})

    # 可信侧仍不保存明文
    check("可信侧仍不含明文字段", encl.secret_material()["holds_plaintext_fields"] is False)

    # Phase 2 兼容名仍可用
    check("query_equality 兼容名仍工作",
          client.query_equality(encl, host, "age", 22)[0]["id"] == 2)

    # 未知列报错
    expect_raises("未知列报错", KeyError, client.query_range, encl, host, "nope", 1, 2)


def main() -> int:
    print("DBShield Phase 3 — 任务 3.1：BRC 数据与范围编码")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_domains, test_path, test_path_inserts_every_node,
               test_cover_exhaustive, test_cover_edge_cases,
               test_query_semantics_vs_plaintext, test_keywords_are_opaque,
               test_host_cannot_read_values, test_index_is_actually_used,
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
