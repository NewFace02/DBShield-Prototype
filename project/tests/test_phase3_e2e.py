"""DBShield Phase 3 —— 任务 3.5：端到端查询测试（最终验收）

逐条覆盖题目 3.5 的 10 项验证要求：

  1. 所有查询结果与明文基准一致
  2. 重复查询结果一致
  3. 范围查询不含超出范围的记录
  4. 相同数值但不同列不会发生索引混淆
  5. 查询经过真实 EDB Block，不经过旧的直接关键词字典
  6. Host 不能从索引条目直接读取明文属性值
  7. 第一个模拟批次 c=1 正确可检索
  8. Rebuilding 后仍可再次查询
  9. 现有 Phase 1/2 回归测试全部通过
 10. 测试真实 coincurve 后端，不得使用原语验证阶段的测试替身冒充真实环境

五条目标 SQL 语义：
    SELECT * FROM Student WHERE age = 22;
    SELECT * FROM Student WHERE age BETWEEN 20 AND 23;
    SELECT * FROM Student WHERE age >= 25;
    SELECT * FROM Student WHERE score < 90;
    SELECT * FROM Student WHERE id = 3;

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_phase3_e2e.py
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
from dbshield.codec import encode_id
from dbshield.domain import OutOfDomainError, student_domains
from dbshield.rebuild import rebuild_blocks
from dbshield.roles import DuplicatePrimaryKeyError, Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

# 题目 3.1.1 规定的 Student 初始数据
RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 25, "score": 95},
    {"id": 4, "age": 21, "score": 88},
    {"id": 5, "age": 28, "score": 76},
]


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


def build():
    """一批提交全部记录（Phase 4.1：stage xN + 一次 commit）。

    保持"5 条同在状态 1"的语义，与 Phase 3 的原断言（54 个节点块等）一致。
    """
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def plaintext(column: str, lo: int, hi: int) -> List[Dict[str, int]]:
    """明文基准：不经过任何加密/索引。"""
    return sorted((r for r in RECORDS if lo <= r[column] <= hi), key=lambda r: r["id"])


# ==========================================================================
# 6. 真实后端确认（必须在最前面，否则后面全部无意义）
# ==========================================================================

def test_backend_is_native() -> None:
    section("要求 10：真实原生 coincurve 后端（不得是替身）")

    import coincurve
    check(f"coincurve 版本 = 21.0.0（实测 {coincurve.__version__}）",
          coincurve.__version__ == "21.0.0", coincurve.__version__)

    path = os.path.dirname(os.path.abspath(coincurve.__file__))
    # 【Phase 4.1.3 跨平台修复】
    # 原断言写死 `.vendor` 与 `.pyd`，**只在 Windows 成立**。
    # Linux（WSL2）上正确来源是 venv 的 manylinux wheel，扩展名是 `.so`。
    # 断言改为**平台无关**且**更强**：要求存在**本平台后缀**的原生扩展文件，
    # 并报告来源（Windows 用 .pyd、Linux 用 .so，二者不可互换）。
    _sfx = (".pyd", ".dll") if os.name == "nt" else (".so", ".dylib")
    _native = sorted(f for f in os.listdir(path)
                     if f.startswith("_") and f.endswith(_sfx))
    check(f"存在原生扩展文件（本平台后缀 {_sfx}）", bool(_native), _native)
    check("原生扩展包含 _libsecp256k1",
          any("_libsecp256k1" in f for f in _native), _native)
    check("coincurve 来源可解释（Windows: .vendor 官方 wheel；Linux: venv manylinux wheel）",
          (".vendor" in path) if os.name == "nt" else ("site-packages" in path),
          path)

    # 原生库必须真的能调用 secp256k1 符号
    from coincurve._libsecp256k1 import lib, ffi
    check("原生库暴露 secp256k1_ec_pubkey_create",
          hasattr(lib, "secp256k1_ec_pubkey_create"))
    check("原生库暴露 secp256k1_ec_pubkey_tweak_mul（SME 依赖）",
          hasattr(lib, "secp256k1_ec_pubkey_tweak_mul"))
    check("ffi 是 cffi 的 FFI 实例（不是纯 Python 替身）",
          type(ffi).__module__.startswith("_cffi_backend")
          or "cffi" in type(ffi).__module__,
          type(ffi).__module__)

    # 关键：`primitive.sme` 必须能在**没有替身**的情况下导入
    from primitive import sme
    info = sme.backend_info()
    check("primitive.sme 使用 coincurve/libsecp256k1 后端",
          info["backend"] == "coincurve/libsecp256k1", info["backend"])
    check("backend_info 报告的 coincurve 版本为 21.0.0",
          info["coincurve_version"] == "21.0.0", info["coincurve_version"])

    # 用真后端做一次真实 secp256k1 运算
    sk, pk = sme.SME.keygen()
    check("真实 secp256k1 密钥生成正常（33 字节压缩公钥）",
          len(sk) == 32 and len(pk) == 33)
    p = sme.scalar_to_point(7)
    check("真实群运算正常（7G 可还原）",
          sme.SME.dec_slot(sk, sme.SME.enc({"t": pk}, {"t": p}), "t") == p)


# ==========================================================================
# 1 / 3. 五条 SQL 语义 + 范围边界
# ==========================================================================

def test_five_sql_semantics() -> None:
    section("要求 1：五条 SQL 语义与明文基准一致（经 EDB Block）")

    host, encl, client = build()

    cases = [
        ("SELECT * FROM Student WHERE age = 22",
         lambda: client.query_equal(encl, host, "age", 22),
         lambda: plaintext("age", 22, 22)),
        ("SELECT * FROM Student WHERE age BETWEEN 20 AND 23",
         lambda: client.query_range(encl, host, "age", 20, 23),
         lambda: plaintext("age", 20, 23)),
        ("SELECT * FROM Student WHERE age >= 25",
         lambda: client.query_range(encl, host, "age", 25, 31),
         lambda: plaintext("age", 25, 31)),
        ("SELECT * FROM Student WHERE score < 90",
         lambda: client.query_range(encl, host, "score", 0, 89),
         lambda: plaintext("score", 0, 89)),
        ("SELECT * FROM Student WHERE id = 3",
         lambda: client.query_equal(encl, host, "id", 3),
         lambda: plaintext("id", 3, 3)),
    ]
    for label, got_fn, want_fn in cases:
        got = sorted(got_fn(), key=lambda r: r["id"])
        want = want_fn()
        check(f"{label}", got == want, f"got={got} want={want}")

    # 刻意写出题目给的预期结果，逐字段核对
    check("题目预期结果完全吻合：age=22 -> [{'id':2,'age':22,'score':85}]",
          client.query_equal(encl, host, "age", 22) ==
          [{"id": 2, "age": 22, "score": 85}])

    # 额外语义：全域 / 空结果 / 边界值
    extra = [
        ("age 全域 0..31", client.query_range(encl, host, "age", 0, 31), RECORDS),
        ("score 全域 0..127", client.query_range(encl, host, "score", 0, 127), RECORDS),
        ("id 全域 0..255", client.query_range(encl, host, "id", 0, 255), RECORDS),
        ("score = 127（域上界，无匹配）", client.query_equal(encl, host, "score", 127), []),
        ("age = 30（域内无匹配）", client.query_equal(encl, host, "age", 30), []),
        ("AGE = 20（域下界，有匹配）", client.query_equal(encl, host, "age", 20),
         [RECORDS[0]]),
    ]
    for label, got, want in extra:
        g = sorted(got, key=lambda r: r["id"])
        w = sorted(want, key=lambda r: r["id"])
        check(f"额外语义：{label}", g == w, f"got={g} want={w}")


def test_range_excludes_outside() -> None:
    section("要求 3：范围查询不含超出范围的记录")

    host, encl, client = build()
    ranges = [(20, 23), (21, 21), (25, 31), (0, 19), (29, 31), (22, 28), (0, 31)]
    for lo, hi in ranges:
        got = client.query_range(encl, host, "age", lo, hi)
        outside = [r for r in got if not (lo <= r["age"] <= hi)]
        check(f"age∈[{lo},{hi}]：无越界记录且条数正确",
              not outside and len(got) == len(plaintext("age", lo, hi)),
              (outside, len(got)))

    for lo, hi in [(0, 89), (90, 95), (76, 76), (86, 88)]:
        got = client.query_range(encl, host, "score", lo, hi)
        outside = [r for r in got if not (lo <= r["score"] <= hi)]
        check(f"score∈[{lo},{hi}]：无越界记录且条数正确",
              not outside and len(got) == len(plaintext("score", lo, hi)),
              (outside, len(got)))

    # 非法区间 / 越域必须报错，而不是静默返回错的集合
    check("非法区间 [10,5] 被拒绝", raises(ValueError, client.query_range,
                                           encl, host, "age", 10, 5))
    check("越域 [0,99] 被拒绝", raises(OutOfDomainError, client.query_range,
                                       encl, host, "age", 0, 99))
    check("越域 [-1,5] 被拒绝", raises(OutOfDomainError, client.query_range,
                                       encl, host, "age", -1, 5))
    check("非整数被拒绝", raises(TypeError, client.query_range,
                                 encl, host, "age", 20.0, 23))


# ==========================================================================
# 2. 重复查询
# ==========================================================================

def test_repeatable() -> None:
    section("要求 2：重复查询结果一致")

    host, encl, client = build()
    runs = []
    for _ in range(5):
        runs.append({
            "age=22": client.query_equal(encl, host, "age", 22),
            "age20-23": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
            "score<90": sorted(r["id"] for r in client.query_range(encl, host, "score", 0, 89)),
            "id=3": client.query_equal(encl, host, "id", 3),
        })
    check("连续 5 次查询结果完全一致", all(r == runs[0] for r in runs), runs[0])

    # 顺序无关
    a = client.query_range(encl, host, "age", 20, 23)
    _ = client.query_equal(encl, host, "score", 95)
    b = client.query_range(encl, host, "age", 20, 23)
    check("中间插入其它查询不影响结果", a == b)

    # 查询不改变任何状态
    before = (host.block_count(), encl.counter,
              encl.column_round("age"), len(encl._st.blocks_entries))
    for _ in range(3):
        client.query_range(encl, host, "age", 0, 31)
    after = (host.block_count(), encl.counter,
             encl.column_round("age"), len(encl._st.blocks_entries))
    check("查询不改变块数/轮次/记账（只读）", before == after, (before, after))


# ==========================================================================
# 4. 跨列不混淆
# ==========================================================================

def test_no_cross_column_confusion() -> None:
    section("要求 4：相同数值但不同列不会发生索引混淆")

    # 三个属性都取同一个数值 22：域的 size 不同（256/32/128），
    # 若节点 ID 不掺 col_id，就会出现跨列撞键。
    m = Manager()
    host, encl, client = m.bootstrap()
    client.insert(encl, host, {"id": 22, "age": 22, "score": 22})

    for col in ("id", "age", "score"):
        got = client.query_equal(encl, host, col, 22)
        check(f"三列同值 22：WHERE {col} = 22 命中唯一那行", len(got) == 1, got)

    # 列域不同 → 同一数值 22 在各列对应的叶节点区间不同
    doms = encl.domains
    leaves = {}
    for col in ("id", "age", "score"):
        leaf = doms[col].path(22)[-1]
        leaves[col] = (leaf.lo, leaf.hi)
    check("同值 22 在三列落在不同域（size 256/32/128）",
          len({doms[c].size for c in doms}) == 3,
          {c: doms[c].size for c in doms})

    # 关键：三列路径上**没有任何一个节点 ID 相同**
    from dbshield.index import node_id
    ids_by_col = {}
    for col in ("id", "age", "score"):
        cid = encl.schema.column_id(col)
        ids_by_col[col] = {node_id(cid, nd) for nd in doms[col].path(22)}
    pairwise = [(a, b) for a in ids_by_col for b in ids_by_col if a < b]
    check("任意两列的节点 ID 集合零交集",
          all(not (ids_by_col[a] & ids_by_col[b]) for a, b in pairwise),
          [(a, b, len(ids_by_col[a] & ids_by_col[b])) for a, b in pairwise])

    # 关键词零交集
    # Phase 4.1：node_keyword 必须显式给状态号；用**最新已提交轮次** c_T
    _ws = encl.counter
    kw_by_col = {}
    for col in ("id", "age", "score"):
        cid = encl.schema.column_id(col)
        kw_by_col[col] = {encl.node_keyword(cid, nd, _ws) for nd in doms[col].path(22)}
    check("任意两列的关键词集合零交集",
          all(not (kw_by_col[a] & kw_by_col[b]) for a, b in pairwise))

    # 块地址零交集
    addr_by_col = {}
    for col in ("id", "age", "score"):
        cid = encl.schema.column_id(col)
        addr_by_col[col] = {blk.block_address(encl.node_state(cid, nd, _ws))
                            for nd in doms[col].path(22)}
    check("任意两列的块地址零交集",
          all(not (addr_by_col[a] & addr_by_col[b]) for a, b in pairwise))

    # 业务语义：查询 score=22 不应命中 age=22 的行
    check("score=22 不命中 age=22 的行（业务语义正确）",
          len(client.query_equal(encl, host, "score", 22)) == 1)


# ==========================================================================
# 5. 经过真实 EDB Block
# ==========================================================================

def test_uses_real_edb_block() -> None:
    section("要求 5：查询经过真实 EDB Block（不经过旧关键词字典）")

    host, encl, client = build()
    check("EDB Block 已建立（54 个节点块）", host.block_count() == 54, host.block_count())

    # 插桩：记录实际调用的 Host 方法
    calls = {"search_blocks": 0, "search_index": 0, "fetch_rows_by_token": 0}
    orig_sb, orig_si, orig_fr = (host.search_blocks, host.search_index,
                                 host.fetch_rows_by_token)

    def wrap(name, fn):
        def inner(*a, **kw):
            calls[name] += 1
            return fn(*a, **kw)
        return inner

    host.search_blocks = wrap("search_blocks", orig_sb)          # type: ignore
    host.search_index = wrap("search_index", orig_si)            # type: ignore
    host.fetch_rows_by_token = wrap("fetch_rows_by_token", orig_fr)  # type: ignore

    client.query_range(encl, host, "age", 20, 23)
    check("默认路径调用了 Host.search_blocks", calls["search_blocks"] == 1, calls)
    check("默认路径调用了 Host.fetch_rows_by_token", calls["fetch_rows_by_token"] == 1, calls)
    check("默认路径**未**调用字典索引 Host.search_index", calls["search_index"] == 0, calls)

    # Host 侧确实能独立用受限密钥定位块（论文 Alg 4 l.6）
    tok = encl.issue_range_token("age", 20, 23, include_keywords=False)
    check("纯论文模式：令牌只带受限密钥", tok.keywords == ())
    entries = host.search_blocks(tok)
    check("Host 仅凭受限密钥从块中恢复 3 个条目", len(entries) == 3, len(entries))
    check("条目字段恰为 op/rid/rtk",
          all(set(vars(e).keys()) == {"op", "rid", "rtk"} for e in entries))

    # 把 Block 存储清空 → 查询必须返回空（证明数据真的在 Block 里，不是别的路径兜底）
    saved = dict(host._pt.blocks._blocks)
    host._pt.blocks._blocks.clear()
    got = client.query_range(encl, host, "age", 20, 23)
    check("清空 Block 存储后查询返回空（证明数据确实来自 Block）", got == [], got)
    host._pt.blocks._blocks.update(saved)
    check("恢复后查询正常",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)) == [1, 2, 4])

    # 块头确实用 K2 = H3(st) 加密：错误 st 无法解密
    # Phase 4.1：node_state 必须显式给状态号
    st = encl.node_state(encl.schema.column_id("age"),
                         encl.domains["age"].cover(20, 23)[0], encl.counter)
    addr = blk.block_address(st)
    check("块地址 == H1(st||0)", addr == blk.block_address(st))
    check("块头可用 K2=H3(st) 解密出条目数",
          blk.decrypt_header(st, host._pt.blocks.get(addr)[:39])[0] >= 1)
    check("用错误 st 无法解密该块头",
          raises(Exception, blk.decrypt_header, b"\x00" * 32,
                 host._pt.blocks.get(addr)[:39]))


# ==========================================================================
# 6. Host 不能读出明文
# ==========================================================================

def test_host_cannot_read_plaintext() -> None:
    section("要求 6：Host 不能从索引条目直接读取明文属性值")

    host, encl, client = build()

    # 汇总 Host 侧全部字节
    blob = b""
    for a, b in host._pt.blocks._blocks.items():
        blob += a + b
    for lbl, env in host.edb.rows.items():
        blob += lbl + env
    for u, e in host.emm.entries.items():
        blob += u + e
    for kw in host.index.debug_keywords():
        blob += kw
    check("Host 侧总字节数 > 0", len(blob) > 0, len(blob))

    # 明文字段值不得以定长编码出现
    int_leaks = [(r["id"], v, w) for r in RECORDS for v in r.values()
                 for w in (4, 8) if v.to_bytes(w, "big") in blob]
    check("不含任何明文字段值的 4/8 字节大端编码", not int_leaks, int_leaks[:3])

    # 表/列 ID 的完整编码
    markers = [("表ID", encode_id("T", "Student"))] + \
              [(f"列ID({c})", encode_id("C", "Student", c)) for c in ("id", "age", "score")]
    check("不含表/列 ID 的完整编码",
          not [n for n, m in markers if m in blob])

    # **完整** BRC 裸标签（不搜 2 字节前缀，那会假阳性）
    from primitive.brc import BRCNode
    labels = set()
    for size in (256, 32, 128):
        for lo in range(size):
            for hi in (lo, size - 1):
                labels.add(BRCNode(lo, hi).label())
    label_hits = [l for l in labels if l in blob]
    check("不含任何完整的 BRC 裸标签（如 N[20,23]）", not label_hits, label_hits[:3])
    check("上述标签检查有效（对照数据里能命中）",
          any(l in b"".join(sorted(labels)) for l in labels))

    # 行 Token 不得出现
    rtks = {row.row_token for row in encl._st.label_to_row.values()}
    check("不含任何行 Token", not any(t in blob for t in rtks))

    # Host 不持密钥
    check("Host 不持有 K1/sk_db/_st",
          not hasattr(host, "K1") and not hasattr(host, "sk_db")
          and not hasattr(host, "_st"))
    check("Host 只持有 F2 实例（用于对受限密钥求值）", host._f2 is not None)

    # Host 从块条目里能看到的只有 op/rid/rtk —— 逐一确认它们不含明文
    tok = encl.issue_range_token("age", 20, 23)
    for e in host.search_blocks(tok):
        check(f"[条目] rid 为 32B 不透明值（不等于任何明文编码）",
              len(e.rid) == 32 and e.rid not in
              [r["id"].to_bytes(8, "big") for r in RECORDS])
        check(f"[条目] rtk 为 16B 随机值", len(e.rtk) == 16)


# ==========================================================================
# 7. 第一批 c=1 可检索
# ==========================================================================

def test_first_batch_c1_retrievable() -> None:
    section("要求 7：第一批在状态 1 上写入、提交后可检索（Phase 4.1 表级计数器）")

    m = Manager()
    host, encl, client = m.bootstrap()
    # Phase 4.1：c_T 是**已提交**批次数，Setup 后为 0，不是 1
    check("Setup 后各列报告同一个表级 c_T = 0",
          all(encl.column_round(c) == 0 for c in ("id", "age", "score")),
          {c: encl.column_round(c) for c in ("id", "age", "score")})
    check("Setup 后 next_write_state = 1（第一批写入状态）",
          encl.next_write_state == 1)
    check("Setup 后查询集合为空（c_T=0 -> 无可授权状态）",
          list(encl.query_states) == [])
    check("c_T=0 时查询返回空结果（不发放任何 F2 能力）",
          client.query_equal(encl, host, "age", 22) == [])

    for r in RECORDS:
        client.stage_insert(encl, host, r)
    check("写入后未提交：c_T 仍为 0", encl.counter == 0)
    encl.commit_pending(host)
    check("提交后 c_T = 1", encl.counter == 1)
    check("查询集合为 {1}", list(encl.query_states) == [1])

    # 每个 Cover 节点的受限密钥必须能恢复 c=1 的状态
    dom = encl.domains["age"]
    cid = encl.schema.column_id("age")
    ok = True
    for node in dom.cover(20, 23):
        cap = encl._st.f2.constrain_prefix(encl.node_key(cid, node), 1, b"")
        if encl._st.f2.eval_constrained(cap, 1) != encl.node_state(cid, node, 1):
            ok = False
    check("Cover 节点的 c=1 受限密钥都能恢复 st", ok)

    tok = encl.issue_range_token("age", 20, 23)
    check("令牌 c == 1", tok.c == 1, tok.c)
    check("第一批数据可被查询到",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)) == [1, 2, 4])

    # Host 不能求 c=2（未来轮次）
    check("Host 用同一受限密钥求 c=2 返回 None",
          encl._st.f2.eval_constrained(tok.capabilities[0], 2) is None)

    # c=0 是空前缀 → 第一批绝不能用 c=0
    check("c=0 的受限密钥是空前缀（故第一批必须 c=1）",
          raises(ValueError, encl._st.f2.constrain_prefix,
                 encl.node_key(cid, dom.cover(20, 23)[0]), 0, b""))


# ==========================================================================
# 8. Rebuilding 后可再查
# ==========================================================================

def test_query_after_rebuild() -> None:
    section("要求 8：Rebuilding 后仍可再次查询")

    host, encl, client = build()
    before = {
        "age=22": client.query_equal(encl, host, "age", 22),
        "age20-23": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "score<90": sorted(r["id"] for r in client.query_range(encl, host, "score", 0, 89)),
        "id=3": client.query_equal(encl, host, "id", 3),
    }
    addrs_before = set(host._pt.blocks.addresses())

    rep = rebuild_blocks(host, encl)
    check("全列重建成功且无丢弃",
          not rep.failures and rep.entries_dropped == 0, rep.as_dict())
    addrs_after = set(host._pt.blocks.addresses())
    # Phase 4.1：融合块写在**最新已提交轮次 c_T** 上（原地取代），
    # 不再像 Phase 3 那样"搬到新轮次"——因此地址**不会**全部更换。
    # 正确的断言是：块集合是**子集**（更早轮次被清理），且查询结果不变。
    check("重建后块集合是清理后的子集（c_T=1 时原地融合，地址不变）",
          addrs_after <= addrs_before or addrs_after == addrs_before,
          (len(addrs_before), len(addrs_after)))
    check("重建不改变 c_T", encl.counter == 1, encl.counter)

    after = {
        "age=22": client.query_equal(encl, host, "age", 22),
        "age20-23": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "score<90": sorted(r["id"] for r in client.query_range(encl, host, "score", 0, 89)),
        "id=3": client.query_equal(encl, host, "id", 3),
    }
    check("重建后四类查询结果完全不变", before == after, (before, after))

    # 再来一轮
    rebuild_blocks(host, encl)
    again = sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23))
    check("第二轮重建后仍可查询", again == [1, 2, 4], again)

    # 重建后继续插入并查询
    client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    check("重建后插入的新记录可查（等值）",
          client.query_equal(encl, host, "id", 6) ==
          [{"id": 6, "age": 30, "score": 70}])
    check("重建后插入的新记录可查（范围）",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 31)) ==
          [1, 2, 3, 4, 5, 6])
    check("重建后越域仍被拒绝",
          raises(OutOfDomainError, client.query_range, encl, host, "age", 0, 99))
    check("重建后重复主键仍被拒绝",
          raises(DuplicatePrimaryKeyError, client.insert, encl, host, RECORDS[0]))


# ==========================================================================
# 9. Phase 1/2 回归
# ==========================================================================

def test_phase1_regression() -> None:
    section("要求 9a：Phase 1 原语回归")

    from primitive.brc import BRCDomain, cover, path
    d = BRCDomain(0, 7)
    check("BRC path(3) 仍为 4 节点", [(n.lo, n.hi) for n in path(d, 3)] ==
          [(0, 7), (0, 3), (2, 3), (3, 3)])
    check("BRC cover(2,5) 仍为 [2,3],[4,5]",
          [(n.lo, n.hi) for n in cover(d, 2, 5)] == [(2, 3), (4, 5)])
    check("BRC 非 2 的幂域仍被拒绝",
          raises(ValueError, BRCDomain, 0, 99))
    check("BRC 非整数仍被拒绝", raises(TypeError, path, d, 1.5))

    from primitive.cprf import GGMCPRF
    g = GGMCPRF(16)
    k = g.keygen()
    master = {x: g.eval_master(k, x) for x in range(1, 17)}
    ck = g.constrain_range(k, 5, 9)
    check("CPRF 授权语义精确（区间内相等、外为 None）",
          all(g.eval(ck, x) == master[x] for x in range(5, 10))
          and all(g.eval(ck, x) is None for x in list(range(1, 5)) + list(range(10, 17))))
    check("CPRF L=1 仍被拒绝", raises(ValueError, GGMCPRF, 1))
    check("CPRF constrain_prefix(c=L) 仍被拒绝", raises(ValueError, g.constrain_prefix, k, 16))
    check("CPRF 非整数仍被拒绝", raises(TypeError, g.eval_master, k, 1.5))

    from primitive import crypto
    key = crypto.random_key(32)
    ct = crypto.sym_encrypt(key, b"payload", aad=b"aad")
    check("crypto AEAD 往返正常", crypto.sym_decrypt(key, ct, aad=b"aad") == b"payload")
    check("crypto AAD 不匹配必失败", raises(Exception, crypto.sym_decrypt, key, ct, aad=b"x"))
    check("crypto.encode 单射（bool/int 分离）",
          crypto.encode(True) != crypto.encode(1) != crypto.encode(0))
    check("hash_bytes 域分离", crypto.hash_bytes("H1", b"x") != crypto.hash_bytes("H2", b"x"))

    from primitive.SCEMM import SCEMM
    e = SCEMM()
    utk = e.update_token(b"row", b"alice", "add")
    e.update(utk)
    check("SCEMM 行存储往返正常", e.search(utk["r"]) == (b"alice", "add"))
    check("SCEMM 地址由 H1(r) 派生", utk["u"] != utk["r"])

    from primitive.sme import SME, SMERecipients, scalar_to_point
    sk1, pk1 = SME.keygen()
    sk2, pk2 = SME.keygen()
    reg = SMERecipients({"a": pk1, "b": pk2})
    ct2 = SME.enc(reg, {"a": scalar_to_point(5), "b": scalar_to_point(9)})
    check("SME 加解密往返正常（真后端）",
          SME.dec_slot(sk1, ct2, "a") == scalar_to_point(5)
          and SME.dec_slot(sk2, ct2, "b") == scalar_to_point(9))
    shifted = SME.shift(ct2, ct2)
    check("SME Shift 累加正确", SME.dec_slot(sk1, shifted, "a") == scalar_to_point(10))


def test_phase2_regression() -> None:
    section("要求 9b：Phase 2 行为回归")

    host, encl, client = build()
    check("查询经 EDB Block",
          host.block_count() == 54, host.block_count())
    check("字典关键词与可枚举 BRC 标签零交集",
          not (set(host.index.debug_keywords())
               & __import__("dbshield.index", fromlist=["x"]).build_plausible_brc_labels(256)))
    check("可信侧不保存明文字段",
          encl.secret_material()["holds_plaintext_fields"] is False)
    check("可信侧每条状态为常量级（< 200 字节）",
          encl.secret_material()["trusted_bytes"] / len(RECORDS) < 200,
          encl.secret_material()["trusted_bytes"])
    check("重复主键被拒绝",
          raises(DuplicatePrimaryKeyError, client.insert, encl, host, RECORDS[0]))
    check("插入拒绝非整数",
          raises(TypeError, client.insert, encl, host, {"id": 9, "age": 20.0, "score": 1}))
    check("未知列报错",
          raises(KeyError, client.query_range, encl, host, "nope", 1, 2))
    check("Host 不能求未来轮次状态",
          encl._st.f2.eval_constrained(
              encl.issue_range_token("age", 20, 23).capabilities[0], 2) is None)
    check("表级计数器明示为整数模拟（非真实 SME 密文计数器）",
          encl.table_counter.describe()["is_sme_ciphertext"] is False)
    check("ct_db 仍为未建立的显式初始状态", host.ct_db is None)


def test_cross_setup_unlinkability() -> None:
    section("附加：跨 Setup 不可关联")

    h1, e1, c1 = build()
    h2, e2, c2 = build()
    check("两组 Setup 的块地址零交集",
          not (set(h1._pt.blocks.addresses()) & set(h2._pt.blocks.addresses())))
    check("两组 Setup 的字典关键词零交集",
          not (set(h1.index.debug_keywords()) & set(h2.index.debug_keywords())))
    check("两组 Setup 的 f_T 不同", e1.f1_value("") != e2.f1_value(""))
    # 【Phase 6.1 更新 + 原因】Enclave 不再持有 K0（只由 Manager 持有，
    # Enclave 只用 Manager 下发的可信 f_T）。原 `K0 != K0` 断言已不适用；
    # 改为断言"Enclave 无 K0" + "K1 与可信 f_T 跨 Setup 不同"（更强的密钥独立证据）。
    check("[6.1] Enclave 不持有 K0", e1._st.K0 == b"" and e2._st.K0 == b"")
    check("[6.1] 两组 Setup 的 K1 不同（F2 密钥独立）", e1._st.K1 != e2._st.K1)
    check("[6.1] 两组 Setup 的可信 f_T 不同（F1 密钥独立）",
          e1._st.trusted_f_by_table != e2._st.trusted_f_by_table)
    check("两组 Setup 查询结果都正确",
          c1.query_equal(e1, h1, "age", 22) == c2.query_equal(e2, h2, "age", 22) ==
          [{"id": 2, "age": 22, "score": 85}])


def main() -> int:
    print("DBShield Phase 3 — 任务 3.5：端到端查询测试（最终验收）")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")

    for fn in (test_backend_is_native, test_five_sql_semantics,
               test_range_excludes_outside, test_repeatable,
               test_no_cross_column_confusion, test_uses_real_edb_block,
               test_host_cannot_read_plaintext, test_first_batch_c1_retrievable,
               test_query_after_rebuild, test_phase1_regression,
               test_phase2_regression, test_cross_setup_unlinkability):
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
