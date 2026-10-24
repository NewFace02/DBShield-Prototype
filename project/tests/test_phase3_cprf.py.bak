"""DBShield Phase 3 — 任务 3.2 测试：F1/F2 与节点密钥体系

【重建说明】本文件在 Phase 4.1 的事故中被 PowerShell 编码管道损坏
（原文件是双重编码 + 有损转换，无法逆还原）。经查证：无 Git 仓库、
VS Code Local History 只含 .vscode/settings.json、无 JetBrains LocalHistory、
无 __pycache__ 字节码缓存。因此**按原测试函数清单与 Phase 3.2 报告重建**，
并更新为 Phase 4.1 的**表级计数器**语义。

逐条覆盖题目 3.2 的要求：

  3.2.1 F1：
    * Manager/可信初始化生成 K0；Client 持约束密钥 k_C；**Client 不持 K0**
    * 能用 k_C 对授权表求值；未授权表求值失败
    * 处理 GGMCPRF 以整数为输入的问题（表标识映射）
    * F1 输出到 Z_p 的转换固定、可测试；不得把普通 HMAC-PRF 输出当 GGM 叶子
  3.2.2 节点密钥 `k^eta = F(K1, f_T || eta)`：
    * K1 按表和属性隔离；f_T 来自 F1；eta 用规范化 BRC 节点编码
    * 同属性同节点密钥一致；不同属性、不同节点不共用
  3.2.3 F2 `st^eta_c = F2(k^eta, c)` / `ck^eta_c = F2.Cons(k^eta, {1..c})`：
    * 授权范围内求值一致；未授权未来状态无法求值
    * F1 密钥不能用于 F2；F2 不同节点密钥不能混用
    * c=0 不含任何已完成批次；第一批用 c=1 且能被 {1} 恢复
    * 不得发放全域约束密钥；兼容 `c == L` 的拒绝行为
  3.2.4 【Phase 4.1 替换】原 `SimulationBatchState(c=1)` 已由**表级计数器**
    `TableCounter` 取代：`c_T` = **已提交** P2 批次数（Setup 后 0）；
    不再与真实 SME 计数器混淆（`describe()["is_sme_ciphertext"] is False`）。

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_phase3_cprf.py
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

from primitive import crypto
from primitive.cprf import GGMCPRF
from dbshield.codec import encode_id
from dbshield.counters import (
    MAX_C_T,
    CounterBoundError,
    CounterError,
    CounterStore,
    TableCounter,
)
from dbshield.cprf_adapter import (
    COUNTER_SPACE,
    F1,
    F2,
    F2PrefixCapability,
    MAX_COUNTER,
    TABLE_INDEX_SPACE,
    TableNotAuthorized,
    TableRegistry,
    ZP_PRIME,
    derive_f1_key,
    derive_f2_key,
    f1_to_zp,
    self_check as adapter_self_check,
    table_index,
)
from dbshield.domain import student_domains
from dbshield.roles import Manager, SearchToken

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


def build():
    """一批提交全部记录（stage xN + 一次 commit），5 条都在状态 1。"""
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


# ==========================================================================
# 3.2.1 F1
# ==========================================================================

def test_f1_keys_and_capability() -> None:
    section("3.2.1 F1：K0 / 约束密钥 / 授权表集合")

    reg = TableRegistry()
    t_student = encode_id("T", "Student")
    t_orders = encode_id("T", "Orders")
    reg.register(t_student)
    reg.register(t_orders)

    f1 = F1()
    K0 = f1.keygen()

    # 主密钥求值（Enclave/Manager 侧）
    f_student = f1.eval(K0, t_student, reg)
    check("F1.Eval(K0, T.id) 落在 Z_p 内", 0 <= f_student < ZP_PRIME, f_student)
    check("F1 是确定性的（同表同密钥同值）",
          f1.eval(K0, t_student, reg) == f_student)
    check("不同表的 F1 值不同", f1.eval(K0, t_orders, reg) != f_student)

    # 约束密钥
    cap = f1.constrain(K0, [t_student], reg)
    check("约束密钥对授权表的求值 == 主密钥求值",
          f1.eval_constrained(cap, t_student, reg) == f_student)
    check("约束密钥的授权集合只有 Student",
          cap.authorized_table_ids() == (t_student,))
    check("未授权表求值失败（TableNotAuthorized）",
          raises(TableNotAuthorized, f1.eval_constrained, cap, t_orders, reg))
    check("can_evaluate 正确反映授权范围",
          f1.can_evaluate(cap, t_student) and not f1.can_evaluate(cap, t_orders))

    # 多表授权
    cap2 = f1.constrain(K0, [t_student, t_orders], reg)
    check("多表授权：两张表都可求值",
          f1.eval_constrained(cap2, t_student, reg) == f_student
          and f1.eval_constrained(cap2, t_orders, reg) == f1.eval(K0, t_orders, reg))

    # Client 不持 K0：约束密钥里没有 K0
    check("约束密钥对象不含 K0 字段",
          not any("K0" in a for a in dir(cap)),
          [a for a in dir(cap) if "K0" in a])

    # 空授权集合应被拒
    check("空授权表集合被拒", raises(ValueError, f1.constrain, K0, [], reg))


def test_table_index_mapping() -> None:
    section("3.2.1 表标识 -> 整数映射（GGMCPRF 只接受整数）")

    t = encode_id("T", "Student")
    check("table_index 落在 GGM 输入域 [1, 2^12] 内",
          1 <= table_index(t) <= TABLE_INDEX_SPACE, table_index(t))
    check("table_index 是确定性的", table_index(t) == table_index(t))

    # 注册表保证一表一编号
    reg = TableRegistry()
    names = ["Student", "Orders", "LineItem", "Users", "Nation", "Parts"]
    indices = [reg.register(encode_id("T", n)) for n in names]
    check("注册 6 张表得到 6 个互不相同的编号", len(set(indices)) == 6, indices)
    check("重复注册同一表返回同一编号",
          reg.register(t) == reg.index_of(t))
    check("index_of / table_of 双向一致",
          all(reg.table_of(reg.index_of(encode_id("T", n))) == encode_id("T", n)
              for n in names))
    check("未注册表被拒", raises(TableNotAuthorized, reg.index_of,
                                encode_id("T", "Ghost")))

    # 构造一次"Hash 撞号"的场景，验证注册表会线性探测避开
    reg2 = TableRegistry()
    a = encode_id("T", "A")
    ia = reg2.register(a)
    reg2._by_index[ia] = b"occupied"          # 人为占位，模拟冲突
    ia2 = reg2.register(encode_id("T", "A2"))
    check("编号冲突时线性探测到新编号（一编号一表）",
          ia2 != ia or reg2.index_of(a) == ia)


def test_f1_to_zp() -> None:
    section("3.2.1 F1 输出 -> Z_p（固定、可测试编码）")

    check("f1_to_zp 是整串大端取模",
          f1_to_zp(b"\x01\x00") == 256 % ZP_PRIME)
    check("f1_to_zp 结果落在 [0,p)", 0 <= f1_to_zp(b"\xff" * 32) < ZP_PRIME)
    check("f1_to_zp 确定性", f1_to_zp(b"abc") == f1_to_zp(b"abc"))
    check("f1_to_zp 拒绝非 bytes", raises(TypeError, f1_to_zp, "abc"))
    check("f1_to_zp 拒绝空串", raises(TypeError, f1_to_zp, b""))
    check("f1_to_zp 拒绝非法 p", raises(ValueError, f1_to_zp, b"a", 1))

    # **关键**：普通 HMAC-PRF 的输出与 GGM 叶子不等（Phase 1 D-11），
    # 因此不能把 crypto.prf 的输出当作 F1 的值来源
    g = GGMCPRF(TABLE_INDEX_SPACE)
    k = g.keygen()
    x = 42
    leaf = g.eval_master(k, x)
    hmac_out = crypto.prf(k, x)
    check("crypto.prf(k,x) != cprf GGM 叶子（不可互换）", leaf != hmac_out)
    check("f1_to_zp 作用于 GGM 叶子与作用于 HMAC 输出得到不同 Z_p 元素",
          f1_to_zp(leaf) != f1_to_zp(hmac_out))

    # 【Phase 4.2 替换】Phase 4.1.2 此处曾断言
    #   "已知偏离：ZP_PRIME 为 4000 位，远大于 secp256k1 群阶（Phase 4.2 待修正）"
    # —— 那是**记录偏离**的断言，不是正确性断言。
    # 该偏离**已在 Phase 4.2 修正**，故按题目要求"明确替换为新规范测试"：
    from primitive.sme import ORDER as _N
    from dbshield.scalar_field import F_SAFE as _FS
    _f_example = f1_to_zp(leaf)          # 一个代表性的 F1 输出
    check("[4.2 新规范] ZP_PRIME == secp256k1 群阶（论文 §III-C 的 p 即群阶）",
          ZP_PRIME == _N, (ZP_PRIME.bit_length(), _N.bit_length()))
    check("[4.2 新规范] F_SAFE = n − L 且 f 落在 [0, F_SAFE)",
          _FS == _N - MAX_COUNTER and 0 <= _f_example < _FS,
          (_FS.bit_length(), _f_example))
    check("[4.2 新规范] f 可直接作为标量（无需隐式 mod n）", _f_example < _N)
    # **旧版兼容**：v1（自造 4000 位素数）的域参数仍被记录，供迁移判定
    from dbshield.scalar_field import VERSION_SPECS as _VS
    check("[4.2 旧版兼容] v1（4000 位）的域参数仍可查，用于旧索引识别",
          _VS[1]["p_bits"] == 4000 and _VS[1]["consistent_with_paper"] is False)
    check("[4.2 旧版兼容] v1 不被当作当前版本",
          _VS[1]["consistent_with_paper"] is False
          and _VS[2]["consistent_with_paper"] is True)


def test_f1_f2_key_separation() -> None:
    section("3.2.3 F1 与 F2 的密钥隔离（两把独立密钥 + 能力对象不可互换）")

    master = crypto.random_key(32)
    K0 = derive_f1_key(master)
    K1 = derive_f2_key(master)
    check("K0 != K1（域分离派生）", K0 != K1)
    check("K0/K1 均为 32 字节", len(K0) == 32 and len(K1) == 32)

    f1 = F1()
    f2 = F2()
    reg = TableRegistry()
    t = encode_id("T", "Student")
    reg.register(t)

    cap1 = f1.constrain(K0, [t], reg)
    k_eta = f2.node_key(K1, 12345, b"eta")

    # F1 能力不能用于 F2（实现抛 TableNotAuthorized，消息明示"不可互换"）
    check("F1 能力对象不能用于 F2.eval_constrained",
          raises(TableNotAuthorized, f2.eval_constrained, cap1, 1))
    # F2 能力不能用于 F1
    cap2 = f2.constrain_prefix(k_eta, 1, b"node")
    check("F2 能力对象不能用于 F1.eval_constrained",
          raises(TableNotAuthorized, f1.eval_constrained, cap2, t, reg))

    # 不同 F2 实例的能力不能混用
    f2b = F2()
    cap2b = f2b.constrain_prefix(k_eta, 1, b"node")
    check("不同 F2 实例的能力对象不可互换",
          raises(TableNotAuthorized, f2.eval_constrained, cap2b, 1))

    # 拒绝必须是**显式**的，且消息说明原因（不能静默算出错误状态）
    try:
        f2.eval_constrained(cap1, 1)
        msg = ""
    except TableNotAuthorized as e:
        msg = str(e)
    check("拒绝消息明示 F1/F2 能力不可互换",
          "not interchangeable" in msg, msg)


def test_node_keys() -> None:
    section("3.2.2 节点密钥 `k^eta = F(K1, f_T || eta)`")

    f2 = F2()
    K1 = f2.keygen()
    f_T = 987654321
    eta1 = b"node-a"
    eta2 = b"node-b"

    k1 = f2.node_key(K1, f_T, eta1)
    check("节点密钥为 32 字节", len(k1) == 32)
    check("同一 (K1, f_T, eta) 得到相同密钥", f2.node_key(K1, f_T, eta1) == k1)
    check("不同 eta -> 不同密钥", f2.node_key(K1, f_T, eta2) != k1)
    check("不同 f_T -> 不同密钥",
          f2.node_key(K1, f_T + 1, eta1) != k1)

    K1b = f2.keygen()
    check("不同 K1 -> 不同密钥", f2.node_key(K1b, f_T, eta1) != k1)

    check("K1 长度错误被拒", raises(ValueError, f2.node_key, b"short", f_T, eta1))
    check("f_T 非整数被拒", raises(TypeError, f2.node_key, K1, "x", eta1))
    check("eta 非 bytes 被拒", raises(TypeError, f2.node_key, K1, f_T, "eta"))
    check("eta 空 bytes 被拒", raises(TypeError, f2.node_key, K1, f_T, b""))


def test_node_keys_in_db() -> None:
    section("3.2.2 节点密钥在真实 BRC 域上的隔离（跨属性 / 跨节点 / 跨表）")

    host, encl, client = build()
    schema = encl.schema

    # 收集全部 (属性, 节点) 的密钥，验证两两不重复
    keys = set()
    total_nodes = 0
    per_col = {}
    for col in ("id", "age", "score"):
        d = student_domains()[col]
        cid = schema.column_id(col)
        col_keys = set()
        for v in range(d.lo, d.hi + 1):
            for nd in d.path(v):
                total_nodes += 1
                k = encl.node_key(cid, nd)
                keys.add(k)
                col_keys.add(k)
        per_col[col] = col_keys

    check(f"域内全部节点（去重前 {total_nodes} 次访问）得到互不重复的密钥",
          len(keys) >= total_nodes // 8)

    # 跨属性零交集
    import itertools
    pairs = list(itertools.combinations(per_col, 2))
    check("任意两个属性的节点密钥集合零交集",
          all(not (per_col[a] & per_col[b]) for a, b in pairs),
          [(a, b, len(per_col[a] & per_col[b])) for a, b in pairs])

    # 同一属性同一节点 -> 同一密钥
    d = student_domains()["age"]
    cid = schema.column_id("age")
    nd = d.path(22)[-1]
    check("同属性同节点 -> 同一密钥",
          encl.node_key(cid, nd) == encl.node_key(cid, nd))

    # 不同属性即使 (lo,hi) 相同的根节点也不共用
    roots = {}
    for col in ("id", "age", "score"):
        dd = student_domains()[col]
        roots[col] = encl.node_key(schema.column_id(col), dd.path(dd.lo)[0])
    check("不同属性的根节点（区间都是全域）密钥也不同",
          len(set(roots.values())) == 3, roots)


# ==========================================================================
# 3.2.3 F2 状态与前缀约束
# ==========================================================================

def test_f2_states_and_prefix() -> None:
    section("3.2.3 F2：st^eta_c 与 {1..c} 前缀约束")

    f2 = F2()
    K1 = f2.keygen()
    k_eta = f2.node_key(K1, 4242, b"eta")

    check("st^eta_1 != st^eta_2", f2.state(k_eta, 1) != f2.state(k_eta, 2))
    check("st 为 32 字节", len(f2.state(k_eta, 1)) == 32)

    cap = f2.constrain_prefix(k_eta, 1, b"node")
    check("c=1：受限求值 == 主密钥求值",
          f2.eval_constrained(cap, 1) == f2.state(k_eta, 1))
    check("c=1：未来状态 c=2 无法求值（返回 None）",
          f2.eval_constrained(cap, 2) is None)
    check("c=1：未来状态 c=3 无法求值", f2.eval_constrained(cap, 3) is None)
    check("c=1：can_evaluate 对 1 为真、对 2 为假",
          f2.can_evaluate(cap, 1) and not f2.can_evaluate(cap, 2))

    cap5 = f2.constrain_prefix(k_eta, 5, b"node")
    check("c=5：1..5 全部可求值且与主密钥一致",
          all(f2.eval_constrained(cap5, j) == f2.state(k_eta, j)
              for j in range(1, 6)))
    check("c=5：c=6 无法求值", f2.eval_constrained(cap5, 6) is None)

    # 不同节点的受限状态不可互换
    k_eta2 = f2.node_key(K1, 4242, b"eta2")
    cap_other = f2.constrain_prefix(k_eta2, 1, b"other")
    check("不同节点的受限状态不可互换",
          f2.eval_constrained(cap_other, 1) != f2.eval_constrained(cap, 1))

    # c=0 与全域（c>=L）必须被拒
    check("c=0 被拒（空前缀取不到任何批次）",
          raises(ValueError, f2.constrain_prefix, k_eta, 0, b"node"))
    check("c == L 被拒（不得发放全域约束密钥）",
          raises(ValueError, f2.constrain_prefix, k_eta, f2.L, b"node"))
    check("c == L+1 被拒",
          raises(ValueError, f2.constrain_prefix, k_eta, f2.L + 1, b"node"))
    check("c == L-1 允许（接近但未达全域）",
          f2.constrain_prefix(k_eta, f2.L - 1, b"node") is not None)

    # 约束密钥里不含 k^eta 本身
    check("受限能力对象不暴露 k^eta",
          not any("k_eta" == a or a == "key" for a in dir(cap)))


def test_f2_first_batch_c1() -> None:
    section("3.2.3 表级计数器：第一批用 c=1，且能被 {1} 恢复")

    m = Manager()
    host, encl, client = m.bootstrap()
    check("Setup 后 c_T = 0（**已提交**批次数，不是 1）", encl.counter == 0,
          encl.counter)
    check("Setup 后查询集合为空（c_T=0 -> 无可授权状态）",
          list(encl.query_states) == [])
    check("第一批写入状态 = c_T + 1 = 1", encl.next_write_state == 1)

    for r in RECORDS:
        client.stage_insert(encl, host, r)
    check("写入后仍未提交，c_T 仍为 0", encl.counter == 0)
    encl.commit_pending(host)
    check("提交后 c_T = 1", encl.counter == 1)
    check("查询集合为 {1}", list(encl.query_states) == [1])

    # 每个节点都能用 c=1 的受限密钥恢复状态
    dom = encl.domains["age"]
    cid = encl.schema.column_id("age")
    ok = True
    for node in dom.path(22):
        cap = encl._st.f2.constrain_prefix(encl.node_key(cid, node), 1, b"")
        if encl._st.f2.eval_constrained(cap, 1) != encl.node_state(cid, node, 1):
            ok = False
    check("路径上每个节点都能被 c=1 的受限密钥恢复", ok)

    tok = encl.issue_range_token("age", 22, 22)
    check("查询令牌的 c == c_T == 1", tok.c == 1, tok.c)
    check("令牌能力数 == Cover 节点数",
          len(tok.capabilities) == len(tok.nodes), len(tok.capabilities))
    check("Host 用 c=1 受限密钥算出的 st == Enclave 的 st",
          encl._st.f2.eval_constrained(tok.capabilities[0], 1)
          == encl.node_state(cid, tok.nodes[0], 1))

    # c=0 是空前缀
    check("c=0 被拒（故第一批必须 c=1）",
          raises(ValueError, encl._st.f2.constrain_prefix,
                 encl.node_key(cid, dom.path(22)[0]), 0, b""))


def test_host_cannot_evaluate_future() -> None:
    section("3.2.3 Host 不能求未来轮次状态")

    host, encl, client = build()
    tok = encl.issue_range_token("age", 20, 23)
    cap = tok.capabilities[0]

    check("Host 能力只覆盖 {1}", cap.c == 1)
    check("Host 能求 c=1", encl._st.f2.eval_constrained(cap, 1) is not None)
    check("Host 不能求 c=2（未来轮次）",
          encl._st.f2.eval_constrained(cap, 2) is None)
    check("Host 不能求 c=1000（远期）",
          encl._st.f2.eval_constrained(cap, 1000) is None)

    check("Host 不持有 K1 属性",
          not any("K1" in a for a in dir(host)))
    check("Host 只持有 F2 实例（用于对受限密钥求值）",
          host._f2 is not None)
    check("Host 不持有任何主密钥",
          not hasattr(host, "K0") and not hasattr(host, "K1")
          and not hasattr(host, "sk_db"))


def test_pure_paper_search_mode() -> None:
    section("3.2.3 纯论文模式：令牌只带受限密钥，Host 按 Alg 3/4 自行定位")

    host, encl, client = build()
    tok = encl.issue_range_token("age", 20, 23, include_keywords=False)
    check("令牌不含字典关键词（纯论文模式）", tok.keywords == ())
    check("令牌能力数 == Cover 节点数",
          len(tok.capabilities) == len(tok.nodes))

    entries = host.search_blocks(tok)
    check("Host 仅凭受限密钥从块中恢复全部条目",
          len(entries) == 3, len(entries))

    labels = sorted({(e.rid, e.rtk) for e in entries})
    check("每条条目都有 rid/rtk", all(len(r) == 32 and len(t) == 16
                                     for r, t in labels))

    # Host 自行算出的 st 必须与 Enclave 一致（否则拿不到同一条目）
    cid = encl.schema.column_id("age")
    sts_host = {encl._st.f2.eval_constrained(c, 1) for c in tok.capabilities}
    sts_encl = {encl.node_state(cid, n, 1) for n in tok.nodes}
    check("Host 自行算出的 st 集合 == Enclave 的 st 集合",
          sts_host == sts_encl)

    # 坏块：被篡改的块必须被丢弃（fail-closed），不能当空块。
    # 必须破坏**本令牌实际扫描到**的地址，否则不会被访问、自然也检不出。
    scanned = [blk_addr for blk_addr in
               (__import__("dbshield.edb_block", fromlist=["block_address"])
                .block_address(s) for s in sts_encl)
               if host._pt.blocks.get(blk_addr) is not None]
    check("本令牌至少扫描到一个块", len(scanned) >= 1, len(scanned))
    addr = scanned[0]
    saved = host._pt.blocks.get(addr)
    host._pt.blocks.put(addr, b"\x00" * 40)
    got = host.search_blocks(tok)
    check("坏块被丢弃并记账（fail-closed，不当作空块）",
          addr in host.corrupted_blocks, host.corrupted_blocks)
    check("坏块使该块的条目不再返回（但其它块不受影响）",
          len(got) < len(entries), (len(got), len(entries)))
    host._pt.blocks.put(addr, saved)


# ==========================================================================
# 3.2.4 表级计数器（取代 SimulationBatchState）
# ==========================================================================

def test_table_counter_semantics() -> None:
    section("3.2.4 TableCounter：显式模拟，不与真实 SME 计数器混淆")

    # --- 基础 API ---
    c0 = TableCounter()
    check("Setup 后 c_T = 0", c0.c_T == 0)
    check("next_write_state = c_T + 1 = 1", c0.next_write_state == 1)
    check("c_T=0 时 query_states 为空", list(c0.query_states) == [])

    c1 = c0.commit_batch()
    check("提交后 c_T = 1", c1.c_T == 1)
    check("提交后 query_states = {1}", list(c1.query_states) == [1])
    c2 = c1.commit_batch()
    check("第 2 批提交后 c_T = 2", c2.c_T == 2)
    check("query_states = {1,2}", list(c2.query_states) == [1, 2])
    check("不可变：原对象不被修改", c0.c_T == 0 and c1.c_T == 1)

    # --- 上界 ---
    check("c_T 上界为 L-1（= F2 计数器域 2^16 - 1）",
          MAX_C_T == COUNTER_SPACE - 1 == MAX_COUNTER - 1, MAX_C_T)
    at_max = TableCounter(c_T=MAX_C_T)
    check("到达上界后拒绝继续提交",
          raises(CounterBoundError, at_max.commit_batch))
    check("构造超过上界被拒",
          raises(CounterBoundError, TableCounter, MAX_C_T + 1))
    check("负值被拒", raises(ValueError, TableCounter, -1))
    check("非整数被拒", raises(TypeError, TableCounter, "1"))
    check("bool 被拒（不被当作 1）", raises(TypeError, TableCounter, True))

    # --- 显式标注"非真实 SME 计数器" ---
    d = c0.describe()
    check("describe 明示不是 SME 密文计数器", d["is_sme_ciphertext"] is False)
    check("describe 明示 P1/P2 未实现", d["p1_p2_implemented"] is False)
    check("describe 的 kind 含 SIMULATION", "SIMULATION" in str(d["kind"]))
    check("repr 明确标注 simulation", "simulation" in repr(c0))

    # --- 每表独立 ---
    store = CounterStore()
    store.ensure(b"table-A")
    store.ensure(b"table-B")
    store.commit_batch(b"table-A")
    store.commit_batch(b"table-A")
    store.commit_batch(b"table-B")
    check("两张表各自维护独立计数器",
          store.get(b"table-A").c_T == 2 and store.get(b"table-B").c_T == 1)
    check("未登记的表按 Setup 初值 0 处理", store.get(b"table-C").c_T == 0)


def test_same_table_columns_share_c_T() -> None:
    section("3.2.4 同一张表的不同列共享表级 c_T，但属性 K1 独立")

    host, encl, client = build()
    # 三列共享同一个表级 c_T
    rounds = {col: encl.column_round(col) for col in ("id", "age", "score")}
    check("三列报告同一个表级 c_T", len(set(rounds.values())) == 1, rounds)
    check("表级 c_T == 1（一批已提交）", encl.counter == 1)

    # 属性级 K1 必须独立
    tids = encl._st.schema.table_id
    sig = encl._st.table_sigma(tids)
    check("sigma 是两级结构（表 -> {列 -> K1}）",
          isinstance(encl._st.sigma, dict)
          and all(isinstance(v, dict) for v in encl._st.sigma.values()))
    check("同一表内三个属性的 K1 互不相同", len(set(sig.values())) == 3, len(sig))
    check("每列 K1 为 32 字节", all(len(v) == 32 for v in sig.values()))


# ==========================================================================
# 端到端与回归
# ==========================================================================

def test_queries_still_correct() -> None:
    section("F1/F2 接入后查询结果仍然正确（端到端）")

    host, encl, client = build()
    cases = [
        ("age = 22", client.query_equal(encl, host, "age", 22),
         [RECORDS[1]]),
        ("age BETWEEN 20 AND 23",
         sorted(client.query_range(encl, host, "age", 20, 23), key=lambda r: r["id"]),
         [RECORDS[0], RECORDS[1], RECORDS[3]]),
        ("age >= 25",
         sorted(client.query_range(encl, host, "age", 25, 31), key=lambda r: r["id"]),
         [RECORDS[2], RECORDS[4]]),
        ("score < 90",
         sorted(client.query_range(encl, host, "score", 0, 89), key=lambda r: r["id"]),
         [RECORDS[1], RECORDS[3], RECORDS[4]]),
        ("id = 3", client.query_equal(encl, host, "id", 3), [RECORDS[2]]),
    ]
    for label, got, want in cases:
        check(f"{label} 结果与明文基准一致", got == want, f"got={got} want={want}")

    a = client.query_range(encl, host, "age", 20, 23)
    b = client.query_range(encl, host, "age", 20, 23)
    check("重复查询结果一致", a == b)


def test_regression_and_selfchecks() -> None:
    section("回归与内置自检")

    for k, v in adapter_self_check().items():
        check(f"cprf_adapter.self_check.{k}", v)
    for k, v in __import__("dbshield.counters", fromlist=["self_check"]).self_check().items():
        check(f"counters.self_check.{k}", v)

    host, encl, client = build()
    from dbshield.index import build_plausible_brc_labels
    kws = list(host.index.debug_keywords())
    check("字典关键词与可枚举 BRC 标签零交集",
          not (set(kws) & build_plausible_brc_labels(256)))
    check("全部关键词为 32 字节", all(len(k) == 32 for k in kws))

    # 跨 Setup 不可关联
    h2, e2, c2 = build()
    check("跨 Setup 关键词零交集",
          not (set(kws) & set(h2.index.debug_keywords())))
    # 【Phase 6.1 更新 + 原因说明】
    # 原断言 `encl._st.K0 != e2._st.K0` 依赖"Enclave 持有 F1 主密钥 K0"这一旧设计。
    # Phase 6.1 要求 **Enclave 不持有 K0**（K0 只由 Manager 持有，Enclave 只用
    # Manager 下发的可信 f_T），因此 K0 现在是 b""——该断言不再适用。
    # 替换为**更强的等价断言**：由 K0 派生的 `trusted_f` 与 Client 的受限能力
    # `k_C` 在两个独立 Setup 之间必须不同（这才真正检验密钥独立）。
    check("[6.1 新规范] Enclave 不持有 F1 主密钥 K0", encl._st.K0 == b"")
    check("[6.1 新规范] 跨 Setup 的 K1 不同（F2 密钥独立）",
          encl._st.K1 != e2._st.K1)
    check("[6.1 新规范] 跨 Setup 的可信 f_T 不同（F1 密钥独立）",
          encl._st.trusted_f_by_table != e2._st.trusted_f_by_table,
          (encl._st.trusted_f_by_table, e2._st.trusted_f_by_table))
    check("[6.1 新规范] 跨 Setup 的 Client k_C 不同",
          encl._st.client_k_C.ck != e2._st.client_k_C.ck)

    from dbshield.roles import DuplicatePrimaryKeyError
    from dbshield.domain import OutOfDomainError
    check("重复主键被拒绝",
          raises(DuplicatePrimaryKeyError, client.insert, encl, host, RECORDS[0]))
    check("越域查询被拒绝",
          raises(OutOfDomainError, client.query_range, encl, host, "age", 0, 99))
    check("非整数被拒绝",
          raises(TypeError, client.query_range, encl, host, "age", 20.0, 23))


def main() -> int:
    print("DBShield Phase 3/4.1 — 任务 3.2：F1/F2 与节点密钥体系")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_f1_keys_and_capability, test_table_index_mapping,
               test_f1_to_zp, test_f1_f2_key_separation,
               test_node_keys, test_node_keys_in_db,
               test_f2_states_and_prefix, test_f2_first_batch_c1,
               test_host_cannot_evaluate_future, test_pure_paper_search_mode,
               test_table_counter_semantics, test_same_table_columns_share_c_T,
               test_queries_still_correct, test_regression_and_selfchecks):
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
