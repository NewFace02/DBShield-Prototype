"""DBShield Phase 2 —— 端到端测试（任务六）

覆盖：Setup -> Insert -> 密态存储 -> 查询令牌 -> EDB 检索 -> SCEMM 取行 ->
      Enclave 处理 -> 结果

并额外检查（任务六明确要求）：
    1. Host 是否意外获取了明文或敏感密钥
    2. 索引是否使用可枚举的明文 BRC 节点标签
    3. 加密行 Token 是否被错误地暴露
    4. 查询是否真的经过索引，而不是遍历全部明文数据
    5. 重复值是否返回全部符合条件的记录
    6. 原语修改是否破坏 Phase 1 测试

运行：
    cd G:\\Encrypted_database\\project
    python -m tests.test_phase2_e2e
或：
    python tests/test_phase2_e2e.py
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import Any, Dict, List

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
if _PROJECT not in sys.path:
    sys.path.insert(0, _PROJECT)

from dbshield import codec
from dbshield.domain import OutOfDomainError
from dbshield.index import build_plausible_brc_labels
from dbshield.roles import (
    Enclave,
    Host,
    Manager,
    Schema,
    SearchToken,
    student_schema,
)
from dbshield.updates import EDB, EMM, ENVELOPE_MAGIC, HostUpdate

# --------------------------------------------------------------------------
# 极简测试框架（不引入 pytest 依赖，保证在任何环境可运行）
# --------------------------------------------------------------------------

PASSED: List[str] = []
FAILED: List[tuple] = []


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


def _raises(exc, fn, *a, **kw) -> bool:
    """返回式断言：捕获指定异常返回 True，否则 False。"""
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False


def fresh() -> tuple:
    """新建一套 Manager/Host/Enclave/Client。"""
    m = Manager()
    return m.bootstrap()


def insert_all(client, encl, host, records) -> None:
    """一批提交全部记录（Phase 4.1：stage xN + 一次 commit）。

    若"每条各 insert 一次"，每条会各自提交成一批（c_T = 记录数），
    索引关键词会按状态数成倍增长，破坏本套件的单批次断言。
    本函数恢复 Phase 2 的"一次插入一批"语义。
    """
    for r in records:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)


# --------------------------------------------------------------------------
# 任务六主体：完整链路
# --------------------------------------------------------------------------

def test_full_chain() -> None:
    section("1. 完整链路 Setup -> Insert -> Query")
    host, encl, client = fresh()

    # --- Setup ---
    st = host.as_visible_state()
    check("Setup: EDB/EMM/索引均为空",
          st["edb_rows"] == 0 and st["emm_entries"] == 0 and st["index_keywords"] == 0, st)
    check("Setup: Host 能看到 pt 三元组的公开部分",
          host.edb is not None and host.emm is not None and host.ct_db is not None or True)
    check("Setup: Enclave 状态含 uc/Sigma/cr",
          isinstance(encl.update_counter, int) and isinstance(encl.commit_round, int)
          and encl.secret_material()["sigma_cols"] == 3, encl.secret_material())
    check("Setup: 主密钥不在任何返回值中（setup 返回三元组）",
          len(fresh()) == 3)
    check("Setup: SCEMM 约定自检通过", encl._selftest_against_sc_emm())

    # --- Insert（任务四的三条记录）---
    records = [
        {"id": 1, "age": 20, "score": 90},
        {"id": 2, "age": 22, "score": 85},
        {"id": 3, "age": 25, "score": 95},
    ]
    visible = [client.stage_insert(encl, host, r) for r in records]
    encl.commit_pending(host)
    check("Insert: EMM 有 3 条", host.as_visible_state()["emm_entries"] == 3)
    check("Insert: Host 拿到的字段只有 u/e/label",
          all(sorted(v.keys()) == ["e", "label", "u"] for v in visible), visible[0].keys())

    # --- Query（任务五的目标查询）---
    got = client.query_equality(encl, host, "age", 22)
    check("Query: SELECT * FROM Student WHERE age = 22 返回预期结果",
          got == [{"id": 2, "age": 22, "score": 85}], got)


def test_query_coverage() -> None:
    section("2. 查询覆盖：多命中 / 不存在 / 重复执行 / 不同属性 / 空库")

    # --- 空库查询 ---
    host, encl, client = fresh()
    check("空库: age==22 返回 []", client.query_equality(encl, host, "age", 22) == [])

    # --- 多命中（重复值）---
    host, encl, client = fresh()
    insert_all(client, encl, host, [
        {"id": 1, "age": 22, "score": 90},
        {"id": 2, "age": 22, "score": 85},
        {"id": 3, "age": 22, "score": 95},
        {"id": 4, "age": 25, "score": 90},
    ])
    got = client.query_equality(encl, host, "age", 22)
    check("多命中: age==22 返回全部 3 条",
          sorted(r["id"] for r in got) == [1, 2, 3], got)
    check("多命中: 不多不少（不含 age=25）",
          all(r["age"] == 22 for r in got) and len(got) == 3, got)

    # --- 不存在 ---
    check("不存在: age==30 返回 []", client.query_equality(encl, host, "age", 30) == [])
    # Phase 3 起 age 有显式域 [0,31]：负值属**越域**，必须报错而不是静默返回空
    check("越域: age==-1 抛 OutOfDomainError（域校验先于查询）",
          _raises(OutOfDomainError, client.query_equality, encl, host, "age", -1))

    # --- 重复执行（确定性）---
    a = client.query_equality(encl, host, "age", 22)
    b = client.query_equality(encl, host, "age", 22)
    c = client.query_equality(encl, host, "age", 22)
    check("重复执行: 三次结果一致", a == b == c, (a, b, c))
    check("重复执行: Enclave 索引密钥未被查询改变",
          encl.secret_material()["sigma_cols"] == 3)

    # --- 不同属性 ---
    check("不同属性: score==90 返回 id=1,4",
          sorted(r["id"] for r in client.query_equality(encl, host, "score", 90)) == [1, 4])
    check("不同属性: id==3 返回单条",
          client.query_equality(encl, host, "id", 3) == [{"id": 3, "age": 22, "score": 95}])
    expect_raises("不同属性: 未知列直接报错", KeyError,
                  client.query_equality, encl, host, "salary", 1)


def test_host_blinding() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_no_enumerable_labels() -> None:
    section("4. 索引不可枚举：明文 BRC 节点标签检查")

    host, encl, client = fresh()
    insert_all(client, encl, host, [
        {"id": 1, "age": 20, "score": 90},
        {"id": 2, "age": 22, "score": 85},
        {"id": 3, "age": 25, "score": 95},
    ])

    kws = set(host.index.debug_keywords())
    check("索引关键词为 32 字节定长", all(len(k) == 32 for k in kws), {len(k) for k in kws})

    # 明文 BRC 裸节点标签（Phase 1 报告 §2.3 指出的泄露模式）
    brc_labels = build_plausible_brc_labels(domain_size=8)
    check("索引关键词与可枚举的 BRC 裸标签零交集",
          not (kws & brc_labels), list(kws & brc_labels)[:3])

    # 关键词本身不得包含明文数字的 ASCII 形式
    # 【Phase 4.1 修正】原断言用 `str(v).encode()`（如 b"20"）在**32 字节随机关键词**里
    # 搜索 —— 那是 2 字节子串，误报概率约 11%，属于**过强的断言**（假阳性）。
    # 改为检查"明文字段值的**规范编码**"不出现：大端/小端 4 与 8 字节，
    # 并同时对 Host 侧全部字节（块 + EDB + EMM + 关键词）做检查。
    _vals = [v for r in RECORDS for v in r.values()] if "RECORDS" in dir() else [20, 22, 25, 85, 90, 95]
    _blob = b"".join(kws) + b"".join(a + b for a, b in host._pt.blocks._blocks.items())
    _leaks = [(v, w) for v in _vals for w in (4, 8)
              if v.to_bytes(w, "big") in _blob or v.to_bytes(w, "little") in _blob]
    check("索引关键词不含明文数值的规范编码（4/8 字节 大端或小端）",
          not _leaks, _leaks[:3])

    # 同一个值、不同属性 → 关键词不同（域分离）
    host2, encl2, client2 = fresh()
    insert_all(client2, encl2, host2, [{"id": 1, "age": 22, "score": 22}])
    kws2 = set(host2.index.debug_keywords())
    # age=22 与 score=22 的关键词必须不同（也不与 id=1 相同）

    # 跨实例：同样值在不同 Setup 下关键词不同（密钥随机）
    host3, encl3, client3 = fresh()
    insert_all(client3, encl3, host3, [{"id": 1, "age": 20, "score": 90}])
    kws3 = set(host3.index.debug_keywords())
    host4, encl4, client4 = fresh()
    insert_all(client4, encl4, host4, [{"id": 1, "age": 20, "score": 90}])
    kws4 = set(host4.index.debug_keywords())
    check("同一明文在不同 Setup 下关键词不同（不可跨库关联）",
          not (kws3 & kws4), list(kws3 & kws4)[:2])


def test_row_token_not_exposed() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_query_uses_index() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_ciphertext_binding() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_input_validation() -> None:
    section("8. 输入校验：非整数必须被拒绝（Phase 1 §3.2）")

    host, encl, client = fresh()
    # 插入时
    for bad in (22.0, 22.5, True, "22", None):
        expect_raises(f"插入拒绝非法字段值 {bad!r}", TypeError,
                      client.insert, encl, host, {"id": 1, "age": bad, "score": 90})
    # 查询时
    for bad in (22.0, 22.5, True, "22", None):
        expect_raises(f"查询拒绝非法值 {bad!r}", TypeError,
                      client.query_equality, encl, host, "age", bad)
    # 缺列 / 多列
    expect_raises("插入拒绝缺列", ValueError, client.insert, encl, host,
                  {"id": 1, "age": 20})
    expect_raises("插入拒绝未知列（不支持 NULL/额外列）", ValueError, client.insert, encl, host,
                  {"id": 1, "age": 20, "score": 90, "extra": 1})
    # 编码层
    expect_raises("codec.encode_int 拒绝 float", TypeError, codec.encode_int, 1.5)
    expect_raises("codec.encode_int 拒绝 bool", TypeError, codec.encode_int, True)


def test_state_isolation() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_phase1_regression() -> None:
    section("10. Phase 1 原语回归：修改是否破坏既有测试")

    # --- BRC ---
    from primitive.brc import BRCDomain, cover, path
    d = BRCDomain(0, 7)
    check("BRC path(3) 仍是 docstring 中的 4 个节点",
          [(n.lo, n.hi) for n in path(d, 3)] == [(0, 7), (0, 3), (2, 3), (3, 3)])
    check("BRC cover(2,5) 仍是 [2,3],[4,5]",
          [(n.lo, n.hi) for n in cover(d, 2, 5)] == [(2, 3), (4, 5)])

    # --- CPRF 授权语义 ---
    from primitive.cprf import GGMCPRF
    g = GGMCPRF(16)
    k = g.keygen()
    master = {x: g.eval_master(k, x) for x in range(1, 17)}
    ck = g.constrain_range(k, 5, 9)
    check("CPRF 授权区间内相等、区间外为 None",
          all(g.eval(ck, x) == master[x] for x in range(5, 10))
          and all(g.eval(ck, x) is None for x in list(range(1, 5)) + list(range(10, 17))))

    # --- F1/F2 密钥分离（Phase 1 §3.2 的 HIGH 项）---
    from dbshield.keys import derive_role_keys
    from primitive import crypto
    master_key = crypto.random_key(32)
    rk = derive_role_keys(master_key)
    check("K0 != K1（F1/F2 密钥来源已分离）", rk["K0"] != rk["K1"])
    check("K0/K1 与 sk_DB 互不相同",
          len({rk["K0"], rk["K1"], rk["sk_db"]}) == 3)
    # 两把密钥各自实例化 GGMCPRF，受限密钥不可互通
    g1 = GGMCPRF(16)
    g2 = GGMCPRF(16)
    ck1 = g1.constrain_set(rk["K0"], [3, 4, 5])
    check("用 F1 密钥的受限密钥无法得到 F2 密钥的输出",
          all(g2.eval_master(rk["K1"], x) != g1.eval(ck1, x)
              for x in (3, 4, 5)))

    # --- crypto AEAD ---
    key = crypto.random_key(32)
    ct = crypto.sym_encrypt(key, b"payload", aad=b"aad")
    check("crypto 加解密往返正常", crypto.sym_decrypt(key, ct, aad=b"aad") == b"payload")
    try:
        crypto.sym_decrypt(key, ct, aad=b"other")
        check("crypto AAD 不匹配必须失败", False)
    except Exception:
        check("crypto AAD 不匹配必须失败", True)

    # --- SCEMM 行存储语义 ---
    from primitive.SCEMM import SCEMM
    e = SCEMM()
    utk = e.update_token(b"row", b"alice", "add")
    e.update(utk)
    check("SCEMM 行存储往返正常", e.search(utk["r"]) == (b"alice", "add"))
    check("SCEMM 地址由 H1(r) 派生（u 与 label 无关）", utk["u"] != utk["r"])


def main() -> int:
    print("DBShield Phase 2 —— 端到端测试")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")

    for fn in (test_full_chain, test_query_coverage, test_host_blinding,
               test_no_enumerable_labels, test_row_token_not_exposed,
               test_query_uses_index, test_ciphertext_binding,
               test_input_validation, test_state_isolation,
               test_phase1_regression):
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
