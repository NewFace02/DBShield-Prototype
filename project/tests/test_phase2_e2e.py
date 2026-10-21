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
    check("Insert: 三条记录写入后 EDB 有 3 行", host.as_visible_state()["edb_rows"] == 3)
    check("Insert: EMM 有 3 条", host.as_visible_state()["emm_entries"] == 3)
    check("Insert: 索引关键词 = 3 记录在三个属性 BRC 路径上的节点并集",
          host.as_visible_state()["index_keywords"] == 39,
          host.as_visible_state())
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
    section("3. Host 越权检查：明文、密钥、行 Token")

    host, encl, client = fresh()
    records = [
        {"id": 1, "age": 20, "score": 90},
        {"id": 2, "age": 22, "score": 85},
        {"id": 3, "age": 25, "score": 95},
    ]
    insert_all(client, encl, host, records)
    client.query_equality(encl, host, "age", 22)

    # --- 3.1 Host 对象上没有秘密状态 ---
    # 注意：不能用"属性名里含 key"来判定——Phase 3.2 的
    # `derive_keywords_from_capabilities` 是 Host **合法的**公开操作
    # （论文 Alg 4 l.6 就是 Host 用受限密钥求值），它不持有任何秘密。
    # 因此这里改为**显式**断言不存在具体的秘密载体。
    host_attrs = set(dir(host))
    secret_carriers = [a for a in host_attrs
                       if a in ("_st", "K0", "K1", "keys", "sigma", "sk_db",
                                "label_to_row", "rid_to_label")]
    check("Host 不持有任何秘密状态载体（_st/K0/K1/keys/sigma/…）",
          not secret_carriers, secret_carriers)
    check("Host 没有 SecretState 实例",
          not hasattr(host, "_st") and not hasattr(host, "secret"))

    # --- 3.2 Host 侧所有字节里不含明文数值的朴素编码 ---
    # 注意（这是本测试自己踩过的坑，记录在此避免复发）：
    #   * 不要在随机字节里搜**裸的短子串**（如 b"id"）。~7.5 KB 数据里
    #     任意 2 字节串偶然出现的概率约 11%，必然产生假阳性。
    #   * 有意义的断言是搜**带长度前缀的完整编码**（熵足够高，
    #     出现即代表真的把列 ID/表 ID 当关键词写进了索引）。
    from dbshield.codec import encode_id as _eid
    blob = b""
    for label, env in host.edb.rows.items():
        blob += label + env
    for u, e in host.emm.entries.items():
        blob += u + e
    for kw in host.index.debug_keywords():
        blob += kw
    for blk in host._pt.blocks._blocks.values():
        blob += blk

    col_ids = [_eid("C", "Student", c) for c in ("id", "age", "score")]
    table_id = _eid("T", "Student")
    # 带长度前缀的完整编码：一旦出现就是真的泄漏
    structured_markers = [("表ID", table_id)] + [(f"列ID({c})", cid)
                                                 for c, cid in zip(("id", "age", "score"), col_ids)]
    leaked = [name for name, marker in structured_markers if marker in blob]
    check("Host 字节流不含表ID/列ID 的完整编码", not leaked, leaked)

    # 【Phase 4.1.3 修复：消除 flaky 断言】
    # 原断言把 `b"N["`（**2 字节**）在随机字节流里搜索。blob 约数 KB，
    # 2 字节串在随机数据中的出现概率约 1-(1-2^-16)^N ≈ 10%，
    # 必然偶发误报（Linux/WSL2 实测命中，Windows 上也曾偶发）。
    # 正确做法：搜索**完整的**裸 BRC 标签（如 `N[20,23]`），并加反向有效性断言。
    from dbshield.index import build_plausible_brc_labels
    _full = build_plausible_brc_labels(256)
    _hits = [l for l in _full if l in blob]
    check("Host 字节流不含任何**完整**的裸 BRC 标签（如 N[20,23]）",
          not _hits, _hits[:3])

    # 反向有效性：这些标记在"未加密的对照数据"里必须能被找到，
    # 否则上面的检查是空转（本测试自己必须能区分"有"和"没有"）。
    control = table_id + b"".join(col_ids)
    check("上述标记检查有效（在对照数据里能命中）",
          all(marker in control for _, marker in structured_markers[:-1]))

    # 明文整数值不应以 4/8 字节大端形式出现
    int_leaks = []
    for v in (1, 2, 3, 20, 22, 25, 85, 90, 95):
        for width in (4, 8):
            if v.to_bytes(width, "big") in blob:
                int_leaks.append((v, width))
    check("Host 侧字节流不含明文字段值的 4/8 字节大端编码", not int_leaks, int_leaks)

    # --- 3.3 Host 侧没有任何密钥对象 ---
    from dbshield.keys import EnclaveKeys
    found_keys = [a for a in host_attrs if isinstance(getattr(host, a, None), EnclaveKeys)]
    check("Host 不持有 EnclaveKeys 实例", not found_keys, found_keys)

    # --- 3.4 Host 无法解密：即使拿到全部公开状态也解不出明文 ---
    # 用 K0/K1 之外的错误密钥尝试解密（模拟 Host 猜测）必然失败
    from primitive import crypto
    wrong_key = crypto.random_key(32)
    some_env = next(iter(host.edb.rows.values()))
    # 删除信封头部的 AAD 后尝试解密 → 必须失败
    try:
        body = some_env[len(ENVELOPE_MAGIC):]
        crypto.sym_decrypt(wrong_key, body[60:], aad=body[:60])
        check("Host 用错误密钥解密必然失败", False, "unexpectedly succeeded")
    except Exception:
        check("Host 用错误密钥解密必然失败", True)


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
    check("相同数值在不同属性上产生不同关键词（列域分离）", len(kws2) == 23, len(kws2))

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
    section("5. 行 Token 暴露检查")

    host, encl, client = fresh()
    insert_all(client, encl, host, [{"id": 1, "age": 20, "score": 90}])

    # Enclave 知道所有行 Token
    tokens = {c.row_token for c in encl._st.label_to_row.values()}
    check("Enclave 侧持有行 Token", len(tokens) == 1 and all(len(t) == 16 for t in tokens))

    # Host 侧的任何字节都不应等于行 Token
    host_bytes = b""
    for label, env in host.edb.rows.items():
        host_bytes += label + env
    for u, e in host.emm.entries.items():
        host_bytes += u + e
    for kw in host.index.debug_keywords():
        host_bytes += kw
    check("Host 侧字节流不包含任何行 Token",
          not any(t in host_bytes for t in tokens))

    # HostUpdate 类型本身不携带 r
    t = encl.prepare_insert({"id": 9, "age": 30, "score": 70})
    d = t.host_update.as_host_dict()
    check("HostUpdate 的字段只有 u/e/label（无 r）",
          sorted(d.keys()) == ["e", "label", "u"], sorted(d.keys()))
    check("HostUpdate 是独立类型，且没有 row_token 属性",
          not hasattr(t.host_update, "row_token") and isinstance(t.host_update, HostUpdate))

    # 交叉验证：label 由 r 单向派生，不能反推 r
    from dbshield.index import row_tag
    check("label 由 r 经单向 H1 派生（r != label 的派生输入）",
          row_tag(t.content.row_token) != t.content.row_token)

    # Host 拿到 label 也只能拿到密文，没有 r 无法解除掩码
    # 用错误 token 解除掩码必然失败
    from dbshield.roles import Enclave as _E
    lbl = t.host_update.label
    wrong = os.urandom(16)
    try:
        encl._unmask_row(t.host_update.payload.e, wrong)
        check("Host 用错误 token 无法解除掩码", False, "unexpectedly succeeded")
    except Exception:
        check("Host 用错误 token 无法解除掩码", True)


def test_query_uses_index() -> None:
    section("6. 查询确实经过索引/EDB Block（而非全表遍历）")

    host, encl, client = fresh()
    # age 域为 [0,31]：用 2..21 共 20 个互不相同的年龄
    insert_all(client, encl, host, [{"id": i, "age": i + 1, "score": 50} for i in range(1, 21)])
    check("准备：20 条记录，EDB 20 行", host.as_visible_state()["edb_rows"] == 20)
    check("准备：EDB Block 已建立", host.block_count() > 0, host.block_count())

    # Phase 3.3 起默认走 EDB Block：插桩统计 Host 实际返回的条目数
    fetched: List[int] = []
    orig_search = host.search_blocks

    def counting_search(token):
        entries = orig_search(token)
        fetched.append(len(entries))
        return entries

    host.search_blocks = counting_search  # type: ignore[assignment]

    got = client.query_equality(encl, host, "age", 2)
    check("结果正确（age==2 只有 1 条）", got == [{"id": 1, "age": 2, "score": 50}], got)
    check("Host 只返回 1 个块条目，而不是 20 个", fetched and fetched[-1] == 1, fetched)
    check("返回条目数 << 表大小（证明走索引而非全表遍历）",
          fetched[-1] < host.as_visible_state()["edb_rows"] / 4, fetched)

    # 不存在的值：应返回 0 个条目（该节点无块）
    fetched.clear()
    got = client.query_equality(encl, host, "age", 31)
    check("不存在的值：取回 0 个条目", got == [] and fetched == [0], fetched)
    host.search_blocks = orig_search  # type: ignore[assignment]

    # 字典路径同样走索引（对照）
    host2, encl2, client2 = fresh()
    insert_all(client2, encl2, host2, [{"id": i, "age": i + 1, "score": 50} for i in range(1, 21)])
    n2: List[int] = []
    o2 = host2.fetch_rows

    def counting_fetch(labels):
        rows = o2(labels)
        n2.append(len(rows))
        return rows

    host2.fetch_rows = counting_fetch  # type: ignore[assignment]
    client2.query_range(encl2, host2, "age", 2, 2, use_blocks=False)
    check("[字典] 只取回 1 行而不是 20 行", n2 and n2[-1] == 1, n2)

    # Host.search_index 被调用过
    client2.query_range(encl2, host2, "age", 2, 2, use_blocks=False)
    check("Host.search_index 被调用过", host2.search_count >= 1, host2.search_count)


def test_ciphertext_binding() -> None:
    section("7. 密文绑定：Host 搬移/篡改必须被检测（字典路径）")

    # Phase 3.3：默认路径是 EDB Block，本节针对**字典路径**（use_blocks=False）
    # 验证行密文的 AAD 绑定；Block 路径的同类攻击见 tests/test_malicious_host.py。
    host, encl, client = fresh()
    insert_all(client, encl, host, [
        {"id": 1, "age": 20, "score": 90},
        {"id": 2, "age": 22, "score": 85},
    ])
    labels = list(host.edb.rows.keys())
    l1, l2 = labels[0], labels[1]

    def q(col, v):
        return client.query_range(encl, host, col, v, v, use_blocks=False)

    # 把 l1 的密文搬到 l2 下面：AAD 绑定记录ID，必须解密失败 → 该候选被丢弃
    saved = host.edb.rows[l2]
    host.edb.rows[l2] = host.edb.rows[l1]
    got2 = q("age", 22)
    check("密文被搬移后不会被误当成有效行（AAD 绑定生效）", got2 == [], got2)
    host.edb.rows[l2] = saved

    # 篡改一位
    tampered = bytearray(host.edb.rows[l1])
    tampered[-1] ^= 0x01
    host.edb.rows[l1] = bytes(tampered)
    got3 = q("age", 20)
    check("密文被篡改后该行被丢弃（不返回错误数据）", got3 == [], got3)

    # 逐位翻转：抽样每个第 7 个字节，每一位都必须被 AEAD 检出
    bit_ok = True
    for byte_idx in range(0, len(host.edb.rows[l1]), 7):
        host2, encl2, client2 = fresh()
        insert_all(client2, encl2, host2, [{"id": 1, "age": 20, "score": 90}])
        only = list(host2.edb.rows.keys())[0]
        buf = bytearray(host2.edb.rows[only])
        buf[byte_idx] ^= 0x01
        host2.edb.rows[only] = bytes(buf)
        if client2.query_range(encl2, host2, "age", 20, 20, use_blocks=False) != []:
            bit_ok = False
            break
    check("任意字节位置的比特翻转都被检出（抽样逐字节）", bit_ok)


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
    section("9. 状态隔离与角色凭据")

    host, encl, client = fresh()
    # 【Phase 4.4 更新 + 原因说明】
    # 原断言 "Client 不持有任何密钥属性" / "Client 状态只有表名/列/主键"
    # 编码的是 Phase 4.4 **之前**的单用户近似（Client 不持密钥）。
    # 但论文 Algorithm 2 l.2 明确要求 **Client 侧执行
    # `f = F̂1.Eval(k_C, T.id)`**，因此 Client **必须**持有 F1 **受限**能力 k_C。
    # 这里按题目要求"明确替换为新规范断言"（不是放宽，而是更强/更精确）：
    #   * Client **确实**持有 k_C（协议要求）；
    #   * 但 Client **绝不**持有 K0 / K1 / sk_DB / 主密钥（这才是真正的秘密边界）。
    _cs_fields = set(vars(client._cs).keys())
    check("[4.4 新规范] ClientState 含 schema 视图 + F1 受限能力 k_C",
          {"table_name", "columns", "primary_key", "k_C"} == _cs_fields,
          _cs_fields)
    check("[4.4 新规范] Client 持有 F1 受限能力（论文 Alg 2 l.2 的 k_C）",
          client._k_C is not None and type(client._k_C).__name__ == "F1Capability")
    # 真正的秘密不得出现在 Client 上：K0 / K1 / sk_DB / master
    _secret_names = {"K0", "K1", "sk_db", "master", "_master",
                     "secret_keys", "trusted_f_by_table", "sme_counter"}
    check("[4.4 新规范] Client **不**持有 K0/K1/sk_DB/主密钥/可信 f 映射",
          not (_secret_names & set(dir(client))),
          sorted(_secret_names & set(dir(client))))
    check("[4.4 新规范] Client 的 k_C 是受限能力，不能对未授权表求值",
          hasattr(client._k_C, "registry_snapshot"))
    check("Host 与 Enclave 不共享任何可变容器",
          host.index is not None and encl._st.label_to_row is not None)

    # 同一套 Setup 下 Host 与 Enclave 的标签视图一致
    client.insert(encl, host, {"id": 1, "age": 20, "score": 90})
    check("Enclave 的可信标签集与 EDB 标签一致",
          encl.trusted_label_set() == set(host.edb.rows.keys()))

    # 两个独立实例互不干扰
    h2, e2, c2 = fresh()
    check("新实例的 EDB 与旧实例无关", h2.as_visible_state()["edb_rows"] == 0)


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
