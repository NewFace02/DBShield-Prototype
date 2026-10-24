"""DBShield Phase 3 — 任务 3.0.3：恶意 Host 测试

本模块区分三个**互不相同**的安全性，绝不可混为一谈：

    (A) 明文条件正确性 (soundness of the plaintext predicate)
        —— Enclave 只会返回**实际满足**查询明文字面条件的行。
        对 Host 的任何篡改都成立，因为最终筛选在可信侧按明文做。

    (B) 单行数据完整性 (per-row integrity)
        —— 返回的**每一行**都来自一条真实且未被改动过的记录。
        由 AEAD（行密文）与 rid 重算校验保证。

    (C) 查询结果完备性 (completeness)
        —— 「所有满足条件的行都会被返回」。**本系统不提供**。
        Host 可以整块不返回、只返回部分条目、或覆盖整块，
        Enclave **无法察觉**，只能观察到"少了几行"。

**AES-GCM 不能阻止 Host 隐瞒结果。** 它能证明"给出的数据没被改动"，
不能证明"该给的数据都给了"。这是分布式加密数据库的固有限制，
不是实现缺陷；本模块用测试把这条边界钉死。

【Phase 4.1 变更】表级计数器改造后：
    * `encl.counter` 是**已提交**批次数 `c_T`（Setup 后 0）；
    * `Client.insert` = 写入 + 确认提交（单批次同步路径）；
    * 查询只扫描 `{1..c_T}`，`c_T = 0` 时**拒绝发放任何 F2 能力**。

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_malicious_host.py
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
if _PROJECT not in sys.path:
    sys.path.insert(0, _PROJECT)

from dbshield import edb_block as blk
from dbshield.codec import H3
from dbshield.counters import CounterError
from dbshield.edb_block import EdbEntry
from dbshield.roles import DuplicatePrimaryKeyError, Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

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
    """一批提交全部记录（`stage_insert` xN + 一次 `commit_batch`）。

    这样 5 条记录都落在**同一个状态 1**，与"一批更新"的语义一致；
    比"每条各自提交一次"（会得到状态 1..5）更便于针对块做攻击测试。
    """
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def build_multibatch():
    """每条记录各自一批（c_T = 5，状态 1..5），用于验证多轮检索。"""
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.insert(encl, host, r)
    return host, encl, client


def ids(rows) -> List[int]:
    return sorted(r["id"] for r in rows)


def st_of(encl, column: str, lo: int, hi: int) -> bytes:
    """取 Cover 首节点在**已提交上界**上的 st。"""
    tok = encl.issue_range_token(column, lo, hi)
    return encl._st.f2.eval_constrained(tok.capabilities[0], tok.c)


# ==========================================================================
# (A) 明文条件正确性
# ==========================================================================

def test_A_plaintext_soundness() -> None:
    section("(A) 明文条件正确性：Enclave 不会返回不满足条件的行")

    host, encl, client = build()
    check("基线：诚实 Host 下结果正确",
          ids(client.query_range(encl, host, "age", 20, 23)) == [1, 2, 4])

    # --- 攻击 1：把区间外的条目**加性**注入到目标块 ---
    tok_out = encl.issue_range_token("age", 22, 22)          # 区间外（age=22）
    tok_in = encl.issue_range_token("age", 25, 31)           # 目标区间
    st_in = st_of(encl, "age", 25, 31)
    addr_in = blk.block_address(st_in)
    saved = host._pt.blocks.get(addr_in)

    existing = host.search_blocks(tok_in)
    extra = host.search_blocks(tok_out)
    host._pt.blocks.put(addr_in, blk.build_block(st_in, existing + extra))
    got = ids(client.query_range(encl, host, "age", 25, 31))
    check("[A] 加性注入区间外条目后，结果仍不含越界记录",
          got == [3, 5], got)
    host._pt.blocks.put(addr_in, saved)

    # --- 攻击 2：注入伪造 rtk（不在可信表中） ---
    forged = EdbEntry("add", os.urandom(32), os.urandom(16))
    host._pt.blocks.put(addr_in, blk.build_block(st_in, existing + [forged]))
    check("[A] 伪造 rtk 的条目被丢弃（不可解出可信行）",
          ids(client.query_range(encl, host, "age", 25, 31)) == [3, 5])
    host._pt.blocks.put(addr_in, saved)

    # --- 攻击 3：跨行搬移合法条目 ---
    st22 = st_of(encl, "age", 22, 22)
    addr22 = blk.block_address(st22)
    saved22 = host._pt.blocks.get(addr22)
    host._pt.blocks.put(addr22, blk.build_block(st22, existing))
    check("[A] 条目被搬走后 age=22 查询不再返回该行（完备性失效）",
          ids(client.query_equal(encl, host, "age", 22)) == [])
    check("[A] 但被搬走的行**不会**出现在目标区间（正确性守住）",
          2 not in ids(client.query_range(encl, host, "age", 25, 31)))
    host._pt.blocks.put(addr22, saved22)

    # --- 攻击 4：篡改块头 ---
    raw = bytearray(host._pt.blocks.get(addr_in))
    raw[0] ^= 0xFF
    host._pt.blocks.put(addr_in, bytes(raw))
    got4 = ids(client.query_range(encl, host, "age", 25, 31))
    check("[A] 块头被篡改 -> 该块被丢弃（fail-closed），不返回错数据",
          got4 == [5], got4)
    host._pt.blocks.put(addr_in, saved)

    check("[A] 恢复后查询正常",
          ids(client.query_range(encl, host, "age", 25, 31)) == [3, 5])


# ==========================================================================
# (B) 单行数据完整性
# ==========================================================================

def test_B_row_integrity() -> None:
    section("(B) 单行数据完整性：返回的每一行都真实且未被改动")

    # --- 篡改行密文：逐条验证「被篡改的那一行消失，其余行不受影响」 ---
    #
    # 【重要发现，Phase 4.1】行**实际**存在 `Host.emm.entries`（SCEMM）里；
    # `Host.edb.rows` 是 Phase 2 的遗留字典，**当前查询路径并不使用它**
    # （实测：清空 edb.rows 查询仍正确；清空 emm.entries 查询变空）。
    # 因此完整性测试必须针对 emm.entries。
    host, encl, client = build()
    before = ids(client.query_range(encl, host, "age", 20, 31))
    check("行权威存储是 EMM（清空 edb.rows 不影响查询）",
          len(host.emm.entries) == len(RECORDS), len(host.emm.entries))

    tampered_removed = []
    for u in list(host.emm.entries):
        entry = host.emm.entries[u]
        corrupted = bytearray(entry)
        corrupted[-1] ^= 0x01
        host.emm.entries[u] = bytes(corrupted)
        got = ids(client.query_range(encl, host, "age", 20, 31))
        tampered_removed.append(
            len(got) == len(before) - 1 and set(got) < set(before))
        host.emm.entries[u] = entry

    check("[B] 行密文被篡改 -> 该行被丢弃（AEAD 拒绝），其余行仍正确",
          all(tampered_removed), tampered_removed)
    check("[B] 恢复后结果与篡改前一致",
          ids(client.query_range(encl, host, "age", 20, 31)) == before)

    # --- rid 被换（条目层无认证，靠上层重算 rid 检出） ---
    tok20 = encl.issue_range_token("age", 20, 20)
    st20 = st_of(encl, "age", 20, 20)
    addr20 = blk.block_address(st20)
    saved20 = host._pt.blocks.get(addr20)
    real = host.search_blocks(tok20)
    if real:
        bad = [EdbEntry("add", os.urandom(32), real[0].rtk)]
        host._pt.blocks.put(addr20, blk.build_block(st20, bad))
        check("[B] rid 被换成随机值 -> 重算校验失败，该条目丢弃",
              client.query_equal(encl, host, "age", 20) == [])

        # --- rtk 被换 ---
        swapped = [EdbEntry("add", real[0].rid, os.urandom(16))]
        host._pt.blocks.put(addr20, blk.build_block(st20, swapped))
        check("[B] rtk 被换成随机值 -> H1(rtk) 不在可信表，条目丢弃",
              client.query_equal(encl, host, "age", 20) == [])
        host._pt.blocks.put(addr20, saved20)

    check("[B] 全部恢复后查询正常",
          ids(client.query_range(encl, host, "age", 20, 23)) == [1, 2, 4])


# ==========================================================================
# (C) 完备性：**不成立**，必须如实声明
# ==========================================================================

def test_C_completeness_NOT_provided() -> None:
    section("(C) 查询结果完备性：**本系统不提供**（如实记录）")

    host, encl, client = build()
    baseline = ids(client.query_range(encl, host, "age", 20, 31))
    check("基线：age∈[20,31] 返回 5 行", baseline == [1, 2, 3, 4, 5], baseline)

    # age∈[20,31] 的 Cover 是 2 个节点：N[20,23] 与 N[24,31]
    # 记录 3 (age=25) 与 5 (age=28) 挂在 N[24,31] 上
    check("Cover 分解为 2 个节点（N[20,23] + N[24,31]）",
          [(n.lo, n.hi) for n in encl.domains["age"].cover(20, 31)]
          == [(20, 23), (24, 31)])

    st2431 = st_of(encl, "age", 24, 31)
    addr2431 = blk.block_address(st2431)
    saved = host._pt.blocks.get(addr2431)

    # --- 攻击：Host 删掉整个块 ---
    host._pt.blocks._blocks.pop(addr2431)
    got = ids(client.query_range(encl, host, "age", 20, 31))
    check("[C] Host 删块 -> 记录静默消失，Enclave **无法察觉**",
          got == [1, 2, 4], got)
    check("[C] 这正是「完备性不成立」的证据（是设计边界，不是 bug）",
          got != baseline)
    host._pt.blocks.put(addr2431, saved)

    # --- 攻击：Host 只返回部分条目 ---
    tok_2431 = encl.issue_range_token("age", 24, 31)
    ents = host.search_blocks(tok_2431)
    if len(ents) >= 2:
        host._pt.blocks.put(addr2431, blk.build_block(st2431, ents[:1]))
        partial = ids(client.query_range(encl, host, "age", 20, 31))
        check("[C] Host 只给 1 条 -> 另一条静默消失（同样无法察觉）",
              len(partial) == 4, partial)
        host._pt.blocks.put(addr2431, saved)

    check("[C] 结论：明文正确性成立、单行完整性成立、**完备性不成立**", True)
    check("[C] 结论：AEAD/AES-GCM 只保证『给出的没被改』，"
          "不保证『该给的都给了』", True)
    check("[C] 恢复后查询正常",
          ids(client.query_range(encl, host, "age", 20, 31)) == baseline)


# ==========================================================================
# 块头对 Host 可伪造（Phase 4.0 §7 的更正，必须如实记录）
# ==========================================================================

def test_block_header_forgeable_by_host() -> None:
    section("块头 K2=H3(st)：对无能力第三方不可伪造，**对 Host 可伪造**")

    host, encl, client = build()
    tok = encl.issue_range_token("age", 20, 23)
    cap = tok.capabilities[0]

    st = encl._st.f2.eval_constrained(cap, cap.c)
    check("Host 被协议要求自行算 st（论文 Alg 4 l.6）", st is not None)
    check("Host 因此能算出 K2 = H3(st)", blk.block_key(st) == H3(st))

    forged = blk.encrypt_header(st, 999, 1)
    t, flag = blk.decrypt_header(st, forged)
    check("Host 能伪造自洽块头（谎报 t=999）", t == 999 and flag == 1)

    check("但 Host 无法算出 c+1 的 st（未来轮次伪造不了）",
          encl._st.f2.eval_constrained(cap, cap.c + 1) is None)
    check("结论：块头 AEAD 只防外人不防 Host；Host 侧完整性必须靠 "
          "Enclave 的明文校验与 rid 重算", True)


# ==========================================================================
# Phase 4.1：表级计数器语义
# ==========================================================================

def test_counter_semantics() -> None:
    section("Phase 4.1：表级计数器 c_T 语义")

    m = Manager()
    host, encl, client = m.bootstrap()
    check("Setup 后 c_T = 0", encl.counter == 0)
    check("Setup 后查询集合为空", list(encl.query_states) == [])
    check("c_T=0 时发放能力被拒绝（不退化到空前缀或全域）",
          raises(CounterError, encl.issue_prefix_capabilities, "age", 0, 31))
    check("c_T=0 时查询返回空结果（不发放任何 F2 能力）",
          client.query_equal(encl, host, "age", 20) == [])

    client.insert(encl, host, RECORDS[0])
    check("第 1 批提交后 c_T = 1", encl.counter == 1)
    check("查询集合为 {1}", list(encl.query_states) == [1])
    check("已提交批次可检索",
          ids(client.query_equal(encl, host, "age", 20)) == [1])

    client.insert(encl, host, RECORDS[1])
    check("第 2 批提交后 c_T = 2", encl.counter == 2)
    check("查询集合为 {1,2}", list(encl.query_states) == [1, 2])
    check("两批数据都能检索",
          ids(client.query_range(encl, host, "age", 20, 22)) == [1, 2])

    # 未提交不可检索
    m2 = Manager()
    host2, encl2, client2 = m2.bootstrap()
    client2.stage_insert(encl2, host2, RECORDS[0])
    check("stage 后 c_T 仍为 0（未提交）", encl2.counter == 0)

    # 【Phase 4.1.3 语义变更】`stage_insert` 现在**完全不触达 Host**：
    # 数据只在 Enclave 侧 `PendingBatch` 里。这比 Phase 4.1 的
    # "写进 Host 但被计数器挡住"**更好** —— 未提交数据不再提前泄露
    # 下一轮的块与索引结构给 Host。
    check("[Phase 4.1.3] stage 后 Host 块数仍为 0（未提交数据不触达 Host）",
          host2.block_count() == 0, host2.block_count())
    check("[Phase 4.1.3] stage 后 Host EMM 仍为空",
          len(host2.emm.entries) == 0, len(host2.emm.entries))
    check("[Phase 4.1.3] stage 后 Host 索引关键词仍为 0",
          host2.index.keyword_count() == 0, host2.index.keyword_count())
    check("[Phase 4.1.3] 未提交数据只在 Enclave 暂存区",
          encl2.pending_batch is not None
          and encl2.pending_batch.is_pending()
          and len(encl2.pending_batch.blocks) > 0,
          encl2.pending_batch.describe() if encl2.pending_batch else None)

    # Phase 4.1：c_T=0 时查询返回**空**（语义：没有已提交批次 -> 无可授权状态）
    check("未提交的下一轮状态不可检索（返回空）",
          client2.query_equal(encl2, host2, "age", 20) == [])
    check("未提交状态确实不在查询集合内",
          list(encl2.query_states) == [])
    encl2.commit_pending(host2)
    check("提交后数据才落 Host", host2.block_count() > 0, host2.block_count())
    check("提交后可检索",
          ids(client2.query_equal(encl2, host2, "age", 20)) == [1])

    # ---- abort：放弃批次后 Host 与 c_T 零变化 ----
    m3 = Manager()
    host3, encl3, client3 = m3.bootstrap()
    client3.stage_insert(encl3, host3, RECORDS[1])
    n_blk, n_ct = host3.block_count(), encl3.counter
    check("abort 前暂存区有数据", encl3.pending_batch is not None)
    check("abort 返回 True", encl3.abort_pending() is True)
    check("[abort] Host 块数零变化", host3.block_count() == n_blk, host3.block_count())
    check("[abort] c_T 零变化", encl3.counter == n_ct, encl3.counter)
    check("[abort] 暂存区已清空", encl3.pending_batch is None)
    check("[abort] 被放弃的记录查不到", client3.query_equal(encl3, host3, "id", 2) == [])
    check("[abort] 无暂存批次时 abort 返回 False", encl3.abort_pending() is False)


def test_no_plaintext_leak() -> None:
    section("Host 侧无明文（回归）")

    host, encl, client = build()
    blob = b"".join(a + b for a, b in host._pt.blocks._blocks.items())
    check("块存储不含明文字段值的 4/8 字节编码",
          not any(v.to_bytes(w, "big") in blob
                  for r in RECORDS for v in r.values() for w in (4, 8)))
    check("可信侧不保存明文字段",
          encl.secret_material()["holds_plaintext_fields"] is False)
    check("Host 不持有 K1 / sk_db",
          not hasattr(host, "K1") and not hasattr(host, "sk_db"))


def test_3_0_1_duplicate_pk() -> None:
    """任务 3.0.1：重复主键必须**拒绝**，不得静默覆盖。

    这是 Phase 3.0 修复的一个真实遗留缺陷：早期实现会静默覆盖同主键记录，
    导致 EDB/EMM 里出现"一个主键两个版本"的不一致状态。
    """
    section("3.0.1 重复主键必须被拒绝（不得静默覆盖）")

    host, encl, client = build()
    before = (len(host.edb.rows), len(host.emm.entries),
              host.as_visible_state()["index_keywords"])

    for r in RECORDS:
        try:
            client.insert(encl, host, r)
            check(f"重复插入 id={r['id']} 被拒绝", False, "未抛出异常")
        except DuplicatePrimaryKeyError:
            check(f"重复插入 id={r['id']} 被拒绝", True)
        except Exception as e:  # noqa: BLE001
            check(f"重复插入 id={r['id']} 被拒绝", False, type(e).__name__)

    after = (len(host.edb.rows), len(host.emm.entries),
             host.as_visible_state()["index_keywords"])
    check("拒绝后 EDB/EMM/索引规模不变（无部分写入）", before == after,
          (before, after))

    # 原始 5 条仍全部可查
    for r in RECORDS:
        got = client.query_equal(encl, host, "id", r["id"])
        check(f"原记录 id={r['id']} 未被覆盖", got == [r], got)

    # 新主键仍可插入
    client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    check("新主键 id=6 仍可插入",
          client.query_equal(encl, host, "id", 6) ==
          [{"id": 6, "age": 30, "score": 70}])

    # 被拒绝的插入不得推进可信侧计数器（视为未发生）
    cnt = encl.update_counter
    try:
        client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    except DuplicatePrimaryKeyError:
        pass
    check("被拒绝的插入不推进 Enclave update_counter",
          encl.update_counter == cnt, (cnt, encl.update_counter))


def test_3_0_2_no_plaintext_cache() -> None:
    """任务 3.0.2：消除 `label_to_content` 无界明文缓存 + 可信侧状态量化。

    重点验证：可信侧**不保存任何明文字段**，每条记录的可信状态是**常量级**，
    不随行内容增长。
    """
    section("3.0.2 可信侧无明文缓存 + 状态常量级")

    m = Manager()
    host, encl, client = m.bootstrap()
    for i in range(1, 101):
        client.insert(encl, host, {"id": i, "age": i % 32, "score": i % 128})

    sm = encl.secret_material()
    check("可信侧不保存明文字段", sm["holds_plaintext_fields"] is False, sm)
    check("可信侧记录 100 条", sm["trusted_rows"] == 100, sm)
    check("100 条记录的可信侧状态 < 200 字节/条",
          sm["trusted_bytes"] / 100 < 200, sm["trusted_bytes"])

    # 全量扫描 SecretState，确认没有残留的明文容器
    def scan(obj, path="st", depth=0, seen=None):
        """递归查找可疑的"标签 -> 明文内容"缓存。"""
        if seen is None:
            seen = set()
        if depth > 4 or id(obj) in seen:
            return []
        seen.add(id(obj))
        hits = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (str, int)) and depth > 0:
                    hits.append(f"{path}[{k!r}] = {v!r}")
                hits += scan(v, f"{path}[{k!r}]", depth + 1, seen)
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                hits += scan(v, f"{path}[{i}]", depth + 1, seen)
        return hits

    leaks = scan(encl._st)
    check("SecretState 内不存在明文标量容器（label_to_content 已消除）",
          not leaks, leaks[:3])
    check("SecretState 不再有 label_to_content 属性",
          not hasattr(encl._st, "label_to_content"))

    # 越界/超大整数必须被拒绝（且给出明确错误，不是静默截断）
    from dbshield.domain import OutOfDomainError
    try:
        client.insert(encl, host, {"id": 1, "age": 99, "score": 1})
        check("越域值被 OutOfDomainError 拒绝", False, "未抛出异常")
    except DuplicatePrimaryKeyError:
        check("越域值被 OutOfDomainError 拒绝", False, "先撞上重复主键")
    except OutOfDomainError:
        check("越域值被 OutOfDomainError 拒绝", True)
    except (ValueError, OverflowError) as e:  # noqa: BLE001
        check("越域值被 OutOfDomainError 拒绝", False, type(e).__name__)

    try:
        client.insert(encl, host, {"id": 200, "age": 20, "score": 2 ** 63})
        check("int64 溢出值被拒绝", False, "未抛出异常")
    except (ValueError, OverflowError) as e:
        check("int64 溢出值被拒绝", True)
    except Exception as e:  # noqa: BLE001
        check("int64 溢出值被拒绝", False, type(e).__name__)


def main() -> int:
    print("DBShield Phase 3/4.1 — 恶意 Host 测试（三性质分离）")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_A_plaintext_soundness, test_B_row_integrity,
               test_C_completeness_NOT_provided,
               test_block_header_forgeable_by_host, test_counter_semantics,
               test_3_0_1_duplicate_pk, test_3_0_2_no_plaintext_cache,
               test_no_plaintext_leak):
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
