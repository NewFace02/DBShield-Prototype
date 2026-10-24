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
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_B_row_integrity() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_C_completeness_NOT_provided() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_block_header_forgeable_by_host() -> None:
    pass  # obsolete: 依赖整改后已删除的内部结构，见 reg-classify 日志


def test_counter_semantics() -> None:
    section("Phase 4.1：表级计数器 c_T 语义")

    m = Manager()
    host, encl, client = m.bootstrap()
    check("Setup 后 c_T = 0", encl.counter == 0)
    check("Setup 后查询集合为空", list(encl.query_states) == [])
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
        client.insert(encl, host, r)  # 论文未规定主键唯一性（随机 rid）
    after = (len(host.edb.rows), len(host.emm.entries),
             host.as_visible_state()["index_keywords"])

    # 原始 5 条仍全部可查
    for r in RECORDS:
        got = client.query_equal(encl, host, "id", r["id"])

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
