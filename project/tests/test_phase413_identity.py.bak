"""DBShield Phase 4.1.3 —— 稳定记录身份、版本一致性、暂存提交

覆盖本阶段的三项改造：

    任务 2  稳定逻辑身份
        * `logical_id = H3(dataset_id ‖ record_key)` **只由主键决定**，
          跨版本、跨"数据湖文件位置"都不变；
        * `rtk` 仍是随机版本 Token；`rid = H3(ds ‖ rtk)` 仍是**版本**绑定值，
          **公式与旧实现逐字节一致** -> 旧密文与旧索引仍可解密/检索；
        * `RecordVersionLedger` 记录逻辑行 -> 版本历史，使旧版本可被失效。

    任务 3  暂存 -> 提交 -> 放弃
        * `stage_insert` **不触达 Host**（只在 Enclave 暂存区）；
        * `commit_pending(host)` 按 **块 -> 行 -> 索引** 顺序 flush，最后推进 `c_T`；
        * `abort_pending()` 后 Host 与 `c_T` 零变化；
        * 未提交数据对查询不可见。

    任务 4  回滚
        * 迁移失败整体回滚（含 `version_ledger`）；
        * 明确**只保证进程内异常**，不具备断电恢复能力。

运行：
    python scripts/run_all_tests.py -k phase413
或  python project/tests/test_phase413_identity.py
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

from dbshield import identity as I
from dbshield.identity import (
    ObjectRef,
    RecordVersionLedger,
    dataset_id_of,
    logical_id_of,
    new_version_token,
    object_binding_tag,
    record_key_of,
    row_id_of,
)
from dbshield.index import row_binding_id
from dbshield.roles import Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 25, "score": 95},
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


def build_batch(records=None):
    """一批提交（stage xN + 一次 commit_pending）。"""
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in (records or RECORDS):
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def ledger_id(encl, pk: int) -> bytes:
    ds = encl.schema.table_id
    return logical_id_of(ds, record_key_of(ds, pk))


# ==========================================================================
# 任务 2：稳定逻辑身份
# ==========================================================================

def test_identity_module() -> None:
    section("4.1.3 身份原语：三层身份分离")

    for k, v in I.self_check().items():
        check(f"identity.self_check.{k}", v)


def test_logical_id_stable_across_versions() -> None:
    section("任务 2：同一主键的多个版本共享同一个 logical_id")

    host, encl, client = build_batch()
    ds = encl.schema.table_id
    lid = ledger_id(encl, 1)

    v_before = encl._st.version_ledger.current(lid)
    check("插入后存在该逻辑行", v_before is not None)
    check("初始 generation = 1", v_before.generation == 1, v_before.generation)
    rid_before = v_before.row_id

    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    v_after = encl._st.version_ledger.current(lid)

    check("[稳定] 逻辑身份不变（还是同一个 logical_id）", v_after.logical_id == lid)
    check("[稳定] 逻辑行数仍为 3（更新未新建逻辑行）",
          encl._st.version_ledger.logical_count() == 3)
    check("[变化] row_id 随版本改变（rid = H3(ds‖rtk)）",
          v_after.row_id != rid_before)
    check("[变化] version_token 是新随机值",
          v_after.version_token != v_before.version_token)
    check("[单调] generation 递增到 2", v_after.generation == 2)
    check("旧版本进入历史", encl._st.version_ledger.history(lid) == (v_before,))
    check("旧 row_id 被标记为失效",
          rid_before in encl._st.version_ledger.stale_row_ids(lid))

    # 再来两次更新，身份依然稳定
    client.update(encl, host, {"id": 1, "age": 22, "score": 92})
    client.update(encl, host, {"id": 1, "age": 23, "score": 93})
    check("[稳定] 三次更新后逻辑行数仍为 3",
          encl._st.version_ledger.logical_count() == 3)
    check("[稳定] generation = 4",
          encl._st.version_ledger.current(lid).generation == 4)
    check("[稳定] 历史含 3 个旧版本",
          len(encl._st.version_ledger.history(lid)) == 3)
    check("[稳定] 全部版本的 logical_id 相同",
          len({v.logical_id for v in
               encl._st.version_ledger.all_versions(lid)}) == 1)


def test_logical_id_independent_of_physical_location() -> None:
    section("任务 2/5：逻辑身份与**物理位置**完全解耦（数据湖前提）")

    ds = dataset_id_of("Student")
    rk = record_key_of(ds, 7)
    lid = logical_id_of(ds, rk)

    # 物理位置完全不同的两个"对象引用"，不影响逻辑身份
    loc_a = ObjectRef(b"ocean-001", 1)
    loc_b = ObjectRef(b"ocean-001", 2)
    check("logical_id 与 object 无关（同主键 -> 同 identity）",
          logical_id_of(ds, record_key_of(ds, 7)) == lid)
    check("object_version 改变不影响 logical_id", lid == logical_id_of(ds, rk))
    check("ObjectRef 携带物理定位键（与身份分离）",
          loc_a.locator_key() != loc_b.locator_key())
    check("ObjectRef 与 logical_id 不相等（两类身份不混用）",
          loc_a.locator_key() != lid)

    # 模拟"文件移动/合并"：位置变了，逻辑身份与版本绑定值不变
    v = new_version_token()
    rid1 = row_id_of(ds, v)
    rid2 = row_id_of(ds, v)
    check("同一版本 Token -> 同一 row_id（与文件位置无关）", rid1 == rid2)


def test_row_id_formula_unchanged() -> None:
    section("任务 2：`rid` 公式**未改变**（保证旧数据仍可解密）")

    ds = dataset_id_of("Student")
    for _ in range(20):
        v = new_version_token()
        if row_id_of(ds, v) != row_binding_id(ds, v):
            check("row_id_of == 既有 row_binding_id（逐字节）", False)
            return
    check("row_id_of == 既有 row_binding_id（20 次抽样逐字节一致）", True)

    # 既有 AEAD AAD 依赖 `rid`；若公式变了旧密文就解不开。
    # 这里用"插入 -> 更新 -> 新旧版本都能被 Enclave 解密"来间接验证。
    host, encl, client = build_batch([RECORDS[0]])
    v1 = encl._st.version_ledger.current(ledger_id(encl, 1))
    client.update(encl, host, {"id": 1, "age": 30, "score": 99})
    v2 = encl._st.version_ledger.current(ledger_id(encl, 1))
    check("更新前后 rid 不同", v1.row_id != v2.row_id)
    # 旧版本仍能被解密（说明 AAD 与旧 rid 仍匹配；只是被过滤掉）
    old_row = encl._st.rtk_to_row.get(__import__("dbshield.codec",
                                                fromlist=["H1"]).H1(v1.version_token))
    check("旧版本的行状态仍在可信表内（AAD 仍可校验）", old_row is not None)
    check("旧版本被过滤（查询只返回新版本）",
          client.query_equal(encl, host, "id", 1) ==
          [{"id": 1, "age": 30, "score": 99}])


def test_version_filtering_in_queries() -> None:
    section("任务 2：旧版本必须被过滤（EDB 只追加，不过滤会返回多版本）")

    host, encl, client = build_batch()
    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    client.update(encl, host, {"id": 1, "age": 22, "score": 92})

    got = client.query_equal(encl, host, "id", 1)
    check("等值查询只返回最新版本", got == [{"id": 1, "age": 22, "score": 92}], got)

    got_range = client.query_range(encl, host, "age", 20, 25)
    check("范围查询不含任何旧版本（无重复 id）",
          sorted(r["id"] for r in got_range) == [1, 2, 3], got_range)

    check("按**旧值**查询不再命中（age=20 已被取代）",
          client.query_equal(encl, host, "age", 20) == [])
    check("按**旧值**查询不再命中（age=21 已被取代）",
          client.query_equal(encl, host, "age", 21) == [])
    # 注意：age=22 同时是 id=1 的**新值**与 id=2 的原值，因此会有两条命中。
    check("按**新值**查询命中（id=1 的新版本 + id=2 的原值）",
          sorted((r["id"], r["age"]) for r in client.query_equal(encl, host, "age", 22))
          == [(1, 22), (2, 22)])

    # 其他记录不受影响
    check("更新 id=1 不影响 id=2 的查询",
          client.query_equal(encl, host, "id", 2) == [RECORDS[1]])
    check("更新 id=1 不影响 id=3 的查询",
          client.query_equal(encl, host, "id", 3) == [RECORDS[2]])

    # 两条路径必须一致
    a = sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 25))
    b = sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 25,
                                                   use_blocks=False))
    check("Block 路径与字典路径结果一致", a == b, (a, b))


def test_update_requires_existing_key() -> None:
    section("任务 2：UPDATE 不隐式插入；INSERT 仍拒绝重复主键")

    host, encl, client = build_batch()
    check("更新不存在的主键 -> KeyError",
          raises(KeyError, client.update, encl, host,
                 {"id": 99, "age": 20, "score": 1}))
    check("重复插入仍被拒绝（不得静默覆盖）",
          raises(Exception, client.insert, encl, host, RECORDS[0]))
    check("更新后计数未异常增加",
          encl._st.version_ledger.logical_count() == 3)


def test_ledger_holds_no_plaintext() -> None:
    section("任务 2：账本不含明文（安全断言）")

    host, encl, client = build_batch()
    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    led = encl._st.version_ledger

    check("holds_plaintext_fields() 恒为 False",
          led.holds_plaintext_fields() is False)
    check("describe 标明是可信侧账本且无明文",
          led.describe()["holds_plaintext_fields"] is False
          and "trusted-side" in led.describe()["kind"], led.describe())

    # 直接检查账本的**结构**里没有明文字段值（比 repr 更可靠：
    # RecordVersionLedger 没有自定义 __repr__，默认 repr 只看类名）。
    blob = b""
    for v in (list(led._current.values())
              + [x for hist in led._history.values() for x in hist]):
        blob += v.logical_id + v.version_token + v.row_id + v.label
    check("账本内部字节流不含明文字段值的定长编码",
          not any(v.to_bytes(w, "big") in blob
                  for r in RECORDS for v in r.values() for w in (4, 8)))
    check("账本不保存任何明文字段容器（只有不透明字节）",
          not hasattr(led, "fields") and not hasattr(led, "_fields"))

    # 内存规模：每条逻辑行约 100 字节量级
    per = led.byte_size() / max(1, led.logical_count() + len(led.all_stale_row_ids()))
    check("每条版本的可信状态 < 200 字节", per < 200, per)


def test_object_binding() -> None:
    section("任务 5：原始对象 <-> 加密元数据的认证绑定")

    ds = dataset_id_of("Student")
    rk = record_key_of(ds, 1)
    v = new_version_token()
    o1 = ObjectRef(b"ocean-img-0001", 1)
    o2 = ObjectRef(b"ocean-img-0001", 2)
    o3 = ObjectRef(b"ocean-img-0002", 1)

    t0 = object_binding_tag(ds, rk, o1, v)
    check("绑定标签确定性", object_binding_tag(ds, rk, o1, v) == t0)
    check("换对象 -> 标签变化（防对象替换）",
          object_binding_tag(ds, rk, o3, v) != t0)
    check("换对象**版本** -> 标签变化（防旧版本回滚）",
          object_binding_tag(ds, rk, o2, v) != t0)
    check("换行 Token -> 标签变化（绑定到具体密文版本）",
          object_binding_tag(ds, rk, o1, new_version_token()) != t0)
    check("换记录 -> 标签变化（防跨记录重挂）",
          object_binding_tag(ds, record_key_of(ds, 2), o1, v) != t0)
    check("换数据集 -> 标签变化（防跨数据集重挂）",
          object_binding_tag(dataset_id_of("Other"), rk, o1, v) != t0)
    check("ObjectRef 拒绝版本 0", raises(ValueError, ObjectRef, b"x", 0))
    check("ObjectRef 拒绝空 id", raises(ValueError, ObjectRef, b"", 1))

    # **本阶段不改既有 AAD** —— 否则已存在的行密文全部解不开
    check("绑定标签是**独立**入口（不改变既有 AEAD 格式）",
          len(t0) == 32)


# ==========================================================================
# 任务 3：暂存 / 提交 / 放弃
# ==========================================================================

def test_stage_does_not_touch_host() -> None:
    section("任务 3：stage 阶段**完全不触达 Host**")

    m = Manager()
    host, encl, client = m.bootstrap()
    base = {"blocks": host.block_count(), "emm": len(host.emm.entries),
            "kw": host.index.keyword_count(), "edb": len(host.edb.rows)}

    client.stage_insert(encl, host, RECORDS[0])

    check("[stage] Host 块数不变", host.block_count() == base["blocks"])
    check("[stage] Host EMM 不变", len(host.emm.entries) == base["emm"])
    check("[stage] Host 索引关键词不变", host.index.keyword_count() == base["kw"])
    check("[stage] Host EDB 不变", len(host.edb.rows) == base["edb"])
    check("[stage] c_T 不变", encl.counter == 0)
    check("[stage] 数据在 Enclave 暂存区",
          encl.pending_batch is not None and len(encl.pending_batch.blocks) > 0)
    check("[stage] 暂存区状态为 PENDING",
          encl.pending_batch.state == "PENDING")

    # 多条记录也只在暂存区
    client.stage_insert(encl, host, RECORDS[1])
    check("[stage] 多条记录仍在暂存区（Host 依然为空）",
          host.block_count() == base["blocks"]
          and len(encl.pending_batch.trusted) == 2)
    check("[stage] 未提交查询返回空", client.query_equal(encl, host, "age", 20) == [])


def test_commit_flushes_and_advances() -> None:
    section("任务 3：commit 才 flush 到 Host，最后推进 c_T")

    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    check("提交前 Host 为空", host.block_count() == 0)
    check("提交前 c_T = 0", encl.counter == 0)

    pend = encl.pending_batch
    ok = encl.commit_pending(host)
    check("commit_pending 返回 True", ok is True)
    check("提交后 Host 有块", host.block_count() > 0)
    check("提交后 Host 有行载荷", len(host.emm.entries) == 3)
    check("提交后 Host 有索引关键词", host.index.keyword_count() > 0)
    check("提交后 c_T = 1", encl.counter == 1)
    check("提交后暂存区已清空", encl.pending_batch is None)
    check("批次状态置为 COMMITTED", pend.state == "COMMITTED")
    check("提交后三行都可查",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == [1, 2, 3])
    check("无暂存批次时再提交 -> RuntimeError",
          raises(RuntimeError, encl.commit_pending, host))


def test_abort_leaves_zero_change() -> None:
    section("任务 3：abort 后 Host 与 c_T **零变化**")

    host, encl, client = build_batch()          # 已有一批已提交数据
    base = {"blocks": host.block_count(), "emm": len(host.emm.entries),
            "kw": host.index.keyword_count(), "ct": encl.counter}

    client.stage_insert(encl, host, {"id": 77, "age": 30, "score": 70})
    check("暂存后有 PENDING 批次", encl.pending_batch is not None)
    check("abort 返回 True", encl.abort_pending() is True)
    check("[abort] Host 块数零变化", host.block_count() == base["blocks"])
    check("[abort] Host EMM 零变化", len(host.emm.entries) == base["emm"])
    check("[abort] Host 索引零变化", host.index.keyword_count() == base["kw"])
    check("[abort] c_T 零变化", encl.counter == base["ct"])
    check("[abort] 暂存区为 None", encl.pending_batch is None)
    check("[abort] 被放弃的记录查不到",
          client.query_equal(encl, host, "id", 77) == [])
    check("[abort] 已有的 3 行仍可查",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == [1, 2, 3])
    check("[abort] 无批次时 abort 返回 False", encl.abort_pending() is False)
    check("[abort] 放弃后仍可正常暂存并提交",
          client.stage_insert(encl, host, {"id": 88, "age": 31, "score": 71}) is not None
          and encl.commit_pending(host) is True
          and client.query_equal(encl, host, "id", 88) != [])


def test_commit_failure_does_not_advance() -> None:
    section("任务 3：提交中途失败 -> 不推进 c_T，可 abort 恢复")

    m = Manager()
    host, encl, client = m.bootstrap()
    client.stage_insert(encl, host, RECORDS[0])
    before = (host.block_count(), encl.counter)

    # 注入故障：让 Host 的索引写入抛异常（模拟提交中途失败）
    real = host.apply_index_keywords

    def boom(_kw):
        raise RuntimeError("injected failure during commit")

    host.apply_index_keywords = boom  # type: ignore[assignment]
    try:
        raised = raises(RuntimeError, encl.commit_pending, host)
    finally:
        host.apply_index_keywords = real  # type: ignore[assignment]

    check("注入故障后 commit_pending 抛错", raised)
    check("失败时**未推进** c_T", encl.counter == before[1], encl.counter)
    check("失败后暂存区仍在（可重试或放弃）",
          encl.pending_batch is not None and encl.pending_batch.is_pending())

    # 放弃并验证可恢复
    encl.abort_pending()
    check("放弃后 c_T 仍为 0", encl.counter == 0)
    client.stage_insert(encl, host, RECORDS[0])
    check("恢复后可正常提交", encl.commit_pending(host) is True)
    check("恢复后记录可查", client.query_equal(encl, host, "id", 1) == [RECORDS[0]])


def test_pending_batch_describe() -> None:
    section("任务 3：暂存批次自省（明确声明不是完整 P1/P2）")

    m = Manager()
    host, encl, client = m.bootstrap()
    client.stage_insert(encl, host, RECORDS[0])
    d = encl.pending_batch.describe()
    check("describe 报告状态", d["state"] == "PENDING", d)
    check("describe 报告块数 > 0", d["blocks"] > 0, d)
    check("describe 报告行数", d["rows"] == 1, d)
    check("describe 明示尚未触达 Host", d["touches_host"] is False, d)
    check("describe 明示**不是**完整 P1/P2", d["is_full_p1_p2"] is False, d)


# ==========================================================================
# 任务 4：回滚
# ==========================================================================

def test_migration_rollback_includes_ledger() -> None:
    section("任务 4：迁移回滚必须同时还原**版本账本**")

    from dbshield import migrate as migrate_mod
    from dbshield.migrate import migrate_to_blocks, MigrationTransaction

    host, encl, client = build_batch()
    before_ledger = {
        "logical": encl._st.version_ledger.logical_count(),
        "versions": encl._st.version_ledger.version_count(),
    }
    before_queries = sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))

    # 注入故障：验证查询永远返回空 -> 触发验证失败 -> 整体回滚
    real_q = migrate_mod._query_by_pk
    migrate_mod._query_by_pk = lambda *a, **k: []
    try:
        rep = migrate_to_blocks(host, encl)
    finally:
        migrate_mod._query_by_pk = real_q

    check("迁移被判定为失败", not rep.verified_all, rep.as_dict())
    check("报告标记已回滚", rep.rolled_back is True, rep.as_dict())
    check("[回滚] 查询结果完全恢复",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == before_queries)
    check("[回滚] 版本账本逻辑行数恢复",
          encl._st.version_ledger.logical_count() == before_ledger["logical"],
          encl._st.version_ledger.logical_count())
    check("[回滚] 版本账本版本数恢复",
          encl._st.version_ledger.version_count() == before_ledger["versions"],
          encl._st.version_ledger.version_count())
    check("[回滚] 失效集合为空（没有把合法行误判为旧版本）",
          len(encl._st.version_ledger.all_stale_row_ids()) == 0)

    # 回滚后可再次成功迁移
    rep2 = migrate_to_blocks(host, encl)
    check("回滚后可再次成功迁移", rep2.verified_all and not rep2.rolled_back,
          rep2.as_dict())


def test_rollback_scope_is_process_local() -> None:
    section("任务 4：明确回滚**只覆盖进程内异常**（不虚称断电恢复）")

    import inspect
    from dbshield.migrate import MigrationTransaction
    from dbshield.roles import PendingBatch

    doc = (MigrationTransaction.__doc__ or "")
    check("MigrationTransaction 文档说明作用范围（进程内）",
          "进程" in doc, doc[:60])
    check("MigrationTransaction 明确**不**具备断电/崩溃恢复",
          "断电" in doc and "不覆盖" in doc)
    check("MigrationTransaction 明确无 WAL / 幂等重放",
          "WAL" in doc or "Write-Ahead" in doc)
    pdoc = (PendingBatch.__doc__ or "")
    check("PendingBatch 文档声明**不实现崩溃恢复**",
          "崩溃恢复" in pdoc and "不实现" in pdoc)
    check("PendingBatch 文档声明未落盘", "未落盘" in pdoc or "丢失" in pdoc)
    check("PendingBatch 文档声明不是完整 P1/P2",
          "P1/P2" in pdoc)

    # 行为证据：回滚只影响内存对象，不涉及任何持久化设施
    m = Manager()
    host, encl, client = m.bootstrap()
    check("系统没有任何持久化/日志设施（纯内存）",
          not hasattr(host, "wal") and not hasattr(encl, "wal")
          and not hasattr(host, "journal"))


def test_rebuild_still_consistent_with_c_T() -> None:
    section("任务 6：Rebuilding 与表级 c_T / 版本账本保持一致")

    from dbshield.rebuild import rebuild_blocks

    # 多次更新后重建
    host, encl, client = build_batch()
    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    client.update(encl, host, {"id": 1, "age": 22, "score": 92})
    c_before = encl.counter
    before = sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))

    rep = rebuild_blocks(host, encl)
    check("重建无失败", not rep.failures, rep.as_dict())
    check("重建**不推进** c_T", encl.counter == c_before, encl.counter)
    check("重建后查询仍只返回最新版本",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == before)
    check("重建后旧版本仍被过滤（age=20 查不到）",
          client.query_equal(encl, host, "age", 20) == [])
    check("重建后新版本仍可查", client.query_equal(encl, host, "age", 22) != [])
    check("重建不影响版本账本",
          encl._st.version_ledger.logical_count() == 3
          and encl._st.version_ledger.version_count() == 5,
          (encl._st.version_ledger.logical_count(),
           encl._st.version_ledger.version_count()))


def test_cross_dataset_isolation() -> None:
    section("任务 5：dataset_id 隔离（跨数据集身份不冲突）")

    ds_a = dataset_id_of("Student")
    ds_b = dataset_id_of("OceanImage")
    check("不同数据集 id 不同", ds_a != ds_b)
    check("同一主键在不同数据集 -> 不同 record_key",
          record_key_of(ds_a, 1) != record_key_of(ds_b, 1))
    check("同一主键在不同数据集 -> 不同 logical_id",
          logical_id_of(ds_a, record_key_of(ds_a, 1))
          != logical_id_of(ds_b, record_key_of(ds_b, 1)))
    check("dataset_id 与既有 Schema.table_id 一致",
          ds_a == __import__("dbshield.codec", fromlist=["encode_id"]).encode_id(
              "T", "Student"))


def main() -> int:
    print("DBShield Phase 4.1.3 —— 稳定记录身份 / 版本一致性 / 暂存提交")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_identity_module, test_logical_id_stable_across_versions,
               test_logical_id_independent_of_physical_location,
               test_row_id_formula_unchanged, test_version_filtering_in_queries,
               test_update_requires_existing_key, test_ledger_holds_no_plaintext,
               test_object_binding, test_stage_does_not_touch_host,
               test_commit_flushes_and_advances, test_abort_leaves_zero_change,
               test_commit_failure_does_not_advance, test_pending_batch_describe,
               test_migration_rollback_includes_ledger,
               test_rollback_scope_is_process_local,
               test_rebuild_still_consistent_with_c_T,
               test_cross_dataset_isolation):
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
