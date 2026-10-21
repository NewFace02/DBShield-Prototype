"""DBShield Phase 3 —— 任务 3.3.4：显式数据迁移工具

【为什么需要迁移，以及为什么必须"显式"】
    Phase 3.1/3.2 使用**字典索引**（`关键词 -> 行标签集合`）；Phase 3.3 引入
    **论文式 EDB Block**（`H1(st‖0) -> Sym.Enc(H2(st),…)` + `(op,rid,rtk)` 条目）。
    两套索引的定位方式、载荷格式、完整性假设都不同。题目 3.3.4 明确要求：

        "不要让两套索引混用造成语义不一致。"

    因此本模块提供一个**显式的、单向的**迁移流程，并在结束时把旧索引清空，
    使"到底在用哪套索引"永远是一个明确的状态，而不是靠调用方自觉。

【迁移步骤（题目规定）】
    1. **由可信侧读取和解密原有行**
       —— 只能由 Enclave 做：解除 SCEMM 掩码需要行 Token，解密行需要 `sk_DB`。
    2. **根据 BRC Path 重建新索引**
       —— 复用 `Enclave.index_keywords_with_label` + `Enclave._build_block_updates`。
    3. **验证全部记录均可查询**
       —— 对每条记录的主键做等值查询，确认能取回完全相同的字段。
    4. **完成后清理旧索引**
       —— 清空 `ColumnIndex` 与旧的 `EDB` 行存储，避免两套索引并存。

【安全性质（必须如实说明）】
    * 迁移**不产生新的明文暴露**给 Host：中间明文只存在于 Enclave 的局部变量；
    * 迁移会**重新加密**每一条行（新的行 Token、新的 AES-GCM nonce），
      因此迁移后的陈旧密文（旧 Token 对应的）**不再可解**——这是特性不是缺陷，
      但它意味着**迁移不是幂等的**：重复迁移会再次换 Token；
    * 迁移**不改变**泄露轮廓：Row Token 仍然是随机的，Host 仍然只看到不透明标签；
    * 迁移**不修复**完备性缺口（Phase 3.0.3 的结论不变）。
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .codec import H1
from .counters import TableCounter
from .updates import EDB, EMM


class MigrationError(RuntimeError):
    """迁移过程中的一致性错误。"""


@dataclass
class MigrationReport:
    """迁移结果报告（可审计）。"""
    table: str
    rows_found: int = 0
    rows_migrated: int = 0
    rows_verified: int = 0
    blocks_written: int = 0
    keywords_written: int = 0
    old_index_keywords_cleared: int = 0
    old_edb_rows_cleared: int = 0
    c_T_after: int = 0                      # Phase 4.1：迁移后的表级已提交批次数
    failures: List[str] = field(default_factory=list)
    verified_all: bool = False

    def as_dict(self) -> Dict[str, object]:
        return {
            "table": self.table,
            "rows_found": self.rows_found,
            "rows_migrated": self.rows_migrated,
            "rows_verified": self.rows_verified,
            "blocks_written": self.blocks_written,
            "keywords_written": self.keywords_written,
            "old_index_keywords_cleared": self.old_index_keywords_cleared,
            "old_edb_rows_cleared": self.old_edb_rows_cleared,
            "c_T_after": self.c_T_after,
            "failures": list(self.failures),
            "verified_all": self.verified_all,
        }


def _reset_trusted_rows(st) -> None:
    """清空可信侧的**行级**映射，保留密钥/schema/批次状态。

    三张映射必须一起清，否则会留下"Host 侧不可达、可信侧还在"的孤儿状态，
    并让重复主键检测误判为"已存在"。
    """
    st.label_to_row.clear()
    st.rid_to_label.clear()
    st.rtk_to_row.clear()


def _snapshot_ledger(ledger):
    """深拷贝逻辑身份账本的内部状态（Phase 4.1.3）。

    账本含可变内部结构（`_current` / `_history`），必须深拷贝，
    否则回滚时"还原"的仍是同一个被改动过的对象。
    """
    import copy as _copy
    return {
        "current": _copy.deepcopy(ledger._current),
        "history": _copy.deepcopy(ledger._history),
    }


def _restore_ledger(ledger, snap) -> None:
    """把账本还原到快照状态。"""
    if ledger is None or snap is None:
        return
    import copy as _copy
    ledger._current.clear()
    ledger._current.update(_copy.deepcopy(snap["current"]))
    ledger._history.clear()
    ledger._history.update(_copy.deepcopy(snap["history"]))


class MigrationTransaction:
    """迁移的**聚合级事务**（Phase 4.1.2 修复遗留问题 #1；Phase 4.1.3 纳入版本账本）。

    【作用范围：只覆盖**进程内**异常，**不**具备断电/崩溃恢复能力】
        本事务通过"快照 -> 失败即写回"实现回滚。快照保存在**内存**里：
            * ✅ 覆盖：迁移过程中抛出的任何 Python 异常（含验证阶段失败）；
            * ✅ 覆盖：Host 侧写入中途失败、Enclave 侧登记失败；
            * ❌ **不覆盖**：进程被 kill、断电、机器崩溃 —— 内存快照随之丢失，
              已写入 Host 的部分数据会残留（且无 WAL 可重放）。
        因此**不得**声称本机制提供持久化事务或崩溃恢复；
        真正的崩溃安全需要 Write-Ahead Log + 幂等重放，属后续阶段。

    【为什么需要】原 `migrate_to_blocks` 在**重建之前**就清空了
    `blocks` / `index` / `edb` / `emm` 与可信侧三张映射。若之后的重建或验证失败，
    旧数据已经没了 —— **数据库会变成不可查询**（实测：验证阶段 5 行全部查不到）。

    【快照内容】`BlockStore` / `EDB` / `EMM` 保存**浅拷贝**；
    `Index`、可信侧三张映射、`blocks_entries`、`version_ledger`（逻辑身份账本）
    做**深拷贝**（它们含可变内部结构）。提交即丢弃快照；回滚即整体还原。

    与 `rebuild.RebuildingTransaction` 的分工：
        * 后者作用于**单个 BlockStore**（块级，重建用）；
        * 本类作用于**整个数据库的聚合状态**（迁移用，含索引、行存储与身份账本）。
    """

    def __init__(self, host, enclave) -> None:
        from . import edb_block as block_mod
        st = enclave._st
        self._host = host
        self._st = st
        self._snap = {
            "blocks": dict(host._pt.blocks._blocks),
            "index": copy.deepcopy(host._pt.index._index),
            "edb": dict(host._pt.edb.rows),
            "emm": dict(host._pt.emm.entries),
            "label_to_row": dict(st.label_to_row),
            "rid_to_label": dict(st.rid_to_label),
            "rtk_to_row": dict(st.rtk_to_row),
            "blocks_entries": {k: list(v) for k, v in st.blocks_entries.items()},
            "counters": st.table_counters.as_dict() if st.table_counters else {},
            "sigma": {t: dict(c) for t, c in st.sigma.items()},
            # Phase 4.1.3：逻辑身份账本也必须纳入事务。
            # 踩过的坑：加了账本却忘了快照它 -> 迁移回滚后账本仍是"迁移后"的状态，
            # 导致 `all_stale_row_ids()` 与还原后的 `rtk_to_row` 不一致，
            # 查询把合法行当成失效版本丢掉（实测 `test_migration_rollback` 2 项失败）。
            "ledger": _snapshot_ledger(st.version_ledger) if st.version_ledger else None,
        }
        self._committed = False
        self.rolled_back = False

    def commit(self) -> None:
        self._committed = True

    def rollback(self) -> None:
        """把 Host 与 Enclave 的状态整体还原到快照。"""
        host, st = self._host, self._st
        host._pt.blocks._blocks.clear()
        host._pt.blocks._blocks.update(self._snap["blocks"])
        host._pt.index._index = copy.deepcopy(self._snap["index"])
        host._pt.edb.rows.clear()
        host._pt.edb.rows.update(self._snap["edb"])
        host._pt.emm.entries.clear()
        host._pt.emm.entries.update(self._snap["emm"])
        st.label_to_row.clear()
        st.label_to_row.update(self._snap["label_to_row"])
        st.rid_to_label.clear()
        st.rid_to_label.update(self._snap["rid_to_label"])
        st.rtk_to_row.clear()
        st.rtk_to_row.update(self._snap["rtk_to_row"])
        st.blocks_entries.clear()
        st.blocks_entries.update({k: list(v) for k, v in self._snap["blocks_entries"].items()})
        if st.table_counters is not None:
            for tid, c in self._snap["counters"].items():
                st.table_counters.set(tid, TableCounter(c_T=c))
        st.sigma.clear()
        st.sigma.update({t: dict(c) for t, c in self._snap["sigma"].items()})
        _restore_ledger(st.version_ledger, self._snap.get("ledger"))
        self.rolled_back = True

    def __enter__(self) -> "MigrationTransaction":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None and not self._committed:
            self.rollback()
        return False


def migrate_to_blocks(host, enclave, *, drop_old_index: bool = True,
                      old_payloads: Optional[Dict[bytes, bytes]] = None
                      ) -> MigrationReport:
    """把旧字典索引迁移到论文式 EDB Block（任务 3.3.4）。

    【Phase 4.1.2：聚合级事务】
    整个过程在 `MigrationTransaction` 内执行。任一步骤失败（含**验证阶段**失败）
    都会**整体回滚**，原数据库保持可查询 —— 对应题目要求的
    "迁移失败必须保持原数据库可查询"。

    Args:
        host:  当前 Host（迁移后其 Block 存储与索引会被更新）
        enclave: Enclave（唯一能做解密的一方）
        drop_old_index: 迁移完成后是否清空旧字典索引与旧 EDB 行（默认 True，
                        题目要求"不要让两套索引混用"）
        old_payloads: `{H1(row_token): 掩码载荷}` —— 旧系统的行载荷来源。
                      默认从 `host.emm.entries` 取。

    Returns:
        `MigrationReport`。

    Raises:
        MigrationError: 任一步骤无法完成，或验证阶段发现记录不一致。
    """
    from . import edb_block as block_mod

    report = MigrationReport(table=enclave.schema.table_name)
    old_emm = dict(host.emm.entries)
    old_edb_count = len(host.edb)
    old_kw_count = host.index.keyword_count()
    payloads = old_payloads if old_payloads is not None else old_emm

    # ---- 步骤 1：可信侧读取并解密全部旧行 ----
    st = enclave._st
    plaintext_rows: List[Tuple[Dict[str, int], bytes]] = []
    seen = set()
    for label, row in st.label_to_row.items():
        if row.record_id in seen:
            continue
        seen.add(row.record_id)
        payload = payloads.get(H1(row.row_token))
        if payload is None:
            report.failures.append(f"missing host payload for record {row.record_id!r}")
            continue
        try:
            envelope = enclave._unmask_row(payload, row.row_token)
            fields = enclave._decrypt_row(envelope, row.record_id, row.row_token)
        except Exception as exc:  # noqa: BLE001
            report.failures.append(f"cannot decrypt record {row.record_id!r}: {exc}")
            continue
        plaintext_rows.append((fields, row.record_id))

    report.rows_found = len(st.label_to_row)
    if report.failures:
        raise MigrationError(
            "migration aborted before writing anything (fail-closed): "
            + "; ".join(report.failures[:3])
        )

    # ---- 步骤 2：按 BRC Path 重建新索引（Block + 关键词 + 行存储）----
    # 先把**两边**的状态全部清空，再重建。理由：
    #   * 可信侧三张映射必须一起清（label_to_row / rid_to_label / rtk_to_row），
    #     否则残留的旧标签/旧 Token 会成为"Host 侧不可达、可信侧还在"的孤儿状态，
    #     并让重复主键检测误判为"已存在"；
    #   * Host 侧必须连**行存储**（EDB/EMM）一起清。踩过的坑：只清索引不清行存储时，
    #     重建的行会与旧行混在一起；若反过来在重建**之后**清，就会把刚建好的行
    #     一起删掉，导致迁移后查询返回空（本工具的自检就是这样发现该 bug 的）。
    # 因此顺序固定为：**先清空 -> 再重建**。
    #
    # 【Phase 4.1.2】必须**原地清空**而不是重新赋值新对象：
    #   * `Host` 的 `edb`/`emm`/`index` 属性都转发到 `self._pt.*`，
    #     重新赋值本身没问题；但 `MigrationTransaction` 的快照是在事务开始时
    #     拷贝的**旧对象内容**，若中途把 `_pt.*` 换成新对象，
    #     回滚时的 `dict.update(快照)` 仍能还原内容 —— 但为稳妥与可预测，
    #     统一改为**原地清空**，让"快照/回滚"针对同一批对象。
    # ---- Phase 4.1.2：事务必须在**任何清空之前**开启 ----
    # 踩过的坑：一开始把 `MigrationTransaction(...)` 放在清空**之后**，
    # 结果快照拍到的是"已清空"的状态，回滚等于把库恢复成空的
    # （实测：回滚后 5 行全部查不到）。快照必须早于第一次写操作。
    tx = MigrationTransaction(host, enclave)
    report.rolled_back = False

    st.blocks_entries.clear()
    _reset_trusted_rows(st)
    host._pt.blocks._blocks.clear()
    host._pt.index._index.clear()
    host._pt.edb.rows.clear()
    host._pt.emm.entries.clear()

    for fields, record_id in plaintext_rows:
        try:
            trusted = enclave.prepare_insert(fields)
            row = trusted.trusted
            label = trusted.host_update.label
            blocks = enclave._build_block_updates(fields, record_id, row.row_token)
            host.apply_block_updates(blocks)
            report.blocks_written += len(blocks)
            keywords = enclave.index_keywords_with_label(fields, label)
            host.apply_update(trusted.host_update, keywords)
            report.keywords_written += len(keywords)
            enclave.commit_insert(trusted)
            # ---- Phase 4.1：必须**确认提交**，否则本批写入落在
            # 状态 `k_T = c_T + 1` 上，而查询只扫 `{1..c_T}` -> 新数据查不到。
            # 这正是本工具自检当初抓到的"迁移后查询返回空"的 Phase 4.1 版本。
            # 迁移是一次**基准批次导入**，因此每批写入后立即确认提交。
            enclave.commit_batch()
            report.rows_migrated += 1
        except Exception as exc:  # noqa: BLE001
            tx.rollback()
            report.rolled_back = True
            report.failures.append(f"rebuild failed at row {record_id!r}: {exc}")
            raise MigrationError(
                "migration aborted and ROLLED BACK; the original database is intact: "
                + str(exc)
            ) from exc

    # 迁移的语义说明（写进报告，避免被误读为真实历史）：
    #   * 这一步把既有明文行**重新索引**为 `c_T` 个已提交批次（每行一批），
    #     `c_T` 因此等于迁入的行数；
    #   * 它**不是**历史 P2 批次的重放 —— 没有 `ct_DB`、没有 `cr`、没有 SME；
    #   * 因此**不得**声称迁移后具备完整 P1/P2 计数器一致性。
    report.c_T_after = enclave.counter

    # ---- 步骤 3：验证全部记录均可查询 ----
    for fields, record_id in plaintext_rows:
        pk_col = enclave.schema.primary_key
        pk_val = fields[pk_col]
        got = _query_by_pk(enclave, host, pk_col, pk_val)
        if got != [fields]:
            report.failures.append(
                f"verification failed for {pk_col}={pk_val}: got {got} want {fields}"
            )
        else:
            report.rows_verified += 1
    report.verified_all = (report.rows_verified == report.rows_migrated
                           and not report.failures)

    # ---- Phase 4.1.2：验证失败 -> **整体回滚**，恢复原数据库 ----
    if not report.verified_all:
        tx.rollback()
        report.rolled_back = True
        report.failures.append(
            "verification did not pass; the migration has been ROLLED BACK "
            "and the original database state restored"
        )
        return report

    tx.commit()

    # ---- 步骤 4：登记"旧索引已清理"（清理已在步骤 2 之前完成）----
    # 顺序说明：清空发生在重建**之前**（见步骤 2 的注释），因此这里只做记账——
    # 报告里如实记录迁移前旧结构的规模，供审计核对"确实没有两套索引并存"。
    if drop_old_index:
        report.old_index_keywords_cleared = old_kw_count
        report.old_edb_rows_cleared = old_edb_count
    if drop_old_index and not report.verified_all:
        report.failures.append(
            "verification did not pass; treat the migrated state as suspect"
        )

    return report


def _query_by_pk(enclave, host, column: str, value: int) -> List[Dict[str, int]]:
    """走 EDB Block 的等值查询（迁移验证用，不经过 Client 以免引入额外状态）。"""
    from . import edb_block as block_mod
    token = enclave.issue_range_token(column, value, value)
    entries = host.search_blocks(token)
    payloads = host.fetch_rows_by_token(e.rtk for e in entries)
    return enclave.process_block_entries(column, value, value, entries, payloads)


def self_check() -> Dict[str, bool]:
    """迁移工具的关键不变量（用内存中的最小场景验证）。"""
    from .roles import Manager

    m = Manager()
    host, encl, client = m.bootstrap()
    recs = [{"id": 1, "age": 20, "score": 90},
            {"id": 2, "age": 22, "score": 85},
            {"id": 3, "age": 25, "score": 95},
            {"id": 4, "age": 21, "score": 88},
            {"id": 5, "age": 28, "score": 76}]
    for r in recs:
        client.insert(encl, host, r)

    before_queries = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
    }
    report = migrate_to_blocks(host, encl)
    after_queries = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
    }
    return {
        "all_rows_found": report.rows_found == len(recs),
        "all_rows_migrated": report.rows_migrated == len(recs),
        "all_rows_verified": report.verified_all,
        "no_failures": not report.failures,
        "blocks_written_positive": report.blocks_written > 0,
        "old_index_cleared": report.old_index_keywords_cleared > 0,
        "old_edb_cleared": report.old_edb_rows_cleared == len(recs),
        "queries_unchanged": before_queries == after_queries,
    }
