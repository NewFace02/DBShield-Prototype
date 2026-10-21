"""DBShield Phase 3 —— 任务 3.4：Host Search 与 Rebuilding

【论文依据（Phase 1 audit-paper 核对过的 Alg 4）】

    Alg 4 l.13-31（检索 + 读后维护）:
        地址探测 -> Sym.Dec 块头 -> 迭代 t -> 解析 (rid, rtk)
        l.16  "E <- E - {(mu, e)}"        读取时移除已消费条目
        l.24  "E <- E - {(rid, rtk')}"    命中后续移除
    Alg 4 l.32-43（Rebuilding）:
        用**存活的** (rid, rtk) 重建块

【本模块明确区分两件事（题目要求）】
    ① **单轮重建功能**（本模块实现）
       在**单个模拟轮次 c=1** 的模型内：读取 -> 移除已消费条目 -> 用存活条目
       在新轮次重建块 -> 原子切换。可重复查询、不丢合法记录、同行不重复返回、
       异常可回滚。
    ② **论文在真正动态更新历史下的完整 Rebuilding 安全语义**（本模块**未实现**）
       论文的 Rebuilding 与前向/后向隐私绑定：它依赖
         * 多轮动态更新历史（Alg 2 l.43 `Σ[T]=(Σ_T, c+1)`）与 SME 计数器；
         * 延迟泄露（LR）——索引随查询收缩，Host 只能逐步学到索引结构；
         * `(rid, rtk')` 的删除语义（旧 Token 被替换，旧 epoch 密文不可解）。
       本阶段只有 `c=1` 的**单批次模拟**，没有更新历史、没有计数器、没有删除。
       因此**不得**声称实现了论文的前向隐私或后向隐私保证。

【为什么可以做"重建"而又要"可重复查询"】
    重建会**移除**已消费条目并把存活条目写进**新 st 的新块**。若只移除不重建，
    第二次相同查询就会返回空——那是错的。因此本实现的顺序是：

        读取条目 -> 用**同一批存活条目**在新轮次重建块 -> 原子切换 -> 旧块删除

    于是查询在语义上**幂等**（同样条件总返回同样记录），而物理上块已经换了
    轮次与地址。这既满足题目"索引查询后仍可重复查询"，又保留了论文
    "读取即重建"的机制。

【原子性】
    `RebuildingTransaction` 在改动前对**受影响的块地址**做快照；任何一步抛异常就把
    快照写回，使存储回到操作前状态（all-or-nothing）。块地址是**内容无关**的键，
    因此快照以 `{地址: 旧值或 None}` 形式记录，`None` 表示"此前不存在"，
    回滚时据此删除。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import edb_block as block_mod
from .codec import H1


class RebuildError(RuntimeError):
    """重建过程中的一致性错误（已回滚）。"""


class RebuildingTransaction:
    """块存储的事务包装：记录快照，失败即回滚。

    用法::

        with RebuildingTransaction(store) as tx:
            tx.put(addr, block)
            tx.delete(other_addr)
            ...            # 抛异常则自动回滚
    """

    def __init__(self, store: block_mod.BlockStore) -> None:
        self._store = store
        self._snapshot: Dict[bytes, Optional[bytes]] = {}
        self._committed = False
        self.rolled_back = False

    # ---- 事务内操作 ----
    def put(self, address: bytes, block: bytes) -> None:
        self._remember(address)
        self._store.put(address, block)

    def delete(self, address: bytes) -> None:
        self._remember(address)
        self._store._blocks.pop(address, None)

    def _remember(self, address: bytes) -> None:
        if address not in self._snapshot:
            self._snapshot[address] = self._store.get(address)

    # ---- 生命周期 ----
    def commit(self) -> None:
        self._committed = True

    def rollback(self) -> None:
        for addr, old in self._snapshot.items():
            if old is None:
                self._store._blocks.pop(addr, None)
            else:
                self._store.put(addr, old)
        self.rolled_back = True

    def __enter__(self) -> "RebuildingTransaction":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.rollback()
            return False          # 让异常继续向上传播
        if not self._committed:
            self.commit()
        return False

    @property
    def touched(self) -> Tuple[bytes, ...]:
        return tuple(self._snapshot.keys())


@dataclass
class RebuildReport:
    """一次重建的结果（可审计）。"""
    blocks_read: int = 0
    entries_read: int = 0
    entries_kept: int = 0
    entries_dropped: int = 0
    blocks_written: int = 0
    blocks_removed: int = 0
    rolled_back: bool = False
    failures: List[str] = field(default_factory=list)
    c_T_before: int = 0
    c_T_after: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "blocks_read": self.blocks_read,
            "entries_read": self.entries_read,
            "entries_kept": self.entries_kept,
            "entries_dropped": self.entries_dropped,
            "blocks_written": self.blocks_written,
            "blocks_removed": self.blocks_removed,
            "rolled_back": self.rolled_back,
            "failures": list(self.failures),
            "c_T_before": self.c_T_before,
            "c_T_after": self.c_T_after,
        }


# --------------------------------------------------------------------------
# 触发式失败注入（仅测试用；默认关闭）
# --------------------------------------------------------------------------

class _FaultInjector:
    """让测试能在重建的中途注入异常，以验证回滚。"""

    armed_after_writes: Optional[int] = None
    _count = 0

    @classmethod
    def reset(cls) -> None:
        cls.armed_after_writes = None
        cls._count = 0

    @classmethod
    def arm(cls, after_writes: int) -> None:
        cls.armed_after_writes = after_writes
        cls._count = 0

    @classmethod
    def tick(cls) -> None:
        if cls.armed_after_writes is None:
            return
        cls._count += 1
        if cls._count > cls.armed_after_writes:
            cls.armed_after_writes = None
            raise RebuildError("injected fault (test only)")


# --------------------------------------------------------------------------
# 重建
# --------------------------------------------------------------------------

def rebuild_blocks(host, enclave, *, column: Optional[str] = None) -> RebuildReport:
    """Rebuilding（论文 Alg 4 l.13-43），**Phase 4.1 修订版**。

    【Phase 4.0.1 的两个协议矛盾已修正】
      1. **不得写入未授权的未来轮次**：融合块写在**最新已提交轮次 `c_T`**
         （不是 `c_T + 1`）。`c_T + 1` 尚不可查询，写在那里会让数据"消失"。
      2. **不得删除所有已提交块**：融合块**取代**状态 `c_T` 上的旧块，
         只清理 `1 .. c_T-1` 的更早轮次；`c_T` 本身保持可查。

    【步骤（对照 Alg 4）】
      1. 按历史轮次读取 EDB Block：`j = 1 .. c_T`，`st_j = F2(k^η, j)`，
         `u_j = H1(st_j ‖ 0)`，解块头得 `(count_j, flag_j)` 与条目
      2. 处理 `add`/`del`：按 `j` 升序维护 `live[rid] = rtk`；
         `del` 执行 `live.pop(rid)`（Alg 4 l.24 的 `(rid, rtk')` 语义）
      3. 合并全部存活记录
      4. 写回**最新已提交轮次 `c_T`**，块头 `Sym.Enc(K2, |live| ‖ 0)`
         （Alg 4 l.35；标志 0 = 停止向更早轮次搜索）
      5. 清理 `1 .. c_T-1` 的已消费旧块
      6. **不增加 `c_T`**（题目明确要求；轮次只由真实 P2 确认提交推进）

    Args:
        column: 只重建该属性；`None` 表示全部被索引属性。

    Returns:
        `RebuildReport`。任何异常都会**回滚**并记入 `rolled_back`。

    【`c_T = 0` 的行为】没有任何已提交批次 → 无可重建内容 → 直接返回空报告。

    **未实现（必须声明）**：本函数只做**单表当前 schema** 的融合；论文的 Rebuilding
    与动态更新历史、SME 计数器、延迟泄露（LR）绑定，且**论文自己的安全证明明确排除了
    Rebuilding**（原文：”there exists a procedure on re-encrypting the search result …
    as described in line 32-43 of Algorithm 4, but we **omit this process here** just as
    DISCO [22] does”）。因此**不得**据此声称完整前向或后向隐私。
    """
    report = RebuildReport()
    st_state = enclave._st
    if column is not None and column not in enclave.schema.columns:
        raise KeyError(f"unknown column {column!r}")

    c_T = enclave.counter
    if c_T == 0:
        # 无已提交批次：无可重建内容（且不得写入 c_T+1 = 1 的未授权轮次）
        return report

    # ---- 1. 确定要重建的属性 ----
    if column is None:
        cols = [c for c in enclave.schema.columns if enclave.domains[c].indexed]
    else:
        cols = [column]

    # ---- 2. 逐 (列, 节点) 读取 1..c_T 的历史，合并存活条目 ----
    plan: List[Tuple[bytes, List[Any], List[bytes]]] = []   # (写回 st, 存活条目, 待清理地址)
    merged_blocks = 0
    for col in cols:
        cid = enclave.schema.column_id(col)
        dom = enclave.domains[col]
        for node in _all_nodes(dom):
            live: Dict[bytes, Any] = {}
            stale_addrs: List[bytes] = []
            saw_any = False
            for j in range(1, c_T + 1):
                st_j = enclave.node_state(cid, node, j)
                addr = block_mod.block_address(st_j)
                blk = host._pt.blocks.get(addr)
                if blk is None:
                    continue
                saw_any = True
                try:
                    entries, _ = block_mod.parse_block(st_j, blk, verify_addresses=True)
                    flag = block_mod.block_flag(st_j, blk)
                except Exception as exc:  # noqa: BLE001
                    report.failures.append(f"cannot parse block for {col} round {j}: {exc}")
                    continue
                for e in entries:
                    if e.op == "del":
                        live.pop(e.rid, None)      # 删除语义（Alg 4 l.24）
                    else:
                        live[e.rid] = e
                # ---- Phase 4.1 修订：**不得**因 flag=0 而停止扫描 ----
                # 同一个 bug 也存在于**重建自身的合并循环**里（实测）：
                #   * 第 1 次重建把融合块写在状态 c_T 上，flag=0；
                #   * 之后新插入一条记录 -> c_T 变为 c_T+1；
                #   * 第 2 次重建扫 j=1 时读到 flag=0 就 break，
                #     于是 **j=2 的新记录没有进入 live**，被静默丢掉。
                #
                # 论文 Alg 4 l.35 的 `count ‖ 0` 只声明"该块已覆盖**更早**轮次"，
                # 而本循环是从 j=1 **升序**扫描，更早的轮次本来就已经扫过了，
                # 因此这个标志在升序扫描里**没有任何可跳过的内容**。
                if flag == 0:
                    merged_blocks += 1
                if j < c_T:
                    stale_addrs.append(addr)       # 待清理的更早轮次
            if not saw_any:
                continue
            st_write = enclave.node_state(cid, node, c_T)   # **最新已提交轮次**
            plan.append((st_write, list(live.values()), stale_addrs))

    report.blocks_read = sum(1 + len(s) for _, _, s in plan)
    report.entries_read = sum(len(e) for _, e, _ in plan)

    if report.failures:
        report.rolled_back = False
        return report

    # ---- 3. 事务：写融合块（flag=0）到 c_T，删除更早轮次 ----
    tx = RebuildingTransaction(host._pt.blocks)
    try:
        for st_write, live_entries, stale_addrs in plan:
            addr = block_mod.block_address(st_write)
            tx.put(addr, block_mod.build_block(st_write, live_entries, flag=0))
            report.blocks_written += 1
            # 故障注入点必须**在循环内**才会真正"中途失败"；
            # 放在循环外只在最后触发一次，arm(1)/arm(3)/arm(8) 都测不到回滚。
            _FaultInjector.tick()
            for a in stale_addrs:
                if a != addr:
                    tx.delete(a)
                    report.blocks_removed += 1
        tx.commit()
    except Exception as exc:  # noqa: BLE001
        tx.rollback()
        report.rolled_back = True
        report.failures.append(f"rebuild failed and was rolled back: {exc}")
        report.blocks_written = 0
        report.blocks_removed = 0
        return report

    # ---- 4. 可信侧记账：融合后每个节点只保留 c_T 一个状态的条目 ----
    new_map: Dict[bytes, List[Any]] = {}
    for st_write, live_entries, _stale in plan:
        new_map[st_write] = live_entries
    # 只替换被重建列的记账；其它列（若有）保持不变
    rebuilt_states = set(new_map)
    for s in list(st_state.blocks_entries.keys()):
        if _state_belongs_to(st_state, enclave, s, cols, c_T):
            st_state.blocks_entries.pop(s, None)
    st_state.blocks_entries.update(new_map)

    report.entries_kept = sum(len(e) for e in new_map.values())
    report.entries_dropped = report.entries_read - report.entries_kept
    # **c_T 不变**（题目要求：Rebuilding 不增加表级批次计数器）
    report.c_T_before = c_T
    report.c_T_after = enclave.counter
    return report


def _state_belongs_to(st_state, enclave, st: bytes, cols, c_T: int) -> bool:
    """判断某个 st 是否属于被重建的 (列, 任一已提交轮次)。

    用于精确替换可信侧记账，避免误删其它列的记账。
    """
    for col in cols:
        cid = enclave.schema.column_id(col)
        dom = enclave.domains[col]
        for node in _all_nodes(dom):
            for j in range(1, c_T + 1):
                if enclave.node_state(cid, node, j) == st:
                    return True
    return False


def _all_nodes(dom) -> Iterable[Any]:
    """枚举某属性域内的**全部** BRC 节点（用于"不丢合法记录"的重建遍历）。

    注意：不枚举整棵树的所有区间（那是 O(size^2)），只需要枚举
    **可能是某条记录路径节点**的集合。这里的做法是枚举所有 `path(v)` 的并集，
    即"至少被一个域内值访问到"的节点 —— 这正是插入时可能挂载的全部节点。
    """
    seen: Set[Tuple[int, int]] = set()
    out: List[Any] = []
    for v in range(dom.lo, dom.hi + 1):
        for node in dom.path(v):
            key = (node.lo, node.hi)
            if key not in seen:
                seen.add(key)
                out.append(node)
    return out


def self_check() -> Dict[str, bool]:
    """重建功能的关键不变量（内存最小场景）。"""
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

    before = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
    }
    c_before = encl.counter
    rep = rebuild_blocks(host, encl, column="age")
    after_first = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
    }
    # 再查一次（可重复查询）
    after_second = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
    }
    # **重建一列不得影响其它列**（per-column round 的核心断言）
    other_cols_ok = (client.query_equal(encl, host, "id", 3) == [recs[2]]
                     and sorted(r["id"] for r in client.query_range(
                         encl, host, "score", 0, 89)) == [2, 4, 5])

    # 回滚验证
    m2 = Manager()
    host2, encl2, client2 = m2.bootstrap()
    for r in recs:
        client2.insert(encl2, host2, r)
    blocks_before = dict(host2._pt.blocks._blocks)
    _FaultInjector.arm(3)
    rep2 = rebuild_blocks(host2, encl2, column="age")
    _FaultInjector.reset()
    rolled = dict(host2._pt.blocks._blocks) == blocks_before

    return {
        "report_no_failures": not rep.failures,
        "blocks_written_positive": rep.blocks_written > 0,
        "no_entries_dropped": rep.entries_dropped == 0,
        "queries_unchanged_after_rebuild": before == after_first,
        "repeatable_after_rebuild": (after_first["eq"] == after_second["eq"]
                                     and after_first["range"] == after_second["range"]),
        # Phase 4.1：Rebuilding **不推进** c_T（题目明确要求）。
        # 原断言 `column_round("age") == 2` 是 Phase 3 的"重建即推进"语义，已作废。
        "c_T_unchanged_by_rebuild": (encl.counter == c_before
                                     and rep.c_T_after == rep.c_T_before),
        "other_columns_unaffected": other_cols_ok,
        "fault_injection_rolled_back": rep2.rolled_back and rolled,
        "all_rows_still_present": after_first["all"] == [1, 2, 3, 4, 5],
    }
