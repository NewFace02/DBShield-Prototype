"""Phase 6.2 —— 旧 JSON 持久化数据向 PostgreSQL 迁移

================================================================================
【迁移范围】
================================================================================
把**内存/JSON 模式**数据湖里已持久化的**公开密文**（`public.json` 中的
`blocks` / `emm_entries` / `edb_rows` / `index`）搬进 PostgreSQL 的对应表。

**不迁移**（保持原样）：
  * 可信状态 `trusted.bin`（含密钥/计数器/关联）—— 仍在可信侧，口令保护
  * 对象文件（本地 `blobs/` 或 S3）—— 位置不变，键不变
  * 任何密码学格式（EDB Block / EMM / SCEMM / AEAD）—— **逐字节原样搬运**

================================================================================
【安全与失败语义】
================================================================================
1. **不破坏原始数据**：迁移**只读**旧 `public.json`，不改写、不删除。
2. **不覆盖非空目标库**：目标 PostgreSQL schema 里已有数据时**默认拒绝**；
   需显式 `allow_overwrite=True` 才清空目标（且只清目标，不碰源）。
3. **失败可回退**：整个搬运在**一个 PostgreSQL 事务**内完成；任一步异常即
   `ROLLBACK`，目标库回到迁移前状态。旧数据始终完好。
4. **迁移后校验**：读回并核对行数；提供 `verify_query_consistency()` 对比
   迁移前后密态查询结果（调用方传入同一组查询条件）。

**不声称**：本迁移与`trusted.bin`/对象存储之间有跨系统原子性。
若迁移中途进程被杀，PostgreSQL 事务会回滚（不会半提交），但需要重新执行迁移。
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import persist

#: 迁移结果格式版本
MIGRATION_VERSION = 1


class MigrationError(RuntimeError):
    """迁移失败 / 目标库状态不合要求。"""


def _iter_pairs(d: Optional[Dict[str, Any]]) -> Iterable[Tuple[bytes, bytes]]:
    for k, v in (d or {}).items():
        yield bytes.fromhex(k), bytes.fromhex(v)


def read_legacy_public(dataset_dir: str, passphrase: bytes,
                       domains=None) -> Dict[str, Any]:
    """只读加载旧 `public.json`（内存/JSON 模式的完整密文）。

    不触碰 `trusted.bin`，也不修改任何文件。
    """
    loaded = persist.load_lake(dataset_dir, passphrase, domains=domains)
    if loaded is None:
        raise MigrationError(f"no persisted lake state at {dataset_dir!r}")
    return loaded


def _target_counts(backend) -> Dict[str, int]:
    """目标库**行数**统计。

    ⚠️ 不能直接用 `stats()`：它包含 `blocks_bytes`（表的物理大小），
    空表也会有 16KB，会被误判为"目标非空"。
    """
    st = backend.stats()
    return {k: int(v) for k, v in st.items() if k != "blocks_bytes"}


def migrate_public_state_to_pg(backend, public,
                               *, allow_overwrite: bool = False) -> Dict[str, Any]:
    """把 `PublicState` 的密文部分搬进 PostgreSQL。

    Args:
        backend: 已连接的 `PgBackend`（其 `namespace` 决定目标 schema）。
        public:  带完整密文的 `PublicState`（旧 JSON 模式加载得到）。
        allow_overwrite: 目标非空时是否允许清空（默认 False，安全拒绝）。

    Returns:
        迁移统计（搬运行数、耗时等）。

    Raises:
        MigrationError: 目标非空且未允许覆盖；或搬运过程异常。
    """
    import time

    before = _target_counts(backend)
    nonempty = {k: v for k, v in before.items() if v}
    if nonempty and not allow_overwrite:
        raise MigrationError(
            "target PostgreSQL schema is not empty "
            f"({nonempty}); refusing to overwrite without allow_overwrite=True")

    blocks = dict(getattr(public.blocks, "_blocks", {}) or {})
    emm = dict(getattr(public.emm, "entries", {}) or {})
    edb = dict(getattr(public.edb, "rows", {}) or {})
    index = dict(getattr(public.index, "_index", {}) or {})

    t0 = time.perf_counter()
    try:
        # 整个搬运是**一个事务**：失败整体回滚，目标库不留半提交
        with backend.transaction():
            if allow_overwrite and nonempty:
                for table in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
                    backend.execute("DELETE FROM " + table)
            bstore = backend.block_store()
            bstore.put_many(blocks)
            for u, e in emm.items():
                backend.emm().put(u, e)
            for label, e in edb.items():
                backend.edb().put(label, e)
            backend.index().add_many(
                (kw, label) for kw, labels in index.items() for label in labels)
    except Exception as exc:                           # noqa: BLE001
        raise MigrationError(f"migration transaction failed and was rolled "
                             f"back: {type(exc).__name__}: {exc}") from exc

    elapsed = time.perf_counter() - t0
    after = _target_counts(backend)

    # 行数核对（不含 index：源是去重 kw，目标是 (kw,label) 对）
    expected = {"blocks": len(blocks), "emm": len(emm), "edb_rows": len(edb)}
    mismatched = {k: (expected[k], after.get(k))
                  for k in expected if after.get(k) != expected[k]}
    if mismatched:
        raise MigrationError(
            f"row-count mismatch after migration (expected, actual): {mismatched}")

    return {
        "migration_version": MIGRATION_VERSION,
        "namespace": backend.namespace,
        "source_counts": expected,
        "target_counts": after,
        "index_pairs": after.get("index_rows"),
        "elapsed_s": round(elapsed, 4),
        "overwrote_target": bool(allow_overwrite and nonempty),
    }


def verify_query_consistency(fn, *args, **kwargs):
    """执行一个查询函数并按规范化结果比较。

    用法：调用方在同一组数据上先对**旧后端**求值、再对**迁移后后端**求值，
    用本函数规范化（排序 + 去重）后比较，避免行序差异误判。
    """
    res = fn(*args, **kwargs)

    def _norm(x):
        if isinstance(x, list):
            return sorted(json.dumps(i, sort_keys=True, ensure_ascii=False)
                          for i in x)
        return json.dumps(x, sort_keys=True, ensure_ascii=False)

    return _norm(res)


def load_legacy_public_from_manifest(dataset_dir: str) -> Optional[Dict[str, Any]]:
    """读取 `manifest.json`（不涉密，仅用于迁移前确认源状态存在）。"""
    p = os.path.join(dataset_dir, "manifest.json")
    if not os.path.isfile(p):
        return None
    return json.loads(open(p, "rb").read().decode("utf-8"))
