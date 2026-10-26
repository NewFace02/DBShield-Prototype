"""Phase 6.2 —— PostgreSQL 密文存储后端

================================================================================
【设计原则】
================================================================================
1. **只替换存储层**，不改任何密码学构造（EDB Block / EMM / SCEMM / BRC / F1/F2
   / SME 全部原样）。
2. **按标签查询**：`edb_blocks` / `emm` / `edb_rows` / `idx_keywords` 四张表，
   各自以密文标签为主键并建索引，`get()` 是单行 PK 查找 —— **不把整个库 load
   进 Python 字典再过滤**（任务书明确禁止）。
3. **不把 public.json 存成一行**。
4. **不执行任何业务明文条件筛选**：查询仍走原有
   `Host.search_blocks(token)` → 块地址查找 → `EMM` 取载荷 →
   Enclave 明文复验的完整路径。PostgreSQL 只按**密文标签**存取。
5. **批量写 + 事务**：P2 的一次批量更新在**一个 PostgreSQL 事务**内提交；
   失败即 `ROLLBACK`，不留半提交。

================================================================================
【表结构（与现有数据结构一一对应，不自行发明）】
================================================================================
| 表 | 主键 | 值 | 对应现有结构 |
|---|---|---|---|
| `edb_blocks` | `addr` (块地址 u) | `block` (块密文) | `BlockStore._blocks` |
| `emm` | `u` (掩码地址) | `e` (掩码载荷) | `EMM.entries` |
| `edb_rows` | `label` (行标签) | `e` (密态信封) | `EDB.rows` |
| `idx_keywords` | `(kw, label)` | — | `ColumnIndex._index`（多对多） |
| `dbshield_meta` | `key` (TEXT) | `val` (BYTEA) | Schema / `counter_mode` / `ct_DB` |

`idx_keywords` 额外对 `label` 建索引，支撑 `lookup_many` 反向查找。

================================================================================
【明确的安全边界】
================================================================================
* 本后端只存**密文**。Host 进程本就只持密文与公钥，PostgreSQL 亦然。
* **不是** SGX 密封存储；数据库 DBA 能看到全部密文（这是威胁模型允许的）。
* PostgreSQL 事务**不等于**全局事务：它与 S3 对象存储、可信侧 `trusted.bin`
  之间**没有**跨系统原子性（见 `lake/persist.py` 与 Phase 6.2 报告）。
"""

from __future__ import annotations

import contextlib
import io
from itertools import islice
import os
import re
import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

#: 表名常量（便于审计与迁移）
T_BLOCKS = "edb_blocks"
T_EMM = "emm"
T_EDB = "edb_rows"
T_INDEX = "idx_keywords"
T_META = "dbshield_meta"

SCHEMA_VERSION = 1

#: 合法 PostgreSQL schema 名（防注入；数据集命名空间用）
_SAFE_NS = re.compile(r"^[A-Za-z0-9_]{1,48}$")

_DDL = f"""
CREATE TABLE IF NOT EXISTS {T_BLOCKS} (
    addr  BYTEA PRIMARY KEY,
    block BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS {T_EMM} (
    u BYTEA PRIMARY KEY,
    e BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS {T_EDB} (
    label BYTEA PRIMARY KEY,
    e     BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS {T_INDEX} (
    kw    BYTEA NOT NULL,
    label BYTEA NOT NULL,
    PRIMARY KEY (kw, label)
);
CREATE INDEX IF NOT EXISTS {T_INDEX}_label_idx ON {T_INDEX} (label);
CREATE TABLE IF NOT EXISTS {T_META} (
    key TEXT PRIMARY KEY,
    val BYTEA NOT NULL
);
"""


class PgBackendError(RuntimeError):
    """PostgreSQL 后端错误。"""


class PgBackend:
    """PostgreSQL 连接 + Schema 管理。

    单连接、显式事务（`autocommit=False`）。所有 facade 共享该连接，
    因此一次 P2 的全部写入天然落在同一个事务里。
    """

    def __init__(self, dsn: str, *, connect: bool = True,
                 namespace: Optional[str] = None) -> None:
        self.dsn = dsn
        self._conn = None
        self._depth = 0                  # 事务嵌套深度
        #: Phase 6.2：多数据集隔离用**独立 PostgreSQL schema**（不改表结构）。
        #: 为空时用 `public`。每个数据集一个 schema，互不覆盖/串库。
        self.namespace = namespace or "public"
        self._snapshots: Dict[str, bool] = {}
        #: Phase 6.3：SQL 调用计数（用于证明批量优化效果；不影响任何语义）
        self.sql_calls: int = 0
        if connect:
            self.connect()

    # ---- 连接 ----
    def connect(self) -> None:
        try:
            import psycopg2
            import psycopg2.extras  # noqa: F401
        except ImportError as exc:
            raise PgBackendError(
                "psycopg2 is required for the PostgreSQL backend; install with "
                "`pip install psycopg2-binary`") from exc
        self._conn = psycopg2.connect(self.dsn)
        self._conn.autocommit = False
        if self.namespace and self.namespace != "public":
            # 数据集命名空间：独立 schema + search_path，表结构不变
            if not _SAFE_NS.match(self.namespace):
                raise PgBackendError(
                    f"unsafe PostgreSQL namespace {self.namespace!r} "
                    "(allowed: [A-Za-z0-9_], <= 48 chars)")
            with self._conn.cursor() as cur:
                cur.execute(f'CREATE SCHEMA IF NOT EXISTS "{self.namespace}"')
                cur.execute(f'SET search_path TO "{self.namespace}", public')
            self._conn.commit()
        self._ensure_schema()

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def require_protocol_format(self, protocol_format, recipients):
        """Never attach new protocol keys to an existing legacy namespace."""
        import hashlib
        import json
        fingerprint = hashlib.sha256(json.dumps(recipients, sort_keys=True).encode()).digest()
        wanted = protocol_format.encode() + b":" + fingerprint
        row = self.fetchone(f"SELECT val FROM {T_META} WHERE key = 'protocol_format'")
        if row is not None:
            if bytes(row[0]) != wanted:
                raise PgBackendError("protocol format or database key registry differs; use an explicit migration/new namespace")
            return
        counts = self.stats()
        if any(counts.get(k, 0) for k in ("blocks", "emm", "edb_rows", "index_rows")):
            raise PgBackendError("legacy populated namespace has no protocol format; refusing to attach")
        self.execute(f"INSERT INTO {T_META}(key,val) VALUES ('protocol_format',%s)", (wanted,))
        self.conn.commit()

    @property
    def conn(self):
        if self._conn is None:
            raise PgBackendError("backend is not connected")
        return self._conn

    def _ensure_schema(self) -> None:
        with self.conn.cursor() as cur:
            cur.execute(_DDL)
            cur.execute(
                f"INSERT INTO {T_META}(key, val) VALUES ('schema_version', %s) "
                "ON CONFLICT (key) DO NOTHING",
                (struct.pack(">I", SCHEMA_VERSION),))
        self.conn.commit()

    # ---- 事务 ----
    @contextlib.contextmanager
    def transaction(self):
        """显式事务（可嵌套，内层用 SAVEPOINT）。

        P2 的批量写入包在这里：任一步抛异常即回滚到进入点。
        """
        self._depth += 1
        sp = f"sp_{self._depth}"
        outer = self._depth == 1
        try:
            with self.conn.cursor() as cur:
                if not outer:
                    cur.execute(f"SAVEPOINT {sp}")
            yield self
            with self.conn.cursor() as cur:
                if not outer:
                    cur.execute(f"RELEASE SAVEPOINT {sp}")
                else:
                    self.conn.commit()
        except Exception:
            with self.conn.cursor() as cur:
                if not outer:
                    cur.execute(f"ROLLBACK TO SAVEPOINT {sp}")
                else:
                    self.conn.rollback()
            raise
        finally:
            self._depth -= 1

    # ---- 原始 SQL 辅助 ----
    def commit(self) -> None:
        """显式提交当前事务。

        ⚠️ 本后端 `autocommit=False`：直接 `execute()` 做的写入/删除**不会自动落盘**，
        必须显式 `commit()`（或落在 `transaction()` / `release_snapshot()` 范围内）。
        忘记提交时 `close()` 会**回滚**，造成"写成功了但重启后不见了 / 旧数据残留"
        的假象（开发中真实踩到：DELETE 未提交导致块数翻倍）。
        """
        self.conn.commit()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        self.sql_calls += 1
        with self.conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            return cur.rowcount

    def fetchone(self, sql: str, params: Iterable[Any] = ()):
        self.sql_calls += 1
        with self.conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            return cur.fetchone()

    def fetchmany(self, sql: str, params: Iterable[Any] = ()) -> List[tuple]:
        self.sql_calls += 1
        with self.conn.cursor() as cur:
            cur.execute(sql, tuple(params))
            return cur.fetchall()

    # ---- facade（与 roles.py 的存储类同接口）----
    def block_store(self, version_stamp=None) -> "PgBlockStore":
        return PgBlockStore(self, version_stamp)

    def emm(self) -> "PgEMM":
        return PgEMM(self)

    def edb(self) -> "PgEDB":
        return PgEDB(self)

    def index(self) -> "PgColumnIndex":
        return PgColumnIndex(self)

    # ---- 事务快照（供 P2 失败回滚；与 RemoteHost 的 snapshot/restore 同协议）----
    def begin_snapshot(self) -> str:
        """开一个 SAVEPOINT 作为 P2 的事务边界，返回 token。"""
        token = f"p2sp_{os.urandom(6).hex()}"
        self.execute(f"SAVEPOINT {token}")
        self._snapshots = getattr(self, "_snapshots", {})
        self._snapshots[token] = True
        return token

    def rollback_snapshot(self, token: str) -> None:
        """回滚到 SAVEPOINT（P2 失败）—— 不留半提交。"""
        if token not in getattr(self, "_snapshots", {}):
            raise PgBackendError(f"unknown/expired snapshot {token}")
        self.execute(f"ROLLBACK TO SAVEPOINT {token}")
        self.execute(f"RELEASE SAVEPOINT {token}")
        self._snapshots.pop(token, None)

    def release_snapshot(self, token: str) -> None:
        """释放 SAVEPOINT 并**提交**该事务（P2 成功）。"""
        if token in getattr(self, "_snapshots", {}):
            self.execute(f"RELEASE SAVEPOINT {token}")
            self._snapshots.pop(token, None)
        if self._depth == 0:
            self.conn.commit()

    # ---- 统计（供报告/测试）----
    def stats(self) -> Dict[str, int]:
        out = {}
        for name, table in (("blocks", T_BLOCKS), ("emm", T_EMM),
                            ("edb_rows", T_EDB), ("index_rows", T_INDEX)):
            row = self.fetchone(f"SELECT count(*) FROM {table}")
            out[name] = int(row[0])
        row = self.fetchone(
            "SELECT pg_total_relation_size(%s)", (T_BLOCKS,))
        out["blocks_bytes"] = int(row[0]) if row else 0
        return out

    def describe(self) -> Dict[str, Any]:
        return {
            "backend": "postgresql",
            "schema_version": SCHEMA_VERSION,
            "tables": [T_BLOCKS, T_EMM, T_EDB, T_INDEX, T_META],
            "blob_columns": "BYTEA",
            "loads_whole_db_into_python": False,
            "stores_public_json_as_one_row": False,
            "filters_business_plaintext_in_sql": False,
            "transactional_batch_writes": True,
        }


# ==========================================================================
# 存储 facade —— 与 roles.py 的 BlockStore / EMM / EDB / ColumnIndex 同接口
# ==========================================================================
# 关键：**只实现现有代码真正调用的方法**（见 Phase 6.2 任务 A 的审计结果），
# 不发明新接口，也不把全表读进内存。

class PgBlockStore:
    """`BlockStore` 的 PostgreSQL 实现：`addr -> block`。"""

    def __init__(self, backend: PgBackend, version_stamp=None) -> None:
        self._b = backend
        self.pg_backend = backend      # 供 _P2Snapshot 检测 PG 事务模式
        # 复用 Phase 4.2 的版本印记语义（只存内存，不是密文数据）
        if version_stamp is None:
            from dbshield.scalar_field import VersionStamp
            version_stamp = VersionStamp()
        self.version_stamp = version_stamp

    def put(self, address: bytes, block: bytes) -> None:
        if not isinstance(address, bytes) or not address:
            raise ValueError("block address must be non-empty bytes")
        self._b.execute(
            f"INSERT INTO {T_BLOCKS}(addr, block) VALUES (%s, %s) "
            "ON CONFLICT (addr) DO UPDATE SET block = EXCLUDED.block",
            (address, block))

    def get(self, address: bytes) -> Optional[bytes]:
        row = self._b.fetchone(
            f"SELECT block FROM {T_BLOCKS} WHERE addr = %s", (address,))
        return None if row is None else bytes(row[0])

    def get_many(self, addresses: Iterable[bytes],
                 *, batch_size: int = 500) -> Dict[bytes, bytes]:
        """**批量读取**块（Phase 6.3）。

        把 N 次 `SELECT ... WHERE addr = %s` 压成 ⌈N/batch_size⌉ 次
        `WHERE addr = ANY(%s)`。**只读取被请求的地址**，不会全表加载
        （任务书禁止"为减少 SQL 次数而一次加载整个数据库"）。

        Args:
            addresses: 块地址（可含重复；内部去重）。
            batch_size: 单次 IN 列表上限，避免参数过多与计划退化。

        Returns:
            `{addr: block}`，缺失的地址不出现在结果里（与 `get()` 返回 None 等价）。
        """
        seen: List[bytes] = []
        _dedup = set()
        for a in addresses:
            if a not in _dedup:
                _dedup.add(a)
                seen.append(a)
        out: Dict[bytes, bytes] = {}
        for i in range(0, len(seen), batch_size):
            chunk = seen[i:i + batch_size]
            rows = self._b.fetchmany(
                f"SELECT addr, block FROM {T_BLOCKS} WHERE addr = ANY(%s)",
                (chunk,))
            for addr, blk in rows:
                out[bytes(addr)] = bytes(blk)
        return out

    def has(self, address: bytes) -> bool:
        return self._b.fetchone(
            f"SELECT 1 FROM {T_BLOCKS} WHERE addr = %s", (address,)) is not None

    def delete(self, address: bytes) -> bool:
        return self._b.execute(
            f"DELETE FROM {T_BLOCKS} WHERE addr = %s", (address,)) > 0

    def delete_many(self, addresses: Iterable[bytes]) -> int:
        """Delete only consumed opaque addresses, without committing the transaction."""
        pending = iter(addresses)
        removed = 0
        while chunk := list(islice(pending, 500)):
            removed += self._b.execute(f"DELETE FROM {T_BLOCKS} WHERE addr = ANY(%s)", (chunk,))
        return removed

    def put_many(self, updates: Mapping[bytes, bytes]) -> int:
        """COPY opaque KV to a transaction-local table, then apply the same UPSERT."""
        if not updates:
            return 0
        stream = io.BytesIO(b'PGCOPY\n\xff\r\n\x00' + struct.pack('!ii', 0, 0))
        stream.seek(0, io.SEEK_END)
        for address, block in updates.items():
            stream.write(struct.pack('!h', 2))
            for value in (address, block):
                stream.write(struct.pack('!i', -1 if value is None else len(value)))
                if value is not None:
                    stream.write(value)
        stream.write(struct.pack('!h', -1))
        stream.seek(0)
        with self._b.conn.cursor() as cur:
            cur.execute('CREATE TEMP TABLE IF NOT EXISTS dbshield_block_batch '
                        '(addr BYTEA NOT NULL, block BYTEA NOT NULL) ON COMMIT DROP')
            cur.execute('TRUNCATE pg_temp.dbshield_block_batch')
            cur.copy_expert('COPY pg_temp.dbshield_block_batch (addr, block) FROM STDIN BINARY', stream)
            cur.execute(f'INSERT INTO {T_BLOCKS}(addr, block) '
                        'SELECT addr, block FROM pg_temp.dbshield_block_batch '
                        'ON CONFLICT (addr) DO UPDATE SET block = EXCLUDED.block')
        return len(updates)

    def __len__(self) -> int:
        row = self._b.fetchone(f"SELECT count(*) FROM {T_BLOCKS}")
        return int(row[0])

    def __repr__(self) -> str:
        return f"PgBlockStore(<pg>, blocks={len(self)})"


class PgEMM:
    """`EMM` 的 PostgreSQL 实现：`u -> e`。"""

    def __init__(self, backend: PgBackend) -> None:
        self._b = backend
        self.pg_backend = backend

    def put(self, u: bytes, e: bytes) -> None:
        self._b.execute(
            f"INSERT INTO {T_EMM}(u, e) VALUES (%s, %s) "
            "ON CONFLICT (u) DO UPDATE SET e = EXCLUDED.e", (u, e))

    def put_many(self, updates: Mapping[bytes, bytes]) -> None:
        """Bulk UPSERT without committing the enclosing P2 savepoint."""
        from psycopg2.extras import execute_values
        if not updates:
            return
        with self._b.conn.cursor() as cur:
            execute_values(cur,
                f"INSERT INTO {T_EMM}(u, e) VALUES %s "
                "ON CONFLICT (u) DO UPDATE SET e = EXCLUDED.e",
                list(updates.items()), page_size=128)

    def get(self, u: bytes) -> Optional[bytes]:
        row = self._b.fetchone(f"SELECT e FROM {T_EMM} WHERE u = %s", (u,))
        return None if row is None else bytes(row[0])

    def get_many(self, us: Iterable[bytes]) -> Dict[bytes, bytes]:
        us = list(us)
        if not us:
            return {}
        rows = self._b.fetchmany(
            f"SELECT u, e FROM {T_EMM} WHERE u = ANY(%s)", (us,))
        return {bytes(u): bytes(e) for u, e in rows}

    def __len__(self) -> int:
        row = self._b.fetchone(f"SELECT count(*) FROM {T_EMM}")
        return int(row[0])

    # 兼容 `Host` 里 `self._pt.emm.entries.get(u)` 的写法
    @property
    def entries(self) -> "_EmmEntriesView":
        return _EmmEntriesView(self)

    def __repr__(self) -> str:
        return f"PgEMM(<pg>, entries={len(self)})"


class _EmmEntriesView:
    """只提供 `.get()` 的惰性视图（**不**把全表读进内存）。"""

    def __init__(self, emm: PgEMM) -> None:
        self._e = emm

    def get(self, u: bytes, default=None):
        v = self._e.get(u)
        return default if v is None else v


class PgEDB:
    """`EDB` 的 PostgreSQL 实现：`label -> e`。"""

    def __init__(self, backend: PgBackend) -> None:
        self._b = backend
        self.pg_backend = backend

    def put(self, label: bytes, e: bytes) -> None:
        self._b.execute(
            f"INSERT INTO {T_EDB}(label, e) VALUES (%s, %s) "
            "ON CONFLICT (label) DO UPDATE SET e = EXCLUDED.e", (label, e))

    def get(self, label: bytes) -> Optional[bytes]:
        row = self._b.fetchone(
            f"SELECT e FROM {T_EDB} WHERE label = %s", (label,))
        return None if row is None else bytes(row[0])

    def __contains__(self, label: bytes) -> bool:
        return self._b.fetchone(
            f"SELECT 1 FROM {T_EDB} WHERE label = %s", (label,)) is not None

    def __len__(self) -> int:
        row = self._b.fetchone(f"SELECT count(*) FROM {T_EDB}")
        return int(row[0])

    @property
    def rows(self) -> "_EdbRowsView":
        """只提供 `__contains__` / `.get()` 的惰性视图（不加载全表）。"""
        return _EdbRowsView(self)

    def __repr__(self) -> str:
        return f"PgEDB(<pg>, rows={len(self)})"


class _EdbRowsView:
    def __init__(self, edb: PgEDB) -> None:
        self._e = edb

    def __contains__(self, label: bytes) -> bool:
        return label in self._e

    def get(self, label: bytes, default=None):
        v = self._e.get(label)
        return default if v is None else v


class PgColumnIndex:
    """`ColumnIndex` 的 PostgreSQL 实现：`kw -> {label}`（多对多）。"""

    def __init__(self, backend: PgBackend) -> None:
        self._b = backend
        self.pg_backend = backend

    def add(self, keyword: bytes, label: bytes) -> None:
        self._b.execute(
            f"INSERT INTO {T_INDEX}(kw, label) VALUES (%s, %s) "
            "ON CONFLICT (kw, label) DO NOTHING", (keyword, label))

    def add_many(self, pairs: Iterable[Tuple[bytes, bytes]]) -> int:
        import psycopg2.extras
        items = list(pairs)
        if not items:
            return 0
        with self._b.conn.cursor() as cur:
            psycopg2.extras.execute_batch(
                cur,
                f"INSERT INTO {T_INDEX}(kw, label) VALUES (%s, %s) "
                "ON CONFLICT (kw, label) DO NOTHING", items, page_size=500)
        return len(items)

    def lookup(self, keyword: bytes) -> Set[bytes]:
        rows = self._b.fetchmany(
            f"SELECT label FROM {T_INDEX} WHERE kw = %s", (keyword,))
        return {bytes(r[0]) for r in rows}

    def lookup_many(self, keywords: Iterable[bytes]) -> Set[bytes]:
        kws = list(keywords)
        if not kws:
            return set()
        rows = self._b.fetchmany(
            f"SELECT DISTINCT label FROM {T_INDEX} WHERE kw = ANY(%s)", (kws,))
        return {bytes(r[0]) for r in rows}

    def keyword_count(self) -> int:
        row = self._b.fetchone(f"SELECT count(DISTINCT kw) FROM {T_INDEX}")
        return int(row[0])

    def __len__(self) -> int:
        row = self._b.fetchone(f"SELECT count(*) FROM {T_INDEX}")
        return int(row[0])

    def __repr__(self) -> str:
        return f"PgColumnIndex(<pg>, keywords={self.keyword_count()})"


# ==========================================================================
# 装配：用 PG facade 构造一个 `PublicState`
# ==========================================================================

def build_public_state(backend: PgBackend, schema, *, counter_mode: str,
                       sme_recipients=None, ct_db=None):
    """用 PostgreSQL facade 构造 `PublicState`（Host 侧用）。

    `PublicState` 的字段类型是 `EDB`/`EMM`/`ColumnIndex`/`BlockStore`；
    PG facade 与它们**同接口**，因此可直接替换，`Host` 代码无需改动。
    """
    from dbshield.roles import PublicState
    from dbshield.sme_counter import SmeCounterHost

    public = PublicState(schema=schema)
    public.counter_mode = counter_mode
    public.blocks = backend.block_store()
    public.emm = backend.emm()
    public.edb = backend.edb()
    public.index = backend.index()
    public.counter_slots = (schema.table_name,)
    public.public_counter_initial = {schema.table_name: 0}
    if counter_mode == "sme" and ct_db is not None and sme_recipients is not None:
        public.ct_db = ct_db
        public.sme_recipients = sme_recipients
        public.sme_counter_host = SmeCounterHost(
            ct_db=ct_db, recipients=sme_recipients,
            version_stamp=public.blocks.version_stamp)
    else:
        public.ct_db = None
        public.sme_counter_host = None
    return public
