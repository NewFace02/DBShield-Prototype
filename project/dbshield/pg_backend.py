"""PostgreSQL storage for opaque index KV and SCEMM row payloads.

Current P2 and query rebuilds write edb_blocks and emm. edb_rows and
idx_keywords remain compatibility facades, not a second query path.
dbshield_meta records storage/protocol versions and the database binding.

All facades share one explicit transaction. SQL only looks up opaque addresses;
plaintext filtering stays in Enclave. PostgreSQL rollback does not make Lake
objects and checkpoint files part of one atomic, power-loss-safe transaction.
"""

from __future__ import annotations

import contextlib
import io
from itertools import islice
import os
import re
import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional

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
        # 每个数据集使用独立 PostgreSQL schema；默认 public。
        self.namespace = namespace or "public"
        self._snapshots: Dict[str, bool] = {}
        # SQL 调用次数，仅作诊断。
        self.sql_calls: int = 0
        if connect:
            self.connect()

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


# 存储 facade —— 与 roles.py 的 BlockStore / EMM / EDB / ColumnIndex 同接口

class PgBlockStore:
    """`BlockStore` 的 PostgreSQL 实现：`addr -> block`。"""

    def __init__(self, backend: PgBackend, version_stamp=None) -> None:
        self._b = backend
        self.pg_backend = backend      # 供 _P2Snapshot 检测 PG 事务模式
        # 版本印记仅存内存，不是密文数据。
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

    def keyword_count(self) -> int:
        row = self._b.fetchone(f"SELECT count(DISTINCT kw) FROM {T_INDEX}")
        return int(row[0])

    def __len__(self) -> int:
        row = self._b.fetchone(f"SELECT count(*) FROM {T_INDEX}")
        return int(row[0])

    def __repr__(self) -> str:
        return f"PgColumnIndex(<pg>, keywords={self.keyword_count()})"


# 装配：用 PG facade 构造一个 `PublicState`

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
