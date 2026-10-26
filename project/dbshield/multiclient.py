"""One DBShield database: shared SME/counters/Sigma, separate Client sessions.

Database is a trusted administrative assembly, not a Client SDK. MultiClient
contains only its own credential/public schema, sequence and a bound endpoint.
The endpoint uses trusted-OS development transport; it is not hardware TEE or
remote-attestation evidence. No hardware-security claim follows from Python
object ownership or from using a socket.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import wraps
import threading

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from primitive import crypto
from . import roles
from .cprf_adapter import (F1, F2, TableNotAuthorized, TableRegistry,
                           derive_f1_key, derive_f2_key)
from .keys import KEY_LEN
from .roles import Client, ClientState, Enclave, Host, Schema

__all__ = ["TableWorld", "Database", "setup_database"]


@dataclass(frozen=True)
class UpdateReceipt:
    updates: int
    tables: tuple
    committed: bool

    def as_dict(self):
        return dict(updates=self.updates,tables=[t.hex() for t in self.tables],committed=self.committed)


class TableWorld:
    """一张独立逻辑表的完整世界（public / secret / enclave / host / schema）。"""

    __slots__ = ("schema", "public", "secret", "enclave", "host", "client_state")

    def __init__(self, schema: Schema, public, secret, enclave, host, client_state):
        self.schema = schema
        self.public = public
        self.secret = secret
        self.enclave = enclave
        self.host = host
        self.client_state = client_state

    @property
    def table_id(self) -> bytes:
        return self.schema.table_id

    @property
    def table_name(self) -> str:
        return self.schema.table_name

    def __repr__(self) -> str:
        return (f"TableWorld({self.schema.table_name!r}, "
                f"c_T={self.enclave.counter})")


class Database:
    """一个 DBShield 数据库：多张表 + 多个逻辑客户端。"""

    __slots__ = ("tables", "registry", "f1", "f2", "uc", "clients",
                 "counter_mode", "_seq_holders", "_protocol_lock", "_client_sessions")

    def __init__(self, tables: Dict[bytes, TableWorld], registry, f1, f2,
                 uc: Dict[str, int], clients: Dict[str, Any],
                 counter_mode: str) -> None:
        self.tables = tables
        self.registry = registry
        self.f1 = f1
        self.f2 = f2
        self.uc = uc
        self.clients = clients
        self.counter_mode = counter_mode
        import threading
        self._protocol_lock = threading.RLock()
        self._client_sessions = {}
        #: 【关键】每个客户端**一个**持久 seq_u 单元。若不缓存，
        #: 每次 `db.client(cid)` 都会把 `seq_u` 重置为 0，与 Enclave 已推进的
        #: `uc[cid]` 脱节 -> 下一次请求被误判为重放（实测踩到）。
        self._seq_holders: Dict[str, List[int]] = {cid: [0] for cid in clients}

    # ---- 表访问 ----
    def table(self, table) -> TableWorld:
        """按 `Schema` / table_id / 表名取表。"""
        if isinstance(table, Schema):
            tid = table.table_id
        elif isinstance(table, str):
            for w in self.tables.values():
                if w.schema.table_name == table:
                    return w
            raise KeyError(f"no such table name: {table!r}")
        else:
            tid = table
        try:
            return self.tables[tid]
        except KeyError:
            raise KeyError(f"no such table id: {tid!r}") from None

    def table_names(self) -> List[str]:
        return [w.schema.table_name for w in self.tables.values()]

    def close(self):
        for client in self._client_sessions.values():
            client.close()
        seen = set()
        for world in self.tables.values():
            if id(world.host) not in seen:
                seen.add(id(world.host))
                if hasattr(world.host,"close"):
                    world.host.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    # ---- 客户端 ----
    def client(self, client_id: str) -> "MultiClient":
        """取一个逻辑客户端视图（**不做身份认证**，见模块 docstring）。"""
        if client_id not in self.clients:
            raise KeyError(
                f"client_id {client_id!r} is not registered at Setup; "
                f"registered: {sorted(self.clients)}")
        if client_id in self._client_sessions:
            return self._client_sessions[client_id]
        cap = self.clients[client_id]
        authorized = set(cap.authorized_table_ids())
        views: Dict[bytes, Client] = {}
        # 同一客户端的所有表视图共享**同一个** seq_u 单元（论文 Alg 1 l.17），
        # 且该单元在 Database 生命周期内**持久**（不因重复 `client()` 而重置）。
        seq_holder = self._seq_holders[client_id]
        for tid, w in self.tables.items():
            if tid not in authorized:
                continue
            cs = ClientState(table_name=w.schema.table_name,
                             columns=w.schema.columns,
                             primary_key=w.schema.primary_key, k_C=cap)
            c = Client(cs, client_id=client_id, seq=seq_holder)
            c._bind_f1(self.f1, self.registry)
            views[tid] = c
        from .channel import create_channel
        result = MultiClient(client_id, cap, views, seq_holder, create_channel(self, client_id))
        self._client_sessions[client_id] = result
        return result

    def describe(self) -> Dict[str, Any]:
        return {
            "tables": {w.schema.table_name: {"table_id": w.table_id.hex(),
                                             "c_T": w.enclave.counter}
                       for w in self.tables.values()},
            "clients": {cid: [self.tables[t].schema.table_name
                              for t in cap.authorized_table_ids()
                              if t in self.tables]
                        for cid, cap in self.clients.items()},
            "uc": dict(self.uc),
            "counter_mode": self.counter_mode,
            "k0_held_by": "nobody (discarded after Setup)",
        }


def _session_operation(method):
    """Keep request construction, sequence changes and replies indivisible at stop."""
    @wraps(method)
    def guarded(self, *args, **kwargs):
        with self._operation_lock:
            if self._stopping.is_set():
                raise RuntimeError('Client session is stopping; new operations are refused')
            return method(self, *args, **kwargs)
    return guarded


class MultiClient:
    """Client SDK: own capability, public schema and a bound session only."""
    def __init__(self, client_id, capability, views, seq_holder, channel):
        self.client_id = client_id
        self._cap = capability
        self._views = views
        self._seq_holder = seq_holder
        self._channel = channel
        self._operation_lock = threading.RLock()
        self._stopping = threading.Event()

    @property
    def authorized_table_ids(self):
        return tuple(sorted(self._views))

    @property
    def authorized_table_names(self):
        return [c.table_name for c in self._views.values()]

    @property
    def seq_u(self):
        return self._seq_holder[0]

    def _resolve(self, table):
        tid = table.table_id if isinstance(table, Schema) else table
        if isinstance(tid, str):
            tid = next((t for t,c in self._views.items() if c.table_name == tid), None)
        if tid not in self._views:
            raise TableNotAuthorized("table is outside this Client's constrained capability")
        return self._views[tid]

    def insert(self, table, records):
        return self.insert_batch([(table, records)])

    batch_insert = insert

    @_session_operation
    def insert_batch(self, batches):
        from types import SimpleNamespace
        from primitive.sme import SMERecipients
        from . import p1p2
        from .split import _slots_from_wire, _slots_to_wire
        # Keep only this operation's inputs, including generator inputs, so a
        # rejected stale snapshot can be rebuilt without repeating Lake writes.
        prepared = [(self._resolve(table), [dict(r) for r in records]) for table, records in batches]
        while True:
            # Algorithm 2 l.1: public ct_DB/pk_DB, never a secret counter oracle.
            public = self._channel.call("counter_state")
            ch = SimpleNamespace(ct_db=_slots_from_wire(public['ct_db']),
                recipients=SMERecipients({bytes.fromhex(t):bytes.fromhex(k) for t,k in public['public_keys'].items()}, key_epoch=public['key_epoch']))
            host_view = SimpleNamespace(_pt=SimpleNamespace(sme_counter_host=ch))
            messages = []
            for client, records in prepared:
                for record in records:
                    request = p1p2.client_submit_p1(client, host_view, record)
                    messages.append(dict(seq_u=request.seq_u, table_id=request.table_id.hex(),
                        record=request.record, record_id=request.record_id.hex(),
                        op=request.op, rho=request.rho.hex(),
                        ct_shifted=_slots_to_wire(request.ct_shifted)))
            try:
                result = self._channel.call("insert_batch", requests=messages, counter_state=public)
                break
            except p1p2.StaleCounterState:
                # This rejection guarantees no P1 was accepted. Never retry a
                # P2/transport failure whose commit outcome may be unknown.
                continue
        return UpdateReceipt(updates=result['updates'],tables=tuple(bytes.fromhex(t) for t in result['tables']),
                             committed=result['committed'])

    @_session_operation
    def query_range(self, table, column, lo, hi):
        client = self._resolve(table)
        if client._k_C is None:
            raise roles.F1AuthorizationError("Client holds no F1 capability")
        f = client._f1.eval_constrained(client._k_C, client.table_id, client._registry)
        client._seq_u += 1
        return self._channel.call("query", seq_u=client.seq_u, table_id=client.table_id.hex(),
                                  column=column, lo=lo, hi=hi, f=f)

    def query_equal(self, table, column, value):
        return self.query_range(table,column,value,value)

    @_session_operation
    def query(self, table, *, where=(), select=None, aggregates=None,
              group_by=(), joins=(), distinct=False):
        """Client-side (F, q1,...,qn) construction; one freshness update."""
        from .query import prepare, attach_f
        sources = list(table) if isinstance(table,(tuple,list)) else [table]
        views = [self._resolve(t) for t in sources]
        schemas = [Schema(c.table_name,c._cs.columns,c._cs.primary_key) for c in views]
        plan, predicates = prepare(schemas,where,select,aggregates,group_by,joins,distinct)
        values = {c.table_id.hex():c._f1.eval_constrained(c._k_C,c.table_id,c._registry) for c in views}
        queries = attach_f(plan,predicates,{s.table_id.hex():s for s in schemas},values)
        self._seq_holder[0] += 1
        return self._channel.call('query_plan',seq_u=self.seq_u,F=plan,
                                  predicates=predicates,queries=queries)

    def close(self):
        self._channel.close()

    @_session_operation
    def query_sql(self, sql):
        from .query import parse_sql, attach_f
        schemas=[Schema(c.table_name,c._cs.columns,c._cs.primary_key) for c in self._views.values()]
        plan,predicates=parse_sql(sql,schemas)
        indexed={s.table_id.hex():s for s in schemas}
        values={t:self._views[bytes.fromhex(t)]._f1.eval_constrained(
            self._views[bytes.fromhex(t)]._k_C,bytes.fromhex(t),self._views[bytes.fromhex(t)]._registry)
            for t in plan['sources']}
        self._seq_holder[0]+=1
        return self._channel.call('query_plan',seq_u=self.seq_u,F=plan,predicates=predicates,
                                  queries=attach_f(plan,predicates,indexed,values))

    def credential_bundle(self):
        """Client-owned bootstrap for moving this SDK into another process."""
        client = next(iter(self._views.values()))
        return dict(client_id=self.client_id, seq_u=self.seq_u,
            capability=client._f1.export_capability(self._cap),
            table_order=[t.hex() for t in client._registry.snapshot()],
            schemas=[dict(table_name=c.table_name,columns=list(c._cs.columns),primary_key=c._cs.primary_key)
                     for c in self._views.values()])



# ==========================================================================
# Setup
# ==========================================================================

def setup_database(schemas: Iterable[Schema], *,
                   clients: Optional[Mapping[str, Iterable[Schema]]] = None,
                   counter_mode: str = "sme",
                   remote: bool = False,
                   pg_dsn: Optional[str] = None,
                   pg_namespace_prefix: str = "ds_mc",
                   domains: Optional[Mapping[str, Any]] = None) -> Database:
    """论文 Algorithm 1：**多表** Setup + **按授权表集合**分发多客户端能力。

    Args:
        schemas: `DB = (T1, …, TN)`（论文 Alg 1 l.1）。表 id 必须互不相同。
        clients: `{client_id: [授权表 Schema, ...]}`（论文 Alg 1 l.14-19）。
            默认 `{"default": 全部表}`，保持单客户端兼容。
        counter_mode: 当前只接受 `"sme"`（真实 SME 计数器）。
        remote: True 时全库共享一个独立 Host 子进程
            （`dbshield.split.RemoteHost`），链路为
            `MultiClient -> Enclave(可信侧) -> RemoteHost(子进程) -> PostgreSQL`。
        pg_dsn: remote 且给出时，Host 子进程在**自己的进程内**连 PostgreSQL；
            全库使用一个 PG namespace（`<prefix>_db`），包含统一 EDB/EMM/ct_DB。
        pg_namespace_prefix: PG namespace 前缀。

    Returns:
        `Database`（含每张表的 world，以及 `uc` / 客户端能力表）。

    **K0 生命周期**：本函数内生成、用于
        `F1.Cons`（Alg 1 l.16），随后 `del master` / `del K0`，
        **不进入任何返回对象**，也不进入 Enclave / Host / Client。
    """
    if counter_mode != 'sme':
        raise ValueError("only counter_mode='sme' is supported")
    schemas = list(schemas)
    if not schemas:
        raise ValueError("setup_database requires at least one schema")
    tids = [s.table_id for s in schemas]
    if len(set(tids)) != len(tids):
        raise ValueError("duplicate table_id in schemas (two tables share an id)")

    if clients is None:
        clients = {"default": schemas}
    client_spec: Dict[str, List[Schema]] = {}
    for cid, tabs in clients.items():
        if not isinstance(cid, str) or not cid:
            raise ValueError("client_id must be a non-empty str")
        tabs = list(tabs)
        if not tabs:
            raise ValueError(f"client {cid!r} has an empty authorized table set")
        for t in tabs:
            if t.table_id not in tids:
                raise ValueError(
                    f"client {cid!r} references a table not in DB: {t.table_name!r}")
        client_spec[cid] = tabs

    # ---- Alg 1 l.2 / l.8：K0（F1）与 K1（F2）两把独立密钥，只由 Manager 持有 ----
    master = crypto.random_key(roles.KEY_LEN)
    f1, f2 = F1(), F2()
    K0 = derive_f1_key(master)
    registry = TableRegistry()
    for tid in tids:
        registry.register(tid)          # Alg 1 l.1：一个 DB 的表编号空间

    # 共享状态：uc（Alg 1 l.17）与 clients 能力表（l.18）
    uc: Dict[str, int] = {}
    client_caps: Dict[str, Any] = {}
    shared: Dict[str, Any] = {
        "master": master, "f1": f1, "f2": f2, "K0": K0,
        "registry": registry, "uc": uc,
    }
    from .counters import CounterStore
    shared["table_counters"] = CounterStore()
    shared["pending_updates"] = []
    shared["table_names"] = tuple(s.table_name for s in schemas)
    from .sme_counter import setup_counters
    shared["sme_bundle"] = setup_counters(shared["table_names"])

    # ---- Alg 1 l.4-13：逐表 sigma/c_T，共享全库 SME 与 EDB/EMM ----
    tables: Dict[bytes, TableWorld] = {}
    schemas_by_tid: Dict[bytes, Schema] = {}
    for sch in schemas:
        public, secret, cs = roles.setup(
            sch, counter_mode=counter_mode, _shared=shared,
            _issue_default_client=False)
        table_domains = domains.get(sch.table_id, domains) if domains is not None else None
        encl = Enclave(secret, domains=(dict(table_domains) if table_domains is not None
                                        else None))
        host = next(iter(tables.values())).host if tables else Host(public, f2=f2)
        # ---- Phase 8.1 / A1：把 Host 迁到独立子进程（可选接 PostgreSQL）----
        if remote and not tables:
            from .split import RemoteHost
            ns = (f"{pg_namespace_prefix}_db"
                  if pg_dsn else None)
            host = RemoteHost(public, pg_dsn=pg_dsn, pg_namespace=ns)
            # RemoteHost 的子进程 F2 是**新实例**；可信侧 Enclave 用自己的
            # f2 求值，Host 侧由 capability 表达授权，语义不变。
            public._remote_namespace = ns
        tables[sch.table_id] = TableWorld(sch, public, secret, encl, host, cs)
        schemas_by_tid[sch.table_id] = sch

    # 所有表共享同一份"DB 里有哪些表"的视图
    sigma = {t: dict(w.secret.sigma[t]) for t,w in tables.items()}
    for w in tables.values():
        w.secret.schemas = schemas_by_tid
        w.secret.sigma = sigma
        w.enclave._table_enclaves = {t: tw.enclave for t, tw in tables.items()}
        # These are views over ONE pt, not per-table copies of EDB/EMM.
        first_public = next(iter(tables.values())).public
        w.public.blocks = first_public.blocks
        w.public.emm = first_public.emm

    # ---- Alg 1 l.14-19：按授权表集合发放 k_C，并初始化 uc ----
    for cid, tabs in client_spec.items():
        cap = f1.constrain(K0, [t.table_id for t in tabs], registry)
        client_caps[cid] = cap
        uc[cid] = 0                                  # l.17 `seq_u = 0`

    # ---- K0 离开作用域（不进任何返回对象，也不进 Enclave/Host）----
    del master, K0
    shared.clear()

    return Database(tables, registry, f1, f2, uc, client_caps, counter_mode)
