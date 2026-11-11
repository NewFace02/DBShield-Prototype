"""Phase 6.1 —— Host / Enclave **跨进程**信任边界

================================================================================
【为什么需要本模块】
================================================================================
Phase ≤5 的 Host / Client / Enclave 都是**同一个 Python 进程内的对象**。
`Host` 只是个"约定不可信"的类，代码里随时可以直接读 `enclave._st`（没有任何
强制边界）。Gramine 部署前必须建立**真实的进程边界**：

    ┌───────────────────────────────┐        ┌──────────────────────────┐
    │  可信进程（Gramine Direct）    │  IPC   │  Host 进程（普通 Linux）  │
    │  Manager + Client + Enclave   │◄──────►│  EDB / EMM / ct_DB /     │
    │  私钥 K0/K1/sk_DB/SME/cr      │ 管道   │  EMM 索引 / 加密对象      │
    └───────────────────────────────┘        └──────────────────────────┘
      持有全部秘密                              只持密文与公开信息

**Host 运行在 Gramine 进程之外**（任务书硬性要求），而不是把三方塞进一个进程。

================================================================================
【最小改动策略：`RemoteHost` 鸭子类型代理】
================================================================================
`p1p2.py` / `roles.py` 只通过一组**明确的方法/属性**使用 Host：

    apply_block_updates / apply_updates / search_pages / ct_db / recipients / _pt

因此本模块提供 `RemoteHost`，**实现同一组接口**但把调用转发到 Host 子进程。
于是 **`p1p2.py` 与 `lake/` 一行都不用改** —— 这满足"避免大规模重构"。

`RemoteHost._pt` 返回一个**只读影子对象**，只暴露 Enclave 侧真正需要的
公开字段（`counter_mode` / `sme_counter_host` / `blocks.version_stamp`），
`SmeCounterHost` 的密文操作（`apply_shift` / `adopt`）也转发到 Host 进程。

================================================================================
【本模块**不**提供（必须如实声明）】
================================================================================
* ❌ **不是** SGX enclave：可信进程是普通进程（Gramine Direct 模式下亦然）。
* ❌ **无远程认证**：IPC 是**本机管道**，没有 TLS/RA-TLS/DCAP。任何能读写
  这两个端点（或能 ptrace 可信进程）的本机主体都可能冒充对方。
  这是 Gramine Direct 阶段的**模拟假设**。
* ❌ **不防恶意 Host 回滚/重放**：Host 仍可返回旧密文或漏返回（完备性问题
  继承自 DBShield 协议本身，Phase 4.0/5 报告已声明）。
* ❌ **不**把 Client 拆成独立进程：本阶段 Client 与 Enclave 同进程（数据所有者的
  可信侧）。真实部署中 Client 应在数据所有者本地；这一点在报告里列为遗留项。
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional

from primitive.sme import SMERecipients, SMESlots

from . import edb_block as block_mod
from .cprf_adapter import F2PrefixCapability
from .roles import EDB, EMM, Host, PublicState, Schema, SearchToken, PROTOCOL_FORMAT
from .sme_counter import SmeCounterHost

#: 协议魔数（防止把别的东西喂给 host 进程）
IPC_MAGIC = b"DBIPC003"
_HEADER = len(IPC_MAGIC) + 4          # magic + 4 字节长度
_PAYLOAD_PAGE = 4096                  # E/R pairs per Host response


# ★ 信任边界：PublicState 的跨进程序列化
# 这段是"Manager/Enclave -> Host"传的唯一内容。**必须**只包含密文与公开信息：
#   EDB 块密文 / EMM 掩码载荷 / 字典索引 / ct_DB 槽位 / SME 公钥 / Schema。
# **不得**包含 K0 / K1 / sk_DB / SME 私钥 / cr / c_T / f_T / 行状态 / 关联表。

def serialize_public_state(public: PublicState) -> Dict[str, Any]:
    """把 `PublicState` 序列化为**只含公开/密文**的 JSON 结构。"""
    sch = public.schema
    ch = public.sme_counter_host
    ct_db = ch.ct_db if ch is not None else public.ct_db
    recips = ch.recipients if ch is not None else public.sme_recipients
    return {
        "protocol_format": PROTOCOL_FORMAT,
        "schema": {"table_name": sch.table_name,
                   "columns": list(sch.columns),
                   "primary_key": sch.primary_key},
        "counter_mode": public.counter_mode,
        "counter_slots": list(public.counter_slots),
        "emm": {k.hex(): v.hex() for k, v in public.emm.entries.items()},
        "blocks": {k.hex(): v.hex() for k, v in public.blocks._blocks.items()},
        "ct_db": (None if ct_db is None
                  else {k.hex(): v.hex() for k, v in ct_db.slots.items()}),
        "recipients": (None if recips is None else {
            "keys": {k.hex(): v.hex() for k, v in recips.public_keys.items()},
            "key_epoch": recips.key_epoch}),
        "version_stamp": getattr(public.blocks, "version_stamp", None)
                          and public.blocks.version_stamp.version or 2,
    }


def deserialize_public_state(d: Mapping[str, Any]) -> PublicState:
    """反向构造 `PublicState`（Host 进程启动时用）。"""
    from . import index as index_mod
    from . import scalar_field

    if d.get("protocol_format") != PROTOCOL_FORMAT:
        raise ValueError("legacy protocol format requires explicit migration")
    scalar_field.require_current(d.get('version_stamp'), where='Host public state')
    sch_d = d["schema"]
    public = PublicState(schema=Schema(table_name=sch_d["table_name"],
                                       columns=tuple(sch_d["columns"]),
                                       primary_key=sch_d["primary_key"]))
    public.counter_mode = d["counter_mode"]
    public.counter_slots = tuple(d.get("counter_slots") or ())
    public.public_counter_initial = dict(d.get("public_counter_initial") or {})
    if d.get("edb") or d.get("index"):
        raise ValueError("legacy extra indexes require explicit migration")
    public.emm = EMM(entries={bytes.fromhex(k): bytes.fromhex(v)
                              for k, v in d["emm"].items()})
    public.index = index_mod.ColumnIndex()
    public.blocks = block_mod.BlockStore(
        version_stamp=scalar_field.VersionStamp(int(d.get("version_stamp", 2))))
    for a, b in d["blocks"].items():
        public.blocks.put(bytes.fromhex(a), bytes.fromhex(b))
    r = d.get("recipients")
    if r:
        recips = SMERecipients({bytes.fromhex(k): bytes.fromhex(v)
                                for k, v in r["keys"].items()},
                               key_epoch=int(r["key_epoch"]))
        public.sme_recipients = recips
    else:
        recips = None
        public.sme_recipients = None
    if d.get("ct_db") is not None:
        slots = SMESlots({bytes.fromhex(k): bytes.fromhex(v)
                          for k, v in d["ct_db"].items()})
        public.ct_db = slots
        if recips is not None:
            public.sme_counter_host = SmeCounterHost(
                ct_db=slots, recipients=recips,
                version_stamp=public.blocks.version_stamp)
    else:
        public.ct_db = None
        public.sme_counter_host = None
    return public


class IpcError(RuntimeError):
    """IPC 层错误（进程退出/协议不符/远端异常）。"""


class HostProcessError(IpcError):
    """Host 进程内抛出的业务异常（已跨进程翻译）。"""


# 帧编解码（4 字节大端长度 + JSON UTF-8）

def _enc(obj: Any) -> bytes:
    data = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return IPC_MAGIC + struct.pack(">I", len(data)) + data


def _read_exact(stream, n: int) -> bytes:
    """从管道**精确读取 n 字节**。

    【为什么必须循环】管道/套接字的 `read(n)` **允许返回少于 n 字节**
    （partial read）。大帧（如 `dump_public` 导出全部 EDB 块）在 Linux 上
    实测会触发该情况，导致 "peer died mid-frame" 的误报。
    因此必须循环累积，直到读满 n 字节或遇到 EOF。
    """
    chunks = []
    got = 0
    while got < n:
        chunk = stream.read(n - got)
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _read_frame(stream) -> Optional[Dict[str, Any]]:
    head = _read_exact(stream, _HEADER)
    if not head:
        return None                                  # EOF：对端正常关闭
    if len(head) != _HEADER or head[:len(IPC_MAGIC)] != IPC_MAGIC:
        raise IpcError("bad IPC frame header (protocol mismatch)")
    (n,) = struct.unpack(">I", head[len(IPC_MAGIC):])
    if n == 0 or n > (256 << 20):
        raise IpcError(f"bad IPC payload length {n}")
    body = _read_exact(stream, n)
    if len(body) != n:
        raise IpcError("short IPC payload (peer died mid-frame)")
    return json.loads(body.decode("utf-8"))


def _write_frame(stream, obj: Any) -> None:
    stream.write(_enc(obj))
    stream.flush()


# ---- 边界对象的序列化（只传密文/公开数据）----

def _slots_to_wire(slots: SMESlots) -> Dict[str, str]:
    return {k.hex(): v.hex() for k, v in slots.slots.items()}


def _slots_from_wire(d: Mapping[str, str]) -> SMESlots:
    return SMESlots({bytes.fromhex(k): bytes.fromhex(v) for k, v in d.items()})


# Algorithm 4: E contains live (rid, rtk) pairs. R follows E's page order.
_ENTRY_WIRE = block_mod.RID_LEN + block_mod.RTK_LEN
_ROW_LENGTH = struct.Struct(">I")


def _entries_to_wire(entries) -> Dict[str, Any]:
    blob = b"".join(e.rid + e.rtk for e in entries)
    return {"entries": base64.b64encode(blob).decode("ascii")}


def _entries_from_wire(d: Mapping[str, Any]):
    data = base64.b64decode(d["entries"], validate=True)
    if len(data) % _ENTRY_WIRE:
        raise IpcError("bad search entry page")
    out = []
    for at in range(0, len(data), _ENTRY_WIRE):
        out.append(block_mod.EdbEntry(
            op="add",
            rid=data[at:at + block_mod.RID_LEN],
            rtk=data[at + block_mod.RID_LEN:at + _ENTRY_WIRE]))
    return out


def _rows_to_wire(rows: Iterable[bytes]) -> Dict[str, str]:
    data = b"".join(_ROW_LENGTH.pack(len(row)) + row for row in rows)
    return {"rows": base64.b64encode(data).decode("ascii")}


def _rows_from_wire(d: Mapping[str, Any], rtks: Iterable[bytes]) -> Dict[bytes, bytes]:
    data = base64.b64decode(d["rows"], validate=True)
    out, at = {}, 0
    for rtk in rtks:
        if at + _ROW_LENGTH.size > len(data):
            raise IpcError("bad row ciphertext page")
        (size,) = _ROW_LENGTH.unpack_from(data, at)
        at += _ROW_LENGTH.size
        end = at + size
        if end > len(data):
            raise IpcError("bad row ciphertext page")
        out[rtk] = data[at:end]
        at = end
    if at != len(data):
        raise IpcError("bad row ciphertext page")
    return out


def _cap_to_wire(c: F2PrefixCapability) -> Dict[str, Any]:
    """`F2PrefixCapability` -> JSON。`ck` 是 GGM `ConstrainedKey`（纯数据类）。"""
    ck = c.ck
    return {
        "ck": {"domain_size": int(ck.domain_size),
               "nodes": [[int(n.lo), int(n.hi), n.seed.hex()] for n in ck.nodes],
               "starts": [int(s) for s in ck.starts]},
        # 【2026-10-20 协议整改 S5】不下发可逆 BRC 节点标签。
        # 论文 Alg 3 l.17 的 qtk 只含受限能力 `ck^eta_c` 与 `c`。
        "c": int(c.c),
        "domain_size": int(c.domain_size),
    }


def _cap_from_wire(d: Mapping[str, Any], *, instance_token: int = 0
                   ) -> F2PrefixCapability:
    from primitive.cprf import ConstrainedKey, ConstrainedNode
    ck_d = d["ck"]
    ck = ConstrainedKey(
        domain_size=int(ck_d["domain_size"]),
        nodes=tuple(ConstrainedNode(lo=int(lo), hi=int(hi),
                                    seed=bytes.fromhex(seed))
                    for lo, hi, seed in ck_d["nodes"]),
        starts=tuple(int(s) for s in ck_d["starts"]),
    )
    # 【跨进程要点】`_instance_token` 原本用于阻止"F2 能力被别的 F2 实例使用"。
    # 但 Host 进程里的 F2 是**新实例**，id() 不可能与 Enclave 侧的相同。
    # 该能力是**已由可信 Enclave 授权并下发**的，因此 Host 侧把它绑定到
    # **自己的** F2 实例上是正确的语义（能力内容本身未变）。
    return F2PrefixCapability(ck=ck, node_label=b"",
                              c=int(d["c"]),
                              domain_size=int(d["domain_size"]),
                              _instance_token=instance_token)


def _token_to_wire(t: SearchToken) -> Dict[str, Any]:
    """**注意**：`nodes` 与列名等诊断字段**不下发**（Host 不需要、且会泄漏结构）。"""
    return {
        "capabilities": [_cap_to_wire(c) for c in t.capabilities],
    }


def _token_from_wire(d: Mapping[str, Any], *,
                     instance_token: int = 0) -> SearchToken:
    return SearchToken(
        column_id=b"", keywords=(), table_id=b"",
        capabilities=tuple(_cap_from_wire(c, instance_token=instance_token)
                           for c in d["capabilities"]),
        nodes=(),                                     # 结构性诊断信息不跨进程
    )


# Host 侧服务（在 **Host 子进程** 中运行）

class HostService:
    """Host 进程的主循环：持有 `PublicState`（密文），响应可信侧的 RPC。

    【Phase 6.2】**PostgreSQL 模式**
        `init` 可带 `pg={"dsn":..., "namespace":...}`；此时 Host 在**自己的进程内**
        创建并持有 PostgreSQL 连接，`PublicState` 的四个存储全部是 PG facade
        （`PgBlockStore` / `PgEMM` / `PgEDB` / `PgColumnIndex`）。
        密文数据落在 PostgreSQL，**不在本进程内存里堆积全库字典**。
        连接与事务都在本进程内管理；可信侧**从不接触**这个连接。
    """

    def __init__(self) -> None:
        self.host: Optional[Host] = None
        #: Phase 6.2：PG 后端（None = 内存/JSON 模式）
        self.backend = None
        self._snapshots: Dict[str, Dict[str, Any]] = {}
        self._after_send = None
        self._pending_search = None

    # ---- RPC 实现 ----
    def _require_host(self) -> Host:
        if self.host is None:
            raise IpcError("host not initialised: call `init` first")
        return self.host

    def handle(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        op = req.get("op")
        try:
            if self._pending_search is not None and op not in ('search_next', 'abort_search'):
                raise IpcError('search delivery is still pending')
            fn = getattr(self, f"rpc_{op}", None)
            if fn is None:
                raise IpcError(f"unknown op {op!r}")
            return {"ok": True, "result": fn(req)}
        except Exception as exc:                       # noqa: BLE001
            self.rpc_abort_search({})
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def rpc_ping(self, req) -> Dict[str, Any]:
        return {"pong": True}

    def rpc_init(self, req) -> Dict[str, Any]:
        """接收 Manager 生成的**公开状态**（密文/公钥），构造 Host。

        Phase 6.2：若 `req["pg"]` 存在，则在**本进程内**建立 PostgreSQL 后端，
        并把 `PublicState` 的存储替换为 PG facade。
        """
        pub_d = req["public"]
        pg = req.get("pg")
        # Phase 6.2：也支持从**环境变量**取 PG 配置（子进程启动时注入，避免口令进 argv）
        if not pg or not pg.get("dsn"):
            _env_dsn = os.environ.get("DBSHIELD_PG_DSN")
            if _env_dsn:
                pg = {"dsn": _env_dsn,
                      "namespace": os.environ.get("DBSHIELD_PG_NAMESPACE")}
        if pg and pg.get("dsn"):
            from .pg_backend import PgBackend, build_public_state
            base = deserialize_public_state(pub_d)
            initialize = req.get("initialize", True)
            self.backend = PgBackend(pg["dsn"], namespace=pg.get("namespace"),
                                     initialize=initialize)
            self.backend.require_protocol_format(PROTOCOL_FORMAT, pub_d.get("recipients"),
                                                 initialize=initialize)
            # 用 PG facade 重建 PublicState（schema/ct_db/公钥仍来自 pub_d）
            public = build_public_state(
                self.backend, base.schema,
                counter_mode=base.counter_mode,
                sme_recipients=(base.sme_counter_host.recipients
                                if base.sme_counter_host else None),
                ct_db=(base.sme_counter_host.ct_db
                       if base.sme_counter_host else None))
            public.counter_slots = base.counter_slots
            self.host = Host(public, f2=None)
            from .cprf_adapter import F2
            self.host._f2 = F2()
            return {"ready": True, "storage": "postgresql",
                    "namespace": self.backend.namespace,
                    "counter_mode": public.counter_mode}
        # ---- 内存 / JSON 模式（Phase ≤6.1 行为不变）----
        public = deserialize_public_state(pub_d)
        self.host = Host(public, f2=None)
        # Host 需要 F2 实例来对受限密钥求值 —— F2 实例本身不含秘密（秘密是 K1）
        from .cprf_adapter import F2
        self.host._f2 = F2()
        return {"ready": True, "storage": "memory",
                "counter_mode": public.counter_mode,
                "blocks": len(public.blocks._blocks),
                "emm": len(public.emm.entries)}

    def rpc_dump_public(self, req) -> Dict[str, Any]:
        """导出 Host 侧的**公开状态**（供可信侧持久化到 public.json）。

        只含密文/公钥，与 `rpc_init` 收进来的是同一类内容，**不含任何秘密**。

        【Phase 6.2】PG 模式下密文已在数据库中，**不再导出全量密文**，
        只返回恢复所需的**元数据**（schema / counter_mode / ct_db / 公钥）。
        这正是任务书要求"PG 模式不再把完整公开密文状态重复导出成 public.json"。
        """
        h = self._require_host()
        if self.backend is not None:
            # ---- PG 模式：**不对密文做全量序列化** ----
            # 密文持久化由 PostgreSQL 承担；这里只导出恢复所需的**元数据**
            # （schema / counter_mode / ct_DB / SME 公钥 / version_stamp）。
            # 这正是任务书要求"PG 模式不再把完整公开密文状态导出成 public.json"。
            pub = h._pt
            sch = pub.schema
            ch = pub.sme_counter_host
            ct_db = ch.ct_db if ch is not None else pub.ct_db
            recips = ch.recipients if ch is not None else pub.sme_recipients
            d = {
                "protocol_format": PROTOCOL_FORMAT,
                "schema": {"table_name": sch.table_name,
                           "columns": list(sch.columns),
                           "primary_key": sch.primary_key},
                "counter_mode": pub.counter_mode,
                "counter_slots": list(pub.counter_slots),
                # 密文部分**故意为空**：真实数据在 PostgreSQL 里
                "edb": {}, "emm": {}, "index": {}, "blocks": {},
                "ct_db": (None if ct_db is None
                          else {k.hex(): v.hex()
                                for k, v in ct_db.slots.items()}),
                "recipients": (None if recips is None else {
                    "keys": {k.hex(): v.hex()
                             for k, v in recips.public_keys.items()},
                    "key_epoch": recips.key_epoch}),
                "version_stamp": (getattr(pub.blocks, "version_stamp", None)
                                  and pub.blocks.version_stamp.version or 2),
                "storage_backend": "postgresql",
                "pg_namespace": self.backend.namespace,
            }
            return {"public": d}
        d = {**serialize_public_state(h._pt), "storage_backend": "memory"}
        return {"public": d}

    def rpc_stats(self, req) -> Dict[str, Any]:
        h = self._require_host()
        if self.backend is not None:
            pg = self.backend.stats()
            return dict(storage="postgresql", counter_mode=h._pt.counter_mode,
                        blocks=pg["blocks"], emm=pg["emm"], edb_rows=pg["edb_rows"],
                        index_keys=h._pt.index.keyword_count() if pg["index_rows"] else 0,
                        pg=pg, pg_namespace=self.backend.namespace)
        return dict(storage="memory", counter_mode=h._pt.counter_mode,
                    blocks=len(h._pt.blocks._blocks), emm=len(h._pt.emm.entries),
                    edb_rows=len(h._pt.edb.rows), index_keys=len(h._pt.index._index))

    # ---- 密文写入（Host 的唯一动作）----
    def rpc_apply_block_updates(self, req) -> Dict[str, Any]:
        h = self._require_host()
        updates = {bytes.fromhex(k): bytes.fromhex(v)
                   for k, v in req["updates"].items()}
        if self.backend is not None:
            # COPY opaque blocks inside the active P2 transaction.
            n = h._pt.blocks.put_many(updates)
        else:
            h.apply_block_updates(updates)
            n = len(updates)
        return {"applied": n, "storage": "postgresql" if self.backend else "memory"}

    def rpc_apply_updates(self, req) -> Dict[str, Any]:
        # Decode the complete request before writing. Duplicate addresses have
        # the same last-write-wins semantics as sequential SCEMM.Update calls.
        updates = {bytes.fromhex(u): bytes.fromhex(e) for u, e in req["updates"]}
        self._require_host().apply_updates(updates)
        return {"applied": len(updates)}

    def rpc_search(self, req):
        host = self._require_host()
        token = _token_from_wire(req["token"], instance_token=id(host._f2))
        steps = host._search_steps(token, with_payloads=False)
        entries, _ = next(steps)
        self._pending_search = steps, entries, 0
        return self.rpc_search_next(req)

    def rpc_search_next(self, req):
        if self._pending_search is None:
            raise IpcError("no pending search")
        steps, entries, start = self._pending_search
        end = min(start + _PAYLOAD_PAGE, len(entries))
        page = entries[start:end]
        rows = self._require_host().fetch_rows_by_token(e.rtk for e in page)
        result = _entries_to_wire(page)
        result.update(_rows_to_wire(rows[e.rtk] for e in page), more=end < len(entries))
        if result["more"]:
            self._pending_search = steps, entries, end
        else:
            # Alg. 4 l.11–12: resume Rebuilding only after writing the last page.
            self._after_send, self._pending_search = steps, None
        return result

    def rpc_abort_search(self, req):
        pending, self._pending_search = self._pending_search, None
        if pending is not None:
            pending[0].close()  # GeneratorExit rolls back the suspended transaction.
        return {"aborted": True}

    def complete_response(self):
        """Algorithm 4 l.11 precedes l.12; no extra ACK or durable token map."""
        steps, self._after_send = self._after_send, None
        if steps is not None:
            try:
                next(steps)
            except StopIteration:
                pass
            finally:
                steps.close()

    # ---- SME 密文计数器（Host 侧的密文操作）----
    def rpc_counter_state(self, req) -> Dict[str, Any]:
        h = self._require_host()
        ch = h._pt.sme_counter_host
        return {
            "counter_mode": h._pt.counter_mode,
            "ct_db": (None if ch is None else _slots_to_wire(ch.ct_db)),
            "recipients": (None if ch is None else {
                "keys": {k.hex(): v.hex()
                         for k, v in ch.recipients.public_keys.items()},
                "key_epoch": ch.recipients.key_epoch}),
        }

    def rpc_apply_shift(self, req) -> Dict[str, Any]:
        h = self._require_host()
        ch = h._pt.sme_counter_host
        delta = _slots_from_wire(req["delta_slots"])
        out = ch.apply_shift(delta)
        return {"slots": _slots_to_wire(out)}

    def rpc_adopt(self, req) -> Dict[str, Any]:
        h = self._require_host()
        ch = h._pt.sme_counter_host
        ch.adopt(_slots_from_wire(req["ct_db"]))
        h._pt.ct_db = ch.ct_db
        return {"adopted": True}

    # ---- 事务快照（P2 失败回滚用；状态在 Host 进程内）----
    def rpc_snapshot(self, req) -> Dict[str, Any]:
        """在 Host 进程内开一个 P2 事务边界，返回 token。

        【内存模式】拷贝全部密文字典到本地快照。
        【Phase 6.2 · PG 模式】密文在 PostgreSQL 里，内存中没有可拷贝的字典，
        因此改用 **SAVEPOINT**：失败 `ROLLBACK TO SAVEPOINT`，成功 `RELEASE+COMMIT`。
        两种模式都**只在 Host 进程内**操作密文，不涉及任何可信状态。
        """
        h = self._require_host()
        token = os.urandom(8).hex()
        counter = h._pt.sme_counter_host
        saved_counter = dict(ct_db=None if counter is None else counter.ct_db,
                             shifts=0 if counter is None else counter._shifts)
        if self.backend is not None:
            tok = self.backend.begin_snapshot()
            self._snapshots[token] = dict(kind="pg", pg_token=tok, **saved_counter)
            return {"token": token, "kind": "pg"}
        import copy as _copy
        self._snapshots[token] = {
            "kind": "memory",
            "blocks": dict(h._pt.blocks._blocks),
            "emm": dict(h._pt.emm.entries),
            "edb": dict(h._pt.edb.rows),
            "index": _copy.deepcopy(h._pt.index._index),
            **saved_counter,
        }
        return {"token": token, "kind": "memory"}

    def rpc_restore(self, req) -> Dict[str, Any]:
        """P2 失败：回滚 Host 侧密文。PG 模式用 ROLLBACK TO SAVEPOINT。"""
        h = self._require_host()
        s = self._snapshots.pop(req["token"], None)
        if s is None:
            raise IpcError("unknown/expired snapshot token")
        if s["kind"] == "pg":
            self.backend.rollback_snapshot(s["pg_token"])
        else:
            import copy as _copy
            h._pt.blocks._blocks.clear()
            h._pt.blocks._blocks.update(s["blocks"])
            h._pt.emm.entries.clear()
            h._pt.emm.entries.update(s["emm"])
            h._pt.edb.rows.clear()
            h._pt.edb.rows.update(s["edb"])
            h._pt.index._index.clear()
            h._pt.index._index.update(_copy.deepcopy(s["index"]))
        if h._pt.sme_counter_host is not None and s["ct_db"] is not None:
            h._pt.sme_counter_host.ct_db = s["ct_db"]
            h._pt.sme_counter_host._shifts = s["shifts"]
            h._pt.ct_db = s["ct_db"]
        return {"restored": True, "kind": s["kind"]}

    def rpc_release(self, req) -> Dict[str, Any]:
        """P2 成功：释放快照；PG 模式 `RELEASE SAVEPOINT` + **COMMIT**。"""
        s = self._snapshots.pop(req.get("token"), None)
        if s is not None and s["kind"] == "pg":
            self.backend.release_snapshot(s["pg_token"])
            return {"released": True, "kind": "pg"}
        return {"released": True, "kind": "memory"}

def serve_host(stdin=None, stdout=None) -> int:
    """Host 进程入口：阻塞读写管道，直到可信侧关闭。"""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    svc = HostService()
    try:
        while True:
            try:
                req = _read_frame(stdin)
            except IpcError:
                return 2
            if req is None:
                return 0
            _write_frame(stdout, svc.handle(req))
            try:
                svc.complete_response()
            except Exception:
                return 3
    finally:
        svc.rpc_abort_search({})
        if svc._after_send is not None:
            svc._after_send.close()
        if svc.backend is not None:
            svc.backend.close()


# 可信侧代理

class _PubStateShadow:
    """`RemoteHost._pt` 的只读影子：只暴露 Enclave 侧真正需要的公开字段。"""

    def __init__(self, remote: "RemoteHost") -> None:
        self._r = remote

    @property
    def counter_mode(self) -> str:
        return self._r.counter_mode

    @property
    def sme_counter_host(self) -> "RemoteCounterHost":
        return self._r.counter_host

    @property
    def blocks(self):
        return self._r.blocks_shadow

    @property
    def ct_db(self):
        return self._r.ct_db


class _BlocksShadow:
    """仅暴露 `version_stamp`（`commit_pending` 用它做版本一致性校验）。"""

    def __init__(self, stamp) -> None:
        self.version_stamp = stamp


class RemoteCounterHost:
    """`SmeCounterHost` 的**远程代理**：密文操作转发给 Host 进程。

    只暴露 `p1p2` 用到的成员：`ct_db` / `recipients` / `apply_shift` / `adopt`。
    """

    def __init__(self, remote: "RemoteHost") -> None:
        self._r = remote

    @property
    def ct_db(self) -> SMESlots:
        return self._r.ct_db

    @property
    def recipients(self):
        return self._r.recipients

    @property
    def key_epoch(self) -> int:
        return self._r.recipients.key_epoch

    def apply_shift(self, delta_slots: SMESlots) -> SMESlots:
        """`ct' = shift_slots(ct_db, delta)` —— **在 Host 进程内**执行。"""
        res = self._r.call("apply_shift",
                           {"delta_slots": _slots_to_wire(delta_slots)})
        return _slots_from_wire(res["slots"])

    def adopt(self, ct_db: SMESlots) -> None:
        self._r.call("adopt", {"ct_db": _slots_to_wire(ct_db)})
        self._r._ct_db_cache = ct_db

    #: `SmeCounterHost._shifts` 是工程统计（非可信状态）；远程代理只做计数
    _shifts: int = 0


class RemoteHost:
    """Host 的跨进程代理（可信侧使用）。**接口与 `roles.Host` 兼容。**"""

    def __init__(self, public, *, transport: Optional[SubprocessTransport] = None,
                 pg_dsn: Optional[str] = None,
                 pg_namespace: Optional[str] = None,
                 initialize: bool = True,
                 ) -> None:
        """构造跨进程 Host 代理。

        Args:
            pg_dsn: **Phase 6.2** —— 若给出，Host 子进程会**在自己的进程内**
                建立 PostgreSQL 连接，并用 PG facade 保存 EDB/EMM/索引。
                可信侧**不接触**该连接，也**不**加载 PostgreSQL 全量公开状态
                （只在 `init` 时收一次 schema/ct_db/公钥元数据）。
            pg_namespace: 多数据集隔离用的 PostgreSQL schema（每个数据集独立）。
        """
        self._transport = transport or SubprocessTransport()
        # PG 配置通过**环境变量**传给子进程（避免 DSN 里的口令出现在 argv/ps）
        if pg_dsn:
            self._transport.configure_pg(pg_dsn, pg_namespace)
        self._ct_db_cache: Optional[SMESlots] = None
        self.counter_host = RemoteCounterHost(self)
        self._pt = _PubStateShadow(self)
        self.blocks_shadow = _BlocksShadow(public.blocks.version_stamp
                                           if hasattr(public, "blocks") else None)
        self._recipients_cache = None
        self.pg_mode = bool(pg_dsn)
        self.info: Dict[str, Any] = {}
        # 把**公开状态**（仅密文/公钥）交给 Host 进程
        self._transport.start()
        init_req: Dict[str, Any] = {"public": serialize_public_state(public),
                                    "initialize": initialize}
        if pg_dsn:
            # DSN 与 namespace 也放 init 消息里（子进程用 env 首选，这里作为显式来源）
            init_req["pg"] = {"dsn": pg_dsn, "namespace": pg_namespace}
        try:
            self.info = self.call("init", init_req)
            self.refresh_counter_state()
        except BaseException:
            self._transport.close()
            raise

    # ---- 底层调用 ----
    def call(self, op: str, args: Optional[Mapping[str, Any]] = None
             ) -> Dict[str, Any]:
        req = {"op": op}
        if args:
            req.update(args)
        resp = self._transport.request(req)
        if not resp.get("ok"):
            raise HostProcessError(resp.get("error", "unknown host error"))
        return resp.get("result") or {}

    # ---- 状态同步 ----
    def refresh_counter_state(self) -> None:
        st = self.call("counter_state")
        self.counter_mode = st["counter_mode"]
        self._ct_db_cache = (None if st["ct_db"] is None
                             else _slots_from_wire(st["ct_db"]))
        if st["recipients"] is None:
            self._recipients_cache = None
        else:
            from primitive.sme import SMERecipients
            self._recipients_cache = SMERecipients(
                {bytes.fromhex(k): bytes.fromhex(v)
                 for k, v in st["recipients"]["keys"].items()},
                key_epoch=int(st["recipients"]["key_epoch"]))

    @property
    def ct_db(self) -> Optional[SMESlots]:
        if self._ct_db_cache is None:
            self.refresh_counter_state()
        return self._ct_db_cache

    @property
    def recipients(self):
        if self._recipients_cache is None:
            self.refresh_counter_state()
        return self._recipients_cache

    # ---- 与 roles.Host 兼容的接口 ----
    def apply_block_updates(self, updates: Mapping[bytes, bytes]) -> None:
        self.call("apply_block_updates",
                  {"updates": {k.hex(): v.hex() for k, v in updates.items()}})

    def apply_updates(self, updates: Mapping[bytes, bytes]) -> None:
        self.call("apply_updates", {"updates": [
            [address.hex(), payload.hex()] for address, payload in updates.items()]})

    def search(self, token):
        entries, payloads = [], {}
        for page, values in self.search_pages(token):
            entries.extend(page)
            payloads.update(values)
        return entries, payloads

    def search_pages(self, token):
        from concurrent.futures import ThreadPoolExecutor
        try:
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="query-fetch") as worker:
                result = self.call("search", {"token": _token_to_wire(token)})
                while True:
                    entries = _entries_from_wire(result)
                    rows = _rows_from_wire(result, (e.rtk for e in entries))
                    more = result["more"]
                    if more and not entries:
                        raise IpcError("empty intermediate search page")
                    pending = worker.submit(self.call, "search_next") if more else None
                    yield entries, rows
                    if pending is None:
                        break
                    result = pending.result()
            self.call('ping')  # Wait for successful rebuild/commit before returning success.
        except BaseException:
            try:
                self.call('abort_search')
            except Exception:
                pass
            raise

    def stats(self) -> Dict[str, Any]:
        return self.call("stats")

    # ---- 持久化：导出 Host 侧公开状态 ----
    def dump_public_state(self) -> "PublicState":
        """导出 Host 的公开状态（密文/公钥），供可信侧写入 `public.json`。

        可信侧因此**不需要**在本地维护一份 `PublicState` 副本 —— Host 是唯一真源。
        """
        d = self.call("dump_public")["public"]
        return deserialize_public_state(d)

    # ---- P2 事务（状态在 Host 进程内）----
    def snapshot(self) -> str:
        """请求 Host 进程做密文状态快照，返回 token（供 P2 失败回滚）。"""
        return self.call("snapshot")["token"]

    def restore(self, token: str) -> None:
        self.call("restore", {"token": token})
        self.refresh_counter_state()

    def release(self, token: str) -> None:
        self.call("release", {"token": token})

    def close(self) -> None:
        self._transport.close()


# 子进程传输

class SubprocessTransport:
    """用 `subprocess` 的 stdin/stdout 管道承载 IPC。

    启动方式：
        python -m dbshield.split --host     （原生 Linux）
        或由 Gramine 启动（见 `deploy/gramine/`）—— 但注意：
        **Host 必须在 Gramine 之外**，所以这里永远是普通子进程。
    """

    def __init__(self, argv: Optional[List[str]] = None) -> None:
        self._argv = argv or [sys.executable, "-m", "dbshield.split", "--host"]
        self._proc: Optional[subprocess.Popen] = None
        #: Phase 6.2：PG 配置（通过**环境变量**传给子进程，避免口令进 argv/ps）
        self._pg_env: Dict[str, str] = {}

    def configure_pg(self, dsn: str, namespace: Optional[str] = None) -> None:
        """设置 Host 子进程的 PostgreSQL 配置（走环境变量，不进 argv）。"""
        self._pg_env = {"DBSHIELD_PG_DSN": dsn}
        if namespace:
            self._pg_env["DBSHIELD_PG_NAMESPACE"] = namespace

    def start(self) -> None:
        if self._proc is not None:
            return
        env = dict(os.environ)
        # 子进程只需要导入 project（不含任何秘密；秘密留在本进程）
        env.setdefault("PYTHONUNBUFFERED", "1")
        # **必须**显式给子进程 PYTHONPATH：调用方可能 unset 过 PYTHONPATH，
        # 子进程靠 `-m dbshield.split` 启动，需要能找到 `project/` 包目录。
        _proj = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _vendor = os.path.join(os.path.dirname(_proj), ".vendor")
        _native_paths = [_vendor] if _vendor in sys.path else []
        _old = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(
            [_proj] + _native_paths + ([_old] if _old else []))
        env.update(self._pg_env)
        self._proc = subprocess.Popen(
            self._argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, bufsize=0)

    def request(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        if self._proc is None:
            raise IpcError("host process not started")
        try:
            _write_frame(self._proc.stdin, req)
        except (BrokenPipeError, OSError) as exc:
            raise IpcError(f"cannot write to host process: {exc}") from exc
        resp = _read_frame(self._proc.stdout)
        if resp is None:
            err = b""
            try:
                err = self._proc.stderr.read() or b""
            except Exception:                          # noqa: BLE001
                pass
            raise IpcError("host process closed unexpectedly: "
                           + err.decode("utf-8", "replace")[-800:])
        return resp

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            self._proc.stdin.close()
        except Exception:                              # noqa: BLE001
            pass
        try:
            self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        finally:
            self._proc.stdout.close()
            self._proc.stderr.close()
            self._proc = None

    @property
    def returncode(self) -> Optional[int]:
        return None if self._proc is None else self._proc.returncode


# ---- 独立启动入口 ----
def _main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--host" in argv:
        return serve_host()
    print("usage: python -m dbshield.split --host", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(_main())
