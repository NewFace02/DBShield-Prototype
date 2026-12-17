"""Local IPC for the Enclave–Host boundary.

Host runs in a separate process and receives only ciphertexts and public
protocol data. The local transport provides no remote attestation.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

from primitive.sme import SMERecipients, SMESlots

from . import edb_block as block_mod
from .codec import H1_LEN
from .cprf_adapter import F2, F2PrefixCapability
from .roles import EMM, Host, PublicState, Schema, SearchToken, PROTOCOL_FORMAT
from .sme_counter import SmeCounterHost

#: 协议魔数（防止把别的东西喂给 host 进程）
IPC_MAGIC = b"DBIPC005"
_HEADER = len(IPC_MAGIC) + 4          # magic + 4 字节长度


# ★ 信任边界：PublicState 的跨进程序列化
# 这段是"Manager/Enclave -> Host"传的唯一内容。**必须**只包含密文与公开信息：
#   EDB 块密文 / EMM 掩码载荷 / ct_DB 槽位 / SME 公钥 / Schema。
# **不得**包含 K0 / K1 / sk_DB / SME 私钥 / cr / c_T / f_T / 行状态 / 关联表。

def serialize_public_state(public: PublicState, *, include_ciphertexts=True) -> Dict[str, Any]:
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
        "emm": {k.hex(): v.hex() for k, v in public.emm.entries.items()} if include_ciphertexts else {},
        "blocks": {k.hex(): v.hex() for k, v in public.blocks._blocks.items()} if include_ciphertexts else {},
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


_PAYLOAD_LENGTH = struct.Struct(">I")
# EDB stores only short encrypted headers and 49-byte index entries.
_EDB_PAYLOAD_LENGTH = struct.Struct(">B")


def _updates_to_wire(updates: Mapping[bytes, bytes], length=_PAYLOAD_LENGTH) -> str:
    """Pack opaque H1 addresses and ciphertexts without changing their order."""
    data = b"".join(addr + length.pack(len(payload)) + payload
                    for addr, payload in updates.items())
    return base64.b64encode(data).decode("ascii")


def _updates_from_wire(encoded: str, length=_PAYLOAD_LENGTH) -> Dict[bytes, bytes]:
    data = base64.b64decode(encoded, validate=True)
    updates = {}
    at = 0
    while at < len(data):
        address_end = at + H1_LEN
        payload_start = address_end + length.size
        if payload_start > len(data):
            raise IpcError("incomplete ciphertext update")
        (size,) = length.unpack_from(data, address_end)
        payload_end = payload_start + size
        if payload_end > len(data):
            raise IpcError("incomplete ciphertext update")
        updates[data[at:address_end]] = data[payload_start:payload_end]
        at = payload_end
    return updates


# Algorithm 4: E contains live (rid, rtk) pairs. R follows E's page order.
_ENTRY_WIRE = block_mod.RID_LEN + block_mod.RTK_LEN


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
    data = b"".join(_PAYLOAD_LENGTH.pack(len(row)) + row for row in rows)
    return {"rows": base64.b64encode(data).decode("ascii")}


def _rows_from_wire(d: Mapping[str, Any], rtks: Iterable[bytes]) -> Dict[bytes, bytes]:
    data = base64.b64decode(d["rows"], validate=True)
    out, at = {}, 0
    for rtk in rtks:
        if at + _PAYLOAD_LENGTH.size > len(data):
            raise IpcError("bad row ciphertext page")
        (size,) = _PAYLOAD_LENGTH.unpack_from(data, at)
        at += _PAYLOAD_LENGTH.size
        end = at + size
        if end > len(data):
            raise IpcError("bad row ciphertext page")
        out[rtk] = data[at:end]
        at = end
    if at != len(data):
        raise IpcError("bad row ciphertext page")
    return out


def _cap_to_wire(c: F2PrefixCapability) -> Dict[str, Any]:
    """Encode a constrained key over the F2 batch-counter domain."""
    ck = c.ck
    return {
        "ck": {"domain_size": int(ck.domain_size),
               "nodes": [[int(n.lo), int(n.hi), n.seed.hex()] for n in ck.nodes],
               "starts": [int(s) for s in ck.starts]},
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
    return F2PrefixCapability(ck=ck,
                              c=int(d["c"]),
                              domain_size=int(d["domain_size"]),
                              _instance_token=instance_token)


def _token_to_wire(t: SearchToken) -> Dict[str, Any]:
    return {"capabilities": [_cap_to_wire(c) for c in t.capabilities]}


def _token_from_wire(d: Mapping[str, Any], *,
                     instance_token: int = 0) -> SearchToken:
    return SearchToken(tuple(_cap_from_wire(c, instance_token=instance_token)
                             for c in d["capabilities"]))


# Host 侧服务（在 **Host 子进程** 中运行）

class HostService:
    """Serve encrypted index and row storage in the Host process."""

    def __init__(self) -> None:
        self.host: Optional[Host] = None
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
        pub_d = req["public"]
        public = deserialize_public_state(pub_d)
        path = os.environ.get("DBSHIELD_ROCKS_PATH")
        if path:
            from .rocks_backend import RocksBackend
            initialize = req.get("initialize", True)
            self.backend = RocksBackend(path, initialize=initialize)
            self.backend.require_protocol_format(PROTOCOL_FORMAT, pub_d.get("recipients"),
                                                 initialize=initialize)
            public.blocks = self.backend.block_store(public.blocks.version_stamp)
            public.emm = self.backend.emm()
        self.host = Host(public, f2=F2())
        if self.backend is not None:
            return {"ready": True, "storage": "rocksdb", "counter_mode": public.counter_mode}
        return {"ready": True, "storage": "memory",
                "counter_mode": public.counter_mode,
                "blocks": len(public.blocks._blocks),
                "emm": len(public.emm.entries)}

    def rpc_dump_public(self, req) -> Dict[str, Any]:
        """Checkpoint public protocol state separately from persistent ciphertexts."""
        public = self._require_host()._pt
        d = serialize_public_state(public, include_ciphertexts=self.backend is None)
        d["storage_backend"] = "rocksdb" if self.backend is not None else "memory"
        return {"public": d}

    def rpc_stats(self, req) -> Dict[str, Any]:
        h = self._require_host()
        if self.backend is not None:
            return dict(storage="rocksdb", counter_mode=h._pt.counter_mode,
                        **self.backend.stats(count_blocks=req.get("count_blocks", True)))
        return dict(storage="memory", counter_mode=h._pt.counter_mode,
                    blocks=len(h._pt.blocks), emm=len(h._pt.emm))

    # ---- 密文写入（Host 的唯一动作）----
    def rpc_apply_block_updates(self, req) -> Dict[str, Any]:
        h = self._require_host()
        updates = _updates_from_wire(req["updates"], _EDB_PAYLOAD_LENGTH)
        if self.backend is not None:
            n = h._pt.blocks.put_many(updates)
        else:
            h.apply_block_updates(updates)
            n = len(updates)
        return {"applied": n}

    def rpc_apply_updates(self, req) -> Dict[str, Any]:
        # Decode the complete request before writing. Duplicate addresses have
        # the same last-write-wins semantics as sequential SCEMM.Update calls.
        updates = _updates_from_wire(req["updates"])
        self._require_host().apply_updates(updates)
        return {"applied": len(updates)}

    def rpc_search(self, req):
        host = self._require_host()
        token = _token_from_wire(req["token"], instance_token=id(host._f2))
        self._pending_search = host._search_pages(token)
        return self.rpc_search_next(req)

    def rpc_search_next(self, req):
        pages = self._pending_search
        if pages is None:
            raise IpcError("no pending search")
        page, rows, more = next(pages)
        result = _entries_to_wire(page)
        result.update(_rows_to_wire(rows[e.rtk] for e in page), more=more)
        if not more:
            # Alg. 4 l.11–12: resume Rebuilding only after writing the last page.
            self._after_send, self._pending_search = pages, None
        return result

    def rpc_abort_search(self, req):
        pending, self._pending_search = self._pending_search, None
        if pending is not None:
            pending.close()  # GeneratorExit rolls back the suspended transaction.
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
        """Open the P2 ciphertext transaction in the Host."""
        h = self._require_host()
        token = os.urandom(8).hex()
        counter = h._pt.sme_counter_host
        saved_counter = dict(ct_db=None if counter is None else counter.ct_db,
                             shifts=0 if counter is None else counter._shifts)
        if self.backend is not None:
            snapshot = self.backend.begin_snapshot(track_pending=False)
            self._snapshots[token] = dict(kind="rocksdb", snapshot=snapshot, **saved_counter)
            return {"token": token}
        self._snapshots[token] = {
            "kind": "memory",
            "blocks": dict(h._pt.blocks._blocks),
            "emm": dict(h._pt.emm.entries),
            **saved_counter,
        }
        return {"token": token}

    def rpc_restore(self, req) -> Dict[str, Any]:
        """Discard staged ciphertexts on a confirmed P2 rollback."""
        h = self._require_host()
        s = self._snapshots.pop(req["token"], None)
        if s is None:
            raise IpcError("unknown/expired snapshot token")
        if s["kind"] == "rocksdb":
            self.backend.rollback_snapshot(s["snapshot"])
        else:
            h._pt.blocks._blocks.clear()
            h._pt.blocks._blocks.update(s["blocks"])
            h._pt.emm.entries.clear()
            h._pt.emm.entries.update(s["emm"])
        if h._pt.sme_counter_host is not None and s["ct_db"] is not None:
            h._pt.sme_counter_host.ct_db = s["ct_db"]
            h._pt.sme_counter_host._shifts = s["shifts"]
            h._pt.ct_db = s["ct_db"]
        return {"restored": True, "kind": s["kind"]}

    def rpc_release(self, req) -> Dict[str, Any]:
        """Publish the staged ciphertext batch atomically."""
        s = self._snapshots.pop(req.get("token"), None)
        if s is not None and s["kind"] == "rocksdb":
            self.backend.release_snapshot(s["snapshot"])
        return {"released": True}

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
    """向 P2 提供公开的 EDB 版本标识。"""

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
                 rocks_path=None, initialize: bool = True) -> None:
        self.rocks_path = Path(rocks_path).resolve() if rocks_path is not None else None
        self._transport = transport or SubprocessTransport(rocks_path=self.rocks_path)
        self._ct_db_cache: Optional[SMESlots] = None
        self.counter_host = RemoteCounterHost(self)
        self._pt = _PubStateShadow(self)
        self.blocks_shadow = _BlocksShadow(public.blocks.version_stamp
                                           if hasattr(public, "blocks") else None)
        self._recipients_cache = None
        self.info: Dict[str, Any] = {}
        # 把**公开状态**（仅密文/公钥）交给 Host 进程
        self._transport.start()
        init_req: Dict[str, Any] = {"public": serialize_public_state(public),
                                    "initialize": initialize}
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
        self.call("apply_block_updates", {"updates": _updates_to_wire(updates, _EDB_PAYLOAD_LENGTH)})

    def apply_updates(self, updates: Mapping[bytes, bytes]) -> None:
        self.call("apply_updates", {"updates": _updates_to_wire(updates)})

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

    def stats(self, *, count_blocks=True) -> Dict[str, Any]:
        return self.call("stats", {"count_blocks": count_blocks})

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

    def __init__(self, argv: Optional[List[str]] = None, *, rocks_path=None) -> None:
        self._argv = argv or [sys.executable, "-m", "dbshield.split", "--host"]
        self._proc: Optional[subprocess.Popen] = None
        self._rocks_path = rocks_path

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
        env.pop("DBSHIELD_ROCKS_PATH", None)
        if self._rocks_path is not None:
            env["DBSHIELD_ROCKS_PATH"] = str(self._rocks_path)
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
