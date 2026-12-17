"""Quiescent checkpoints of public protocol data and whitelisted st.

public.json holds encrypted EDB/EMM, ct_DB, public keys and schema. trusted.bin
holds Sigma, SME private keys/cr, counters/uc and the existing symmetric row key,
protected by the existing Scrypt + AES-GCM mechanism. It has no K0, Client
capabilities, row maps, candidate mirrors or version ledger. Client credentials
are separate artifacts managed by multi_persist / the Lake adapter.

JSON/hex avoids pickle; files are replaced atomically and a manifest detects
incomplete generations. This is single-generation storage support, not a paper
crash-recovery protocol: it does not provide whole-checkpoint atomic recovery,
SGX sealing, an external monotonic counter or malicious-Host rollback protection.
Old formats require a separately specified migration and are never relabeled.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from primitive import crypto
from primitive.sme import SMERecipients

from dbshield import counters as counters_mod
from dbshield import edb_block as block_mod
from dbshield import scalar_field
from dbshield.protocol_parameters import COUNTER_SPACE
from dbshield.cprf_adapter import F1, F2, TableRegistry
from dbshield.domain import AttributeDomain, TextDomain
from dbshield.roles import EMM, Enclave, Host, PublicState, Schema, SecretState
from dbshield.sme_counter import SmeCounterEnclave, SmeCounterHost

MAGIC = b"DBLAKE05"
FORMAT_VERSION = 5
TRUSTED_MAGIC = b"DBLTR01"

#: Scrypt 参数（口令 -> 32 字节密钥）。n=2^14 在交互式场景约 100ms 量级。
_SCRYPT_N = 1 << 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_LEN = 16


class PersistError(RuntimeError):
    """持久化错误基类。"""


class StateCorrupted(PersistError):
    """状态文件损坏 / 校验和不符 / 格式错误 —— **拒绝载入**。"""


class StateAuthError(PersistError):
    """可信状态口令错误或密文被篡改（GCM 认证失败）。"""


# 低层 I/O

def _atomic_write(path: str, data: bytes) -> None:
    """原子写：tmp -> fsync -> rename，并 fsync 目录（尽力）。"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    try:
        dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_trusted_key(passphrase: bytes, salt: bytes) -> bytes:
    """口令 -> 32 字节密钥（Scrypt）。**口令不落盘。**"""
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    if not isinstance(passphrase, bytes) or len(passphrase) < 8:
        raise PersistError("passphrase must be bytes/str of length >= 8")
    kdf = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(passphrase)


# 编码器：dbshield 对象 <-> JSON-safe

def _b2h(b: bytes) -> str:
    return b.hex()


def _h2b(s: str) -> bytes:
    return bytes.fromhex(s)


def _ser_domain(d: AttributeDomain | TextDomain) -> Dict[str, Any]:
    if isinstance(d, TextDomain):
        result = {"column": d.column, "max_bytes": d.max_bytes}
    else:
        result = {"column": d.column, "lo": d.lo, "hi": d.hi, "indexed": d.indexed}
        if d.scale:
            result["scale"] = d.scale
    if not d.filterable:
        result["filterable"] = False
    return result


def _de_domain(d: Mapping[str, Any]) -> AttributeDomain | TextDomain:
    if "max_bytes" in d:
        return TextDomain(d["column"], d["max_bytes"], filterable=d.get("filterable", True))
    return AttributeDomain(column=d["column"], lo=int(d["lo"]),
                           hi=int(d["hi"]), indexed=bool(d["indexed"]),
                           scale=d.get("scale", 0), filterable=d.get("filterable", True))


# ---- F1 受限能力 k_C（Phase 6.1：持久化 k_C，从而**不再需要 K0**）----

def _ser_f1cap(cap) -> Dict[str, Any]:
    """`F1Capability` -> JSON。**只含受限能力**（不含 K0 本身）。"""
    ck = cap.ck
    return {
        "ck": {"domain_size": int(ck.domain_size),
               "nodes": [[int(n.lo), int(n.hi), n.seed.hex()]
                         for n in ck.nodes],
               "starts": [int(s) for s in ck.starts]},
        "registry_snapshot": {k.hex(): int(v)
                              for k, v in cap.registry_snapshot.items()},
    }


def _de_f1cap(d: Mapping[str, Any], *, instance_token: int = 0):
    from primitive.cprf import ConstrainedKey, ConstrainedNode
    from dbshield.cprf_adapter import F1Capability
    ck_d = d["ck"]
    ck = ConstrainedKey(
        domain_size=int(ck_d["domain_size"]),
        nodes=tuple(ConstrainedNode(lo=int(lo), hi=int(hi),
                                    seed=bytes.fromhex(seed))
                    for lo, hi, seed in ck_d["nodes"]),
        starts=tuple(int(s) for s in ck_d["starts"]),
    )
    # `_instance_token` 在载入时绑定到**本进程重建的** F1 实例（能力内容未变）
    return F1Capability(
        ck=ck,
        registry_snapshot={bytes.fromhex(k): int(v)
                           for k, v in d["registry_snapshot"].items()},
        _instance_token=instance_token)


# ---- 公开状态 ----

def _ser_schema(s: Schema) -> Dict[str, Any]:
    """`Schema` -> JSON（只含表名/列/主键；**表 id 由这三者确定性派生**）。"""
    return {"table_name": s.table_name, "columns": list(s.columns),
            "primary_key": s.primary_key}


def _de_schema(d: Mapping[str, Any]) -> Schema:
    return Schema(table_name=d["table_name"],
                  columns=tuple(d["columns"]),
                  primary_key=d["primary_key"])


def _serialize_public(public: PublicState) -> Dict[str, Any]:
    sch: Schema = public.schema
    ch = public.sme_counter_host
    ct_db = ch.ct_db if ch is not None else public.ct_db
    recips = ch.recipients if ch is not None else public.sme_recipients
    return {
        "magic": MAGIC.decode(),
        "format_version": FORMAT_VERSION,
        "schema": {"table_name": sch.table_name,
                   "columns": list(sch.columns),
                   "primary_key": sch.primary_key},
        "counter_mode": public.counter_mode,
        "counter_slots": list(public.counter_slots),
        "public_counter_initial": {k: int(v) for k, v in
                                   (public.public_counter_initial or {}).items()},
        "emm_entries": {_b2h(k): _b2h(v) for k, v in public.emm.entries.items()},
        "blocks": {_b2h(k): _b2h(v) for k, v in public.blocks._blocks.items()},
        "ct_db": (None if ct_db is None
                  else {_b2h(k): _b2h(v) for k, v in ct_db.slots.items()}),
        "recipients": (None if recips is None else
                       {"keys": {_b2h(k): _b2h(v) for k, v in
                                 recips.public_keys.items()},
                        "key_epoch": recips.key_epoch}),
        "version_stamp": (scalar_field.CURRENT_VERSION),
    }


def _deserialize_public(d: Mapping[str, Any],
                        domains: Mapping[str, AttributeDomain]) -> PublicState:
    if d.get("magic") != MAGIC.decode():
        raise StateCorrupted("public.json: bad magic")
    if int(d.get("format_version", -1)) != FORMAT_VERSION:
        raise StateCorrupted(
            f"public.json: unsupported format_version "
            f"{d.get('format_version')!r} (expected {FORMAT_VERSION})")
    scalar_field.require_current(d.get('version_stamp'), where='public checkpoint')
    sch_d = d["schema"]
    schema = Schema(table_name=sch_d["table_name"],
                    columns=tuple(sch_d["columns"]),
                    primary_key=sch_d["primary_key"])
    public = PublicState(schema=schema)
    public.counter_mode = d["counter_mode"]
    public.counter_slots = tuple(d.get("counter_slots") or ())
    public.public_counter_initial = dict(d.get("public_counter_initial") or {})

    if d.get("edb_rows") or d.get("index"):
        raise StateCorrupted("legacy Host indexes require explicit migration")
    public.emm = EMM(entries={_h2b(k):_h2b(v) for k,v in d['emm_entries'].items()})
    from dbshield.edb_block import BlockStore
    public.blocks = BlockStore(version_stamp=scalar_field.VersionStamp(
        int(d.get("version_stamp", scalar_field.CURRENT_VERSION))))
    for addr, blk in d["blocks"].items():
        public.blocks.put(_h2b(addr), _h2b(blk))

    if d.get("recipients"):
        r = d["recipients"]
        recips = SMERecipients({_h2b(k): _h2b(v) for k, v in r["keys"].items()},
                               key_epoch=int(r["key_epoch"]))
        public.sme_recipients = recips
    else:
        recips = None
        public.sme_recipients = None

    if d.get("ct_db") is not None:
        from primitive.sme import SMESlots
        slots = SMESlots({_h2b(k): _h2b(v) for k, v in d["ct_db"].items()})
        public.ct_db = slots
        if recips is not None:
            public.sme_counter_host = SmeCounterHost(
                ct_db=slots, recipients=recips,
                version_stamp=public.blocks.version_stamp)
    else:
        public.ct_db = None
        public.sme_counter_host = None

    # F1/F2 实例无秘密状态，可安全重建
    public.f1_instance = F1()
    public.table_registry = TableRegistry()
    public.table_registry.register(schema.table_id)
    public.sme_setup_report = None
    return public


# ---- 可信状态 ----

def _serialize_trusted(st):
    """Whitelist protocol state; never serialize a row/index mirror or k_C."""
    if st.pending_updates:
        raise PersistError("checkpoint requires a quiescent P1/P2 boundary")
    sme = st.sme_counter
    if sme is not None and sme.halted:
        raise PersistError("checkpoint refused: database has an unconfirmed P2 outcome")
    return dict(magic=TRUSTED_MAGIC.decode(), format_version=FORMAT_VERSION,
        schema_table_id=_b2h(st.schema.table_id),
        keys=dict(sk_db=_b2h(st.keys.sk_db),
                  col_keys={_b2h(c):_b2h(k) for c,k in st.keys.col_keys.items()}),
        uc=dict(st.uc), table_order=[_b2h(t) for t in st.schemas],
        schemas=[_ser_schema(s) for s in st.schemas.values()],
        sigma={_b2h(t):{_b2h(c):_b2h(k) for c,k in cols.items()} for t,cols in st.sigma.items()},
        table_counters={_b2h(t):int(c) for t,c in st.table_counters.as_dict().items()},
        f2_L=st.f2.L, update_counter=st.update_counter,
        sme=None if sme is None else dict(cr=_b2h(sme.cr),
            secret_keys={_b2h(t):_b2h(k) for t,k in sme.secret_keys.items()},
            committed={_b2h(t):int(c) for t,c in sme.committed.items()},key_epoch=sme.key_epoch))


def _deserialize_trusted(d, schema, domains):
    if d.get("magic") != TRUSTED_MAGIC.decode() or d.get("format_version") != FORMAT_VERSION:
        raise StateCorrupted("legacy trusted format requires explicit migration")
    allowed = {"magic","format_version","schema_table_id","keys","uc","table_order",
               "schemas","sigma","table_counters","f2_L","update_counter","sme"}
    if set(d) != allowed:
        raise StateCorrupted("missing or extra trusted state fields")
    if d['schema_table_id'] != schema.table_id.hex():
        raise StateCorrupted("trusted state belongs to a different table")
    if not isinstance(d['uc'],dict) or any(not isinstance(cid,str) or not cid or type(seq) is not int or seq<0
                                         for cid,seq in d['uc'].items()):
        raise StateCorrupted("invalid Client sequence roster")
    if len(set(d['table_order'])) != len(d['table_order']) or set(d['table_order']) != set(d['table_counters']):
        raise StateCorrupted("table order/counter slots mismatch")
    if type(d['f2_L']) is not int or d['f2_L'] != COUNTER_SPACE:
        raise StateCorrupted("counter domain differs from this protocol version; rebuild explicitly")
    if any(type(c) is not int or not 0<=c<COUNTER_SPACE for c in d['table_counters'].values()):
        raise StateCorrupted("invalid table counter")
    from dbshield.keys import EnclaveKeys
    keys = d['keys']
    if set(keys) != {'sk_db', 'col_keys'}:
        raise StateCorrupted("unexpected trusted key fields")
    st = SecretState(schema=schema,keys=EnclaveKeys(K0=b'',
         sk_db=_h2b(keys['sk_db']),col_keys={_h2b(c):_h2b(k) for c,k in keys['col_keys'].items()}))
    st.K0=b''
    st.uc={cid:int(seq) for cid,seq in d['uc'].items()}
    st.schemas={s.table_id:s for s in (_de_schema(v) for v in d['schemas'])}
    if st.schemas.get(schema.table_id) != schema:
        raise StateCorrupted('public schema differs from the authenticated Manager schema')
    st.sigma={_h2b(t):{_h2b(c):_h2b(k) for c,k in cols.items()} for t,cols in d['sigma'].items()}
    if set(st.schemas) != set(st.sigma) or set(st.schemas) != {_h2b(t) for t in d['table_order']}:
        raise StateCorrupted("schema/Sigma/table order mismatch")
    for tid,sch in st.schemas.items():
        if set(st.sigma[tid]) != set(sch.all_column_ids) or any(len(k)!=32 for k in st.sigma[tid].values()):
            raise StateCorrupted("invalid Sigma attribute keys")
    st.f1=F1();st.f2=F2(L=d['f2_L']);st.registry=TableRegistry()
    for tid in d['table_order']:st.registry.register(_h2b(tid))
    st.table_counters=counters_mod.CounterStore()
    for tid,c in d['table_counters'].items():st.table_counters.ensure(_h2b(tid),c_T=int(c))
    st.update_counter=int(d['update_counter']);st.stamp=scalar_field.VersionStamp()
    sd=d['sme']
    if sd is not None:
        if set(sd['secret_keys']) != set(d['table_order']) or sd['committed'] != d['table_counters']:
            raise StateCorrupted("SME/counter slots mismatch")
        st.sme_counter=SmeCounterEnclave(cr=_h2b(sd['cr']),
            secret_keys={_h2b(t):_h2b(k) for t,k in sd['secret_keys'].items()},
            committed={_h2b(t):int(c) for t,c in sd['committed'].items()},
            key_epoch=int(sd['key_epoch']),version_stamp=st.stamp)
    return st


# 顶层：save / load

def save_lake(root: str, public: PublicState, secret: SecretState,
              passphrase: bytes, *, generation: int = 1,
              extra: Optional[Mapping[str, Any]] = None) -> Dict[str, object]:
    """把数据湖状态原子地写入 `root`。

    **未提交的 P1 队列（`secret.pending_updates`）不持久化** ——
    它代表"已通过 P1 但 P2 未提交"的中间态；跨重启保留它会造成
    "重启后仍在等待一个不会到来的 P2"，因此刻意丢弃（P1 本身不改变
    任何正式状态，丢弃是安全的）。

    Returns:
        提交记录 `{"generation", "public_sha256", "trusted_sha256"}`。
    """
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    os.makedirs(root, exist_ok=True)
    previous_manifest = os.path.join(root, "manifest.json")
    if os.path.isfile(previous_manifest):
        with open(previous_manifest, encoding="utf-8") as source:
            if json.load(source).get("format_version") != FORMAT_VERSION:
                raise StateCorrupted("refusing to overwrite legacy state; use a new output directory")

    pub_json = json.dumps(_serialize_public(public), ensure_ascii=False,
                          sort_keys=True, indent=0).encode("utf-8")
    _atomic_write(os.path.join(root, "public.json"), pub_json)

    tru_json = json.dumps(_serialize_trusted(secret), ensure_ascii=False,
                          sort_keys=True).encode("utf-8")
    if extra:
        # 数据湖层的额外可信状态（如对象关联表）。**与可信状态同层加密**，
        # 不进入 public.json（Host 不可见）。
        wrapper = json.dumps({"dbshield": _serialize_trusted(secret),
                              "lake_extra": dict(extra)},
                             ensure_ascii=False, sort_keys=True).encode("utf-8")
        tru_json = wrapper
    salt = os.urandom(_SALT_LEN)
    tkey = derive_trusted_key(passphrase, salt)
    header = TRUSTED_MAGIC + bytes([FORMAT_VERSION]) + salt
    ct = crypto.sym_encrypt(tkey, tru_json, aad=header)
    blob = header + ct
    _atomic_write(os.path.join(root, "trusted.bin"), blob)

    manifest = {
        "magic": MAGIC.decode(),
        "format_version": FORMAT_VERSION,
        "generation": int(generation),
        "public_sha256": _sha256(pub_json),
        "trusted_sha256": _sha256(blob),
        "committed": True,
    }
    mj = json.dumps(manifest, sort_keys=True, indent=0).encode("utf-8")
    _atomic_write(os.path.join(root, "manifest.json"), mj)
    return manifest


@dataclass
class LoadedLake:
    public: PublicState
    secret: SecretState
    manifest: Dict[str, Any]
    domains: Dict[str, AttributeDomain]
    extra: Dict[str, Any]


def load_lake(root: str, passphrase: bytes,
              domains: Optional[Mapping[str, AttributeDomain]] = None,
              ) -> Optional[LoadedLake]:
    """从 `root` 载入。**目录为空/manifest 缺失 -> 返回 None（视为新库）。**

    Raises:
        StateCorrupted: 校验和不符 / 文件损坏 / 格式错误
        StateAuthError: 口令错误或可信状态被篡改
    """
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    mpath = os.path.join(root, "manifest.json")
    if not os.path.isfile(mpath):
        # 没有提交记录：允许"空目录"，但**拒绝**"有状态文件却无 manifest"
        for f in ("public.json", "trusted.bin"):
            if os.path.isfile(os.path.join(root, f)):
                raise StateCorrupted(
                    f"found {f} but no manifest.json: refusing to load a "
                    "partially written / uncommitted state")
        return None

    with open(mpath, "rb") as f:
        manifest = json.loads(f.read().decode("utf-8"))
    if manifest.get("magic") != MAGIC.decode():
        raise StateCorrupted("manifest: bad magic")
    if manifest.get('format_version') != FORMAT_VERSION:
        raise StateCorrupted('legacy checkpoint requires an explicit migration')
    if not manifest.get("committed", False):
        raise StateCorrupted("manifest is not marked committed")

    pub_path = os.path.join(root, "public.json")
    tru_path = os.path.join(root, "trusted.bin")
    if not os.path.isfile(pub_path) or not os.path.isfile(tru_path):
        raise StateCorrupted("manifest committed but state files are missing")
    with open(pub_path, "rb") as source:
        pub_bytes = source.read()
    with open(tru_path, "rb") as source:
        tru_bytes = source.read()
    if _sha256(pub_bytes) != manifest["public_sha256"]:
        raise StateCorrupted("public.json checksum mismatch (tampered/truncated)")
    if _sha256(tru_bytes) != manifest["trusted_sha256"]:
        raise StateCorrupted("trusted.bin checksum mismatch (tampered/truncated)")

    pub_d = json.loads(pub_bytes.decode("utf-8"))
    # 先解出 schema，才能重建 SecretState
    if domains is None:
        from .schema import ocean_domains
        domains = ocean_domains()
    public = _deserialize_public(pub_d, domains)
    schema = public.schema

    # ---- 解析可信状态（先校验 GCM tag）----
    if tru_bytes[:len(TRUSTED_MAGIC)] != TRUSTED_MAGIC:
        raise StateCorrupted("trusted.bin: bad magic")
    salt = tru_bytes[len(TRUSTED_MAGIC) + 1:len(TRUSTED_MAGIC) + 1 + _SALT_LEN]
    header = TRUSTED_MAGIC + bytes([FORMAT_VERSION]) + salt
    tkey = derive_trusted_key(passphrase, salt)
    try:
        tru_plain = crypto.sym_decrypt(tkey, tru_bytes[len(header):],
                                       aad=header)
    except Exception as exc:                            # noqa: BLE001
        raise StateAuthError(
            "trusted state authentication failed: wrong passphrase or the "
            f"file was tampered with ({type(exc).__name__})") from exc
    tru_d = json.loads(tru_plain.decode("utf-8"))
    extra: Dict[str, Any] = {}
    if "dbshield" in tru_d:                  # 带 lake_extra 的包装格式
        extra = dict(tru_d.get("lake_extra") or {})
        tru_d = tru_d["dbshield"]
    secret = _deserialize_trusted(tru_d, schema, domains)

    # 自洽性：公开的 ct_db 必须与可信的 SME 私钥/committed 对齐
    if public.sme_counter_host is not None and secret.sme_counter is not None:
        if set(public.sme_counter_host.ct_db.slots.keys()) != \
           set(secret.sme_counter.secret_keys.keys()):
            raise StateCorrupted(
                "public ct_DB slots and trusted SME private keys do not match "
                "(public/trusted layers are from different generations)")
    return LoadedLake(public=public, secret=secret, manifest=manifest,
                      domains=dict(domains), extra=extra)


def describe() -> Dict[str, object]:
    return {
        "format": MAGIC.decode(),
        "format_version": FORMAT_VERSION,
        "layers": ["public.json (host-visible ciphertext)", "trusted.bin (encrypted)"],
        "trusted_protection": "AES-256-GCM with Scrypt(passphrase) key",
        "uses_pickle": False,
        "encoding": "JSON with explicit hex fields",
        "atomic_write": "tmp + fsync + rename; manifest written last",
        "pending_p1_updates_persisted": False,
        "anti_rollback": False,
        "sgx_sealing": False,
    }

