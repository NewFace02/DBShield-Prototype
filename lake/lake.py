"""Encrypted Lake-first storage with a locator inside each DBShield row.

Raw files and the object/version reference list are encrypted in Lake first.
The returned Lake row number is an ordinary integer DBShield column; P1/P2
 encrypts and indexes that record. INSERT performs no Search, and no record->rtk,
record->object or PK reverse map is held or checkpointed by Lake.

Query decrypts a DBShield row, obtains its Lake locator and loads the encrypted
reference list. File permission state is separate application authorization
metadata (digest -> table names), never core Enclave state or a query oracle.
TEE and DELETE are deferred; Q2 uses the user-approved numbering correction.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

from dbshield import p1p2
from dbshield.domain import AttributeDomain
from dbshield.roles import Client, ClientState, Enclave, Manager, Schema
from dbshield.split import RemoteHost

from . import blobstore
from . import persist
from . import schema as schema_mod
from .blobstore import LocalFileBlobStore
from .schema import ocean_domains, ocean_schema
from .rows import FilePermissions, LakeRows, ROW_PREFIX, reference_domains, reference_schema
from .reference_flow import ReferenceFlow

#: 数据湖注册表格式版本
LAKE_REGISTRY_VERSION = 4


class LakeError(RuntimeError):
    """数据湖错误基类。"""


class DatasetNotFound(LakeError):
    """数据集未注册。"""


class DatasetExists(LakeError):
    """数据集重复注册。"""


class AssociationError(LakeError):
    """对象关联缺失或认证失败 —— **不得静默返回伪造内容**。"""


class ObjectAccessDenied(LakeError):
    """【Phase 8.1/A3】原始文件读取越权（**Lake 工程权限规则，非论文原生保证**）。

    触发条件（任务书 §四）：
      * 该对象所属明文文件被**多张逻辑表**引用，而客户端未获授权其中的某些表；
      * 或对象缺少 `source_sha256`，无法判定跨表归属（**fail-closed**）。

    `object_id` 只是**对象定位符**，不是授权凭据。
    """


# 对象标识

# Random object IDs are referenced by encrypted Lake rows, not an assoc cache.
OBJECT_ID_SCHEME = "random-v1"


def new_object_id() -> bytes:
    """Random 32-byte file ID, outside the reserved Lake row namespace."""
    while True:
        value = os.urandom(32)
        if not value.startswith(ROW_PREFIX): return value


@dataclass(frozen=True)
class ObjectHandle:
    """可信侧的一个原始对象引用（含认证绑定）。"""
    object_id: bytes
    version: int
    binding_tag: bytes
    plaintext_len: int = 0
    #: 【Phase 8.1/A3】**明文原始文件**内容的 SHA-256。
    #: 用途：Lake 层"原始文件读取边界"——判断同一份文件**内容**是否被
    #: 多个数据集（= 多张 DBShield 逻辑表）引用。
    #: `b""` = 旧格式，归属未知（多客户端读取时 **fail-closed 拒绝**）。
    source_sha256: bytes = b""

    def describe(self) -> Dict[str, Any]:
        return {"object_id": self.object_id.hex(), "version": self.version,
                "plaintext_len": self.plaintext_len,
                "source_sha256": self.source_sha256.hex()}


# 数据集句柄

@dataclass
class Dataset:
    """一个逻辑数据集 = 一个独立 DBShield 实例。"""
    name: str
    schema: Schema
    domains: Dict[str, AttributeDomain]
    host: RemoteHost | None
    enclave: Enclave
    client: Client
    @property
    def dataset_id(self) -> bytes:
        return self.schema.table_id

    def describe(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "dataset_id": self.dataset_id.hex(),
            "table": self.schema.table_name,
            "columns": list(self.schema.columns),
            "c_T": self.enclave.counter,
            "counter_mode": self.host._pt.counter_mode,
        }


# 数据湖

class Lake(ReferenceFlow):
    """海洋加密数据湖（本地文件系统实现）。"""

    def __init__(self, root: str, passphrase: str | bytes,
                 chunk_size: int = blobstore.DEFAULT_CHUNK_SIZE) -> None:
        """Open Lake files locally. Standalone datasets keep EDB/EMM in a Host process."""
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self._passphrase = (passphrase.encode("utf-8")
                            if isinstance(passphrase, str) else passphrase)
        if not isinstance(self._passphrase, bytes) or len(self._passphrase) < 8:
            raise LakeError("passphrase must be >= 8 bytes")
        # 数据湖独立主密钥（与 DBShield 密钥体系**无派生关系**）
        self._blob_master = self._load_or_create_blob_master()
        self.blobs = LocalFileBlobStore(
            os.path.join(self.root, "blobs"), self._blob_master,
            chunk_size=chunk_size)
        self.datasets: Dict[str, Dataset] = {}
        self.rows = LakeRows(self.blobs, self._blob_master)
        self.file_permissions = FilePermissions(self.root,self._blob_master,
            existing_data=(self.rows.path.is_file() or os.path.exists(self._registry_path())
                           or bool(self.blobs.list_keys())))
        #: 【Phase 8.1/A3】可选的多客户端 `Database`（None = 单客户端兼容模式）。
        #: 由 `attach_database()` 注入；**Lake 不复制、不重建**其权限状态。
        self._db = None
        self._generations: Dict[str, int] = {}
        database_checkpoint = os.path.join(self.root, "database_state", "database.json")
        if os.path.isfile(database_checkpoint):
            from .multi_persist import load_database
            restored, extras = load_database(os.path.dirname(database_checkpoint), self._passphrase,
                                             return_extras=True)
            try:
                self._restore(restored.table_names())
                self.attach_database(restored, extras=extras)
            except BaseException:
                restored.close()
                raise
        else:
            self._restore()

    # ---- 数据湖主密钥 ----
    def _master_key_path(self) -> str:
        return os.path.join(self.root, "lake_master.bin")

    def _load_or_create_blob_master(self) -> bytes:
        p = self._master_key_path()
        if os.path.isfile(p):
            with open(p, "rb") as source:
                data = source.read()
            if len(data) < persist._SALT_LEN + 20:
                raise LakeError("lake master key file corrupted (too short)")
            salt = data[:persist._SALT_LEN]
            key = persist.derive_trusted_key(self._passphrase, salt)
            try:
                return persist.crypto.sym_decrypt(
                    key, data[persist._SALT_LEN:],
                    aad=b"DBShield-LAKE-MASTER-v1")
            except Exception as exc:                    # noqa: BLE001
                raise persist.StateAuthError(
                    "cannot decrypt lake master key: wrong passphrase or "
                    "tampered key file") from exc
        mk = os.urandom(32)
        salt = os.urandom(persist._SALT_LEN)
        key = persist.derive_trusted_key(self._passphrase, salt)
        ct = persist.crypto.sym_encrypt(key, mk, aad=b"DBShield-LAKE-MASTER-v1")
        persist._atomic_write(p, salt + ct)
        return mk

    # ---- 数据集目录 ----
    def _dataset_dir(self, name: str) -> str:
        if not isinstance(name, str) or not name or name in (".", "..") or any(c in name for c in "/\\:"):
            raise LakeError("dataset name must be a single directory name")
        return os.path.join(self.root, "datasets", name)

    def _rocks_path(self, name: str) -> str:
        return os.path.join(self._dataset_dir(name), "rocksdb")

    def _registry_path(self) -> str:
        return os.path.join(self.root, "lake_registry.json")

    # ---- 恢复 ----
    def _restore(self, shared_tables=()) -> None:
        rp = self._registry_path()
        if not os.path.isfile(rp):
            return
        with open(rp, "rb") as source:
            reg = json.loads(source.read().decode("utf-8"))
        if reg.get("format_version") != LAKE_REGISTRY_VERSION:
            raise persist.StateCorrupted(
                f"lake registry version {reg.get('format_version')!r} "
                f"unsupported (expected {LAKE_REGISTRY_VERSION})")
        for ent in reg.get("datasets") or []:
            name = ent["name"]
            if name in shared_tables:
                continue
            table = ent["table_name"]
            sch = reference_schema(ocean_schema(table))
            doms = {c:persist._de_domain(d) for c,d in ent['domains'].items()}
            loaded = persist.load_lake(self._dataset_dir(name),
                                      self._passphrase, domains=doms)
            if loaded is None:
                raise persist.StateCorrupted(
                    f"dataset {name!r} listed in registry but its state is "
                    "missing")
            if (loaded.extra.get('lake_flow') != 'row-reference-v1'
                    or loaded.extra.get('domains') != ent['domains']
                    or loaded.extra.get('storage_backend') != 'rocksdb'):
                raise persist.StateCorrupted('domain configuration differs from authenticated checkpoint')
            ds = self._build_dataset(name, sch, doms, loaded.public,
                                     loaded.secret, loaded.extra['emm_rows'])
            self.datasets[name] = ds
            self._generations[name] = int(loaded.manifest.get("generation", 1))

    def _build_dataset(self, name: str, sch: Schema,
                       doms: Dict[str, AttributeDomain],
                       public, secret, expected_rows) -> Dataset:
        encl = Enclave(secret, domains=doms)
        from .multi_persist import load_client_credentials
        credential_path = os.path.join(self._dataset_dir(name), "client-credential.bin")
        k_C, seq = load_client_credentials(credential_path, "default", public.f1_instance, self._passphrase)
        if seq < secret.uc.get("default", 0):
            raise persist.StateCorrupted("Client sequence predates the Enclave checkpoint")
        cs = ClientState(table_name=sch.table_name, columns=sch.columns,
                         primary_key=sch.primary_key, k_C=k_C)
        client = Client(cs)
        client._bind_f1(public.f1_instance, public.table_registry)
        client._seq_u = seq
        host = RemoteHost(public, rocks_path=self._rocks_path(name), initialize=False)
        try:
            if host.stats(count_blocks=False)['emm'] != expected_rows:
                raise persist.StateCorrupted('RocksDB row count differs from authenticated checkpoint')
            problems = p1p2.check_counter_invariant(encl, host)
            if problems:
                raise persist.StateCorrupted('counter checkpoint mismatch: ' + ';'.join(problems))
        except BaseException:
            host.close()
            raise
        return Dataset(name=name, schema=sch, domains=doms, host=host,
                       enclave=encl, client=client)

    # ---- 数据集注册 ----
    def create_dataset(self, name: str, *,
                       ts_origin: int = schema_mod.DEFAULT_TS_ORIGIN,
                       table_name: Optional[str] = None,
                       domains: Optional[Mapping[str, AttributeDomain]] = None) -> Dataset:
        """Register a dataset with its own DBShield keys and RocksDB."""
        if name in self.datasets:
            raise DatasetExists(f"dataset {name!r} already exists")
        rocks_path = self._rocks_path(name)
        table = table_name or f"ocean_{name}"
        sch = reference_schema(ocean_schema(table))
        declared = ocean_domains(ts_origin) if domains is None else dict(domains)
        if set(declared) != set(schema_mod.OCEAN_COLUMNS) or any(
                not isinstance(d, AttributeDomain) or d.column != c for c,d in declared.items()):
            raise ValueError("domains must explicitly declare each ocean column with its matching AttributeDomain")
        doms = reference_domains(declared)
        m = Manager(sch)
        host, encl, client = m.bootstrap(counter_mode="sme", domains=doms)
        host = RemoteHost(host._pt, rocks_path=rocks_path)
        ds = Dataset(name=name, schema=sch, domains=doms, host=host,
                     enclave=encl, client=client)
        self.datasets[name] = ds
        self._generations[name] = 0
        self._write_registry()
        return ds

    def _write_registry(self) -> None:
        reg = {
            "format_version": LAKE_REGISTRY_VERSION,
            "datasets": [{
                "name": d.name,
                "table_name": d.schema.table_name,
                "domains": {c:persist._ser_domain(v) for c,v in d.domains.items()},
            } for d in self.datasets.values() if d.client is not None],
        }
        persist._atomic_write(
            self._registry_path(),
            json.dumps(reg, sort_keys=True, indent=0).encode("utf-8"))

    def _ds(self, name: str) -> Dataset:
        try:
            return self.datasets[name]
        except KeyError:
            raise DatasetNotFound(
                f"dataset {name!r} not found; registered: "
                f"{sorted(self.datasets)}") from None

    # ---- D1：数据导入 ----

    # ---- D1b：**真正的批量导入**（多条记录共用一次 P2）----

    # ---- D2：密态查询 ----

    # ---- D3：取回原始文件 ----

    # ---- 【Phase 8.1/A3】多客户端接入 ----

    def _resolve_client(self, ds: Dataset, client: Any) -> Any:
        """解析本次操作使用的客户端。

        * `client=None`：单客户端兼容路径。若该数据集由**多客户端 Database**
          注册（`ds.client is None`），**拒绝** —— 绝不用某个"默认管理员"
          客户端代替普通客户端（任务书 §三）。
        * `client=MultiClient`：原样返回，由它执行 F1 表级授权检查。
        * `client=Client`（单表视图）：原样返回。
        """
        if client is not None:
            return client
        if ds.client is None:
            raise LakeError(
                f"dataset {ds.name!r} belongs to a multi-client Database; an "
                "explicit `client=` is required (refusing to fall back to a "
                "default/admin client)")
        return ds.client

    def _do_query(self, resolved: Any, dataset: str, ds: Dataset,
                  column: str, kind: str, value: Any,
                  lower: Any, upper: Any) -> List[Dict[str, int]]:
        """把查询委派给 `MultiClient`（会走 F1 授权 + EDB/EMM 全链路）或单 Client。"""
        multi = (hasattr(resolved, "authorized_table_ids")
                 and hasattr(resolved, "query_equal"))
        if kind == "eq":
            if multi:
                return resolved.query_equal(dataset, column, value)
            return resolved.query_equal(ds.enclave, ds.host, column, value)
        if multi:
            return resolved.query_range(dataset, column, lower, upper)
        return resolved.query_range(ds.enclave, ds.host, column, lower, upper)


    def _check_object_permission(self, ds: Dataset, handle: ObjectHandle,
                                 client: Any) -> None:
        """执行 §四 的整文件读取规则（**默认拒绝**）。"""
        tables = self._object_tables(handle.source_sha256)
        oid = handle.object_id.hex()[:16]
        if not handle.source_sha256 or not tables:
            raise ObjectAccessDenied(
                f"object {oid}… has no recorded source digest; cannot determine "
                "cross-table sharing -> refusing to serve (fail-closed)")
        if hasattr(client, "authorized_table_names"):
            authorized = set(client.authorized_table_names)
            cid = getattr(client, "client_id", "?")
        else:
            authorized = {ds.name}
            cid = "single"
        lacking = tables - authorized
        if lacking:
            raise ObjectAccessDenied(
                f"client {cid!r} may not read object {oid}…: the same plaintext "
                f"file is also referenced by table(s) {sorted(lacking)} which the "
                "client is not authorized for; whole-file read denied")

    # ---- 多客户端 Database 接入 ----





    # ---- 持久化 ----

    def commit(self) -> Dict[str, Any]:
        """显式提交全部数据集状态。"""
        out = {}
        for name in self.datasets:
            out[name] = self._commit_dataset(name)
        self._write_registry()
        return out

    def close(self) -> Dict[str, Any]:
        """正常关闭：提交全部状态（模拟"进程正常退出"）。"""
        self.commit()
        state = {"root": self.root,
                 "generations": dict(self._generations),
                 "datasets": {n: d.describe() for n, d in self.datasets.items()}}
        for host in dict.fromkeys(ds.host for ds in self.datasets.values()):
            host.close()
        return state
