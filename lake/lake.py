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

import io
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Dict, Iterable, List, Mapping, Optional, Tuple

from dbshield import identity as identity_mod
from dbshield import p1p2
from dbshield.codec import H3
from dbshield.domain import AttributeDomain, OutOfDomainError
from dbshield.roles import (Client, ClientState, Enclave, Host, Manager, Schema)

from . import blobstore
from . import persist
from . import schema as schema_mod
from .blobstore import BlobCorrupted, BlobNotFound, BlobStore, LocalFileBlobStore
from .schema import MetadataError, ocean_domains, ocean_schema, validate_metadata
from .rows import LakeRows, FilePermissions, ROW_COLUMN, ROW_PREFIX, reference_schema, reference_domains
from .reference_flow import ReferenceFlow

#: 数据湖注册表格式版本
LAKE_REGISTRY_VERSION = 3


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


# ==========================================================================
# 对象标识
# ==========================================================================

#: 对象标识方案标识（写入持久化状态，便于将来演进与审计）
#:   "random-v1"      —— Phase 5 收尾起：**随机 32 字节**（不可预测、不可枚举）
#:   "deterministic"  —— Phase 5 初版：H3(dataset_id‖record_key‖index)，**可被枚举**
#:
#: 【为什么必须是随机】
#: 初版用 `H3("OBJID"‖dataset_id‖record_key‖index)`。`dataset_id` 是公开的
#: （`encode_id("T", 表名)`），`record_key` 来自**低熵主键**（如 1001），
#: `index` 是 0,1,2…，因此 Host 可以**穷举**出所有 `object_id`，
#: 把"某记录有几个对象""对象是否存在"等关联关系枚举出来 —— 这是可避免的泄漏。
#:
#: 改成**随机**后：`object_id` 与主键、序号无任何函数关系；
#: 关联只存在于可信侧（`assoc` 表，`trusted.bin` 内），Host 无法枚举。
#: 对象标识的**稳定性**由持久化的可信关联表保证（不是由派生公式保证）。
OBJECT_ID_SCHEME = "random-v1"

#: 上一代（可枚举）方案名，仅用于读取旧数据时的版本识别
OBJECT_ID_SCHEME_LEGACY = "deterministic"


def plaintext_sha256(item: Any) -> bytes:
    """计算**明文**对象内容的 SHA-256（用于跨表文件归属判定）。

    支持：bytes / bytearray / memoryview / str 或 os.PathLike 路径。
    其它形态（如已打开的流）返回 `b""` —— 归属未知，多客户端读取时按
    **fail-closed** 拒绝，绝不猜测授权。
    """
    if isinstance(item, (bytes, bytearray, memoryview)):
        return hashlib.sha256(bytes(item)).digest()
    if isinstance(item, (str, os.PathLike)):
        h = hashlib.sha256()
        with open(item, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.digest()
    return b""


def new_object_id() -> bytes:
    """生成**随机、不可预测**的 `object_id`（32 字节）。

    **不再**由 `(dataset_id, record_key, index)` 派生 —— 那些输入都是低熵或公开的，
    派生式 ID 可被 Host 穷举（见 `OBJECT_ID_SCHEME` 的说明）。
    稳定性由持久化的可信关联表提供，而不是由派生公式提供。
    """
    while True:
        value = os.urandom(32)
        if not value.startswith(ROW_PREFIX): return value


def legacy_object_id(dataset_id: bytes, record_key: bytes, index: int) -> bytes:
    """**旧版**（Phase 5 初版）确定性对象标识 —— 仅用于**读取历史数据**。

    新写入**不得**使用本函数。保留它是为了能解开已有持久化数据，
    并可被测试用来验证"旧 ID 可被枚举、新 ID 不可"。
    """
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise LakeError("object index must be a non-negative int")
    return H3(b"DBShield-OBJID-v1" + dataset_id + record_key
              + index.to_bytes(4, "big"))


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


# ==========================================================================
# 数据集句柄
# ==========================================================================

@dataclass
class Dataset:
    """一个逻辑数据集 = 一个独立 DBShield 实例。"""
    name: str
    schema: Schema
    domains: Dict[str, AttributeDomain]
    host: Host
    enclave: Enclave
    client: Client
    #: 可信对象关联：`{logical_id: [ObjectHandle]}`
    #: 【Phase 6.2】本数据集在 PostgreSQL 中的 schema 命名空间（None = 内存模式）。
    #: 只记录**命名空间名**（不敏感）；DSN/口令**不落盘**，由运行时配置提供。
    pg_namespace: Optional[str] = None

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


# ==========================================================================
# 数据湖
# ==========================================================================

class Lake(ReferenceFlow):
    """海洋加密数据湖（本地文件系统实现）。"""

    def __init__(self, root: str, passphrase: str | bytes,
                 chunk_size: int = blobstore.DEFAULT_CHUNK_SIZE,
                 *, split_host: bool = False,
                 pg_dsn: Optional[str] = None,
                 pg_namespace_prefix: str = "ds",
                 blob_backend: str = "local",
                 s3_config: Optional[Dict[str, Any]] = None) -> None:
        """打开/创建数据湖。

        Args:
            split_host: **Phase 6.1** —— 为 True 时 Host 运行在**独立子进程**
                （`dbshield.split.RemoteHost`），可信侧（Manager/Client/Enclave）
                在当前进程。这建立了真实的进程信任边界，而非同进程逻辑角色。
            pg_dsn: **Phase 6.2** —— 给出时，Host 侧密文（EDB/EMM/索引）存入
                **PostgreSQL**（仍是跨进程 Host，若 `split_host=True`）。
                DSN 含口令，**只从运行时配置获取，绝不写入 `public.json`/注册表**。
            pg_namespace_prefix: 每个数据集分配一个独立 PostgreSQL schema，
                命名 `<prefix>_<safe(dataset_name)>`，实现多数据集隔离。

        【持久化语义（Phase 6.2）】
            PG 模式：密文由 PostgreSQL 承担持久化；`public.json` 只保存
            **恢复所需的元数据**（schema / counter_mode / ct_DB / 公钥 / PG 命名空间），
            **不再重复导出全量密文**。可信状态仍在 `trusted.bin`（口令保护）。
        """
        if blob_backend != "local" or s3_config is not None:
            raise LakeError("Only local encrypted blob storage is supported; S3 was removed")
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.split_host = bool(split_host)
        self.pg_dsn = pg_dsn
        self.pg_namespace_prefix = pg_namespace_prefix
        # PG 模式强制跨进程 Host（密文连接只在 Host 子进程内建立）
        self.pg_mode = bool(pg_dsn)
        if self.pg_mode and not self.split_host:
            raise LakeError(
                "pg_dsn requires split_host=True: the PostgreSQL connection must "
                "live inside the Host process, not the trusted side")
        self._passphrase = (passphrase.encode("utf-8")
                            if isinstance(passphrase, str) else passphrase)
        if not isinstance(self._passphrase, bytes) or len(self._passphrase) < 8:
            raise LakeError("passphrase must be >= 8 bytes")
        # 数据湖独立主密钥（与 DBShield 密钥体系**无派生关系**）
        self._blob_master = self._load_or_create_blob_master()
        self.blob_backend = "local"
        self.blobs = LocalFileBlobStore(
            os.path.join(self.root, "blobs"), self._blob_master,
            chunk_size=chunk_size)
        self.datasets: Dict[str, Dataset] = {}
        self.rows = LakeRows(self.blobs)
        self.file_permissions = FilePermissions(self.root,self._blob_master,
            existing_data=(os.path.exists(os.path.join(self.root,'lake_registry.json'))
                           or bool(self.blobs.list_keys())))
        #: 【Phase 8.1/A3】可选的多客户端 `Database`（None = 单客户端兼容模式）。
        #: 由 `attach_database()` 注入；**Lake 不复制、不重建**其权限状态。
        self._db = None
        self._generations: Dict[str, int] = {}
        self._restore()
        database_checkpoint = os.path.join(self.root, "database_state", "database.json")
        if os.path.isfile(database_checkpoint):
            from .multi_persist import load_database
            restored, extras = load_database(os.path.dirname(database_checkpoint), self._passphrase,
                remote=self.split_host,pg_dsn=self.pg_dsn,return_extras=True)
            self.attach_database(restored,extras=extras)

    # ---- Host 构造辅助（本地 / 跨进程 [+ PostgreSQL]）----
    def _wrap_host(self, local_host, pg_namespace: Optional[str] = None):
        """`split_host=True` 时把本地 Host 的**公开状态**交给独立 Host 进程。

        若 `pg_dsn` 已配置，则 Host 子进程**在自己的进程内**建立 PostgreSQL
        连接并把密文存进数据库（本进程不持有 PG 连接、不加载全量密文）。
        """
        if not self.split_host:
            return local_host
        from dbshield.split import RemoteHost
        if self.pg_mode:
            return RemoteHost(local_host._pt, pg_dsn=self.pg_dsn,
                              pg_namespace=pg_namespace)
        return RemoteHost(local_host._pt)

    @staticmethod
    def make_pg_namespace(prefix: str, dataset_name: str) -> str:
        """数据集 -> 独立 PostgreSQL schema 名（只保留安全字符，避免注入/串库）。"""
        import hashlib
        import re as _re
        safe = _re.sub(r"[^A-Za-z0-9_]", "_", dataset_name)[:24]
        digest = hashlib.sha256(dataset_name.encode("utf-8")).hexdigest()[:8]
        ns = f"{prefix}_{safe}_{digest}"
        if not _re.match(r"^[A-Za-z0-9_]{1,48}$", ns):
            raise LakeError(f"cannot derive safe PG namespace from {dataset_name!r}")
        return ns

    def _host_public_snapshot(self, ds: "Dataset"):
        """取 Host 的公开状态用于持久化（跨进程时向 Host 进程索取）。"""
        if hasattr(ds.host, "dump_public_state"):
            return ds.host.dump_public_state()
        return ds.host._pt

    # ---- 数据湖主密钥 ----
    def _master_key_path(self) -> str:
        return os.path.join(self.root, "lake_master.bin")

    def _load_or_create_blob_master(self) -> bytes:
        p = self._master_key_path()
        if os.path.isfile(p):
            data = open(p, "rb").read()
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
        return os.path.join(self.root, "datasets", name)

    def _registry_path(self) -> str:
        return os.path.join(self.root, "lake_registry.json")

    # ---- 恢复 ----
    def _restore(self) -> None:
        rp = self._registry_path()
        if not os.path.isfile(rp):
            return
        reg = json.loads(open(rp, "rb").read().decode("utf-8"))
        if reg.get("format_version") != LAKE_REGISTRY_VERSION:
            raise persist.StateCorrupted(
                f"lake registry version {reg.get('format_version')!r} "
                f"unsupported (expected {LAKE_REGISTRY_VERSION})")
        for ent in reg.get("datasets") or []:
            name = ent["name"]
            table = ent["table_name"]
            sch = reference_schema(ocean_schema(table))
            doms = {c:persist._de_domain(d) for c,d in ent['domains'].items()}
            loaded = persist.load_lake(self._dataset_dir(name),
                                      self._passphrase, domains=doms)
            if loaded is None:
                raise persist.StateCorrupted(
                    f"dataset {name!r} listed in registry but its state is "
                    "missing")
            # 【Phase 6.2 迁移支持】注册表若没有 `pg_namespace`（旧数据湖或刚迁移），
            # 在 PG 模式下用**确定性派生**补全，并把注册表回写成 PG 模式。
            # 这样"旧 JSON 数据迁到 PG 后直接以 PG 模式打开"即可工作，无需手工改注册表。
            ns = ent.get("pg_namespace")
            if self.pg_mode and not ns:
                ns = self.make_pg_namespace(self.pg_namespace_prefix, name)
                self._registry_needs_rewrite = True
            if loaded.extra != {'lake_flow':'row-reference-v1', 'domains':ent['domains']}:
                raise persist.StateCorrupted('domain configuration differs from authenticated checkpoint')
            ds = self._build_dataset(name, sch, doms, loaded.public,
                                     loaded.secret, pg_namespace=ns)
            self.datasets[name] = ds
            self._generations[name] = int(loaded.manifest.get("generation", 1))
        # 旧注册表缺 pg_namespace 时回写真值（迁移后首次以 PG 模式打开）
        if getattr(self, "_registry_needs_rewrite", False):
            self._write_registry()
            self._registry_needs_rewrite = False

    def _build_dataset(self, name: str, sch: Schema,
                       doms: Dict[str, AttributeDomain],
                       public, secret,
                       pg_namespace: Optional[str] = None) -> Dataset:
        """由持久化的公开/可信状态重建数据集（含 Client 的 `k_C`）。

        【Phase 6.2】PG 模式：`public` 里**不含密文**（密文在 PostgreSQL），
        只含 schema / counter_mode / ct_DB / 公钥元数据；
        这里用同一个 `pg_namespace` 重新连上 Host 子进程即可看到全部密文。

        `k_C` 从可信状态里的受限能力恢复（Phase 6.1 起不再由 K0 派生）。
        """
        # ---- 防静默丢数据（Phase 6.2 迁移安全）----
        # 若 public.json 里仍带**完整密文**（旧 JSON 模式），却以 PG 模式打开，
        # 必须确认 PG 目标里**确实已有**这些密文（即已完成迁移）。
        # 否则一旦本进程提交，PG 模式会只用 PG 数据并把 public.json 重写成元数据，
        # 导致旧密文被丢弃 -> **静默丢数据**。这里 fail-closed。
        if self.pg_mode:
            legacy_ct = len(getattr(public.blocks, "_blocks", {}) or {})
            if legacy_ct:
                from dbshield.pg_backend import PgBackend
                _be = PgBackend(self.pg_dsn, namespace=pg_namespace)
                try:
                    _n = _be.stats()["blocks"]
                finally:
                    _be.close()
                if _n == 0:
                    raise LakeError(
                        f"dataset {name!r}: public.json still holds "
                        f"{legacy_ct} ciphertext blocks but PostgreSQL "
                        f"namespace {pg_namespace!r} is EMPTY. Refusing to open "
                        "in PG mode (would silently drop the legacy ciphertext). "
                        "Legacy migration tooling was removed; preserve the source and use the compatible old release to export before reimporting into a new database.")
        host = self._wrap_host(Host(public, f2=secret.f2),
                               pg_namespace=pg_namespace)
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
        return Dataset(name=name, schema=sch, domains=doms, host=host,
                       enclave=encl, client=client, pg_namespace=pg_namespace)

    # ---- 数据集注册 ----
    def create_dataset(self, name: str, *,
                       ts_origin: int = schema_mod.DEFAULT_TS_ORIGIN,
                       table_name: Optional[str] = None,
                       domains: Optional[Mapping[str, AttributeDomain]] = None) -> Dataset:
        """注册新数据集（独立 DBShield 实例 + 独立密钥 + 独立 PG schema）。"""
        if name in self.datasets:
            raise DatasetExists(f"dataset {name!r} already exists")
        if not isinstance(name, str) or not name:
            raise LakeError("dataset name must be a non-empty str")
        table = table_name or f"ocean_{name}"
        sch = reference_schema(ocean_schema(table))
        declared = ocean_domains(ts_origin) if domains is None else dict(domains)
        if set(declared) != set(schema_mod.OCEAN_COLUMNS) or any(
                not isinstance(d, AttributeDomain) or d.column != c for c,d in declared.items()):
            raise ValueError("domains must explicitly declare each ocean column with its matching AttributeDomain")
        doms = reference_domains(declared)
        ns = (self.make_pg_namespace(self.pg_namespace_prefix, name)
              if self.pg_mode else None)
        m = Manager(sch)
        host, encl, client = m.bootstrap(counter_mode="sme", domains=doms)
        # Phase 6.1/6.2：split 模式把 Host 迁移到独立子进程；PG 模式在子进程内连库
        host = self._wrap_host(host, pg_namespace=ns)
        ds = Dataset(name=name, schema=sch, domains=doms, host=host,
                     enclave=encl, client=client, pg_namespace=ns)
        self.datasets[name] = ds
        self._generations[name] = 0
        self._write_registry()
        return ds

    def _write_registry(self) -> None:
        """注册表：只存**非敏感**元数据。

        【安全】PG 的 DSN/口令**绝不写入注册表**（注册表是明文 JSON）；
        只记录每个数据集的 **PG schema 命名空间**，DSN 由运行时配置提供。
        """
        reg = {
            "format_version": LAKE_REGISTRY_VERSION,
            "storage_backend": "postgresql" if self.pg_mode else "memory",
            "datasets": [{
                "name": d.name,
                "table_name": d.schema.table_name,
                # 【Phase 8.1/A3】多客户端表可能没有 ocean 的 timestamp_s 列；
            # 这里不再硬编码该列，缺失时记 0（仅用于 manifest 描述）。
            "ts_origin": (d.domains["timestamp_s"].lo
                          if "timestamp_s" in d.domains else 0),
                "pg_namespace": d.pg_namespace,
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
        return {"root": self.root,
                "generations": dict(self._generations),
                "datasets": {n: d.describe() for n, d in self.datasets.items()}}
