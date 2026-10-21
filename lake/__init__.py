"""Phase 5 —— 海洋加密数据湖

本包把已完成的 DBShield（Phase 4.4：P1/P2 动态更新 + 真实 SME 密文计数器）
应用到**海洋观测数据管理**场景，提供：

    lake.ingest(dataset, metadata, files)     导入元数据 + 原始文件（真实 P1/P2）
    lake.query(dataset, column, operator, …)  真实密态查询（EDB Block）
    lake.get_object(dataset, object_id)       授权解密读取原始文件
    lake.commit() / lake.close()              持久化与正常退出

模块划分：

    lake/schema.py      海洋元数据 Schema、整数编码与严格校验（拒绝浮点/越界）
    lake/blobstore.py   原始文件的**分块认证加密**存储 + 存储后端抽象
    lake/persist.py     DBShield 状态的持久化（公开密文层 / 口令保护的受信层）
    lake/lake.py        端到端高级接口（数据集注册、导入、查询、取回、恢复）

**不改变** DBShield 的任何密码学语义或密文格式；本包只做适配与存储。

> ⚠️ **安全边界**：当前是**软件模拟 TEE**。`trusted.bin` 由口令派生的
> AES-256-GCM 保护，但**不是** SGX sealing；也不防恶意 Host 的状态回滚
> （没有外部单调计数器/远程认证）。
"""

from __future__ import annotations

from .blobstore import (
    BlobCorrupted,
    BlobKeyError,
    BlobNotFound,
    BlobStore,
    BlobStoreError,
    LocalFileBlobStore,
    decrypt_bytes,
    decrypt_to_file,
    derive_file_key,
    encrypt_bytes,
    encrypt_to_file,
)
from .lake import (
    OBJECT_ID_SCHEME,
    AssociationError,
    Dataset,
    DatasetExists,
    DatasetNotFound,
    Lake,
    LakeError,
    ObjectAccessDenied,
    ObjectHandle,
    legacy_object_id,
    new_object_id,
    plaintext_sha256,
)
from .persist import (
    LoadedLake,
    PersistError,
    StateAuthError,
    StateCorrupted,
    load_lake,
    save_lake,
)
from .schema import (
    OCEAN_COLUMNS,
    OCEAN_PRIMARY_KEY,
    MetadataError,
    ocean_domains,
    ocean_schema,
    validate_metadata,
)
from .rows import ROW_COLUMN, reference_schema, reference_domains

__all__ = [
    # 高级接口
    "Lake", "Dataset", "ObjectHandle", "make_object_id",
    # 异常
    "LakeError", "DatasetNotFound", "DatasetExists", "AssociationError",
    "MetadataError",
    # Schema / 编码
    "ocean_schema", "ocean_domains", "validate_metadata",
    "OCEAN_COLUMNS", "OCEAN_PRIMARY_KEY",
    # 原始文件加密存储
    "BlobStore", "LocalFileBlobStore", "BlobStoreError", "BlobNotFound",
    "BlobCorrupted", "BlobKeyError", "derive_file_key",
    "encrypt_bytes", "encrypt_to_file", "decrypt_bytes", "decrypt_to_file",
    # 持久化
    "save_lake", "load_lake", "LoadedLake", "PersistError",
    "StateCorrupted", "StateAuthError",
]


def self_check() -> dict:
    """本包各层的自检汇总（供测试/环境验证引用）。"""
    from . import blobstore as _b
    from . import schema as _s
    return {
        "schema": _s.self_check(),
        "blobstore": _b.self_check(),
    }
