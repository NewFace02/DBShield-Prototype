"""加密 Lake 的文件存取、记录导入和持久化接口。"""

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
    new_object_id,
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
    "Lake", "Dataset", "ObjectHandle", "new_object_id",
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
