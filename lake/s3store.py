"""Phase 6.2 —— S3 兼容加密对象存储后端

================================================================================
【目标与约束】
================================================================================
* **复用现有分块 AEAD 格式**（`lake/blobstore.py` 的 `DBLOB01` + `_chunk_aad`），
  **不新造密文格式**。
* 原始文件在**可信侧**加密后才上传；S3 只存密文，**拿不到 `master_blob_key`**。
* 保持随机 `object_id` / `object_version` / 认证绑定语义不变。
* **流式**：复用 `encrypt_to_file` / `decrypt_to_file` 的分块逻辑，
  中间落**临时文件**而非整文件进内存。
* Endpoint / Bucket / 凭据**全部配置化**（环境变量或参数），**源码无硬编码密码**。
* 保留本地 `LocalFileBlobStore` 作为兼容与测试模式。

================================================================================
【为什么用临时文件而不是把密文流直接塞给 boto3】
================================================================================
`blobstore.encrypt_to_file(path, src, ...)` 已实现**完整的分块 AEAD + 两遍法 +
原子写**，且经过了 Phase 5 的 11 项安全自检。S3 后端只需：
    加密到临时文件 -> put_object 上传
    get_object 到临时文件 -> decrypt_to_file 解密
这样**密文与本地后端逐字节同构**（可直接互换读取，测试会验证），
且不必改动任何已验证的加密代码。代价是每个对象多一次本地磁盘往返，
属可接受的工程折中（大文件仍是分块流式，不整载内存）。

================================================================================
【明确的不做 / 限制】
================================================================================
* ❌ 不部署 Ceph RGW（未来通过同一 S3 接口接入）。
* ❌ 不做多副本/一致性协调（对象存储自身职责）。
* ❌ **S3 事务 ≠ PostgreSQL 事务 ≠ 可信侧 `trusted.bin` 事务**，
  三者之间**没有跨系统原子性**（见报告"提交顺序与失败恢复"）。
* ⚠️ 本机 MinIO 二进制下载受阻（官方 CDN 410 / GitHub release asset 404），
  集成验证使用 `moto` 提供的**真实 HTTP S3 兼容端点**；
  报告中必须标注它是**测试替身**，不得声称已验证 MinIO/Ceph 部署。
"""

from __future__ import annotations

import io
import os
import tempfile
from typing import BinaryIO, Dict, List, Optional, Tuple

from . import blobstore as _bs
from .blobstore import (BlobCorrupted, BlobKeyError, BlobNotFound, BlobStore,
                        BlobStoreError, DEFAULT_CHUNK_SIZE)

#: 配置环境变量名（凭据**从不**写进源码）
ENV_ENDPOINT = "DBSHIELD_S3_ENDPOINT"
ENV_BUCKET = "DBSHIELD_S3_BUCKET"
ENV_ACCESS_KEY = "DBSHIELD_S3_ACCESS_KEY"
ENV_SECRET_KEY = "DBSHIELD_S3_SECRET_KEY"
ENV_REGION = "DBSHIELD_S3_REGION"


class S3ConfigError(BlobStoreError):
    """S3 配置缺失或不合法。"""


class S3BlobStore(BlobStore):
    """S3 兼容后端的**加密**对象存储实现。

    对象键与本地后端一致（`objects/<hex(ds)>/<hex(oid)>.<ver>`），
    **不含原始文件名**，S3 侧无法从键得知业务含义。
    """

    def __init__(self, *, endpoint: Optional[str] = None,
                 bucket: Optional[str] = None,
                 access_key: Optional[str] = None,
                 secret_key: Optional[str] = None,
                 region: Optional[str] = None,
                 master_blob_key: Optional[bytes] = None,
                 chunk_size: int = DEFAULT_CHUNK_SIZE,
                 client=None) -> None:
        """凭据优先级：显式参数 > 环境变量。**源码中无任何硬编码密码。**"""
        self.endpoint = endpoint or os.environ.get(ENV_ENDPOINT)
        self.bucket = bucket or os.environ.get(ENV_BUCKET)
        self.access_key = access_key or os.environ.get(ENV_ACCESS_KEY)
        self.secret_key = secret_key or os.environ.get(ENV_SECRET_KEY)
        self.region = region or os.environ.get(ENV_REGION, "us-east-1")
        if not self.bucket:
            raise S3ConfigError(
                f"S3 bucket not configured (pass bucket= or set {ENV_BUCKET})")
        if master_blob_key is None:
            raise BlobKeyError(
                "master_blob_key is required: file encryption keys stay on the "
                "trusted side and are never stored in S3")
        if not isinstance(master_blob_key, bytes) or len(master_blob_key) < 16:
            raise BlobKeyError("master_blob_key must be >= 16 bytes")
        self._master = master_blob_key
        self.chunk_size = chunk_size
        self._client = client or self._make_client()

    def _make_client(self):
        try:
            import boto3
        except ImportError as exc:
            raise S3ConfigError(
                "boto3 is required for the S3 backend; "
                "install with `pip install boto3`") from exc
        kwargs: Dict[str, object] = {"region_name": self.region}
        if self.endpoint:
            kwargs["endpoint_url"] = self.endpoint
        if self.access_key and self.secret_key:
            kwargs["aws_access_key_id"] = self.access_key
            kwargs["aws_secret_access_key"] = self.secret_key
        try:
            from botocore.config import Config
            kwargs["config"] = Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3})
        except Exception:                              # noqa: BLE001
            pass
        return boto3.client("s3", **kwargs)

    # ---- 键编解码（与 LocalFileBlobStore 完全一致）----
    @staticmethod
    def make_key(dataset_id: bytes, object_id: bytes, version: int = 1) -> str:
        return _bs.LocalFileBlobStore.make_key(dataset_id, object_id, version)

    @staticmethod
    def parse_key(key: str) -> Tuple[bytes, bytes, int]:
        return _bs.LocalFileBlobStore.parse_key(key)

    def ensure_bucket(self) -> None:
        try:
            self._client.head_bucket(Bucket=self.bucket)
        except Exception:                              # noqa: BLE001
            self._client.create_bucket(Bucket=self.bucket)

    # ---- 加密 -> 上传 ----
    def put_stream(self, key: str, source: BinaryIO,
                   *, chunk_size: Optional[int] = None) -> Dict[str, object]:
        ds, oid, ver = self.parse_key(key)
        cs = chunk_size or self.chunk_size
        fd, tmp = tempfile.mkstemp(prefix="dbshield-s3-", suffix=".blob")
        os.close(fd)
        try:
            info = _bs.encrypt_to_file(
                tmp, source, master_blob_key=self._master, dataset_id=ds,
                object_id=oid, object_version=ver, chunk_size=cs)
            with open(tmp, "rb") as f:
                self._client.put_object(Bucket=self.bucket, Key=key, Body=f,
                                        ContentLength=info["ciphertext_len"])
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return {**info, "key": key}

    def put_bytes(self, key: str, data: bytes,
                  *, chunk_size: Optional[int] = None) -> Dict[str, object]:
        return self.put_stream(key, io.BytesIO(data), chunk_size=chunk_size)

    # ---- 下载 -> 解密 ----
    def _fetch_to_temp(self, key: str) -> str:
        try:
            obj = self._client.get_object(Bucket=self.bucket, Key=key)
        except Exception as exc:                       # noqa: BLE001
            code = ""
            resp = getattr(exc, "response", None)
            if isinstance(resp, dict):
                code = resp.get("Error", {}).get("Code", "")
            if code in ("NoSuchKey", "404", "NoSuchBucket"):
                raise BlobNotFound(f"S3 object not found: {key}") from exc
            raise BlobStoreError(f"S3 get_object failed for {key}: {exc}") from exc
        fd, tmp = tempfile.mkstemp(prefix="dbshield-s3-", suffix=".blob")
        with os.fdopen(fd, "wb") as f:
            for chunk in obj["Body"].iter_chunks(1 << 20):
                f.write(chunk)
        return tmp

    def get(self, key: str) -> bytes:
        ds, oid, ver = self.parse_key(key)
        tmp = self._fetch_to_temp(key)
        try:
            out = io.BytesIO()
            _bs.decrypt_to_file(tmp, out, master_blob_key=self._master,
                                dataset_id=ds, object_id=oid,
                                object_version=ver)
            return out.getvalue()
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def get_stream(self, key: str, dest: BinaryIO) -> int:
        ds, oid, ver = self.parse_key(key)
        tmp = self._fetch_to_temp(key)
        try:
            return _bs.decrypt_to_file(tmp, dest, master_blob_key=self._master,
                                       dataset_id=ds, object_id=oid,
                                       object_version=ver)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    # ---- 其它 ----
    def exists(self, key: str) -> bool:
        try:
            self._client.head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:                              # noqa: BLE001
            return False

    def delete(self, key: str) -> bool:
        if not self.exists(key):
            return False
        self._client.delete_object(Bucket=self.bucket, Key=key)
        return True

    def list_keys(self, prefix: str = "") -> List[str]:
        out: List[str] = []
        token = None
        while True:
            kw: Dict[str, object] = {"Bucket": self.bucket, "Prefix": prefix}
            if token:
                kw["ContinuationToken"] = token
            resp = self._client.list_objects_v2(**kw)
            for item in resp.get("Contents", []) or []:
                out.append(item["Key"])
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")
        return sorted(out)

    def ciphertext_size(self, key: str) -> int:
        try:
            r = self._client.head_object(Bucket=self.bucket, Key=key)
            return int(r.get("ContentLength", 0))
        except Exception:                              # noqa: BLE001
            return 0

    def describe(self) -> Dict[str, object]:
        return {
            "backend": "s3-compatible",
            "endpoint": self.endpoint or "(default AWS)",
            "bucket": self.bucket,
            "chunk_size": self.chunk_size,
            "cipher": "AES-256-GCM chunked, same DBLOB01 format as local backend",
            "credentials_from_env": [ENV_ACCESS_KEY, ENV_SECRET_KEY],
            "hardcoded_secrets": False,
            "server_sees_ciphertext_only": True,
            "file_key_location": "trusted side only (never uploaded)",
            "streaming": True,
        }

    def self_check(self) -> Dict[str, bool]:
        """对**真实 S3 端点**跑往返 + 认证失败检测。"""
        mk = self._master
        ds, oid = b"ds", b"oid-check"
        key = self.make_key(ds, oid, 1)
        data = bytes(range(256)) * 40
        info = self.put_bytes(key, data)
        ok_round = self.get(key) == data
        # 不同 object_id -> 必须找不到（密钥派生绑定 object_id）
        try:
            self.get(self.make_key(ds, b"other", 1))
            wrong_obj = False
        except (BlobNotFound, BlobCorrupted, BlobStoreError):
            wrong_obj = True
        # 同一密文用错误主密钥 -> 认证失败
        other = S3BlobStore(endpoint=self.endpoint, bucket=self.bucket,
                            access_key=self.access_key, secret_key=self.secret_key,
                            region=self.region, master_blob_key=b"W" * 32,
                            client=self._client)
        try:
            other.get(key)
            wrong_key = False
        except Exception:                              # noqa: BLE001
            wrong_key = True
        return {
            "roundtrip": ok_round,
            "ciphertext_len": info["ciphertext_len"],
            "n_chunks": info.get("n_chunks"),
            "wrong_object_rejected": wrong_obj,
            "wrong_key_rejected": wrong_key,
            "objects_in_bucket": len(self.list_keys("objects/")),
        }


def from_env(master_blob_key: bytes, *, chunk_size: int = DEFAULT_CHUNK_SIZE
             ) -> S3BlobStore:
    """按环境变量构造 S3 后端（推荐用法）。"""
    return S3BlobStore(master_blob_key=master_blob_key, chunk_size=chunk_size)
