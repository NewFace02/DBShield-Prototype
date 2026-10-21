"""Phase 5 —— 海洋原始文件的**分块认证加密存储**（本地文件系统版）

================================================================================
【安全目标】
================================================================================
1. **认证加密**：复用 `primitive.crypto` 的 AES-256-GCM（`sym_encrypt/decrypt`），
   **不自己设计加密算法**。
2. **文件密钥与 DBShield 密钥严格分离**：
       文件密钥 = HKDF(master_blob_key, dataset_id ‖ object_id ‖ object_version)
   其中 `master_blob_key` 是**数据湖独立主密钥**，与 `K0`（F1）/`K1`（F2）/
   `sk_DB`（行加密）/ SME 槽位私钥**无任何派生关系**。
   这样即使 DBShield 某把密钥泄露，也不会直接解开原始文件（反之亦然）。
3. **分块/流式**：不把整个大文件读进内存，按 `chunk_size` 分块加解密。
4. **块顺序、完整性、对象边界、总长度均受认证**（见下）。
5. **对象标识不暴露原始文件名**：路径用 `hex(object_id)`，不含原始文件名。

================================================================================
【分块格式与认证上下文（这是本模块最关键的安全设计）】
================================================================================
文件布局：

    MAGIC(8) ‖ version(1) ‖ total_len(8, BE) ‖ chunk_size(4, BE) ‖
    n_chunks(4, BE) ‖ [chunk_0] ‖ [chunk_1] ‖ … ‖ [chunk_{n-1}]

每个 chunk 是 `crypto.sym_encrypt(file_key, plaintext_slice, aad=chunk_aad)`，
即自带 `AG1` 前缀 + 随机 nonce + 密文 + 16 字节 tag。

    chunk_aad = MAGIC ‖ version ‖ dataset_id ‖ object_id ‖ object_version(4) ‖
                total_len(8) ‖ chunk_size(4) ‖ n_chunks(4) ‖
                chunk_index(4) ‖ is_last(1)

**认证了哪些攻击**（逐条对照任务书第四节要求）：

| 攻击 | 如何被检测 |
|---|---|
| 块重排（swap chunk i / j） | `chunk_index` 在 AAD 中，且块长固定（除末块），解密后 tag 失配 |
| 截断（删掉末尾块） | `n_chunks` 与 `total_len` 在**每个**块的 AAD 中；且文件级校验块数 |
| 块内篡改 | AEAD tag |
| 跨对象替换（拿 A 的块当 B 的） | `dataset_id`/`object_id`/`object_version` 在 AAD 中 |
| 跨版本替换（旧版本冒充新版本） | `object_version` 在 AAD 中 |
| 头部篡改 | 头部字段**全部**进入每个块的 AAD；改任一项则所有块 tag 失配 |
| 长度欺骗（少报 total_len） | 末块 `is_last=1`，且块数与 `n_chunks` 必须一致；末块长度隐含校验 |

**注意**：仅"每块各自加密"是**不够**的 —— 上面的 `chunk_index`/`n_chunks`/
`total_len`/`object_id` 进 AAD 才是防重排与防截断的关键。本模块正是这样做的。

================================================================================
【明确不做】
================================================================================
* 不实现 MinIO / S3：`BlobStore` 是抽象基类，`LocalFileBlobStore` 是本地实现，
  未来可替换后端而不改上层。
* 不做密钥轮换（留后续）。
* **不是 SGX sealing**：`master_blob_key` 在软件内存/受保护文件里，
  不抵御恶意 Host 的内存读取或状态回滚。
"""

from __future__ import annotations

import hashlib
import os
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import BinaryIO, Dict, Iterator, Optional, Tuple

from primitive import crypto

#: 文件格式魔数与版本（**一旦发布不可更改**，改了旧文件就读不出来）
BLOB_MAGIC = b"DBLOB01"
BLOB_VERSION = 1

#: 头部长度：MAGIC(8) + version(1) + total_len(8) + chunk_size(4) + n_chunks(4)
HEADER_LEN = len(BLOB_MAGIC) + 1 + 8 + 4 + 4

#: 默认块大小：1 MiB（大文件流式处理；小块用于测试）
DEFAULT_CHUNK_SIZE = 1 << 20
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 1 << 26


class BlobStoreError(RuntimeError):
    """存储层错误基类。"""


class BlobNotFound(BlobStoreError):
    """对象不存在。**必须显式报错，不得静默返回空/伪造内容。**"""


class BlobCorrupted(BlobStoreError):
    """认证失败/格式损坏/块缺失/重排/截断 —— 一律拒绝解密。"""


class BlobKeyError(BlobStoreError):
    """文件密钥错误或与对象身份不匹配。"""


# ==========================================================================
# 文件密钥派生（**与 DBShield 密钥完全分离**）
# ==========================================================================

def derive_file_key(master_blob_key: bytes, dataset_id: bytes,
                    object_id: bytes, object_version: int) -> bytes:
    """`file_key = HKDF(master_blob_key, dataset_id ‖ object_id ‖ object_version)`。

    **不依赖** DBShield 的 `K0`/`K1`/`sk_DB`/SME 密钥 —— 这是刻意的密钥分离。
    用 `crypto.prf`（HMAC 域分离）实现，输出 32 字节 AES-256 密钥。
    """
    if not isinstance(master_blob_key, bytes) or len(master_blob_key) < 16:
        raise BlobKeyError("master_blob_key must be >= 16 bytes")
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise BlobKeyError("dataset_id must be non-empty bytes")
    if not isinstance(object_id, bytes) or not object_id:
        raise BlobKeyError("object_id must be non-empty bytes")
    if isinstance(object_version, bool) or not isinstance(object_version, int):
        raise BlobKeyError("object_version must be int")
    if object_version < 1:
        raise BlobKeyError("object_version must be >= 1")
    return crypto.prf(master_blob_key, b"DBShield-LAKE-FILEKEY-v1",
                      dataset_id, object_id,
                      struct.pack(">I", object_version), out_len=32)


# ==========================================================================
# 分块 AEAD
# ==========================================================================

def _header(total_len: int, chunk_size: int, n_chunks: int) -> bytes:
    return (BLOB_MAGIC + bytes([BLOB_VERSION])
            + struct.pack(">QII", total_len, chunk_size, n_chunks))


def _chunk_aad(dataset_id: bytes, object_id: bytes, object_version: int,
               total_len: int, chunk_size: int, n_chunks: int,
               index: int, is_last: bool) -> bytes:
    """每个块的认证上下文 —— 绑定**全部**身份与结构信息。

    这是防重排、防截断、防跨对象替换的核心：任何一个字段被改，
    该块（以及后续所有块）的 tag 都会失配。
    """
    return (BLOB_MAGIC + bytes([BLOB_VERSION])
            + dataset_id + object_id
            + struct.pack(">I", object_version)
            + struct.pack(">QII", total_len, chunk_size, n_chunks)
            + struct.pack(">I", index)
            + (b"\x01" if is_last else b"\x00"))


def encrypt_to_file(path: str, source: BinaryIO, *, master_blob_key: bytes,
                    dataset_id: bytes, object_id: bytes,
                    object_version: int = 1,
                    chunk_size: int = DEFAULT_CHUNK_SIZE) -> Dict[str, object]:
    """**流式**加密写入：从 `source` 逐块读、逐块加密、逐块写。

    采用**两遍法**：第一遍统计 `total_len`/`n_chunks`，第二遍按已知头部逐块加密。
    之所以必须两遍，是因为 `total_len` 与 `n_chunks` 必须进入**每个块**的 AAD
    （否则无法检测截断/重排），而它们在读到末尾前未知。

    Returns:
        `{"total_len", "n_chunks", "chunk_size", "ciphertext_len"}`。
    """
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise BlobStoreError(
            f"chunk_size must be in [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]")
    return _encrypt_two_pass(path, source, master_blob_key, dataset_id,
                             object_id, object_version, chunk_size)


def _encrypt_two_pass(path: str, source: BinaryIO, master_blob_key: bytes,
                      dataset_id: bytes, object_id: bytes,
                      object_version: int, chunk_size: int) -> Dict[str, object]:
    """**两遍法**加密：第一遍只统计总长，第二遍按已知 header 逐块加密。

    为什么两遍：`total_len` 与 `n_chunks` 必须写进**每个块**的 AAD
    （否则无法检测截断），而它们在读到末尾前是未知的。
    两遍法保证 AAD 一致且实现简单可审计；代价是需要可 seek 或重读输入。
    若 source 不可 seek，调用方应先落临时明文文件或改用 `encrypt_bytes`。
    """
    file_key = derive_file_key(master_blob_key, dataset_id, object_id,
                               object_version)
    # 第一遍：统计
    total_len = 0
    n_chunks = 0
    start = source.tell() if source.seekable() else None
    while True:
        chunk = source.read(chunk_size)
        if not chunk:
            break
        total_len += len(chunk)
        n_chunks += 1
    if start is not None:
        source.seek(start)

    header = _header(total_len, chunk_size, n_chunks)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    ct_len = HEADER_LEN
    try:
        with open(tmp, "wb") as out:
            out.write(header)
            idx = 0
            while True:
                chunk = source.read(chunk_size)
                if not chunk:
                    break
                is_last = (idx == n_chunks - 1)
                aad = _chunk_aad(dataset_id, object_id, object_version,
                                 total_len, chunk_size, n_chunks, idx, is_last)
                blob = crypto.sym_encrypt(file_key, chunk, aad=aad)
                out.write(blob)
                ct_len += len(blob)
                idx += 1
            assert idx == n_chunks, f"chunk count drift: {idx} != {n_chunks}"
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)          # 原子替换
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return {"total_len": total_len, "n_chunks": n_chunks,
            "chunk_size": chunk_size, "ciphertext_len": ct_len}


def encrypt_bytes(path: str, data: bytes, *, master_blob_key: bytes,
                  dataset_id: bytes, object_id: bytes,
                  object_version: int = 1,
                  chunk_size: int = DEFAULT_CHUNK_SIZE) -> Dict[str, object]:
    """对小/中数据的内存版本（内部用 `io.BytesIO` 走同一路径，保证格式一致）。"""
    import io
    return _encrypt_two_pass(path, io.BytesIO(data), master_blob_key,
                             dataset_id, object_id, object_version, chunk_size)


def _read_header(blob: BinaryIO) -> Tuple[int, int, int]:
    head = blob.read(HEADER_LEN)
    if len(head) != HEADER_LEN:
        raise BlobCorrupted("file too short to contain a header")
    if head[:len(BLOB_MAGIC)] != BLOB_MAGIC:
        raise BlobCorrupted("bad magic (not a DBShield lake blob)")
    ver = head[len(BLOB_MAGIC)]
    if ver != BLOB_VERSION:
        raise BlobCorrupted(
            f"unsupported blob version {ver} (expected {BLOB_VERSION})")
    total_len, chunk_size, n_chunks = struct.unpack(
        ">QII", head[len(BLOB_MAGIC) + 1:])
    if n_chunks == 0:
        if total_len != 0:
            raise BlobCorrupted("inconsistent header: 0 chunks but nonzero length")
    elif total_len == 0:
        raise BlobCorrupted("inconsistent header: nonzero chunks but zero length")
    if n_chunks and (n_chunks - 1) * chunk_size >= total_len:
        raise BlobCorrupted("inconsistent header: chunk count vs length")
    return total_len, chunk_size, n_chunks


def decrypt_to_file(path: str, dest: BinaryIO, *, master_blob_key: bytes,
                    dataset_id: bytes, object_id: bytes,
                    object_version: int = 1) -> int:
    """**流式**认证解密到 `dest`，返回明文字节数。

    Raises:
        BlobNotFound / BlobCorrupted / BlobKeyError
    """
    if not os.path.isfile(path):
        raise BlobNotFound(f"object blob not found: {path}")
    file_key = derive_file_key(master_blob_key, dataset_id, object_id,
                               object_version)
    written = 0
    with open(path, "rb") as blob:
        total_len, chunk_size, n_chunks = _read_header(blob)
        for idx in range(n_chunks):
            # 块长：除末块外恒为固定密文长；末块按剩余长度读
            remaining_ct = os.fstat(blob.fileno()).st_size - blob.tell()
            is_last = (idx == n_chunks - 1)
            if is_last:
                chunk_ct = blob.read()
            else:
                # 非末块的密文长度：明文 chunk_size + AG1 开销(3+12+16)=31
                chunk_ct = blob.read(chunk_size + 31)
            if not chunk_ct:
                raise BlobCorrupted(f"missing chunk {idx}/{n_chunks} (truncated)")
            aad = _chunk_aad(dataset_id, object_id, object_version,
                             total_len, chunk_size, n_chunks, idx, is_last)
            try:
                pt = crypto.sym_decrypt(file_key, chunk_ct, aad=aad)
            except Exception as exc:                    # noqa: BLE001
                raise BlobCorrupted(
                    f"chunk {idx} authentication failed "
                    f"(corrupted, reordered, or wrong object/version): {exc}"
                ) from exc
            dest.write(pt)
            written += len(pt)
        trailing = blob.read(1)
        if trailing:
            raise BlobCorrupted("unexpected trailing bytes after last chunk")
    if written != total_len:
        raise BlobCorrupted(
            f"length mismatch: header claims {total_len}, decrypted {written} "
            "(truncation or header tampering detected)")
    return written


def decrypt_bytes(path: str, *, master_blob_key: bytes, dataset_id: bytes,
                  object_id: bytes, object_version: int = 1) -> bytes:
    import io
    buf = io.BytesIO()
    decrypt_to_file(path, buf, master_blob_key=master_blob_key,
                    dataset_id=dataset_id, object_id=object_id,
                    object_version=object_version)
    return buf.getvalue()


def blob_digest(path: str) -> str:
    """密文文件的 SHA-256（用于完整性核对/测试，**不是**密码学认证）。"""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ==========================================================================
# 存储后端抽象
# ==========================================================================

class BlobStore(ABC):
    """存储后端抽象：未来可换成 S3/MinIO，**不改上层语义**。"""

    @abstractmethod
    def put_stream(self, key: str, source: BinaryIO) -> Dict[str, object]:
        """把 `source` 的**明文**加密后写入 `key`。"""

    @abstractmethod
    def get(self, key: str) -> bytes:
        """读取并解密 `key` 的完整明文。"""

    @abstractmethod
    def get_stream(self, key: str, dest: BinaryIO) -> int:
        """流式解密到 `dest`。"""

    @abstractmethod
    def exists(self, key: str) -> bool: ...

    @abstractmethod
    def delete(self, key: str) -> bool: ...

    @abstractmethod
    def list_keys(self, prefix: str = "") -> list: ...


class LocalFileBlobStore(BlobStore):
    """本地文件系统实现。

    对象键形如 `objects/<hex(dataset_id)>/<hex(object_id)>.<version>` ——
    **不含原始文件名**，因此 Host 无法从路径得知业务含义。
    """

    def __init__(self, root: str, master_blob_key: bytes,
                 chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        self.root = os.path.abspath(root)
        if not isinstance(master_blob_key, bytes) or len(master_blob_key) < 16:
            raise BlobKeyError("master_blob_key must be >= 16 bytes")
        self._master = master_blob_key
        self.chunk_size = chunk_size
        os.makedirs(self.root, exist_ok=True)

    # ---- 键编解码 ----
    @staticmethod
    def make_key(dataset_id: bytes, object_id: bytes, version: int = 1) -> str:
        if not dataset_id or not object_id:
            raise BlobStoreError("dataset_id and object_id must be non-empty")
        return f"objects/{dataset_id.hex()}/{object_id.hex()}.{int(version)}"

    @staticmethod
    def parse_key(key: str) -> Tuple[bytes, bytes, int]:
        if not key.startswith("objects/"):
            raise BlobStoreError(f"bad object key {key!r}")
        parts = key.split("/")
        if len(parts) != 3:
            raise BlobStoreError(f"bad object key {key!r}")
        ds = bytes.fromhex(parts[1])
        oid_hex, ver = parts[2].rsplit(".", 1)
        return ds, bytes.fromhex(oid_hex), int(ver)

    def _path(self, key: str) -> str:
        # 防目录穿越：只允许 objects/xx/yy.n 形式
        if ".." in key or key.startswith("/") or "\\" in key:
            raise BlobStoreError(f"unsafe key {key!r}")
        ds, oid, ver = self.parse_key(key)
        return os.path.join(self.root, "objects", ds.hex(), f"{oid.hex()}.{ver}")

    # ---- 接口实现 ----
    def put_stream(self, key: str, source: BinaryIO,
                   *, chunk_size: Optional[int] = None) -> Dict[str, object]:
        ds, oid, ver = self.parse_key(key)
        return encrypt_to_file(self._path(key), source,
                               master_blob_key=self._master,
                               dataset_id=ds, object_id=oid, object_version=ver,
                               chunk_size=chunk_size or self.chunk_size)

    def put_bytes(self, key: str, data: bytes,
                  *, chunk_size: Optional[int] = None) -> Dict[str, object]:
        ds, oid, ver = self.parse_key(key)
        return encrypt_bytes(self._path(key), data,
                             master_blob_key=self._master,
                             dataset_id=ds, object_id=oid, object_version=ver,
                             chunk_size=chunk_size or self.chunk_size)

    def get(self, key: str) -> bytes:
        ds, oid, ver = self.parse_key(key)
        return decrypt_bytes(self._path(key), master_blob_key=self._master,
                             dataset_id=ds, object_id=oid, object_version=ver)

    def get_stream(self, key: str, dest: BinaryIO) -> int:
        ds, oid, ver = self.parse_key(key)
        return decrypt_to_file(self._path(key), dest,
                               master_blob_key=self._master,
                               dataset_id=ds, object_id=oid,
                               object_version=ver)

    def exists(self, key: str) -> bool:
        return os.path.isfile(self._path(key))

    def delete(self, key: str) -> bool:
        p = self._path(key)
        if os.path.isfile(p):
            os.unlink(p)
            return True
        return False

    def list_keys(self, prefix: str = "") -> list:
        out = []
        base = os.path.join(self.root, "objects")
        if not os.path.isdir(base):
            return out
        for ds_hex in sorted(os.listdir(base)):
            d = os.path.join(base, ds_hex)
            if not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                key = f"objects/{ds_hex}/{fn}"
                if key.startswith(prefix):
                    out.append(key)
        return out

    def ciphertext_size(self, key: str) -> int:
        p = self._path(key)
        return os.path.getsize(p) if os.path.isfile(p) else 0

    def describe(self) -> Dict[str, object]:
        return {
            "backend": "local-filesystem",
            "root": self.root,
            "chunk_size": self.chunk_size,
            "cipher": "AES-256-GCM (primitive.crypto AG1)",
            "key_separation": "master_blob_key is independent of K0/K1/sk_DB/SME keys",
            "path_hides_original_filename": True,
            "streaming": True,
        }


def self_check() -> Dict[str, bool]:
    """分块 AEAD 的关键安全性质（用内存临时目录，不污染仓库）。"""
    import io
    import tempfile

    mk = b"K" * 32
    ds = b"dataset-A"
    oid = b"obj-1"

    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "a.blob")
        data = bytes(range(256)) * 40          # 10240 B
        info = encrypt_bytes(p, data, master_blob_key=mk, dataset_id=ds,
                             object_id=oid, chunk_size=1024)
        ok_roundtrip = decrypt_bytes(p, master_blob_key=mk, dataset_id=ds,
                                     object_id=oid) == data
        # 篡改
        raw = bytearray(open(p, "rb").read())
        raw[-5] ^= 0xFF
        p2 = os.path.join(td, "b.blob")
        open(p2, "wb").write(bytes(raw))
        tampered_rejected = _raises(BlobCorrupted, decrypt_bytes, p2,
                                    master_blob_key=mk, dataset_id=ds,
                                    object_id=oid)
        # 错误对象 ID
        wrong_oid = _raises(BlobCorrupted, decrypt_bytes, p,
                            master_blob_key=mk, dataset_id=ds,
                            object_id=b"obj-2")
        # 错误版本
        wrong_ver = _raises(BlobCorrupted, decrypt_bytes, p,
                            master_blob_key=mk, dataset_id=ds,
                            object_id=oid, object_version=2)
        # 错误密钥
        wrong_key = _raises(BlobCorrupted, decrypt_bytes, p,
                            master_blob_key=b"Z" * 32, dataset_id=ds,
                            object_id=oid)
        # 截断（删掉最后 200 字节）
        p3 = os.path.join(td, "c.blob")
        open(p3, "wb").write(bytes(raw[:len(raw) - 200]))
        truncated_rejected = _raises(BlobCorrupted, decrypt_bytes, p3,
                                     master_blob_key=mk, dataset_id=ds,
                                     object_id=oid)
        # 空文件
        p4 = os.path.join(td, "d.blob")
        encrypt_bytes(p4, b"", master_blob_key=mk, dataset_id=ds, object_id=oid)
        empty_ok = decrypt_bytes(p4, master_blob_key=mk, dataset_id=ds,
                                 object_id=oid) == b""
        # 大文件流式（不一次性载入）
        p5 = os.path.join(td, "e.blob")
        big = b"\xAB" * (3 * DEFAULT_CHUNK_SIZE + 123)
        encrypt_bytes(p5, big, master_blob_key=mk, dataset_id=ds,
                      object_id=b"big", chunk_size=DEFAULT_CHUNK_SIZE)
        big_ok = decrypt_bytes(p5, master_blob_key=mk, dataset_id=ds,
                               object_id=b"big") == big
        # 文件密钥与 DBShield 密钥无关（不同输入 -> 不同输出）
        k1 = derive_file_key(mk, ds, oid, 1)
        k2 = derive_file_key(mk, ds, oid, 2)
        sep = k1 != k2 and len(k1) == 32

        # 重排：交换两个等长块（用 2 块文件构造）
        p6 = os.path.join(td, "f.blob")
        encrypt_bytes(p6, b"A" * 1024 + b"B" * 1024, master_blob_key=mk,
                      dataset_id=ds, object_id=b"swap", chunk_size=1024)
        body = open(p6, "rb").read()
        head = body[:HEADER_LEN]
        rest = body[HEADER_LEN:]
        # 两个块等长（明文 1024 + 31 开销）
        clen = 1024 + 31
        blk0, blk1 = rest[:clen], rest[clen:]
        p7 = os.path.join(td, "g.blob")
        open(p7, "wb").write(head + blk1 + blk0)
        reorder_rejected = _raises(BlobCorrupted, decrypt_bytes, p7,
                                   master_blob_key=mk, dataset_id=ds,
                                   object_id=b"swap")

    return {
        "roundtrip": ok_roundtrip,
        "tamper_rejected": tampered_rejected,
        "wrong_object_id_rejected": wrong_oid,
        "wrong_version_rejected": wrong_ver,
        "wrong_key_rejected": wrong_key,
        "truncation_rejected": truncated_rejected,
        "reorder_rejected": reorder_rejected,
        "empty_file_ok": empty_ok,
        "large_file_streaming_ok": big_ok,
        "file_key_separated_by_version": sep,
        "n_chunks_recorded": info["n_chunks"] == 10,
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:                                  # noqa: BLE001
        return False
    return False
