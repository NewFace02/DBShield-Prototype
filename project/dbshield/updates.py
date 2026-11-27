"""Trusted row state and the SCEMM address and payload sent in P2."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Mapping

# 信封版本前缀。更改载荷格式必须同时改它，便于将来识别旧格式。
ENVELOPE_MAGIC = b"DS4"
TEXT_ENVELOPE_MAGIC = b"DS5"

@dataclass(frozen=True)
class HostUpdate:
    """The SCEMM storage address and masked row payload for Host."""

    u: bytes
    e: bytes


@dataclass(frozen=True)
class RowContent:
    """**可信侧**行内容：行 Token + 明文字段。绝不离开 Enclave/Client 可信域。"""
    row_token: bytes
    fields: Dict[str, int | str]

    def __post_init__(self) -> None:
        if not isinstance(self.row_token, bytes) or not self.row_token:
            raise ValueError("row_token must be non-empty bytes")
        if not isinstance(self.fields, dict):
            raise TypeError("fields must be a dict")
        for k, v in self.fields.items():
            if not isinstance(k, str):
                raise TypeError("field names must be str")
            if isinstance(v, bool) or not isinstance(v, (int, str)):
                raise TypeError(f"field {k!r} must be int or str, got {type(v).__name__}")


@dataclass(frozen=True)
class TrustedUpdate:
    """Enclave 的批内明文与单独发给 Host 的掩码载荷。"""
    content: RowContent
    host_update: HostUpdate

    @property
    def row_token(self) -> bytes:
        return self.content.row_token


@dataclass
class EDB:
    """加密数据库的逻辑容器（Host 侧）：行标签 -> 不透明信封。

    只存密文与不透明标签，不含明文、不含密钥、不含行 Token。
    """
    rows: Dict[bytes, bytes] = field(default_factory=dict)

    def put(self, label: bytes, envelope: bytes) -> None:
        self.rows[label] = envelope

    def get(self, label: bytes) -> bytes:
        return self.rows[label]

    def get_many(self, labels) -> Dict[bytes, bytes]:
        return {lbl: self.rows[lbl] for lbl in labels if lbl in self.rows}

    def __len__(self) -> int:
        return len(self.rows)


@dataclass
class EMM:
    """加密多映射（Host 侧）：SCEMM 地址 u -> 掩码载荷 e。

    Phase 2 直接使用原语 `SCEMM` 的 `_Te` 语义，但把存储与 SCEMM 对象分开，
    使 Host 只持有数据、不持有任何密钥派生逻辑。
    """
    entries: Dict[bytes, bytes] = field(default_factory=dict)

    def put(self, u: bytes, e: bytes) -> None:
        self.entries[u] = e

    def put_many(self, updates: Mapping[bytes, bytes]) -> None:
        self.entries.update(updates)

    def get_many(self, addresses) -> Dict[bytes, bytes]:
        return {u: self.entries[u] for u in addresses if u in self.entries}

    def get(self, u: bytes) -> bytes:
        return self.entries[u]

    def __len__(self) -> int:
        return len(self.entries)
