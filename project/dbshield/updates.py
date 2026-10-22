"""DBShield Phase 2 —— 行 Token 与更新载荷的结构定义

【可信侧 Token vs Host 可见载荷（任务一.5）】

    论文 Algorithm 2（SCEMM）：
        UpdateToken(u=(l, v, op)):
            r <-$ {0,1}^lambda            # 新鲜随机行 Token
            u <- H1(r)                    # 存储地址
            e <- (v || op) (+) H2(r)      # 掩码载荷
            return st' = r, utk = (u, e)
        Update(EMM = T_e, utk = (u, e)):  T_e[u] <- e

    关键分工（本模块把它固化成**类型**，而不是靠注释约定）：

    * `RowContent`  —— **可信侧**。含行 Token `r` 与记录明文字段。
                       绝不允许交给 Host，因此它不定义任何"发送给 Host"的方法。
    * `SCEMMAddress` —— 单项：Host 可见地址 `u = H1(r)`。由 r 单向派生，不可反推。
    * `MaskedPayload` —— 单向：Host 可见掩码载荷。由 `SCEMM._xor_stream` 生成，
                        其密钥流来自 H2(r)，Host 没有 r 就无法解除掩码。
    * `HostUpdate`   —— Host 可见的更新请求。**只含 (address, payload, label)**，
                        不含 `r`。Host 拿到它无法解密行数据，也无法自行向别处取行。

    Phase 1 报告 §2.1 指出：SCEMM 的 `update_token()` 返回的字典**同时包含 r
    与 label**，因此"把整个返回字典交给 Host"会泄露 r。本模块用 `HostUpdate`
    与 `TrustedUpdate` 两个类型把这条边界显式化：

        TrustedUpdate(r, HostUpdate)   # Enclave 自己保留 r，只把 HostUpdate 发出去
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Tuple

# 信封版本前缀。更改载荷格式必须同时改它，便于将来识别旧格式。
ENVELOPE_MAGIC = b"DS4"

# 记录内的操作标记（与 SCEMM 的 OP_ADD/OP_DEL 对齐）
OP_ADD = "add"
OP_DEL = "del"


@dataclass(frozen=True)
class SCEMMAddress:
    """Host 可见的 SCEMM 存储地址 u = H1(r)。"""
    u: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.u, bytes) or not self.u:
            raise ValueError("address must be non-empty bytes")


@dataclass(frozen=True)
class MaskedPayload:
    """Host 可见的掩码载荷 e = (encoding(v) || op) (+) H2(r)。"""
    e: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.e, bytes) or not self.e:
            raise ValueError("payload must be non-empty bytes")


@dataclass(frozen=True)
class HostUpdate:
    """发给 Host 的更新请求。**不含行 Token r**（任务一.5 的硬性要求）。

    这里刻意不提供 `r` 属性、也不实现 `__getitem__("r")`，使得"误把 r 发给 Host"
    在类型层面就写不出来。
    """
    address: SCEMMAddress
    payload: MaskedPayload
    label: bytes          # EDB 中的行标签（由 r 经 H1 派生，不泄露 r）

    def __post_init__(self) -> None:
        if not isinstance(self.label, bytes) or not self.label:
            raise ValueError("label must be non-empty bytes")

    def as_host_dict(self) -> Dict[str, bytes]:
        """Host 侧实际持久化的形态：只有 u / e / label。"""
        return {"u": self.address.u, "e": self.payload.e, "label": self.label}


@dataclass(frozen=True)
class RowContent:
    """**可信侧**行内容：行 Token + 明文字段。绝不离开 Enclave/Client 可信域。"""
    row_token: bytes
    fields: Dict[str, int]
    record_id: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.row_token, bytes) or not self.row_token:
            raise ValueError("row_token must be non-empty bytes")
        if not isinstance(self.fields, dict):
            raise TypeError("fields must be a dict")
        for k, v in self.fields.items():
            if not isinstance(k, str):
                raise TypeError("field names must be str")
            if isinstance(v, bool) or not isinstance(v, int):
                raise TypeError(f"field {k!r} must be int, got {type(v).__name__}")


@dataclass(frozen=True)
class TrustedRow:
    """Current-operation identifier/token view, never retained in SecretState.

    record_id is the Client's random r.id; row_token is independently produced
    by SCEMM. After P2, query obtains the token from EDB and r.id from row
    decryption, so no per-row trusted mapping or primary-key ledger is needed.
    """
    record_id: bytes
    row_token: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, bytes) or not self.record_id:
            raise ValueError("record_id must be non-empty bytes")
        if not isinstance(self.row_token, bytes) or not self.row_token:
            raise ValueError("row_token must be non-empty bytes")

    def byte_size(self) -> int:
        """该状态占用的字节数（用于量化可信侧内存规模）。"""
        return len(self.record_id) + len(self.row_token)


@dataclass(frozen=True)
class TrustedUpdate:
    """Enclave 内部保留的一份更新结果。

    两个视图刻意分开：
      * `content`（`RowContent`）—— 含明文字段，**仅用于本次插入流程**，不长期保存；
      * `trusted`（`TrustedRow`）  —— 当前操作的标识/token 视图，不进入长期状态。
    """
    content: RowContent
    host_update: HostUpdate

    @property
    def row_token(self) -> bytes:
        return self.content.row_token

    @property
    def trusted(self) -> "TrustedRow":
        return TrustedRow(record_id=self.content.record_id,
                          row_token=self.content.row_token)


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

    def get(self, u: bytes) -> bytes:
        return self.entries[u]

    def __len__(self) -> int:
        return len(self.entries)
