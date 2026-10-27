"""Key containers and Manager key derivation.

Current protocol Setup samples each Sigma_T[attribute] independently. F uses
that attribute key and the request's scalar f (or the equivalent recovered [f]);
F2 is a separate constrained PRF keyed by the resulting node key.

K0 belongs to Manager and never enters runtime EnclaveKeys (its compatibility
slot is empty). There is no global K1 in runtime state; Sigma is the sole source
of attribute index keys. sk_db is the existing
symmetric row key; reference [23] encrypts rows before passing them to SCEMM.

"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict

from primitive import crypto

# 域标记：一旦发布不可更改（改了会导致既存索引与密文全部失效）
_DOMAIN_F1 = b"DBShield-F1"
_DOMAIN_F2 = b"DBShield-F2"
_DOMAIN_REC = b"DBShield-REC"

KEY_LEN = 32
# crypto.prf 的 out_len 上限为 32（Phase 1 报告已核对），因此派生一律 32B。


@dataclass
class EnclaveKeys:
    """仅存在于 Enclave 的秘密密钥集合（任务二：状态隔离）。

    本对象不得交给 Host 或 Client。Host 只持有 SME 的公开注册表。
    """
    K0: bytes                 # Empty compatibility slot; Manager's K0 is never passed here
    sk_db: bytes              # 行记录加密密钥（AES-256-GCM）
    col_keys: Dict[bytes, bytes] = field(default_factory=dict)
    #: 属性 列ID -> Σ_T[att]（论文 Alg 1 l.8 的 K1）。
    #: **Phase 4.2 起这是 `k^η = F(Σ_T[att], f_T‖η)` 的真正密钥输入**
    #: （此前误用全局 `K1`，见 `Enclave.node_key` 的文档）。

    def column_key(self, col_id: bytes) -> bytes:
        try:
            return self.col_keys[col_id]
        except KeyError:
            raise KeyError(f"no index key for column {col_id!r}; column not in schema")


def derive_role_keys(master: bytes) -> Dict[str, bytes]:
    """从主密钥派生各角色密钥。

    `master` 由 Manager 在 Setup 时生成后即应丢弃（本函数不保存它）。
    """
    if not isinstance(master, bytes) or len(master) != KEY_LEN:
        raise ValueError(f"master key must be {KEY_LEN} bytes")
    return {
        "K0": crypto.prf(master, _DOMAIN_F1, out_len=KEY_LEN),
        "K1": crypto.prf(master, _DOMAIN_F2, out_len=KEY_LEN),
        "sk_db": crypto.prf(master, _DOMAIN_REC, out_len=KEY_LEN),
    }
