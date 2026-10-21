"""Key containers and legacy derivation helpers.

Current protocol Setup samples each Sigma_T[attribute] independently. F uses
that attribute key and the request's scalar f (or the equivalent recovered [f]);
F2 is a separate constrained PRF keyed by the resulting node key.

K0 belongs to Manager and never enters runtime EnclaveKeys (its compatibility
slot is empty). There is no global K1 in runtime state; Sigma is the sole source
of attribute index keys. sk_db is the existing
symmetric row key; reference [23] encrypts rows before passing them to SCEMM.

The derivation helpers below remain for historical utilities. Their existence
does not make the old dictionary-index or version-ledger path the default.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict

from primitive import crypto

from .codec import encode_id

# 域标记：一旦发布不可更改（改了会导致既存索引与密文全部失效）
_DOMAIN_F1 = b"DBShield-F1"
_DOMAIN_F2 = b"DBShield-F2"
_DOMAIN_COL = b"DBShield-COL"
_DOMAIN_REC = b"DBShield-REC"

KEY_LEN = 32
# crypto.prf 的 out_len 上限为 32（Phase 1 报告已核对），因此派生一律 32B。


@dataclass
class EnclaveKeys:
    """仅存在于 Enclave 的秘密密钥集合（任务二：状态隔离）。

    本对象**不得**被交给 Host 或 Client。Host 侧只需要 SME 的公开注册表
    （见 keys.public_state），那不是秘密。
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


def derive_column_key(K1: bytes, col_id: bytes) -> bytes:
    """Legacy deterministic KDF; current Setup samples Sigma keys independently."""
    if not isinstance(K1, bytes) or len(K1) != KEY_LEN:
        raise ValueError("K1 must be 32 bytes")
    if not isinstance(col_id, bytes):
        raise TypeError("col_id must be bytes")
    return crypto.prf(K1, col_id, out_len=KEY_LEN)


def derive_node_key(K1: bytes, table_id: bytes, col_id: bytes, node_id: bytes) -> bytes:
    """派生 per-(表,属性,节点) 的 F2 密钥 `k^eta`。

    论文 Alg 2 line 32 / Alg 3 line 16（经 Phase 1 audit-paper 渲染页面核对）：

        k^eta <- F(K1, f_T || eta)      其中 f_T = F1(K0, T.id)
        st^eta_c <- F2(k^eta, c)

    注意 `f_T` 是**由 F1 在表标识上求值得到**（`f_T = F1(K0, T.id)`），
    不是对表名做 Hash。本原型的 `table_id` 即由表名经 `encode_id` 构造的标识，
    因此这里以 `table_id` 承担论文 `f_T` 的角色。

    【来源标注】论文要求 `k^eta = F(K1, f_T || eta)`；本函数采用
    `prf(K1, table_id, col_id, node_id)` 作为**工程实现**，因为 Phase 2 的等值
    查询不经过 BRC 节点（见 index.py），`eta` 退化为列与值的组合。等值语义正确，
    但不是论文的完整节点关键词派生。
    """
    if not isinstance(K1, bytes) or len(K1) != KEY_LEN:
        raise ValueError("K1 must be 32 bytes")
    return crypto.prf(K1, table_id, col_id, node_id, out_len=KEY_LEN)


def public_state() -> dict:
    """Host / Client 可见的公开参数。

    Phase 2 没有启用 SME 计数器协议，因此这里**如实返回空**，而不是伪造一个
    已经完成的 SME Setup 结果（任务三明确禁止伪造协议执行结果）。
    """
    from . import sme_counter
    return sme_counter.public_state()
