"""DBShield Phase 3 —— CPRF 适配层（任务 3.2.1 / 3.2.2）

【本模块解决的问题（题目 3.2.1 明确指出）】
    `primitive/cprf.py` 的 `GGMCPRF` **以整数 `1..L` 为输入**，而论文的 F1 定义在
    **表标识**上、F2 定义在**计数器下标**上。直接拿"普通 HMAC-PRF 的输出"当
    GGM 叶子是错的（Phase 1 报告 D-11 已实测 `crypto.prf(k,x) != cprf.eval_master(k,x)`
    对所有 x 成立）。因此本模块负责：

      1. **表标识 -> 整数** 的固定、可测试的映射（`table_index`）
      2. **F1 输出 -> Z_p** 的固定编码（`f1_to_zp`）
      3. F1 / F2 的**两把独立密钥**（论文 p.6 §V.A / Alg 1 l.2、l.8）
      4. F2 的受限求值与前缀约束（`st^eta_c`、`ck^eta_c`）
      5. 批次模型约束（`c == L` 的兼容处理）

【论文依据（Phase 1 audit-paper 逐条核对）】
    F1 : {0,1}^lambda x {0,1}^nu -> Z_p                （表集合上的 CPRF）
    F2 : {0,1}^kappa  x N        -> {0,1}^lambda       （计数器下标上的 CPRF）
    Alg 1 l.2  : K0 <-$ {0,1}^lambda，只用于 F1
    Alg 1 l.16 : k_C <- F1.Cons(K0, {T'_1.id, ..., T'_{|C|}.id})      集合约束
    Alg 2 l.2  : f = F1.Eval(k_C, T.id)                              客户端求值
    Alg 2 l.32 : k^eta <- F(K1, f_T || eta); st^eta_c <- F2(k^eta, c) 节点密钥
    Alg 3 l.17 : ck^eta_c <- F2.Cons(k^eta, {1, ..., c})             前缀约束
    Alg 4 l.6  : {st^eta_j}_{j in [1,c_i]} from F2.Eval(ck^eta_{c_i}, j) Host 求值

【关键安全要求（题目 3.2.3）】
    * F1 密钥 **不能**用于 F2 —— 两者由**独立**的 CPRF 实例与独立密钥承担；
    * 不同节点的 F2 密钥不能混用 —— `k^eta` 掺入 `eta`；
    * **不得向 Host 发放全域约束密钥** —— `constrain_prefix(c)` 会拒绝 `c == L`
      （Phase 1 报告 D-05：该情形下唯一节点的 seed **就是主密钥本身**）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple, Union

from primitive import crypto
from primitive.cprf import ConstrainedKey, GGMCPRF
from primitive.sme import ECPoint

from .codec import encode_id, encode_int

# 域分离标记（一经发布不可更改）
_DOMAIN_F1_KEY = b"DBShield-F1"      # K0
_DOMAIN_F2_KEY = b"DBShield-F2"      # K1（表属性级）

# 表标识映射的编号空间。论文的 F1 定义域是 {0,1}^nu（表标识字符串），
# GGMCPRF 需要整数编号，因此这里固定一个编号空间。
TABLE_INDEX_BITS = 12                 # 支持 2^12 = 4096 张表
TABLE_INDEX_SPACE = 1 << TABLE_INDEX_BITS

# F2 计数器域。论文 Alg 2 l.43 每轮 P2 对 c 自增 1，Alg 3 l.17 约束 {1..c}。
from .protocol_parameters import COUNTER_BITS, COUNTER_SPACE
MAX_COUNTER = COUNTER_SPACE           # c 的合法上界；c == L 被明确拒绝

# 标量域（Phase 4.2 统一）
# 【Phase 4.2 修正】原先这里是一个**自造的 4000 位素数**，注释却写成
# "secp256k1 的基域素数 p" —— **两者都不对**：
#     * secp256k1 基域素数 p_curve = 2^256 − 2^32 − 977
#       = 0xFFFF...FFFFFEFFFFFC2F（256 位），不是 4000 位；
#     * 论文 §III-C 说的 `p` 是 **群的阶**（"let G be a cyclic group with
#       prime order p"），即 secp256k1 的 ORDER，**不是**基域素数。
#
# 后果（实测）：`f1_to_zp` 可能产出 `>= ORDER` 的值（约 1/256 概率），
# 因此**不能**直接作为 secp256k1 标量送入 SME —— `scalar_to_point` 会静默
# `mod n`，造成 Phase 4.0.1 §2.3 论证过的**回绕歧义**。
#
# 现在统一到 `scalar_field`（唯一真源）：
#     ZP_PRIME := ORDER   （论文的 p = 群阶）
#     f ∈ [0, F_SAFE)     （保证 c_T+1+f < n 恒成立）
from .scalar_field import (          # noqa: E402
    CURRENT_VERSION as SCALAR_DOMAIN_VERSION,
    F_SAFE,
    N as GROUP_ORDER,
    SCALAR_DOMAIN_VERSION as _SDV,
    ZP_PRIME,
    ScalarDomainError,
    check_batch_sum,
    check_f,
    check_scalar,
    check_version,
    derive_f as _derive_f,
    f1_to_zp,
    require_current,
    vector_index_for_f,
)

#: `L`（F2 计数器域）—— 与 `scalar_field` 的 `F_SAFE = n - L` 定义保持一致
_F2_L = COUNTER_SPACE


# 表标识 -> 整数编号（固定、可测试）

class TableNotAuthorized(Exception):
    """该表不在授予的 F1 约束范围内。"""


class UnsupportedTable(Exception):
    """表编号超出固定编号空间。"""


def table_index(table_id: bytes) -> int:
    """表标识 -> GGM 输入域内的整数编号（**固定、可测试**）。

    论文 F1 的定义域是表标识 `{0,1}^nu`，而 `GGMCPRF` 的输入是 `1..L`。
    本函数给出确定映射：

        table_index = 1 + (SHA-256(table_id) mod 2^TABLE_INDEX_BITS)

    为什么用 Hash 而不是枚举序号：表标识是任意字符串，需要映射到固定空间；
    Hash 映射是**确定且无状态**的（同一表永远同一编号），且不需要维护注册表。
    碰撞概率：4096 个 slot，按生日界，即使 100 张表碰撞概率也约 1.2e-1 % 量级，
    真碰撞会导致"表 A 的授权顺带授权表 B"——因此本函数**不做**冲突检测，
    而是由 `TableRegistry` 显式注册并检测冲突（见下）。
    """
    if not isinstance(table_id, bytes) or not table_id:
        raise TypeError("table_id must be non-empty bytes")
    import hashlib
    digest = hashlib.sha256(b"DBShield-TIDX-v1" + table_id).digest()
    return 1 + (int.from_bytes(digest, "big") % TABLE_INDEX_SPACE)


class TableRegistry:
    """显式表编号注册表：把"Hash 编号"固定在 Setup，并**检测编号冲突**。

    题目 3.2.1 要求"定义统一表标识映射"。只用 Hash 会留下"两张表撞同一编号"的
    风险（撞了就意味着 F1 集合授权会顺带授权另一张表）。本注册表在 Setup 时
    探测并**拒绝**冲突，从而保证"一个编号 = 一张表"。
    """

    def __init__(self) -> None:
        self._by_table: Dict[bytes, int] = {}
        self._by_index: Dict[int, bytes] = {}
        self._next = 1

    def register(self, table_id: bytes) -> int:
        if table_id in self._by_table:
            return self._by_table[table_id]
        idx = table_index(table_id)
        # 冲突时线性探测下一个可用编号，保证"一编号一表"
        while idx in self._by_index:
            idx = idx % TABLE_INDEX_SPACE + 1
        if idx >= 1 + TABLE_INDEX_SPACE:
            raise UnsupportedTable("table index space exhausted")
        self._by_table[table_id] = idx
        self._by_index[idx] = table_id
        return idx

    def index_of(self, table_id: bytes) -> int:
        try:
            return self._by_table[table_id]
        except KeyError:
            raise TableNotAuthorized(f"table {table_id!r} is not registered") from None

    def __len__(self) -> int:
        return len(self._by_table)

    def snapshot(self) -> Dict[bytes, int]:
        return dict(self._by_table)


# F1 输出 -> Z_p（**已统一到 `scalar_field`**，此处不再重复定义）
# Phase 4.2：`f1_to_zp` 的定义已移入 `dbshield/scalar_field.py`（唯一真源），
# 并在本模块顶部 import。原实现（自造 4000 位素数取模）已删除，
# 原因是它与论文 §III-C 的 `p = 群阶` 不一致，且可能产出 `>= n` 的值。
#
# 规范化映射请用 `scalar_field.derive_f(leaf)`（输出落在 `[0, F_SAFE)`）。


# F1 / F2 主密钥（两把独立密钥）

def derive_f1_key(master: bytes) -> bytes:
    """派生 F1 主密钥 K0（论文 Alg 1 l.2）。"""
    return crypto.prf(master, _DOMAIN_F1_KEY, out_len=32)


def derive_f2_key(master: bytes) -> bytes:
    """派生 F2 主密钥 K1（论文 Alg 1 l.8 的 Sigma_T[att]）。"""
    return crypto.prf(master, _DOMAIN_F2_KEY, out_len=32)


# F1：集合约束

@dataclass(frozen=True)
class F1Capability:
    """客户端持有的 **F1 受限密钥** `k_C`（论文 Alg 1 l.16）。

    它只包含被授权表编号对应的 GGM 子树种子；持有者可以对这些表求 F1，
    **不能**对未授权表求值，也**不能**恢复 K0。
    """
    ck: ConstrainedKey
    registry_snapshot: Dict[bytes, int]     # 便于审计：授权了哪些表
    _instance_token: int                    # 用于防止跨实例误用（见 __post_init__）

    def authorized_table_ids(self) -> Tuple[bytes, ...]:
        return tuple(sorted(self.registry_snapshot.keys()))


class F1:
    """F1 角色（表集合上的 CPRF）。**独立实例 + 独立密钥**。"""

    KEY_SCOPE = "F1"

    def __init__(self, L: int = TABLE_INDEX_SPACE) -> None:
        if L != TABLE_INDEX_SPACE:
            raise ValueError(
                f"F1 domain is fixed at 2^{TABLE_INDEX_BITS} ({TABLE_INDEX_SPACE}) "
                "to match the table-index encoding"
            )
        self._prf = GGMCPRF(L)
        self._L = L

    def keygen(self) -> bytes:
        """生成 F1 主密钥 K0（论文 Alg 1 l.2）。"""
        return self._prf.keygen()

    def eval(self, K0: bytes, table_id: bytes, registry: TableRegistry) -> int:
        """`F1.Eval(K0, T.id)` -> `f ∈ [0, F_SAFE)`（论文 Alg 2 l.2 / Alg 3 l.3）。

        【Phase 4.2 修正】返回值的域从"自造 4000 位素数取模"改为
        **论文一致的 `Z_n` 下的安全子区间 `[0, F_SAFE)`**：

            f = int(GGM 叶子) mod F_SAFE,   F_SAFE = n − L

        这样保证 `c_T + 1 + f < n` 对一切合法 (c_T, f) 成立，
        `f` 可直接作为 secp256k1 标量送入 SME，**永不回绕**。
        """
        idx = registry.index_of(table_id)
        leaf = self._prf.eval_master(K0, idx)
        return _derive_f(leaf)

    def constrain(self, K0: bytes, table_ids: Iterable[bytes],
                  registry: TableRegistry) -> F1Capability:
        """`k_C <- F1.Cons(K0, {T'.id, ...})`（论文 Alg 1 l.16）。

        只把被授权表的编号交给 GGM 做集合约束，因此受限密钥**不含**未授权表的
        叶子，持有者无法对它们求值。
        """
        ids = list(table_ids)
        if not ids:
            raise ValueError("authorized table set must not be empty")
        indices = [registry.index_of(t) for t in ids]
        ck = self._prf.constrain_set(K0, indices)
        return F1Capability(ck=ck, registry_snapshot={t: registry.index_of(t) for t in ids},
                            _instance_token=id(self))

    def eval_constrained(self, k_C: F1Capability, table_id: bytes,
                         registry: TableRegistry) -> int:
        """客户端用受限密钥求 F1（论文 Alg 2 l.2）。未授权表 -> TableNotAuthorized。

        返回值域与 `eval` **完全一致**（`[0, F_SAFE)`）—— 这是受 F1 约束的
        语义前提：受限求值必须与主密钥求值给出**同一个整数**。
        """
        if not isinstance(k_C, F1Capability) or k_C._instance_token != id(self):
            raise TableNotAuthorized(
                "F1 capability was not issued by this F1 instance "
                "(F1 and F2 capabilities are not interchangeable)"
            )
        if table_id not in k_C.registry_snapshot:
            raise TableNotAuthorized(
                f"table {table_id!r} is not in the capability's authorized set"
            )
        idx = registry.index_of(table_id)
        leaf = self._prf.eval(k_C.ck, idx)
        if leaf is None:
            raise TableNotAuthorized(f"F1 constrained evaluation returned None for {table_id!r}")
        return _derive_f(leaf)

    def export_capability(self, capability):
        """Encode an issued Client credential; never export K0 or another k_C."""
        if capability._instance_token != id(self):
            raise TableNotAuthorized("credential belongs to a different F1 instance")
        return {"domain_size": capability.ck.domain_size,
                "nodes": [[n.lo,n.hi,n.seed.hex()] for n in capability.ck.nodes],
                "registry": {t.hex():i for t,i in capability.registry_snapshot.items()}}

    def import_capability(self, document, registry):
        """Load a Manager-issued credential, binding a local F1 evaluator.

        Origin authentication belongs to credential delivery/session bootstrap.
        Object id is a local misuse check, never network authentication.
        """
        from primitive.cprf import ConstrainedKey, ConstrainedNode
        if document.get("domain_size") != self._L:
            raise ValueError("credential domain mismatch")
        authorized = {bytes.fromhex(t):i for t,i in document["registry"].items()}
        if not authorized or any(registry.index_of(t) != i for t,i in authorized.items()):
            raise ValueError("credential table registry mismatch")
        nodes = tuple(ConstrainedNode(int(lo),int(hi),bytes.fromhex(seed)) for lo,hi,seed in document['nodes'])
        previous = -1
        for n in nodes:
            width = n.hi-n.lo+1
            if width < 1 or width & (width-1) or n.lo % width or n.lo <= previous or n.hi >= self._L or len(n.seed) != 32:
                raise ValueError("noncanonical constrained node")
            previous = n.hi
        if any(not any(n.lo <= i-1 <= n.hi for n in nodes) for i in authorized.values()):
            raise ValueError("credential does not cover its authorized tables")
        if any(any(n.lo <= i-1 <= n.hi for n in nodes) and t not in authorized for t,i in registry.snapshot().items()):
            raise ValueError("credential covers an undeclared table")
        ck = ConstrainedKey(self._L,nodes,tuple(n.lo for n in nodes))
        return F1Capability(ck,authorized,id(self))


# F2：计数器下标上的 CPRF + 前缀约束

@dataclass(frozen=True)
class F2PrefixCapability:
    """发给 Host 的 **F2 前缀受限密钥** `ck^eta_c`（论文 Alg 3 l.17）。

    只覆盖 `{1, ..., c}`；Host 无法求值未来轮次 `c+1, c+2, ...`。
    """
    ck: ConstrainedKey
    c: int
    domain_size: int
    _instance_token: int


class F2:
    """F2 角色（计数器下标上的 CPRF）。**独立实例 + 独立密钥**。"""

    KEY_SCOPE = "F2"

    def __init__(self, L: int = COUNTER_SPACE) -> None:
        if not isinstance(L, int) or isinstance(L, bool):
            raise TypeError("L must be int")
        if L < 2 or (L & (L - 1)) != 0:
            raise ValueError("L must be a power of two and >= 2")
        self._prf = GGMCPRF(L)
        self._L = L

    @property
    def L(self) -> int:
        return self._L

    def keygen(self) -> bytes:
        """生成 F2 主密钥 K1（论文 Alg 1 l.8）。"""
        return self._prf.keygen()

    # ---- 节点密钥 k^eta = F(K1, f_T || eta)（论文 Alg 2 l.32） ----
    def node_key(self, K1: bytes, f_T: int, eta: bytes) -> bytes:
        """`k^eta = F(K1, f_T || eta)`。

        Args:
            K1:  F2 主密钥（表属性级秘密）
            f_T: F1 在该表上的输出（Z_p 元素），论文的 per-table salt
            eta: 规范化 BRC 节点编码（`dbshield.index.node_id`）

        实现：`k^eta = prf(K1, f_T, eta)`。
        **为什么不是 GGM 求值**：`k^eta` 在论文里是"用于实例化 F2 的密钥"，
        而不是某个 GGM 叶子；用 HMAC-PRF 从 (K1, f_T, eta) 派生一把独立子密钥，
        与论文语义一致（不同的 (f_T, eta) 得到不可区分的独立密钥）。
        `crypto.prf` 在此**只作 KDF**，绝不当作 GGM 叶子使用
        （Phase 1 报告 D-11：两者输出实测不等，混用会静默产生不同标签）。
        """
        if not isinstance(K1, bytes) or len(K1) != 32:
            raise ValueError("K1 must be 32 bytes")
        if not isinstance(f_T, int) or isinstance(f_T, bool):
            raise TypeError("f_T must be int (result of f1_to_zp)")
        if not isinstance(eta, bytes) or not eta:
            raise TypeError("eta must be non-empty bytes")
        if not 0 <= f_T < ZP_PRIME:
            raise ValueError("f_T must belong to Z_p")
        return self.node_key_from_point(K1, ECPoint.from_scalar(f_T), eta)

    def node_key_from_point(self, K1: bytes, f_point: Union[bytes, ECPoint], eta: bytes) -> bytes:
        """Evaluate the same F on the SME-recovered [f], without a discrete log.

        Concrete F(K,(z,eta)) = PRF(K, canonical([z]), encode(eta)).
        The scalar-to-point map is injective on Z_p. Query still carries scalar
        f; P1 obtains [f] from SME. No expected-f table or new wire witness.
        """
        if not isinstance(K1, bytes) or len(K1) != 32:
            raise ValueError("K1 must be 32 bytes")
        if not isinstance(eta, bytes) or not eta:
            raise TypeError("eta must be non-empty bytes")
        point = f_point if isinstance(f_point, ECPoint) else ECPoint.from_bytes(f_point)
        return crypto.prf(K1, point.to_bytes(), eta, out_len=32)

    # ---- st^eta_c = F2(k^eta, c)（论文 Alg 2 l.32） ----
    def state(self, k_eta: bytes, c: int) -> bytes:
        """节点在轮次 c 的历史状态 `st^eta_c`。

        实现：把 `k^eta` 作为 **GGM 主密钥**，在输入 `c` 上求值。
        这样 `st^eta_c` 天然具备受限性质：
            * 持有 `k^eta` 者可以对**任意** c 求值（Enclave 侧）；
            * 持有前缀受限密钥者只能对 `1..c_bound` 求值（Host 侧）。
        """
        self._check_k_eta(k_eta)
        self._check_c(c, allow_zero=False)
        leaf = self._prf.eval_master(k_eta, c)
        return leaf

    def states(self, keys, c):
        """Same F2 and counter for each independently derived node key."""
        self._check_c(c, allow_zero=False)
        return self._prf.eval_master_many(keys, c)

    # ---- ck^eta_c = F2.Cons(k^eta, {1..c})（论文 Alg 3 l.17） ----
    def constrain_prefix(self, k_eta: bytes, c: int) -> F2PrefixCapability:
        """生成发给 Host 的前缀受限密钥。

        **`c == L` 会被拒绝**（题目 3.2.3 明确要求，且 Phase 1 报告 D-05 实测：
        该情形下 `cover` 退化为整棵树、唯一节点的 seed **就是主密钥**，
        等于把 F2 根密钥交给 Host）。
        """
        self._check_k_eta(k_eta)
        self._check_c(c, allow_zero=True)
        if c == 0:
            raise ValueError(
                "c=0 covers no completed batch; Phase 3's first batch uses c=1 "
                "(refusing to issue an empty prefix capability)"
            )
        if c >= self._L:
            raise ValueError(
                f"refusing to issue a full-domain capability (c={c}, L={self._L}): "
                "it would hand the F2 root key to the host (Phase 1 finding D-05)"
            )
        ck = self._prf.constrain_prefix(k_eta, c)
        return F2PrefixCapability(ck=ck, c=c,
                                  domain_size=self._L, _instance_token=id(self))

    # ---- Host 侧：用受限密钥求历史状态（论文 Alg 4 l.6） ----
    def eval_constrained(self, cap: F2PrefixCapability, c: int) -> bytes:
        """`F2.Eval(ck^eta_c, j)`：Host 用受限密钥求轮次 j 的状态。

        未授权（j 超出 `{1..cap.c}`）时返回 `None` —— 调用方必须据此拒绝，
        不得把 `None` 当作合法状态。
        """
        self._check_capability(cap)
        if not isinstance(c, int) or isinstance(c, bool):
            raise TypeError("c must be int")
        if not 1 <= c <= self._L:
            return None
        return self._prf.eval(cap.ck, c)

    def eval_constrained_window(self, cap: F2PrefixCapability, first: int, last: int) -> List[bytes]:
        """Return the same states as Eval(last), ..., Eval(first), within the capability."""
        self._check_capability(cap)
        if last > cap.c:
            raise ValueError("state outside constrained capability")
        return self._prf.eval_window(cap.ck, first, last)

    def _check_capability(self, cap: F2PrefixCapability) -> None:
        if not isinstance(cap, F2PrefixCapability) or cap._instance_token != id(self):
            raise TableNotAuthorized(
                "F2 capability was not issued by this F2 instance "
                "(F1 and F2 capabilities are not interchangeable)"
            )
        if cap.domain_size != self._L:
            raise ValueError("capability domain size mismatch")

    # ---- 校验 ----
    def _check_k_eta(self, k_eta: bytes) -> None:
        if not isinstance(k_eta, bytes) or len(k_eta) != 32:
            raise ValueError("k^eta must be 32 bytes")

    def _check_c(self, c: int, allow_zero: bool) -> None:
        if not isinstance(c, int) or isinstance(c, bool):
            raise TypeError("counter c must be int")
        lo = 0 if allow_zero else 1
        if not lo <= c < self._L:
            raise ValueError(f"counter c={c} outside [{lo},{self._L})")
