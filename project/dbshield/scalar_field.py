"""DBShield Phase 4.2 —— F1/SME 标量域统一（**数学常数的唯一真源**）

================================================================================
【本模块解决的问题】
================================================================================
Phase 1–4.1.3 里，`cprf_adapter.ZP_PRIME` 是一个**自造的 4000 位素数**，
而 SME 用的是 secp256k1（群阶 **n = ORDER，256 位**）。这造成两个后果：

    1. `ZP_PRIME > n` -> `F1.Eval` 的输出 `f` **可能是 256 位且 ≥ n**，
       因此**不能**直接当作 secp256k1 的标量（`scalar_to_point(f)` 会静默 `mod n`）；
    2. 论文说 `f ∈ Z_p`，其中 `p` **是群阶**（论文 §III-C：
       "let G be a cyclic group with prime order p"）。自造 4000 位素数
       与论文的定义**不一致**。

================================================================================
【论文依据（逐条核对，渲染页）】
================================================================================
    §III-C：“Following DSE [14], let G be a cyclic group with **prime order p**
             and [1] be its generator. For a, b ∈ Z_p, [x] denotes the element
             in G corresponding to x with generator [1]. Thus, we can denote
             group operations as [x] + [y] = [x + y] and [xy] = y · [x].”
    TABLE II：`[x]` — “Element in group G (**of order p**) with logarithm x”.
    Primitives (p.6)：“F₁ : {0,1}^λ × {0,1}^ν → **Z_p**”、“F₂ : {0,1}^κ × ℕ → {0,1}^λ”.
    Alg 2 l.2：`M = {0, …, 1+f, …, 0}`；l.10：`f = [m_T] − [c_T] − [1]`；
    Alg 2 l.45：`cr ← cr + [ρ′]`。

**推论（本模块的核心）**：论文的 `p` **就是群阶**。本项目用 secp256k1，
因此 `p := n := ORDER`。**这才是与论文一致的定义。**

**论文沉默之处（必须自己定并文档化）**：
    * 论文从不写 `[1+f]`（它写 `M = {0,…,1+f,…,0}` 与 `f = [m_T]−[c_T]−[1]`）；
    * 论文不给具体曲线、不给 `p` 的位长、不给"是否对 `p` 取模"的约定；
    * 论文不给字节级"整数 -> 标量"的编码。
    —— 以上均属**工程选择**，不能引用论文作为依据。

================================================================================
【两个数论事实（决定本模块的全部设计）】
================================================================================
设 `n = ORDER`（secp256k1 群阶，素数，256 位）。

事实 1：**`2^256 mod n` 很小**
        `2^256 − n = 0x14551231950B75FC4402DA1732FC9BEBF` ≈ 4.3e38
        即 `2^256 = n + δ`，`δ/n ≈ 2^-128`。
    -> 直接用 256 位整串 `mod n` 的**统计偏置 ≤ 2^-128**，可忽略
       （远小于任何密码学安全裕度）。**无需拒绝采样。**

事实 2：**`[f]` 与 `[f mod n]` 是同一个群元素**
        `[x]` 表示"离散对数为 x 的群元素"；若 `x ≡ y (mod n)`，则 `[x] = [y]`？
        **不是** —— `[x]` 只在 `x ∈ Z_n` 时良定义。对 `x ≥ n`，`[x]` 本身无定义；
        但 `scalar_to_point` 会做 `mod n`，于是 `[f]` 与 `[f mod n]` 被静默等同。
    -> 这正是**必须显式拒绝越界**的原因：越界输入被隐式 `mod n` 接受后，
       在 P1 的 `[1+f]` 与 Enclave 的核对之间会造成**不可区分的回绕歧义**
       （Phase 4.0.1 §2.3 已论证：`c_T=L−1` 且 `f=n−1` 时
        `c_T+1+f = n+65535 ≡ 65535`，与"小 f 未回绕"不可区分）。

================================================================================
【回绕边界的推导（F_SAFE 的来历）】
================================================================================
SME 侧的算术链（论文 Alg 2）：
    Client:  M 的 T 槽放  1 + f
    Host:    ct_DB (= [c_T]) 与 delta 密文相加  ->  [c_T + 1 + f]
    Enclave: 核对  [c_T + 1 + f] == 解密所得的群元素，并由此得 f

要让**"是否发生 mod n 回绕"这件事本身没有歧义**，必须保证
    **c_T + 1 + f < n**   对**一切合法** (c_T, f) 成立。

已知 `c_T ≤ L − 1`（F2 计数器域上界，见 `L` 的定义）。取
    **F_SAFE := n − L**,  并约束  **0 ≤ f < F_SAFE**
则
    c_T + 1 + f ≤ (L − 1) + 1 + (F_SAFE − 1) = L + F_SAFE − 1 = n − 1 < n  ∎

即**永不回绕**，`f` 与群元素之间是**双射**，无需猜测"是否加过 n"。
此推导与 Phase 4.0.1 §2.3 的实验结论一致（当时遍历 `c_T ∈ {0,1,65535}` ×
`f ∈ {0,1,F_SAFE−1}` 验证成立）。

================================================================================
【统计分布与安全强度（如实说明，不宣称完全均匀）】
================================================================================
    f = int(leaf256) mod F_SAFE,  leaf256 ← F1 的 256 位输出（GGM 叶子）

    * **不是对完整 [0, n) 的均匀分布**：`f` 被限制在 `[0, F_SAFE)`，
      `F_SAFE = n − L` 比 `n` 小 `L = 2^32`；
    * 相对损失：`L / n ≈ 2^32 / 2^256 = 2^-224` —— **可忽略**；
    * 取模偏置：`int(leaf) < 2^256`，`2^256 = n + δ`，`δ/n ≈ 2^-128`，
      故 `mod F_SAFE` 的偏置同样**可忽略**；
    * 输出空间仍接近 256 位；这不等同于底层群的安全强度。
    * **不得**声称"完全均匀"：严格说是"在 `[0, F_SAFE)` 上近似均匀"。

    另：`F1` 本身是 **GGM 受限 PRF**，其安全性来自 GGM 树（长度 `L_F1 = 2^12`），
    与 `F_SAFE` 的大小无关；`F_SAFE` 只影响 `f` 的取值范围，不影响 PRF 强度。
"""

from __future__ import annotations

from typing import Dict, Tuple

from primitive.sme import ORDER

# ==========================================================================
# 群阶与标量域（唯一真源）
# ==========================================================================

#: secp256k1 的**群阶**（素数，256 位）。论文 §III-C 的 `p` 就是它。
N = ORDER

#: 与论文 `Z_p` 一致的标量域上界。**取代** 自造的 4000 位 `ZP_PRIME`。
ZP_PRIME = N

#: `f` 的安全上界：保证 `c_T + 1 + f < n` 恒成立（推导见模块文档）。
#: `L` 从无依赖的共享参数模块导入，避免各层常量漂移。
from .protocol_parameters import COUNTER_SPACE as _L
F_SAFE = N - _L

#: 标量域的合法区间（半开）：`[0, N)`；`f` 的合法区间：`[0, F_SAFE)`
SCALAR_MIN, SCALAR_MAX = 0, N - 1
F_MIN, F_MAX = 0, F_SAFE - 1


class ScalarDomainError(ValueError):
    """标量越界 / 类型非法。

    **必须显式抛出**，不允许被隐式 `mod n` 静默接受
    （那会造成回绕歧义，见模块文档"事实 2"）。
    """


class WraparoundError(ScalarDomainError):
    """`c_T + 1 + f` 会达到或超过群阶 `n` —— 一律拒绝。"""


# ==========================================================================
# 校验与映射
# ==========================================================================

def check_scalar(x: int, *, name: str = "scalar") -> int:
    """校验 `x` 是合法标量（`0 <= x < N`），否则抛 `ScalarDomainError`。

    明确拒绝：`bool`（`True` 不是 1）、`float`、负数、`>= N`。
    """
    if isinstance(x, bool) or not isinstance(x, int):
        raise ScalarDomainError(
            f"{name} must be int (not bool/float), got {type(x).__name__}"
        )
    if x < SCALAR_MIN or x > SCALAR_MAX:
        raise ScalarDomainError(
            f"{name}={x} outside [0, N) where N=ORDER is the secp256k1 group order; "
            "refusing implicit mod n (which would create wraparound ambiguity)"
        )
    return x


def check_f(f: int) -> int:
    """校验 `f` 落在 `[0, F_SAFE)`。"""
    if isinstance(f, bool) or not isinstance(f, int):
        raise ScalarDomainError(f"f must be int (not bool/float), got {type(f).__name__}")
    if f < F_MIN or f > F_MAX:
        raise ScalarDomainError(
            f"f={f} outside [0, F_SAFE) with F_SAFE = n - L = {F_SAFE}; "
            "f must be < F_SAFE so that c_T + 1 + f < n for every legal c_T"
        )
    return f


def check_batch_sum(f: int, c_T: int) -> int:
    """校验 `c_T + 1 + f < n`，返回该和；否则抛 `WraparoundError`。

    这是"防回绕"的**唯一判定点**：所有进入 SME 的批次都必须过这一关。
    """
    check_f(f)
    if isinstance(c_T, bool) or not isinstance(c_T, int):
        raise ScalarDomainError(f"c_T must be int, got {type(c_T).__name__}")
    if c_T < 0:
        raise ScalarDomainError(f"c_T must be >= 0, got {c_T}")
    if c_T > _L - 1:
        raise ScalarDomainError(
            f"c_T={c_T} exceeds the F2 counter bound L-1={_L - 1}"
        )
    total = c_T + 1 + f
    if total >= N:
        # 按定义不可能到达（因为 f < F_SAFE）；保留为**纵深防御**：
        # 若将来有人改动 F_SAFE 或 c_T 上界，这里会立刻失败而不是静默回绕。
        raise WraparoundError(
            f"c_T + 1 + f = {total} >= n = {N}: wraparound would make "
            "the SME slot element ambiguous; refusing"
        )
    return total


def f1_to_zp(leaf: bytes, p: int = ZP_PRIME) -> int:
    """F1 的字节输出 -> `Z_p` 元素（`p := n := ORDER`，与论文 §III-C 一致）。

        映射：`int(leaf, big-endian) mod p`

    **论文没有规定这个映射**（论文只给值域 `Z_p`），因此本映射是**工程选择**，
    在此文档化以保证可复现与可测试。

    与旧实现（4000 位 `ZP_PRIME`）的区别：现在 `p = n`（256 位），
    因此输出**必然** `< n`，可以直接作为 secp256k1 标量使用。

    注意：`f1_to_zp` 只保证落在 `[0, p)`；**不保证**落在 `[0, F_SAFE)`。
    进入 SME 之前必须再经 `check_f`（见 `derive_f`）。
    """
    if not isinstance(leaf, bytes) or not leaf:
        raise TypeError("leaf must be non-empty bytes")
    if isinstance(p, bool) or not isinstance(p, int) or p <= 1:
        raise ScalarDomainError("p must be an int > 1")
    return int.from_bytes(leaf, "big") % p


def derive_f(leaf: bytes) -> int:
    """**规范的 F1 输出 -> f 映射**（唯一入口）：`f = int(leaf) mod F_SAFE`。

    保证返回值满足 `0 <= f < F_SAFE`，因此**永不回绕**（配合 `check_batch_sum`）。

    这是 Phase 4.2 定义的**规范形式**；`f_c` / `f_expected` 等中间量
    **必须**都用本函数的结果，不得各自再做一次取模（避免编码不一致）。
    """
    if not isinstance(leaf, bytes) or not leaf:
        raise TypeError("leaf must be non-empty bytes")
    return int.from_bytes(leaf, "big") % F_SAFE


def vector_index_for_f(f: int) -> int:
    """`M` 向量中该槽要放的值：`1 + f`（论文 Alg 2 l.2 的 `1+f`）。

    校验 `1 + f < N`（必然成立，因为 `f < F_SAFE ≤ n − 1`）。
    """
    check_f(f)
    v = 1 + f
    if v >= N:
        raise ScalarDomainError(f"1 + f = {v} >= n; impossible for f < F_SAFE")
    return v


# ==========================================================================
# 协议版本（任务 4：旧密文兼容）
# ==========================================================================

#: 标量域协议版本。
#:   v1 —— Phase 1–4.1.3：`ZP_PRIME` 为自造 4000 位素数（与论文不一致）
#:   v2 —— Phase 4.2：`p := n := ORDER`，`f` 限制在 `[0, F_SAFE)`（与论文一致）
SCALAR_DOMAIN_VERSION = 3

#: 各版本的域参数（供迁移与拒绝逻辑使用）
VERSION_SPECS: Dict[int, Dict[str, object]] = {
    3: {
        "name": "secp256k1-order-counter32",
        "p_bits": N.bit_length(),
        "consistent_with_paper": True,
        "f_from_leaf_mod_n": True,
        "note": "32-bit F2 counter domain; F_SAFE = n - 2^32. Rebuild old indexes explicitly.",
    },
    1: {
        "name": "legacy-4000bit",
        "p_bits": 4000,
        "consistent_with_paper": False,
        "f_from_leaf_mod_n": False,
        "note": "Phase 1–4.1.3：ZP_PRIME 为自造 4000 位素数，f 可能 >= n，"
                "不能直接作为 secp256k1 标量。**与论文 §III-C 不一致。**",
    },
    2: {
        "name": "secp256k1-order",
        "p_bits": N.bit_length(),
        "consistent_with_paper": True,
        "f_from_leaf_mod_n": True,
        "note": "Phase 4.2：p := n := ORDER，f ∈ [0, F_SAFE)，c_T+1+f < n 恒成立。",
    },
}

#: 当前版本
CURRENT_VERSION = SCALAR_DOMAIN_VERSION


class ProtocolVersionMismatch(RuntimeError):
    """同一索引混用了不同协议的版本 —— 一律拒绝，不静默降级。"""


def check_version(version: int, *, where: str = "index") -> int:
    """校验协议版本已知且可用；未知版本 -> `ProtocolVersionMismatch`。"""
    if version not in VERSION_SPECS:
        raise ProtocolVersionMismatch(
            f"{where}: unknown scalar-domain protocol version {version!r}; "
            f"known versions: {sorted(VERSION_SPECS)}"
        )
    return version


class VersionStamp:
    """**索引/数据集的标量域版本印记**（Phase 4.2 任务 4.2/4.3）。

    作用：把"这份索引是用哪个标量域协议生成的"显式记下来，
    从而**在写入与查询前**就能发现版本混用，而不是等查询返回空结果才发现。

    【为什么必须显式记】
        `f` 的域变了 -> `k^η` 变 -> `st^η_c` 变 -> **EDB Block 地址全变**。
        把 v1 写入的块与 v2 的块放在同一个 BlockStore 里，两边都"合法"，
        但互相**永远查不到对方的数据** —— 这是**静默**的灾难。
        因此必须：① 印记版本；② 不匹配即拒绝。

    【本阶段不实现】
        * 不做跨版本自动迁移（需全量重建索引，见报告 §5）；
        * 不做"同一 Store 内多版本共存"（那需要按版本分区，属后续阶段）。
    """

    __slots__ = ("version", "spec")

    def __init__(self, version: int = CURRENT_VERSION) -> None:
        self.version = check_version(version, where="VersionStamp")
        self.spec = VERSION_SPECS[self.version]

    def as_dict(self) -> Dict[str, object]:
        return {
            "scalar_domain_version": self.version,
            "name": self.spec["name"],
            "p_bits": self.spec["p_bits"],
            "consistent_with_paper": self.spec["consistent_with_paper"],
            "n": hex(N) if self.version in (2, 3) else None,
            "F_SAFE": hex(N - (1 << 16)) if self.version == 2 else (hex(F_SAFE) if self.version == 3 else None),
            "L": (1 << 16) if self.version == 2 else _L,
        }

    def assert_compatible(self, other: "VersionStamp", *, where: str = "index") -> None:
        """两份印记必须**完全一致**，否则拒绝（不静默降级、不自动迁移）。"""
        if not isinstance(other, VersionStamp):
            raise ProtocolVersionMismatch(f"{where}: expected VersionStamp, got {type(other)}")
        if self.version != other.version:
            raise ProtocolVersionMismatch(
                f"{where}: scalar-domain version mismatch — this index is "
                f"v{self.version} ({self.spec['name']}), but the writer/reader is "
                f"v{other.version} ({other.spec['name']}). "
                "Refusing: f differs between versions, so k^eta / st / block "
                "addresses differ and queries would silently return nothing. "
                "Rebuild the index under one version instead of mixing."
            )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, VersionStamp) and self.version == other.version

    def __hash__(self) -> int:
        return hash(("VersionStamp", self.version))

    def __repr__(self) -> str:
        return f"VersionStamp(v{self.version}, {self.spec['name']})"


def require_current(version: int, *, where: str = "index") -> int:
    """要求版本为**当前版本**；旧版本 -> 拒绝（需显式走迁移路径）。"""
    check_version(version, where=where)
    if version != CURRENT_VERSION:
        raise ProtocolVersionMismatch(
            f"{where}: protocol version {version} "
            f"({VERSION_SPECS[version]['name']}) is not the current version "
            f"{CURRENT_VERSION}; migrate explicitly instead of mixing versions"
        )
    return version


def assert_safe_bound(counter_space: int = _L) -> bool:
    """交叉校验 `F_SAFE` 的定义与 `cprf_adapter.COUNTER_SPACE` 一致。

    这是防止"两处常量各自漂移"的守卫：若 `F2` 的计数器域变了，
    而 `F_SAFE` 仍按旧 `L` 计算，回绕保证就会失效。
    """
    if counter_space != _L:
        raise ScalarDomainError(
            f"COUNTER_SPACE mismatch: cprf_adapter reports {counter_space}, "
            f"but this module computed F_SAFE with L={_L}; "
            "the no-wraparound bound would be invalid"
        )
    # 最坏情况必须严格小于 n
    if (_L - 1) + 1 + (F_SAFE - 1) >= N:
        raise ScalarDomainError("F_SAFE bound is violated at the extreme corner")
    return True


def describe() -> Dict[str, object]:
    """本模块的数学参数（供报告与自检引用）。"""
    return {
        "group": "secp256k1",
        "n_bits": N.bit_length(),
        "N": hex(N),
        "ZP_PRIME_bits": ZP_PRIME.bit_length(),
        "ZP_PRIME_equals_N": ZP_PRIME == N,
        "L": _L,
        "F_SAFE": hex(F_SAFE),
        "F_SAFE_bits": F_SAFE.bit_length(),
        "F_SAFE_loss_ratio": f"2^-{N.bit_length() - (_L.bit_length() - 1)}",
        "f_range": [F_MIN, F_MAX],
        "max_c_T": _L - 1,
        "worst_case_sum": (_L - 1) + 1 + (F_SAFE - 1),
        "worst_case_lt_n": ((_L - 1) + 1 + (F_SAFE - 1)) < N,
        "2pow256_minus_n": (1 << 256) - N,
        "mod_bias_negligible": "delta/n ~ 2^-128",
        "scalar_domain_version": SCALAR_DOMAIN_VERSION,
        "uniform_over_full_Zn": False,
        "uniformity_note": "f is uniform over [0, F_SAFE), not over full [0, n); "
                           "loss ratio L/n ~ 2^-240",
    }


def self_check() -> Dict[str, bool]:
    """本模块的数学不变式。"""
    N_OK = ZP_PRIME == N
    f_safe_ok = F_SAFE == N - _L
    zero_ok = check_f(0) == 0
    max_f_ok = check_f(F_SAFE - 1) == F_SAFE - 1
    over_f = _raises(ScalarDomainError, check_f, F_SAFE)
    neg_f = _raises(ScalarDomainError, check_f, -1)
    bool_f = _raises(ScalarDomainError, check_f, True)
    float_f = _raises(ScalarDomainError, check_f, 1.5)

    # 边界批次
    corner = check_batch_sum(F_SAFE - 1, _L - 1)
    corner_ok = corner == N - 1
    c0_ok = check_batch_sum(0, 0) == 1
    c_max_ok = check_batch_sum(0, _L - 1) == _L
    over_ct = _raises(ScalarDomainError, check_batch_sum, 0, _L)
    neg_ct = _raises(ScalarDomainError, check_batch_sum, 0, -1)

    # 标量域
    scal_ok = (check_scalar(0) == 0 and check_scalar(N - 1) == N - 1)
    scal_over = _raises(ScalarDomainError, check_scalar, N)
    scal_bool = _raises(ScalarDomainError, check_scalar, True)

    # 映射
    leaf = b"\xff" * 32
    f_from_ff = derive_f(leaf)
    f_ok = 0 <= f_from_ff < F_SAFE
    zp_le_n = f1_to_zp(leaf) < N
    vec_ok = vector_index_for_f(0) == 1
    vec_bad = _raises(ScalarDomainError, vector_index_for_f, F_SAFE)

    # 版本
    ver_ok = (check_version(1) == 1 and check_version(2) == 2)
    ver_bad = _raises(ProtocolVersionMismatch, check_version, 99)
    req_old = _raises(ProtocolVersionMismatch, require_current, 1)
    req_cur = require_current(CURRENT_VERSION) == CURRENT_VERSION

    return {
        "ZP_PRIME_equals_group_order": N_OK,
        "F_SAFE_definition": f_safe_ok,
        "worst_case_below_n": ((_L - 1) + 1 + (F_SAFE - 1)) < N,
        "extreme_corner_equals_n_minus_1": corner_ok,
        "setup_c0_sum_is_1": c0_ok,
        "c_max_sum_is_L": c_max_ok,
        "f_zero_accepted": zero_ok,
        "f_max_safe_accepted": max_f_ok,
        "f_at_F_SAFE_rejected": over_f,
        "f_negative_rejected": neg_f,
        "f_bool_rejected": bool_f,
        "f_float_rejected": float_f,
        "c_T_over_L_rejected": over_ct,
        "c_T_negative_rejected": neg_ct,
        "scalar_bounds_ok": scal_ok,
        "scalar_at_N_rejected": scal_over,
        "scalar_bool_rejected": scal_bool,
        "f1_to_zp_output_below_n": zp_le_n,
        "derive_f_in_range": f_ok,
        "vector_index_is_1_plus_f": vec_ok,
        "vector_index_at_F_SAFE_rejected": vec_bad,
        "known_versions_ok": ver_ok,
        "unknown_version_rejected": ver_bad,
        "legacy_version_not_current": req_old,
        "current_version_ok": req_cur,
        "safe_bound_crosscheck": assert_safe_bound(),
        "not_uniform_over_full_Zn": describe()["uniform_over_full_Zn"] is False,
    }


def _raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False
