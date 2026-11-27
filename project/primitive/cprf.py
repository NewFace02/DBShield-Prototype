"""DBShield CPRF 模块导读

一、用途与数据约定
    本模块实现基于 GGM 二叉树的受限伪随机函数：主密钥可以计算整个输入域，
    受限密钥仅携带授权子树的种子，用于计算指定范围、前缀或集合内的输出。
    外部输入编号为 1..L，内部叶子编号为 0..L-1；L 必须是正的 2 的幂。
    主密钥、树节点种子和叶子输出均为 32 字节 bytes；叶子输出即 F(k,x)。
    GGM 扩展使用 HMAC-SHA512，将 64 字节结果拆成左右两个 32 字节种子。

二、各个类的主要作用
    ConstrainedNode：受限密钥中的一个授权子树节点；lo/hi 是内部编号的
        闭区间，seed 是该子树的根种子。它不是所有叶子输出的列表。
    ConstrainedKey：不可变的受限密钥容器；domain_size 记录 L，nodes 是
        按 lo 排序的节点元组，starts 是对应起点元组，供单点求值二分定位。
        节点种子属于密钥材料，持有者可派生对应整棵子树的所有叶子。
    GGMCPRF：保存输入域及树扩展逻辑，提供密钥生成、授权约束与求值接口。
        对象本身不保存主密钥；主密钥或受限密钥由调用者逐次传入。

三、GGMCPRF 的主要接口
    GGMCPRF(L=1024)：初始化大小为 L 的输入域，内部使用 BRCDomain(0,L-1)。
    keygen() -> bytes：生成新的 32 字节随机主密钥。
    eval_master(key, x) -> bytes：从主密钥直接求 F(k,x)，越界时抛 ValueError。
    constrain_range(key, left, right) -> ConstrainedKey：授权闭区间
        [left,right]，先用 BRC cover 分解，再派生相应子树种子。
    constrain_prefix(key, c) -> ConstrainedKey：授权 {1,...,c}；c=0 返回
        空授权。DBShield 的 F2 计数器前缀授权可使用此接口。
    constrain_set(key, values) -> ConstrainedKey：授权任意编号集合；先去重、
        排序并合并连续区间，再做 BRC 分解；空集合返回空授权。
        DBShield 的 F1 表集合授权可使用此接口，上层负责表名到编号的映射。
    eval(ck, x) -> bytes 或 None：使用受限密钥计算单个输出；未授权或 x
        越界时返回 None；ck.domain_size 与当前 L 不匹配时抛 ValueError。
    iter_eval(ck) -> 迭代器：按 x 递增生成 (x,F(k,x))，逐棵授权子树展开，
        使用栈遍历，不构造全量结果字典。应优先用于大量计数器的顺序恢复。
    batch_eval(ck) -> dict：把 iter_eval 的全部输出物化为 {x:F(k,x)}；
        调用方便，但会占用与授权叶子数量成比例的结果内存。

四、内部辅助接口
    _check_key：检查主密钥类型和长度；_expand：派生左右子种子。
    _derive_node_seed：从主密钥走到指定 BRC 子树；_derive_leaf：从指定
        子树种子走到目标叶子；_build_ck：派生、排序并封装受限节点。
    这些以下划线开头的方法供内部使用，业务代码应调用公开授权/求值接口。

五、接入顺序与边界
    初始化 GGMCPRF -> keygen -> constrain_* -> 将受限密钥交给授权方 ->
    eval 或 iter_eval；授权范围内的输出应与 eval_master 完全一致。
    本模块依赖同包 brc.py，不依赖普通 crypto.prf，也没有计数器持久化、
    密钥序列化、撤销或自动轮换功能；受限密钥应由本模块生成，并由上层
    控制其传输与保存。需要流式恢复时直接消费 iter_eval，避免再套 dict()。
"""

import hashlib
from hmac import digest as hmac_digest
import secrets

from bisect import bisect_right
from dataclasses import dataclass

from .brc import BRCDomain, cover, _require_int
from ._ggm import leaf as _native_leaf, leaves as _native_leaves, leaf_window


# ============================================================
# Constrained Key
# ============================================================

@dataclass(frozen=True)
class ConstrainedNode:
    # 内部使用 0-based GGM leaf
    lo: int
    hi: int
    seed: bytes


@dataclass(frozen=True)
class ConstrainedKey:
    domain_size: int
    nodes: tuple
    starts: tuple


# ============================================================
# GGM-based CPRF
# ============================================================

class GGMCPRF:
    """
    通用 GGM-based Constrained PRF.

    外部输入域:
        {1, 2, ..., L}

    支持:
        constrain_range()
        constrain_prefix()
        constrain_set()
        eval()
        batch_eval()
    """

    def __init__(self, L=1024):

        # Phase 1 报告 01:F3 实测：L=1 时 eval_master(k,1) == k，
        # 即 PRF 输出**就是主密钥**；constrain_prefix(k,1) 交出的也是主密钥本身。
        # 这类"退化域"没有任何密码学意义，直接拒绝（Phase 2 修复 D-03）。
        if not isinstance(L, int) or isinstance(L, bool):
            raise TypeError(f"L must be int, got {type(L).__name__}")
        if L < 2 or (L & (L - 1)) != 0:
            raise ValueError("L must be a power of two and >= 2")

        self.L = L
        self.key_size = 32

        # BRC 内部使用 0 ... L-1
        self.domain = BRCDomain(0, L - 1)


    # ========================================================
    # Key
    # ========================================================

    def keygen(self):
        return secrets.token_bytes(self.key_size)


    def _check_key(self, key):

        if not isinstance(key, bytes):
            raise TypeError("key must be bytes")

        if len(key) != self.key_size:
            raise ValueError("key must be 32 bytes")


    # ========================================================
    # GGM expansion
    # ========================================================

    def _expand(self, seed):
        """
        从一个 GGM 节点 seed 一次性派生左右两个子节点 seed。
        """

        output = hmac_digest(
            seed,
            b"GGM-PRG-v1",
            hashlib.sha512
        )

        left = output[:32]
        right = output[32:]

        return left, right


    # ========================================================
    # Node derivation
    # ========================================================

    def _derive_node_seed(self, key, target):
        """An aligned subtree root is a leaf in the tree truncated at that depth."""
        width = target.hi - target.lo + 1
        if (not 0 <= target.lo <= target.hi < self.L or width & (width - 1)
                or target.lo % width):
            raise ValueError("target is not a valid GGM tree node")
        return self._derive_leaf(key, 0, self.L // width - 1, target.lo // width)

    def _derive_leaf(self, seed, lo, hi, target):
        """Native GGM path; chunk unusually large domains without truncation."""
        size = hi - lo + 1
        if size < 1 or size & (size - 1) or not lo <= target <= hi:
            raise ValueError("invalid GGM subtree or target")
        depth, index = size.bit_length() - 1, target - lo
        while depth > 64:
            depth -= 64
            seed = _native_leaf(seed, index >> depth, 64)
            index &= (1 << depth) - 1
        return _native_leaf(seed, index, depth)


    # ========================================================
    # Master evaluation
    # ========================================================

    def eval_master(self, key, x):
        """
        使用 master key 直接计算 F(k, x)。
        """

        self._check_key(key)
        _require_int(x, "x")

        if not 1 <= x <= self.L:
            raise ValueError("x outside domain")

        target = x - 1

        return self._derive_leaf(
            key,
            0,
            self.L - 1,
            target
        )

    def eval_master_many(self, keys, x):
        """Independent keys at one counter; transient packed native call."""
        _require_int(x, "x")
        if not 1 <= x <= self.L:
            raise ValueError("x outside domain")
        keys = list(keys)
        for key in keys:
            self._check_key(key)
        seeds = b''.join(keys)
        depth, index = self.L.bit_length()-1, x-1
        while depth > 64:
            depth -= 64
            seeds = _native_leaves(seeds, index >> depth, 64)
            index &= (1 << depth)-1
        result = _native_leaves(seeds, index, depth)
        return [result[i:i+32] for i in range(0,len(result),32)]


    # ========================================================
    # Build constrained key
    # ========================================================

    def _build_ck(self, key, brc_nodes):

        nodes = []

        for node in brc_nodes:

            seed = self._derive_node_seed(
                key,
                node
            )

            nodes.append(
                ConstrainedNode(
                    node.lo,
                    node.hi,
                    seed
                )
            )

        nodes.sort(
            key=lambda n: n.lo
        )

        return ConstrainedKey(
            domain_size=self.L,
            nodes=tuple(nodes),
            starts=tuple(
                n.lo for n in nodes
            )
        )


    # ========================================================
    # Range constraint
    # ========================================================

    def constrain_range(self, key, left, right):
        """
        授权连续范围 [left, right]。
        """

        self._check_key(key)
        _require_int(left, "left")
        _require_int(right, "right")

        if not 1 <= left <= right <= self.L:
            raise ValueError("invalid range")

        brc_nodes = cover(
            self.domain,
            left - 1,
            right - 1
        )

        return self._build_ck(
            key,
            brc_nodes
        )


    # ========================================================
    # Prefix constraint
    # ========================================================

    def constrain_prefix(self, key, c):
        """
        授权:
            {1, ..., c}

        DBShield F2 主要使用这个接口。
        """

        self._check_key(key)
        _require_int(c, "c")

        if not 0 <= c <= self.L:
            raise ValueError("invalid prefix")

        # Phase 1 报告 01:F5：c == L 时 cover 退化为整棵树，返回 1 个节点，
        # 而该节点的 seed **就是主密钥本身**。这不是"权限更大一点"，而是直接交出
        # 根密钥。调用方几乎总是误用，因此这里显式拒绝（Phase 2 修复 D-05）。
        if c == self.L:
            raise ValueError(
                "constrain_prefix(c=L) would hand out the master key as a "
                "single-node seed; use a strictly smaller prefix bound"
            )

        if c == 0:
            return ConstrainedKey(
                domain_size=self.L,
                nodes=(),
                starts=()
            )

        return self.constrain_range(
            key,
            1,
            c
        )


    # ========================================================
    # Arbitrary set constraint
    # ========================================================

    def constrain_set(self, key, values):
        """
        授权任意集合。

        例如:
            {1, 3, 5, 7}

        DBShield F1 可使用该接口。
        """

        self._check_key(key)

        if not isinstance(values, (list, tuple, set, frozenset)):
            raise TypeError(
                f"constrain_set expects an iterable of int, got {type(values).__name__}"
            )
        values = [_require_int(v, "set element") for v in values]
        values = sorted(set(values))

        if not values:
            return ConstrainedKey(
                domain_size=self.L,
                nodes=(),
                starts=()
            )

        for x in values:

            if not 1 <= x <= self.L:
                raise ValueError(
                    f"value {x} outside domain"
                )

        # --------------------------------------------
        # 先把集合转换为连续区间
        #
        # {1,2,3,7,8,10}
        #
        # ->
        #
        # [1,3], [7,8], [10,10]
        # --------------------------------------------

        ranges = []

        start = values[0]
        end = values[0]

        for x in values[1:]:

            if x == end + 1:

                end = x

            else:

                ranges.append(
                    (start, end)
                )

                start = x
                end = x

        ranges.append(
            (start, end)
        )

        # --------------------------------------------
        # 每个连续区间使用 BRC 压缩
        # --------------------------------------------

        brc_nodes = []

        for left, right in ranges:

            brc_nodes.extend(
                cover(
                    self.domain,
                    left - 1,
                    right - 1
                )
            )

        return self._build_ck(
            key,
            brc_nodes
        )


    # ========================================================
    # Constrained evaluation
    # ========================================================

    def eval(self, ck, x):
        """
        constrained key evaluation.

        授权:
            返回 F(k,x)

        未授权:
            返回 None
        """

        if ck.domain_size != self.L:
            raise ValueError(
                "constrained key domain mismatch"
            )

        if not 1 <= x <= self.L:
            return None

        target = x - 1

        # 找到 lo <= target 的最后一个节点
        pos = bisect_right(
            ck.starts,
            target
        ) - 1

        if pos < 0:
            return None

        node = ck.nodes[pos]

        if target > node.hi:
            return None

        return self._derive_leaf(
            node.seed,
            node.lo,
            node.hi,
            target
        )

    def eval_window(self, ck, first, last):
        """Evaluate a fully authorized interval, newest leaf first."""
        if ck.domain_size != self.L:
            raise ValueError("constrained key domain mismatch")
        left = _require_int(first, "first") - 1
        right = _require_int(last, "last") - 1
        if not 0 <= left <= right < self.L:
            raise ValueError("invalid GGM evaluation window")
        states = []
        pos = bisect_right(ck.starts, right) - 1
        while pos >= 0:
            node = ck.nodes[pos]
            if not node.lo <= right <= node.hi:
                break
            lo = max(left, node.lo)
            size = node.hi - node.lo + 1
            if size & (size - 1):
                raise ValueError("invalid GGM subtree")
            depth = size.bit_length() - 1
            if depth <= 64:
                packed = leaf_window(node.seed, depth, lo - node.lo, right - lo + 1)
                states.extend(packed[i:i + 32] for i in range(0, len(packed), 32))
            else:
                states.extend(self._derive_leaf(node.seed, node.lo, node.hi, target)
                              for target in range(right, lo - 1, -1))
            if lo == left:
                return states
            right = lo - 1
            pos -= 1
        raise ValueError("state outside constrained capability")


    # ========================================================
    # Batch evaluation
    # ========================================================

    def batch_eval(self, ck):
        return dict(
            self.iter_eval(ck)
        )

    def iter_eval(self, ck):
        """
        按 x 从小到大逐个生成:
            (x, F(k, x))

        不创建中间字典。
        """

        if ck.domain_size != self.L:
            raise ValueError(
                "constrained key domain mismatch"
            )

        for node in ck.nodes:

            stack = [
                (
                    node.lo,
                    node.hi,
                    node.seed
                )
            ]

            while stack:

                lo, hi, seed = stack.pop()

                if lo == hi:
                    yield lo + 1, seed
                    continue

                mid = (lo + hi) // 2

                left_seed, right_seed = self._expand(
                    seed
                )

                # stack 是后进先出，
                # 所以先压 right，再压 left
                stack.append(
                    (mid + 1, hi, right_seed)
                )

                stack.append(
                    (lo, mid, left_seed)
                )
