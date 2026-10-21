"""DBShield BRC 模块导读

一、用途与数据约定
    本模块实现完全二叉区间树上的路径枚举与区间覆盖，用于把单值和范围查询
    映射为树节点。它是确定性的结构映射工具，本身不生成密钥或加密数据。
    所有区间均为整数闭区间 [lo,hi]；当前严格版本要求整个域的大小为 2 的幂。

二、各个类的主要作用
    BRCNode(lo, hi)：不可变、可比较的树节点，以覆盖区间标识节点。
        构造时检查 lo<=hi；is_leaf 判断是否单叶子，contains(value) 检查
        值是否落在节点区间，label() 返回如 b"N[0,7]" 的规范节点标签。
        构造器只校验区间顺序；是否为某个域的合法树节点由构造/调用上下文保证。
    BRCDomain(lo, hi)：不可变的有限整数域，检查边界和域大小为 2 的幂。
        size 返回值数量，height 返回树高（单叶子域为 0），root 返回根节点。
        validate_value(value) 与 validate_range(q_lo,q_hi) 检查输入是否
        位于域内，非法时抛 ValueError；查询范围不会被自动裁剪。

三、主要函数接口
    path(domain, value) -> tuple[BRCNode,...]：返回该值从根到叶子的完整
        节点路径，包含根与叶子，共 height+1 个节点。
        建库/更新时可据此把记录关联到路径上的各个树节点。
    cover(domain, q_lo, q_hi) -> tuple[BRCNode,...]：把查询闭区间精确分解
        为互不重叠、数量最少的合法树节点，按左到右顺序返回；不会枚举全部
        查询值，也不会把查询区间以外的值纳入覆盖。
        查询时可用这些节点的 label() 生成相应的索引关键词。
    covered_values(nodes) -> tuple[int,...]：展开节点覆盖的全部整数值，
        仅供测试/调试；按输入节点顺序拼接，不去重、不合并重叠节点。
        大范围业务查询不应为核对覆盖结果而调用它物化所有叶子。
    Path、Cover：分别是 path、cover 的别名，便于对照论文中的命名。
    _children(node) -> (left,right)：内部二分节点；叶子没有子节点，调用
        时抛 ValueError。正常业务无需直接调用。

四、示例与接入边界
    对 BRCDomain(0,7)，path(domain,3) 为 [0,7]、[0,3]、[2,3]、[3,3]；
    cover(domain,2,5) 为 [2,3]、[4,5]，恰好覆盖查询范围。
    上层可利用“值在范围内，当且仅当其路径与范围 cover 有交集”组织检索。
    本模块不包含字段名或表名；相同数值域的节点标签在不同字段间相同，
    索引关键词应由上层加入必要的表/字段上下文。
    日期、小数、非 2 的幂大小的域须由上层先映射或补齐；路径和覆盖均按需
    生成，本模块不预先构造整棵树，也不负责密态索引或数据库持久化。
"""

from __future__ import annotations

from dataclasses import dataclass
from math import log2
from typing import Iterable, Tuple


def _require_int(value, what: str = "value") -> int:
    """严格整数校验（Phase 2 修复 D-01）。

    Phase 1 报告 01:F1 实测：本模块原先不校验类型，导致 float 被静默接受，
    且与 cprf 的行为互相矛盾，例如

        brc.path(domain, 1.5)  ->  返回叶子 N[3,3]（并不包含 1.5）
        brc.cover(domain,1.5,1.5) -> ()

    从 JSON / pandas / SQL 来的浮点 id（如 22.0）会因此静默改变实际查询/授权的
    集合。本函数在**所有**入口做一次严格校验：只接受 int，且拒绝 bool
    （bool 是 int 的子类，但 True==1 的语义在这里属于误用）。
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{what} must be int (not bool/float), got {type(value).__name__}={value!r}"
        )
    return value


@dataclass(frozen=True, order=True)
class BRCNode:
    """A node of the complete binary range tree used by Logarithmic-BRC.

    A node is identified only by the closed integer interval [lo, hi]
    represented by the subtree rooted at that node.
    """
    lo: int
    hi: int

    def __post_init__(self) -> None:
        if self.lo > self.hi:
            raise ValueError(f"invalid node interval [{self.lo}, {self.hi}]")

    @property
    def is_leaf(self) -> bool:
        return self.lo == self.hi

    def contains(self, value: int) -> bool:
        return self.lo <= value <= self.hi

    def label(self) -> bytes:
        """Canonical byte label used later as the STE keyword/node identifier."""
        return f"N[{self.lo},{self.hi}]".encode("ascii")


@dataclass(frozen=True)
class BRCDomain:
    """Finite integer domain for the strict Logarithmic-BRC reference implementation.

    The first implementation intentionally requires |D| to be a power of two.
    This keeps the code exactly aligned with the complete binary-tree model
    used in the paper example and makes correctness easy to audit.

    A later encoding layer can map dates/decimals/other domains into this
    integer domain and pad them to the next power of two.
    """
    lo: int
    hi: int

    def __post_init__(self) -> None:
        if self.lo > self.hi:
            raise ValueError("domain lower bound must not exceed upper bound")
        n = self.size
        if n & (n - 1):
            raise ValueError(
                f"strict BRC domain size must be a power of two, got {n}; "
                "encode/pad the application domain first"
            )

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1

    @property
    def height(self) -> int:
        return int(log2(self.size))

    @property
    def root(self) -> BRCNode:
        return BRCNode(self.lo, self.hi)

    def validate_value(self, value: int) -> None:
        _require_int(value, "value")
        if not self.lo <= value <= self.hi:
            raise ValueError(f"value {value} is outside domain [{self.lo}, {self.hi}]")

    def validate_range(self, q_lo: int, q_hi: int) -> None:
        _require_int(q_lo, "query lower bound")
        _require_int(q_hi, "query upper bound")
        if q_lo > q_hi:
            raise ValueError("query lower bound must not exceed upper bound")
        if q_lo < self.lo or q_hi > self.hi:
            raise ValueError(
                f"query [{q_lo}, {q_hi}] is outside domain [{self.lo}, {self.hi}]"
            )


def _children(node: BRCNode) -> Tuple[BRCNode, BRCNode]:
    if node.is_leaf:
        raise ValueError("leaf nodes do not have children")
    mid = (node.lo + node.hi) // 2
    return BRCNode(node.lo, mid), BRCNode(mid + 1, node.hi)


def path(domain: BRCDomain, value: int) -> Tuple[BRCNode, ...]:
    """BRC.Path(D, r).

    Return every node on the unique root-to-leaf path for value r,
    including both root and leaf.
    """
    domain.validate_value(value)

    result = []
    node = domain.root
    while True:
        result.append(node)
        if node.is_leaf:
            break

        left, right = _children(node)
        node = left if left.contains(value) else right

    return tuple(result)


def cover(domain: BRCDomain, q_lo: int, q_hi: int) -> Tuple[BRCNode, ...]:
    """BRC.Cover(D, Q).

    Return the canonical minimum set of disjoint binary-tree nodes whose
    represented intervals cover the query range [q_lo, q_hi] exactly.
    """
    domain.validate_range(q_lo, q_hi)
    result = []

    def visit(node: BRCNode) -> None:
        # Disjoint from Q.
        if node.hi < q_lo or node.lo > q_hi:
            return

        # Entire subtree lies inside Q: this is maximal and should be used
        # directly; descending further would only increase the node count.
        if q_lo <= node.lo and node.hi <= q_hi:
            result.append(node)
            return

        left, right = _children(node)
        visit(left)
        visit(right)

    visit(domain.root)
    return tuple(result)


def covered_values(nodes: Iterable[BRCNode]) -> Tuple[int, ...]:
    """Testing/debug helper: materialize all integer leaves covered by nodes."""
    values = []
    for node in nodes:
        values.extend(range(node.lo, node.hi + 1))
    return tuple(values)


# Paper-style names.
Path = path
Cover = cover
