"""DBShield Phase 2 —— 带密钥的等值索引（任务一.3、任务四.4）

【关键安全点：不得让 Host 看到可枚举的索引 Key】
    Phase 1 报告 §2.3 指出，`brc.label()` 返回裸 `b"N[lo,hi]"`，**可被枚举**；
    论文要求节点关键词是 `k^eta = F(K1, f_T || eta)`（Alg 2 l.32 / Alg 3 l.16）。
    若直接把 `N[lo,hi]` 当 EDB 关键词，Host 就能枚举整个域、重建索引结构。

    因此本模块的所有关键词一律由**带密钥的 PRF** 生成，Host 只能把它当作不透明
    的查表 Key 使用，无法自行计算、无法枚举、也无法判断两个关键词是否指向
    同一属性。

【Phase 2 的派生（来源：工程选型，标注为简化）】
    等值查询只需要"精确值 -> 行集合"，不需要范围覆盖，因此本原型**不经过 BRC
    的 Cover 分解**，直接用：

        keyword = prf(K_col, VALUE_TAG, value_encoding)

    其中 `K_col` 是属性级索引密钥（keys.derive_column_key），只存在于 Enclave。

    **与论文的差距（如实标注）**：论文 Alg 2 l.32 的完整形式是
    `k^eta = F(K1, f_T || eta)`，其中 eta 是 **BRC 节点**（这样插入时把值挂到
    根到叶路径上的全部节点，查询时用 Cover 分解出的少量节点就能覆盖区间）。
    Phase 2 只做等值查询，因此把"节点"退化为"该值的叶子"，插入时只挂一个关键词，
    查询时只算一个关键词。等值语义正确，但**不构成范围查询的基础**——
    Phase 3 若要支持范围查询，必须换回按 BRC 路径挂载 + Cover 分解。

【行标签（label）】
    EDB 里存的是不透明的行标签，由 Enclave 生成：
        label = encode_id("L", row_tag)
        row_tag  = H1(r || b"row")      # 由行 Token r 经 H1 派生
    这样 Host 拿到 label 也**无法反推行 Token r**（H1 是单向的），从而无法自行
    向 SCEMM 取行。r 只存在于 Enclave 状态中。
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Set

from primitive import crypto

from .codec import H1, H3, encode_id, encode_int

VALUE_TAG = b"val"
NODE_TAG = b"node"
STATE_TAG = b"kw"


def encode_value(value: int) -> bytes:
    """把查询/插入的字段值编码为无歧义字节。

    严格拒绝 bool 与 float —— Phase 1 报告 §3.2 实测：float 会被静默取整
    （`constrain_range(K,1.5,3)` 授权 {2,3} 而非 {1,2,3}），导致**授权/命中集合
    被静默改变**。本原型在入口处直接拒绝，不允许浮点值进入索引路径。
    """
    if isinstance(value, bool):
        raise TypeError("bool is not a valid column value; use int explicitly")
    if not isinstance(value, int):
        raise TypeError(
            f"column value must be int, got {type(value).__name__}={value!r}; "
            "float would be silently truncated and change the match set"
        )
    return encode_int(value)


def node_id(col_id: bytes, node) -> bytes:
    """BRC 节点 -> 统一节点 ID（任务 3.1.3）。

    `node` 可以是 `BRCNode`，也可以是 `(lo, hi)` 二元组；两者指同一节点时
    必须得到**同一个** node_id（测试会断言这一点）。

    编码规则（`codec.encode_id`，种类前缀 "N" + 长度前缀，无歧义）：
        node_id = encode_id("N", col_id, lo, hi)

    把 `col_id` 拼进来是**必须**的：不同属性的域大小可能相同（例如两个都是
    32 的域），若 node_id 只含 (lo,hi)，两个属性的同一区间就会得到同一个 ID，
    造成索引混淆。题目 3.1.3 明确要求"节点 ID 应通过统一编码与表 ID、属性 ID 绑定"。
    """
    if not isinstance(col_id, bytes):
        raise TypeError("col_id must be bytes")
    if hasattr(node, "lo") and hasattr(node, "hi"):
        lo, hi = node.lo, node.hi
    else:
        lo, hi = node
    _require_index_int(lo, "node lo")
    _require_index_int(hi, "node hi")
    if lo > hi:
        raise ValueError(f"invalid node interval [{lo},{hi}]")
    return encode_id("N", col_id, lo, hi)


def _require_index_int(v, what: str) -> None:
    if isinstance(v, bool) or not isinstance(v, int):
        raise TypeError(f"{what} must be int, got {type(v).__name__}")


def node_keyword(col_key: bytes, col_id: bytes, node) -> bytes:
    """【Phase 3.1 遗留 · 键函数形式】BRC 节点 -> Host 可见关键词。

    Phase 3.2 起关键词改由 `k^eta -> st^eta_c` 的链式派生（见 `state_keyword`），
    本函数保留用于对照/回归，**不再被数据库路径调用**。它对应"用属性密钥直接
    键控节点"的简化形式，与论文 Alg 2 l.32 的位置相同但派生式不同。
    """
    if not isinstance(col_key, bytes) or len(col_key) != 32:
        raise ValueError("col_key must be 32 bytes")
    nid = node_id(col_id, node)
    return crypto.prf(col_key, NODE_TAG, col_id, nid, out_len=32)


def state_keyword(st: bytes) -> bytes:
    """`st^eta_c` -> Host 可见索引关键词（Phase 3.2 正式路径）。

    论文在 Alg 2 l.34-39 用 `st^eta_c` 派生 **EDB 块地址与条目地址**：

        u     = H1(st^eta_c || 0)                       块头地址
        u_t   = H1(st^eta_c || t || 0)                  第 t 条条目地址
        e_t   = (op, r.id) XOR H2(st^eta_c || t || 1)   条目载荷

    也就是说 **`st^eta_c` 本身就是该节点在该轮次的 EDB 定位状态**——Host 用受限
    密钥算出它之后即可自行定位，不需要任何额外上下文。因此本函数**只需 st**：

        keyword = prf(st, b"kw")

    为什么不需要再掺入 col_id / node_id：`st^eta_c = F2(k^eta, c)`，而
    `k^eta = F(K1, f_T || eta)` 已经含 `eta`（= `node_id`，其中又含 `col_id`）。
    因此 `st` 在 (表, 属性, 节点, 轮次) 四元组上唯一；再拼一遍属于冗余，
    且会让 Host 侧必须额外持有 col_id/node_id 才能算键——与论文"只给 st"矛盾。

    保留 `NODE_TAG`/`VALUE_TAG` 的旧函数仅用于对照与回归，数据库路径不再调用。
    """
    if not isinstance(st, bytes) or not st:
        raise TypeError("st must be non-empty bytes")
    return crypto.prf(st, STATE_TAG, out_len=32)


def equality_keyword(col_key: bytes, col_id: bytes, value: int) -> bytes:
    """【Phase 2 遗留】值级等值关键词。

    Phase 3 起等值查询改走 **BRC 叶节点**（`cover(v,v)` 恰好返回一个节点，
    见论文 TABLE I 注："equals to 1 for equality queries"），因此本函数在
    新路径上**不再使用**，仅为兼容旧测试保留。新代码请用
    `domain.AttributeDomain.cover(v, v)` + `node_keyword`。
    """
    if not isinstance(col_key, bytes) or len(col_key) != 32:
        raise ValueError("col_key must be 32 bytes")
    if not isinstance(col_id, bytes):
        raise TypeError("col_id must be bytes")
    return crypto.prf(col_key, VALUE_TAG, col_id, encode_value(value), out_len=32)


def row_tag(r: bytes) -> bytes:
    """由行 Token r 派生 EDB 中使用的行标签（label）。"""
    if not isinstance(r, bytes):
        raise TypeError("row token must be bytes")
    return H1(r + b"row")


def row_binding_id(table_id: bytes, r: bytes) -> bytes:
    """确定性行标识 `rid = H3(T.id || r.id)`（论文 Alg 2 line 12 / Alg 4 line 20）。

    论文把行的 id 改写为二元组 `(rid, rtk)`：
        rid = H3(T.id || r.id)   —— 确定性、绑定到表，用于索引-行绑定（IRBP）
        rtk                      —— 新鲜随机的行 Token
    Phase 1 报告 03:§4 指出原实现只有"Replace r.id = t"，把 rid 丢掉了，而
    H3 在整个实现里都不存在。本原型同时携带两者：`rid` 参与行密文的 AAD 绑定，
    `rtk` 参与 SCEMM 掩码与标签派生。
    """
    if not isinstance(table_id, bytes):
        raise TypeError("table_id must be bytes")
    if not isinstance(r, bytes):
        raise TypeError("row token must be bytes")
    return H3(table_id + r)


def make_label(r: bytes) -> bytes:
    """生成 EDB 中实际存储的行标签。"""
    return encode_id("L", row_tag(r))


class ColumnIndex:
    """EDB 的逻辑索引：keyword -> {label}。

    本对象**只存密态/不透明数据**，可以安全地放在 Host 侧：它不知道 keyword 的
    含义，也不知道 label 对应哪一行。题目要求"Host 维护 EDB"，因此该结构归属 Host。
    """

    def __init__(self) -> None:
        self._index: Dict[bytes, Set[bytes]] = {}

    # ---- Host 侧操作 ----
    def add(self, keyword: bytes, label: bytes) -> None:
        self._index.setdefault(keyword, set()).add(label)

    def lookup(self, keyword: bytes) -> Set[bytes]:
        """按关键词检索，返回匹配的行标签集合（可能为空）。"""
        return set(self._index.get(keyword, ()))

    def lookup_many(self, keywords) -> Set[bytes]:
        """按**多个**关键词检索并取并集（范围查询用）。

        **去重是必须的**：一条记录的 BRC 路径包含多个节点，而查询区间的 Cover
        可能同时命中同一记录的多个祖先节点（例如记录 age=22 挂在 N[16,31] 与
        N[20,23] 等节点上，而区间 [20,23] 的 Cover 是 [20,21]+[22,23]，两个分支
        都可能包含该记录）。若不去重，同一条记录会被返回多次。
        题目 3.4 明确要求"同一行因索引路径关系被多次访问时不得重复返回"。
        """
        out: Set[bytes] = set()
        for kw in keywords:
            out |= self._index.get(kw, set())
        return out

    # ---- 自省/调试 ----
    def __len__(self) -> int:
        return len(self._index)

    def keyword_count(self) -> int:
        return len(self._index)

    def entry_sizes(self) -> List[int]:
        return sorted(len(v) for v in self._index.values())

    def debug_keywords(self) -> Iterable[bytes]:
        """仅供测试：枚举所有关键词。

        测试用它来断言"关键词不是明文、不可猜测、不含 BRC 节点标签字样"。
        生产代码不应调用。
        """
        return self._index.keys()

    def clone(self) -> "ColumnIndex":
        out = ColumnIndex()
        for k, v in self._index.items():
            out._index[k] = set(v)
        return out

    def to_dict(self) -> Dict[bytes, List[bytes]]:
        return {k: sorted(v) for k, v in self._index.items()}


def build_plausible_brc_labels(domain_size: int) -> Set[bytes]:
    """仅供测试：枚举一个域上**所有**可能的 BRC 裸节点标签。

    测试用它断言 EDB 关键词与这些可枚举标签**没有任何交集**，
    即 Phase 1 报告 §2.3 指出的泄露模式没有在本实现中复现。
    """
    labels: Set[bytes] = set()
    for lo in range(domain_size):
        for hi in range(lo, domain_size):
            labels.add(f"N[{lo},{hi}]".encode("ascii"))
    return labels
