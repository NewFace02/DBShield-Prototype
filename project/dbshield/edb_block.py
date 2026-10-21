"""DBShield Phase 3 —— 论文式 EDB Block（任务 3.3）

【论文依据（Phase 1 audit-paper 逐条核对，引用均为渲染页核对过的原文）】

    Alg 2 l.32-39（构建）:
        t <- 0, k^eta <- F(K1, f_T||eta), st^eta_c <- F2(k^eta, c)
        u <- H1(st^eta_c || 0)
        block header: Sym.Enc(K2, t || 1),   K2 = H3(st^eta_c)
        u_t <- H1(st^eta_c || t || 0)
        e_t <- (op, r.id) XOR H2(st^eta_c || t || 1)

    Alg 4 l.13-31（检索）:
        地址探测 -> Sym.Dec 块头 -> 迭代 t -> 解析 (rid, rtk) -> 依 op=add/del 处理

    TABLE I / p.6 的长度约束:  H2 的值域是 **nu + lambda + 1**
        lambda = 表/行标识长度（nu 为表标识长度、行标识含 rid 与 rtk）
        op 是 **1 比特**，因此条目明文恰好 = 1 + |rid| + |rtk| 比特。
        本实现取 rid = 32B（H3 输出）、rtk = 16B（SCEMM 行 Token），
        故条目明文 = 1 + 32 + 16 = **49 字节**，与论文的长度约束一致。

【为什么必须无歧义编码（题目 3.3.2 明确要求）】
    条目明文由三个字段拼成：`op_bit || rid || rtk`。
    若直接用字节拼接而不固定长度，`rid=32B, rtk=16B` 与 `rid=16B, rtk=32B`
    会产生同样的字节串——解析端无法区分。本模块**固定各字段长度**并在
    编码/解码两端都做长度断言，从而让拼接本身无歧义；同时 `rid`/`rtk` 的
    **来源**也各自带长度前缀（`codec.encode_id`），双重保证。

【行载荷与索引载荷分离（题目 3.3.3）】
    * EDB Block 里**只有索引条目**：`(op, rid, rtk)` 的掩码形式，不含行内容；
    * 行内容仍在 EMM/EDB 行存储中，用 `rtk` 经 SCEMM 掩码 + AES-GCM 加密。
    因此 Host 从 Block 里最多恢复出 `(rid, rtk)`，**拿不到任何字段明文**。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from primitive import crypto

from .codec import H1, H2, H3, encode_id, encode_int

# --------------------------------------------------------------------------
# 长度常量（与论文 nu/lambda 对应；一旦发布不可更改）
# --------------------------------------------------------------------------
OP_ADD_BIT = b"\x01"
OP_DEL_BIT = b"\x00"

RID_LEN = 32          # H3 输出，对应论文的 lambda 位行标识
RTK_LEN = 16          # SCEMM 行 Token 长度
OP_LEN = 1            # 论文：op 是 1 比特

# H2 的输出长度必须等于 op + rid + rtk（论文 p.6：H2 值域 = nu + lambda + 1）
ENTRY_PLAIN_LEN = OP_LEN + RID_LEN + RTK_LEN      # = 49

# 块头明文 = t（条目数）|| 1（标志位）。用定长 4 字节编码 t，无歧义。
BLOCK_HEADER_PLAIN_LEN = 5

BLOCK_MAGIC = b"EB3"      # 块密文封装前缀（版本标记）


# --------------------------------------------------------------------------
# 地址与密钥派生（论文 Alg 2 l.34-39）
# --------------------------------------------------------------------------

def block_address(st: bytes) -> bytes:
    """块头地址 `u = H1(st^eta_c || 0)`（Alg 2 l.34）。"""
    if not isinstance(st, bytes) or not st:
        raise TypeError("st must be non-empty bytes")
    return H1(st + b"\x00")


def block_key(st: bytes) -> bytes:
    """块加密密钥 `K2 = H3(st^eta_c)`（Alg 2 l.37）。"""
    if not isinstance(st, bytes) or not st:
        raise TypeError("st must be non-empty bytes")
    return H3(st)


def entry_address(st: bytes, t: int) -> bytes:
    """第 t 条条目地址 `u_t = H1(st^eta_c || t || 0)`（Alg 2 l.38）。

    `t` 用**定长 4 字节大端**编码：论文的 `||` 是比特拼接，而变长十进制/变长
    整数编码会让 `t=1` 与 `t=10` 的拼接产生前缀歧义。定长消除该歧义。
    """
    _check_t(t)
    return H1(st + t.to_bytes(4, "big") + b"\x00")


def entry_mask(st: bytes, t: int) -> bytes:
    """条目掩码 `H2(st^eta_c || t || 1)`，长度截断到条目明文长度（Alg 2 l.39）。"""
    _check_t(t)
    stream = H2(st + t.to_bytes(4, "big") + b"\x01")
    if len(stream) < ENTRY_PLAIN_LEN:
        raise AssertionError("H2 stream shorter than the entry plaintext length")
    return stream[:ENTRY_PLAIN_LEN]


def _check_t(t: int) -> None:
    if isinstance(t, bool) or not isinstance(t, int):
        raise TypeError(f"entry index t must be int, got {type(t).__name__}")
    if not 0 <= t < 2 ** 32:
        raise ValueError(f"entry index t={t} outside [0, 2^32)")


# --------------------------------------------------------------------------
# 条目编码：op || rid || rtk（无歧义）
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class EdbEntry:
    """一条索引条目：`(op, rid, rtk)`。

    论文 Alg 4 l.20 解析 `r.id = (rid, rtk)`：
        rid —— 确定性、绑定表的行标识（`H3(T.id || r.id)`，见 index.row_binding_id）
        rtk —— 行检索 Token（本实现即 SCEMM 的行 Token r）
    """
    op: str          # "add" / "del"
    rid: bytes
    rtk: bytes

    def __post_init__(self) -> None:
        if self.op not in ("add", "del"):
            raise ValueError(f"op must be 'add' or 'del', got {self.op!r}")
        if not isinstance(self.rid, bytes) or len(self.rid) != RID_LEN:
            raise ValueError(f"rid must be exactly {RID_LEN} bytes, got "
                             f"{len(self.rid) if isinstance(self.rid, bytes) else type(self.rid)}")
        if not isinstance(self.rtk, bytes) or len(self.rtk) != RTK_LEN:
            raise ValueError(f"rtk must be exactly {RTK_LEN} bytes, got "
                             f"{len(self.rtk) if isinstance(self.rtk, bytes) else type(self.rtk)}")

    def encode(self) -> bytes:
        """无歧义的条目明文：`op_bit || rid || rtk`（固定长度）。"""
        bit = OP_ADD_BIT if self.op == "add" else OP_DEL_BIT
        return bit + self.rid + self.rtk

    @classmethod
    def decode(cls, plain: bytes) -> "EdbEntry":
        """`encode` 的逆操作；长度不符即报错（不猜测）。"""
        if len(plain) != ENTRY_PLAIN_LEN:
            raise ValueError(
                f"entry plaintext must be exactly {ENTRY_PLAIN_LEN} bytes, got {len(plain)}"
            )
        bit = plain[:OP_LEN]
        rid = plain[OP_LEN:OP_LEN + RID_LEN]
        rtk = plain[OP_LEN + RID_LEN:]
        if bit == OP_ADD_BIT:
            op = "add"
        elif bit == OP_DEL_BIT:
            op = "del"
        else:
            raise ValueError(f"invalid op bit {bit!r}")
        return cls(op=op, rid=rid, rtk=rtk)

    def masked(self, st: bytes, t: int) -> bytes:
        """`e_t = (op, rid, rtk) XOR H2(st || t || 1)`。"""
        return crypto.xor_bytes(self.encode(), entry_mask(st, t))

    @classmethod
    def unmask(cls, masked: bytes, st: bytes, t: int) -> "EdbEntry":
        """掩码的逆操作（异或对合）。"""
        if len(masked) != ENTRY_PLAIN_LEN:
            raise ValueError(f"masked entry must be {ENTRY_PLAIN_LEN} bytes, got {len(masked)}")
        return cls.decode(crypto.xor_bytes(masked, entry_mask(st, t)))


# --------------------------------------------------------------------------
# 块头：Sym.Enc(K2, t || 1)
# --------------------------------------------------------------------------

def header_plaintext(entry_count: int, flag: int = 1) -> bytes:
    """块头明文 = `count || flag`：4 字节大端条目数 + 1 字节标志（论文 Alg 2 l.39 / Alg 4 l.30）。

    **标志位语义（Phase 4.1 新增，依据 Alg 4 l.35 的 `|∪E| ‖ 0`）**：
        `flag = 1` —— P2 写入的**普通块**："本节点还有更早轮次的历史，
                      继续向更早的 `j` 搜索"（论文 Alg 2 l.39 的 `t ‖ 1`）
        `flag = 0` —— **融合块**（Rebuilding 写出）："已把所有存活条目合并到此，
                      **停止**向更早轮次搜索"（论文 Alg 4 l.35 的 `count ‖ 0`）

    注意：`-layout` 版论文提取文本把 Alg 4 l.35 的基数符号丢了，
    渲染页显示的是 `Sym.Enc(K₂, |∪_{j=1}^{c_i} E^η_i| ‖ 0)` —— 即**计数** + 标志 0。
    """
    _check_t(entry_count)
    if flag not in (0, 1):
        raise ValueError(f"block header flag must be 0 or 1, got {flag!r}")
    return entry_count.to_bytes(4, "big") + bytes([flag])


def encrypt_header(st: bytes, entry_count: int, flag: int = 1) -> bytes:
    """加密块头。`K2 = H3(st)`，AAD 绑定 `st` 以防块被搬到别的 st 下。"""
    key = block_key(st)
    pt = header_plaintext(entry_count, flag)
    ct = crypto.sym_encrypt(key, pt, aad=_header_aad(st))
    return BLOCK_MAGIC + ct


def decrypt_header(st: bytes, header: bytes) -> Tuple[int, int]:
    """解密块头，返回 `(条目数, 标志)`。

    失败（被篡改/搬移/密钥不符）时抛异常，调用方**必须**据此拒绝该块，
    不得把失败当作"空块"。

    **注意（Phase 4.0 §7 的更正）**：块头由 `Sym.Enc(K2,·)` 保护，`K2 = H3(st)`。
    但 Host 被协议**要求**自行计算 `st`（论文 Alg 4 l.6），因此**它也能算出 `K2`**，
    从而能伪造**已授权轮次内**的任何块头。所以本 AEAD 只对**没有 capability 的第三方**
    提供完整性，**不提供对 Host 的完整性**。
    """
    if not isinstance(header, bytes) or not header.startswith(BLOCK_MAGIC):
        raise ValueError("bad block header format")
    key = block_key(st)
    pt = crypto.sym_decrypt(key, header[len(BLOCK_MAGIC):], aad=_header_aad(st))
    if len(pt) != BLOCK_HEADER_PLAIN_LEN:
        raise ValueError("bad block header plaintext length")
    t = int.from_bytes(pt[:4], "big")
    flag = pt[4]
    if flag not in (0, 1):
        raise ValueError(f"bad block header flag {flag!r}")
    _check_t(t)
    return t, flag


def _header_aad(st: bytes) -> bytes:
    return encode_id("H", st)


# --------------------------------------------------------------------------
# 块构建 / 解析（纯函数，不持有存储）
# --------------------------------------------------------------------------

def index_entries(st: bytes, entries: Iterable[EdbEntry], flag: int = 1) -> Dict[bytes, bytes]:
    """Algorithm 2 l.34-40: independent hashed KV entries, numbered 1..t.

    No physical grouping of header and entries is exposed by this encoding.
    build_block/parse_block below are legacy packed-format utilities only.
    """
    items = list(entries)
    result = {block_address(st): encrypt_header(st, len(items), flag)}
    for number, item in enumerate(items, 1):
        result[entry_address(st, number)] = item.masked(st, number)
    return result


def build_block(st: bytes, entries: Iterable[EdbEntry], flag: int = 1) -> bytes:
    """构建一个完整块：`header || entry_0 || entry_1 || ...`（Alg 2 l.34-39）。

    条目按插入顺序排列，第 `t` 条用 `t` 参与掩码与地址派生。
    `flag`（Phase 4.1）：1 = 普通 P2 块；0 = Rebuilding 融合块（Alg 4 l.35）。
    """
    items: List[EdbEntry] = list(entries)
    parts = [encrypt_header(st, len(items), flag)]
    for t, item in enumerate(items):
        parts.append(item.masked(st, t))
    return b"".join(parts)


def parse_block(st: bytes, block: bytes, *, verify_addresses: bool = False
                ) -> Tuple[List[EdbEntry], Dict[int, bytes]]:
    """解析块：解密块头 -> 逐条解除掩码 -> 返回条目与条目地址。

    Args:
        verify_addresses: 为 True 时同时返回 `u_t` 表（Host 侧定位用）。

    Returns:
        (entries, {t: u_t})。`entries` 顺序与写入一致。

    Raises:
        ValueError: 格式/长度/块头不合法。**调用方必须 fail-closed**，
                    不得把解析失败当作空结果。
    """
    if len(block) < len(BLOCK_MAGIC):
        raise ValueError("block too short")
    # 块头密文长度 = 明文(5) + AG1 帧开销(3 magic + 12 nonce + 16 tag) = 36
    header_ct_len = BLOCK_HEADER_PLAIN_LEN + 3 + 12 + 16
    header = block[:len(BLOCK_MAGIC) + header_ct_len]
    t_count, _flag = decrypt_header(st, header)
    entries: List[EdbEntry] = []
    addrs: Dict[int, bytes] = {}
    offset = len(BLOCK_MAGIC) + header_ct_len
    for t in range(t_count):
        chunk = block[offset:offset + ENTRY_PLAIN_LEN]
        if len(chunk) != ENTRY_PLAIN_LEN:
            raise ValueError(f"block truncated at entry t={t}")
        entries.append(EdbEntry.unmask(chunk, st, t))
        if verify_addresses:
            addrs[t] = entry_address(st, t)
        offset += ENTRY_PLAIN_LEN
    if offset != len(block):
        raise ValueError("block has trailing bytes")
    return entries, addrs


def block_flag(st: bytes, block: bytes) -> int:
    """只解出块头标志位（0 = 融合块，可停止向更早轮次搜索）。"""
    header_ct_len = BLOCK_HEADER_PLAIN_LEN + 3 + 12 + 16
    if len(block) < len(BLOCK_MAGIC) + header_ct_len:
        raise ValueError("block too short")
    _t, flag = decrypt_header(st, block[:len(BLOCK_MAGIC) + header_ct_len])
    return flag


# --------------------------------------------------------------------------
# Host 侧块存储（纯存储，不做任何密码派生判断）
# --------------------------------------------------------------------------

class BlockStore:
    """Host 侧的块存储：`块地址 u -> 块密文`。

    刻意只做存取，不含任何密码逻辑——密码派生一律在 `host` 方法里显式进行，
    便于审计"Host 到底做了什么"。

    【Phase 4.2 任务 4：标量域版本印记】
        块地址 `u` 是 `f` 的函数（`f -> k^η -> st -> u`）。若把不同标量域版本
        （v1 4000 位 / v2 群阶）写入的块混进同一个 Store，两边的块都"结构合法"，
        但**互相永远查不到** —— 这是**静默**的数据不可见。
        因此 Store 记录一个 `version_stamp`，并在写入时**拒绝版本不一致**。
        （本阶段不实现多版本共存分区，见报告 §5。）
    """

    def __init__(self, version_stamp: "object | None" = None) -> None:
        self._blocks: Dict[bytes, bytes] = {}
        if version_stamp is None:
            from .scalar_field import VersionStamp
            version_stamp = VersionStamp()
        self.version_stamp = version_stamp

    def assert_version(self, other: "object", *, where: str = "BlockStore") -> None:
        """写入/读取前校验版本一致；不一致 -> `ProtocolVersionMismatch`。"""
        self.version_stamp.assert_compatible(other, where=where)

    def put(self, address: bytes, block: bytes) -> None:
        if not isinstance(address, bytes) or not address:
            raise ValueError("block address must be non-empty bytes")
        self._blocks[address] = block

    def get(self, address: bytes) -> Optional[bytes]:
        return self._blocks.get(address)

    def delete(self, address: bytes) -> bool:
        return self._blocks.pop(address, None) is not None

    def has(self, address: bytes) -> bool:
        return address in self._blocks

    def __len__(self) -> int:
        return len(self._blocks)

    def addresses(self) -> Tuple[bytes, ...]:
        return tuple(self._blocks.keys())

    def clone(self) -> "BlockStore":
        out = BlockStore()
        out._blocks = dict(self._blocks)
        return out
