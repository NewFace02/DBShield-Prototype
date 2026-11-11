"""DBShield SCEMM 模块导读

一、用途与数据约定
    本模块按论文 Algorithm 2 的接口保存与检索行记录：为每次更新生成随机
    行 token r，以 H1(r) 为存储地址，对行值与操作标记进行掩码后写入 EMM。
    label/value 均为 bytes，op 只允许 "add" 或 "del"；默认 r 长度为
    16 字节，由 security_bytes 配置。本对象不维护每个 label 的计数器。
    在 DBShield 中，r 可作为新的行 token t；上层负责索引中的 token 替换。

二、各个类与常量的主要作用
    SCEMMUpdateToken：不可变的更新结果容器；u 是地址，e 是掩码载荷，
        r 是本次随机 token，label 仅供关联/追踪。as_dict() 导出这四个字段。
    SCEMM：持有 Host 侧映射 _Te，实现生成更新结果、写入、单条及批量查询。
        默认 _Te 是内存字典；部分接口也兼容具有相应方法的后端存储。
    OP_ADD/OP_DEL：载荷末尾的单字节操作编码；VALID_OPS 是合法操作名称集合。

三、SCEMM 的主要接口
    SCEMM(security_bytes=16) / setup(security_bytes=16) -> SCEMM：创建
        空 EMM；论文中的固定主密钥 K 和初始状态 st 在此方案中为 ⊥。
    update_token(label, value, op) -> dict：生成新鲜 r，计算 u=H1(r)，
        对 len(value)||value||op 编码并掩码，返回 {u,e,r,label}；不写入 _Te。
        label 不参与地址派生，同一 label 多次调用也不会自动覆盖之前的地址。
    update(utk) -> self：接收上述字典或 SCEMMUpdateToken，将 _Te[u]=e。
        该接口实际只需要 u/e 字段；返回对象自身，方便连续调用。
    search_token(st, ...) -> bytes：直接返回 st（即 r）；额外参数仅用于
        兼容调用，不参与运算。这里不实现复杂查询表达式或计数器推导。
    search(tk, with_op=True)：tk 可为原始 r，也可为含 "tk" 或 "r" 的字典。
        默认返回 (value,op)；地址缺失时返回 (None,"del")。
        with_op=False 时采用论文返回语义：新增记录返回 value，删除标记或
        地址缺失返回 None。格式异常可能抛 TypeError 或 ValueError。
    search_many(tokens, with_op=True) -> dict：批量查询，返回 {r:查询结果}，
        语义与逐次 search 一致；空输入返回 {}，重复 token 合并为同一字典项。
        后端若提供 get_many(keys)，则批量读取；否则逐键 get。
        这是批量存储访问优化，不是把每条记录的掩码恢复改为一次密码运算。

四、内部辅助函数与实际编码
    _encode_payload(value,op)：输出 8 字节大端长度 || value || 1 字节操作。
    _decode_payload(payload)：检查总长度、操作字节并恢复 (value,op)。
    _xor_stream(data,seed)：依次计算 H2(seed || 4字节大端块计数器)，拼接
        并截断成等长掩码后异或；计数器从 0 开始，加掩码与去掩码共用此函数。
        这是当前代码对可变长度 H2 掩码的实现，不能与其他掩码展开格式混用。
    本模块依赖同包 MyHash.py 的 H1/H2；不会自动改用 crypto.hash_bytes，
        集成时须保留两端一致的 Hash 定义。

五、DBShield 接入顺序与边界
    可信更新方调用 update_token -> 将 (u,e) 交给 Host 执行 update ->
    上层保存/替换新的行 token r -> 查询时将获授权 token 交给 Host search。
    本地生成结果还包含 r/label，不能把整个返回字典都等同于论文的 (u,e)
    更新载荷；何时向 Host 公开 r 由上层协议决定，持有 r 可恢复对应载荷。
    "del" 是记录内的逻辑操作标记，不会物理删除旧地址，也不会自动让旧
    token 失效；是否继续暴露旧 token 及如何清理旧记录由上层管理。
    本实现不提供 AES-GCM 式认证标签、状态持久化或 SGX 隔离；载荷结构检查
    不等于密码学完整性验证。生成 token 的可信方与 Host 是协议角色分工，
    并不会因为方法属于同一个 Python 类就自动形成安全边界。

六、原始论文算法对照（保留原说明）

Π_SCEMM — 论文 Algorithm 2 的最小动态 EMM 实现
=================================================

本模块按用户给出的 Algorithm 2: Π_SCEMM 实现行存储 EMM。
它不是带客户端计数器的 SCEMM 变体，而是论文图中的极简接口：

Setup(1^λ):
    T_e ← empty map
    return K = ⊥, st = ⊥, EMM = T_e

UpdateToken(u = (l, v, op)):
    r ←$ {0,1}^λ
    u ← H1(r)
    e ← (v || op) ⊕ H2(r)
    return st' = r, utk = (u, e)

Update(EMM = T_e, utk = (u, e)):
    T_e[u] ← e
    return EMM' = T_e

SearchToken(..., st = r, ...):
    return st' = ⊥, tk = r

Search(EMM = T_e, tk = r):
    u ← H1(r)
    v || op ← T_e[u] ⊕ H2(r)
    if op = del then return ⊥ else return v

在 DBShield 中，UpdateToken 返回的随机 r 同时作为新的 row token t，
即 Enclave 会执行“Replace r.id = t”。Host 后续只需用该 token 调用 Search。

"""


from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple, Union

from .MyHash import H1, H2
from .crypto import xor_bytes


OP_ADD = b"\x01"
OP_DEL = b"\x00"
VALID_OPS = {"add", "del"}


def _xor_stream(data: bytes, seed: bytes) -> bytes:
    """使用 H2(r) 作为种子扩展出与 data 等长的掩码，并执行 XOR。"""
    out = bytearray()
    counter = 0
    while len(out) < len(data):
        out.extend(H2(seed + counter.to_bytes(4, "big")))
        counter += 1
    mask = bytes(out[: len(data)])
    return xor_bytes(data, mask)


def _encode_payload(value: bytes, op: str) -> bytes:
    """固定地将 (v, op) 编码为 len(v)||v||op，避免 pickle 参与密码协议。"""
    if op not in VALID_OPS:
        raise ValueError("op must be 'add' or 'del'")
    op_byte = OP_ADD if op == "add" else OP_DEL
    return len(value).to_bytes(8, "big") + value + op_byte


def _decode_payload(payload: bytes) -> Tuple[bytes, str]:
    if len(payload) < 9:
        raise ValueError("invalid SCEMM payload: too short")
    value_len = int.from_bytes(payload[:8], "big")
    expected_len = 8 + value_len + 1
    if len(payload) != expected_len:
        raise ValueError("invalid SCEMM payload length")
    value = payload[8 : 8 + value_len]
    op_byte = payload[-1:]
    if op_byte == OP_ADD:
        op = "add"
    elif op_byte == OP_DEL:
        op = "del"
    else:
        raise ValueError("invalid SCEMM op byte")
    return value, op


@dataclass(frozen=True)
class SCEMMUpdateToken:
    """论文中的 utk=(u,e)，另保留 r 作为 st'/row token，方便 DBShield 调用。"""

    u: bytes
    e: bytes
    r: bytes
    label: Optional[bytes] = None

    def as_dict(self) -> Dict[str, bytes]:
        return {"u": self.u, "e": self.e, "r": self.r, "label": self.label}


class SCEMM:
    """论文 Algorithm 2: Π_SCEMM 的服务端 EMM 映射 T_e。"""

    def __init__(self, security_bytes: int = 16, *, store=None):
        # Setup: T_e ← empty map; K=⊥, st=⊥。本对象只保存 Host 侧 EMM=T_e。
        self.security_bytes = int(security_bytes)
        self._Te = {} if store is None else store

    @staticmethod
    def setup(security_bytes: int = 16) -> "SCEMM":
        """Setup(1^λ): 返回空 EMM=T_e。K 和 st 在该算法中均为 ⊥。"""
        return SCEMM(security_bytes=security_bytes)

    def update_token(self, label: bytes, value: bytes, op: str) -> Dict[str, bytes]:
        """
        UpdateToken(u=(l,v,op))。

        label l 只保留在返回结果中用于调试/追踪；严格按算法，地址不由 l 派生，
        而由新鲜随机 r 派生：u=H1(r)。
        """
        if not isinstance(value, bytes):
            raise TypeError("SCEMM value must be bytes")
        if not isinstance(label, bytes):
            raise TypeError("SCEMM label must be bytes")
        if op not in VALID_OPS:
            raise ValueError("op must be 'add' or 'del'")

        # r ←$ {0,1}^λ；在 DBShield 中这个 r 就是新的行 token t。
        r = os.urandom(self.security_bytes)
        u = H1(r)
        payload = _encode_payload(value, op)
        e = _xor_stream(payload, r)
        return SCEMMUpdateToken(u=u, e=e, r=r, label=label).as_dict()

    def update(self, utk: Union[Dict[str, bytes], SCEMMUpdateToken]) -> "SCEMM":
        """Update(EMM=T_e, utk=(u,e)): T_e[u] ← e。"""
        if isinstance(utk, SCEMMUpdateToken):
            u, e = utk.u, utk.e
        else:
            u, e = utk["u"], utk["e"]
        return self.update_many({u: e})

    def update_many(self, updates):
        """Apply u -> e tokens in the caller's existing storage transaction."""
        if hasattr(self._Te, "put_many"):
            self._Te.put_many(updates)
        else:
            self._Te.update(updates)
        return self

    @staticmethod
    def search_token(st: bytes, *_: Any, **__: Any) -> bytes:
        """SearchToken(..., st=r, ...): return tk=r。"""
        if not isinstance(st, bytes):
            raise TypeError("SCEMM search state/token must be bytes")
        return st

    def search(self, tk: Union[bytes, Dict[str, bytes]], *, with_op: bool = True):
        """
        Search(EMM=T_e, tk=r)。

        默认返回 (v, op)，便于 Host/测试代码检查删除标记；若 with_op=False，
        则严格返回论文语义：op=del 时返回 None，否则返回 v。
        """
        if isinstance(tk, dict):
            # 兼容旧调用：{"tk": r, ...}，但不再需要 hkey/密钥。
            r = tk.get("tk") or tk.get("r")
        else:
            r = tk
        if not isinstance(r, bytes):
            raise TypeError("SCEMM search token must be bytes")

        return self.search_many([r], with_op=with_op)[r]

    def search_many(self, tokens, *, with_op: bool = True):
        """Batch version of Search(EMM, tk).

        This is a protocol-preserving engineering optimization.  It computes the
        same result as repeated ``search(token, with_op=...)`` calls, but uses
        the backing store's ``get_many`` method when available, which is much
        faster for PostgreSQL-backed EMM when thousands of row tokens must be
        resolved.

        Returns:
            dict mapping each valid byte token to the corresponding Search
            result.  Missing tokens follow the same convention as ``search``.
        """
        token_list = []
        for tk in tokens:
            if isinstance(tk, dict):
                r = tk.get("tk") or tk.get("r")
            else:
                r = tk
            if not isinstance(r, bytes):
                raise TypeError("SCEMM search token must be bytes")
            token_list.append(r)

        if not token_list:
            return {}

        key_to_token = {H1(r): r for r in token_list}
        keys = list(key_to_token.keys())

        if hasattr(self._Te, "get_many"):
            values = self._Te.get_many(keys)
        else:
            values = {u: self._Te.get(u) for u in keys}

        out = {}
        for u in keys:
            r = key_to_token[u]
            e = values.get(u)
            if e is None:
                out[r] = None if not with_op else (None, "del")
                continue
            payload = _xor_stream(e, r)
            value, op = _decode_payload(payload)
            out[r] = (value, op) if with_op else (None if op == "del" else value)
        return out
