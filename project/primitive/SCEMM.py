"""SCEMM row storage. An update generates fresh r, stores (H1(r), e) on Host,
and keeps r as the row search token. The variable-length row ciphertext and
operation byte are encoded before H2 masking. Hash choices live in dbshield.codec."""


from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Tuple, Union

from ._ggm import scemm_xor
from dbshield.codec import H1, _DOMAIN_H2


OP_ADD = b"\x01"
OP_DEL = b"\x00"
VALID_OPS = {"add", "del"}


def _xor_stream(data: bytes, seed: bytes) -> bytes:
    """Apply the existing H2 stream without intermediate Python buffers."""
    return scemm_xor(data, seed, _DOMAIN_H2)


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

    def as_dict(self) -> Dict[str, bytes]:
        return {"u": self.u, "e": self.e, "r": self.r}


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

        label 是算法的输入，地址由新鲜随机 r 派生，u = H1(r)。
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
        return SCEMMUpdateToken(u=u, e=e, r=r).as_dict()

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
