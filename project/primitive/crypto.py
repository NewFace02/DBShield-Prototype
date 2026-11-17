"""TLV encoding, domain-separated PRF/hash, and AES-GCM helpers."""

import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================
# 1. 统一编码
# ============================================================

def _pack(tag, data):
    """
    TLV:
        1 byte type
        4 bytes length
        data
    """
    return tag + len(data).to_bytes(4, "big") + data


def encode(value):
    """
    将常用 Python 对象转换为唯一、无歧义的 bytes。
    """

    if value is None:
        return _pack(b"N", b"")

    if isinstance(value, bool):
        return _pack(b"Z", b"\x01" if value else b"\x00")

    if isinstance(value, bytes):
        return _pack(b"B", value)

    if isinstance(value, str):
        return _pack(b"S", value.encode("utf-8"))

    if isinstance(value, int):
        sign = b"\x00" if value >= 0 else b"\x01"
        x = abs(value)

        size = max(1, (x.bit_length() + 7) // 8)
        data = sign + x.to_bytes(size, "big")

        return _pack(b"I", data)

    if isinstance(value, tuple):
        data = b"".join(encode(x) for x in value)
        return _pack(b"T", data)

    if isinstance(value, list):
        data = b"".join(encode(x) for x in value)
        return _pack(b"L", data)

    raise TypeError(f"Unsupported type: {type(value)}")


# ============================================================
# 2. 随机密钥
# ============================================================

def random_key(length=32):
    return secrets.token_bytes(length)


# ============================================================
# 3. PRF
# ============================================================

def prf(key, *values, out_len=32):
    """
    基于 HMAC-SHA256 实现普通 PRF。

    F(K, x1 || x2 || ...)
    """

    if out_len < 1 or out_len > 32:
        raise ValueError("out_len must be between 1 and 32")

    message = encode(tuple(values))

    result = hmac.new(
        key,
        b"COMMON-PRF-v1" + message,
        hashlib.sha256
    ).digest()

    return result[:out_len]


# ============================================================
# 4. 通用 Hash
# ============================================================

def hash_bytes(domain, *values, out_len=32):
    """
    支持 domain separation 的可变长度 Hash。

    例如以后：
        H1 -> domain="DBShield-H1"
        H2 -> domain="DBShield-H2"
        H3 -> domain="DBShield-H3"
    """

    if out_len <= 0:
        raise ValueError("out_len must be positive")

    h = hashlib.shake_256()

    h.update(b"COMMON-HASH-v1")
    h.update(encode(domain))
    h.update(encode(tuple(values)))

    return h.digest(out_len)


# ============================================================
# 随机对称加密
# ============================================================

def sym_encrypt(key, plaintext, aad=None):
    """
    AES-GCM 随机加密。

    输出:
        version || nonce || ciphertext || tag
    """

    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")

    nonce = secrets.token_bytes(12)

    aes = AESGCM(key)
    ciphertext = aes.encrypt(nonce, plaintext, aad)

    return b"AG1" + nonce + ciphertext


def sym_decrypt(key, ciphertext, aad=None):

    if not ciphertext.startswith(b"AG1"):
        raise ValueError("invalid ciphertext format")

    nonce = ciphertext[3:15]
    data = ciphertext[15:]

    aes = AESGCM(key)

    return aes.decrypt(nonce, data, aad)
