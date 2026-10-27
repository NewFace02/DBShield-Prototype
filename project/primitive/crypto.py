"""DBShield 通用密码工具模块导读

一、用途与数据约定
    本模块没有业务类，集中提供统一编码、随机密钥、普通 PRF、域分离 Hash、
    等长 XOR 和 AES-GCM 随机认证加密。除 AES-GCM 依赖 cryptography 外，
    其余使用 Python 标准库；各接口不保存数据库或协议状态。

二、编码与随机密钥接口
    encode(value) -> bytes：把受支持的对象编码成带类型和长度的 TLV 字节串。
        支持 None、bool、bytes、UTF-8 字符串、有符号整数，以及可递归包含
        这些值的 tuple/list；区分类型与元素边界，不支持 dict 或自定义对象。
        这是协议输入编码，不是 pickle；本模块没有对应的通用 decode 接口。
    _pack(tag, data) -> bytes：内部 TLV 拼接；1 字节类型标记、4 字节大端
        长度及原始数据。业务代码通常直接使用 encode。
    random_key(length=32) -> bytes：使用 secrets 生成指定字节数的随机值；
        默认 32 字节。作为 AES 密钥时，长度须符合 AES 接口的要求。

三、派生、Hash 与 XOR 接口
    prf(key, *values, out_len=32) -> bytes：以 key 为 HMAC-SHA256 密钥，
        对固定域标记及 encode(tuple(values)) 求值，再截断到 out_len 字节；
        out_len 范围为 1..32。它是普通 PRF，不提供 CPRF 的受限授权能力。
    hash_bytes(domain, *values, out_len=32) -> bytes：使用 SHAKE-256 输出
        指定长度的摘要，out_len 必须为正；把 domain 与参数分别编码，
        用于区分不同协议用途。domain 是用途标签，不是秘密密钥。
    xor_bytes(a, b) -> bytes：逐字节异或；要求两输入等长，否则抛 ValueError。
        本接口不会自动扩展密钥流，也不单独构成认证加密。

四、对称认证加密接口
    sym_encrypt(key, plaintext, aad=None) -> bytes：AES-GCM 加密字节明文。
        key 长度为 16/24/32 字节，每次生成 12 字节随机 nonce。
        返回格式为 b"AG1" || nonce || 密文 || 16 字节认证标签；最后两项
        由 AESGCM.encrypt 一起返回。aad 为可选附加认证数据，不加密也不
        自动写入返回值，解密方需自行持有相同 aad。
    sym_decrypt(key, ciphertext, aad=None) -> bytes：检查 AG1 前缀，拆出
        nonce，验证标签并恢复明文。前缀不符抛 ValueError；认证失败时底层
        抛 cryptography.exceptions.InvalidTag，不会返回部分明文。

五、DBShield 使用约定
    标签/地址派生可用 prf；不同用途的公开 Hash 可用 hash_bytes 的不同
    domain；行或元数据的字节载荷可用 sym_encrypt/sym_decrypt。
    两端必须使用一致的编码、用途标签、长度与 aad；若需加密结构化对象，
    由上层约定可解码的载荷格式。密钥管理、网络封装、重放检测与持久化由
    上层负责，本模块不把普通 PRF、Hash 或 XOR 自动组合成完整协议。
"""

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
# 5. XOR
# ============================================================

def xor_bytes(a, b):
    if len(a) != len(b):
        raise ValueError("XOR inputs must have equal length")

    # Public prefixes fix operand/result widths, including leading-zero inputs.
    left = int.from_bytes(b"\x01" + bytes(a), "big")
    right = int.from_bytes(b"\x02" + bytes(b), "big")
    return (left ^ right).to_bytes(len(a) + 1, "big")[1:]


# ============================================================
# 6. 随机对称加密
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
