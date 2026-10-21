"""DBShield SME 模块导读

一、用途与数据约定
    本模块实现可累加的多 slot 椭圆曲线加密，支持离线准备、在线加密、
    密文累加、新增 slot 和按 slot 解密；底层为 coincurve/libsecp256k1。
    slot 是可哈希的标签，例如表名、关键词编号；由上层统一约定其含义。
    sk 为 32 字节私钥，pk 为 33 字节压缩公钥；消息是群元素 mG。
    解密得到 mG 的编码，不直接恢复整数 m。IDENTITY 是单位元的特殊编码，
    GENERATOR 是基点 G，ORDER 是群阶；Point 是 bytes 的类型别名。

二、各个类的主要作用
    ECPoint：不可变的单个点对象，缓存原生点与编码；提供 from_bytes、
        from_scalar、to_bytes、add、sub、neg，is_identity 判断单位元。
    SMESlots：Host 使用的密文 slot 向量，采用连续原生数组存储，不含随机
        因子或私钥。构造时校验外部编码；point(slot) 读取点视图，slots
        提供只读编码视图，to_dict() 导出 {slot: 点编码}。
    SMECiphertext：完整数学密文，包含随机因子 c0 和 slot 向量。
        c0/c0_point 分别返回随机因子编码/点对象，slots/slot_vector 分别
        返回编码视图/向量对象；to_wire() 导出 (c0, slot 字典)。
        实际 Host 通信使用 SMESlots，不直接发送整个 SMECiphertext。
    SMERecipients：不可变的公钥注册表，缓存已解析公钥并绑定 key_epoch。
        public_keys 返回公钥编码视图；compatible_with() 检查注册表兼容性。
        公钥/slot 集合变更后需重建注册表；key_epoch 不是每批计数器版本。
    SMEPrepared：仅供可信加密方保存的一次性预计算票据；由 prepare_enc
        创建。used 查询消费状态，discard() 主动作废；不能复制或序列化。
    SME：提供下述静态原语接口，本身不保存数据库状态。
    SMEPrecomputePool：可选的离线票据池。fill(count) 补充材料；take()
        返回 (票据, 是否命中)；encrypt(messages) 返回 (密文, 是否命中)。
        recipients/on_empty 查看配置，stats 查看命中/耗尽/队列统计，clear()
        作废池内票据。耗尽策略 raise 报错，generate 现场生成并计在线成本。
    PreparedConsumedError：票据已消费或作废；RecipientMismatchError：slot、
        公钥或 epoch 不匹配；PrecomputationUnavailableError：预计算池耗尽。
    内部辅助类：_Immutable 阻止常规属性修改；_EncodedSlots 是公钥编码
        只读视图；_SlotView 提供向量视图的公共容器方法；_PointSlots 和
        _WireSlots 分别按需暴露点对象与编码。业务代码无需直接使用它们。

三、SME 的主要接口
    keygen() -> (sk, pk)：生成一个 slot 的密钥对。
    init() -> SMECiphertext：生成空 slot 向量和新鲜随机因子。
    prepare_enc(recipients) -> SMEPrepared：离线计算 rG、各 slot 的 rXi，
        并缓存掩码编码；recipients 可传公钥字典或 SMERecipients 注册表。
    finish_enc(ticket, messages, recipients) -> SMECiphertext：在线消费票据，
        加入稀疏消息点；缺省 slot 视为零，仍需传入当前注册表检查绑定。
        修改非零位置，但复制完整向量仍是 O(N)；校验失败也会消耗票据。
    enc(public_keys, messages) -> SMECiphertext：一次完成离线和在线加密，
        messages 必须显式包含全部 slot；需计入现场预计算成本。
    shift_slots(left, right) -> SMESlots：累加两个相同 slot 集合的密文向量，
        不处理随机因子；输入顺序可以不同，原输入保持不变。
    shift(left, right) -> SMECiphertext：完整数学密文累加，同时累加随机因子。
    expand_slots(new_sk, factor, slots) -> SMESlots：可信方使用当前随机因子
        和新 slot 私钥增加零值密文；新旧 slot 集合必须互不重叠。
    expand(new_sk, ciphertext) -> SMECiphertext：上述操作的完整密文版本。
    dec_slot_point_from_parts(sk, factor, slots, slot) -> ECPoint：使用拆分
        状态解密一个 slot；slots 可为 SMESlots 或编码字典。
    dec_slot_from_parts(...) -> bytes：同上，但返回群元素编码。
    dec_slot_point(sk, ciphertext, slot) / dec_slot(...)：从完整密文中解密
        一个 slot，分别返回点对象/编码。
    dec(secret_keys, ciphertext) -> dict：解密给定私钥对应的 slot 子集。

四、模块级工具函数
    backend_info()：查看底层库、曲线及存储方式。
    scalar_to_point(m)：返回 mG 的编码；标量按群阶取模，支持零和负整数。
    validate_point(encoded, allow_identity=True)：校验编码并返回原 bytes。
    point_add、point_sub、point_neg：返回点加、点减、点求负结果的编码。
    以下划线开头的函数用于内部校验、转换、原生运算或对象构建。

五、DBShield 接入顺序与边界
    可信方注册公钥并离线 prepare_enc -> 在线 finish_enc -> Host 导入并
    shift_slots -> 可信方更新随机因子，按需 dec_slot_from_parts。
    新增 slot 时由可信方 expand_slots，再同步公钥注册表与票据池。
    Host 不接收私钥、随机因子或未消费的掩码票据；每个独立加密批次使用
    新鲜的一次性票据。点视图保留底层数组所有者，避免内存提前释放。
    本模块仅实现算术与本进程内误用防护；网络消息认证、状态版本同步、
    持久化、崩溃恢复、SGX 边界及整数恢复由 DBShield 上层负责。
"""

from collections import deque
from dataclasses import dataclass, field, FrozenInstanceError
from importlib.metadata import version
import secrets
from threading import Lock
from types import MappingProxyType
from typing import Any, Dict, Hashable, Mapping, Optional, Tuple, Union

try:
    from coincurve import PublicKey
    from coincurve._libsecp256k1 import lib as _native_lib, ffi as _ffi
    from coincurve.context import GLOBAL_CONTEXT as _CONTEXT
    from coincurve.flags import EC_COMPRESSED as _COMPRESSED
except ImportError as exc:
    raise ImportError(
        "SME requires native coincurve/libsecp256k1. Python 3.8: "
        "python -m pip install coincurve==20.0.0; Python >=3.9: "
        "python -m pip install coincurve==21.0.0"
    ) from exc

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
POINT_SIZE = 33
IDENTITY = b"\x00" * POINT_SIZE
GENERATOR = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
Point = bytes  # Backward-compatible public encoding alias.
Slot = Hashable

def backend_info() -> Dict[str, Any]:
    return {
        "backend": "coincurve/libsecp256k1",
        "coincurve_version": version("coincurve"),
        "native": hasattr(_native_lib, "secp256k1_ec_pubkey_tweak_mul"),
        "curve": "secp256k1",
        "finite_point_bytes": POINT_SIZE,
        "identity_encoding": "00" * POINT_SIZE,
        "point_cache": True,
        "vector_storage": "contiguous native pubkeys; lazy ECPoint views",
        "optimization_version": "20261014-packed-v1",
    }

def _check_secret(sk: bytes) -> bytes:
    if not isinstance(sk, bytes):
        raise TypeError("secret key must be immutable 32-byte bytes")
    if len(sk) != 32 or not 1 <= int.from_bytes(sk, "big") < ORDER:
        raise ValueError("secret key must be a canonical scalar in [1, ORDER)")
    return sk

def _random_scalar() -> bytes:
    return (secrets.randbelow(ORDER - 1) + 1).to_bytes(32, "big")

def _check_mapping(value: Mapping, name: str) -> None:
    if not isinstance(value, Mapping):
        raise TypeError(name + " must be a mapping indexed by recipient slot")

class _Immutable:
    __slots__ = ()

    def __setattr__(self, name, value):
        raise FrozenInstanceError("cannot assign to field " + repr(name))

    def __delattr__(self, name):
        raise FrozenInstanceError("cannot delete field " + repr(name))

class ECPoint(_Immutable):
    """Opaque immutable value with private native-point/encoding caches."""
    __slots__ = ("_native", "_owner", "_encoded")

    def __init__(self, encoded: bytes):
        value = _parse_point(encoded)
        object.__setattr__(self, "_native", value._native)
        object.__setattr__(self, "_owner", value._owner)
        object.__setattr__(self, "_encoded", value._encoded)

    @classmethod
    def _from_raw(cls, native, encoded=None, owner=None):
        obj = object.__new__(cls)
        object.__setattr__(obj, "_native", native)
        object.__setattr__(obj, "_owner", native if owner is None else owner)
        object.__setattr__(obj, "_encoded", encoded)
        return obj

    @classmethod
    def _from_native(cls, pk: Optional[PublicKey], encoded: Optional[bytes] = None) -> "ECPoint":
        return cls._from_raw(None if pk is None else pk.public_key, encoded, pk)

    @property
    def _pk(self):
        return None if self._native is None else PublicKey(_ffi.new("secp256k1_pubkey *", self._native[0]))

    @classmethod
    def from_bytes(cls, encoded: bytes) -> "ECPoint":
        return _parse_point(encoded)

    @classmethod
    def from_scalar(cls, scalar: int) -> "ECPoint":
        if not isinstance(scalar, int) or isinstance(scalar, bool):
            raise TypeError("scalar must be an integer")
        scalar %= ORDER
        if scalar == 0:
            return _ZERO
        native = _ffi.new("secp256k1_pubkey *")
        if not _native_lib.secp256k1_ec_pubkey_create(_CONTEXT.ctx, native, scalar.to_bytes(32, "big")):
            raise ValueError("native generator multiplication failed")
        return cls._from_raw(native)

    @property
    def is_identity(self) -> bool:
        return self._native is None

    def to_bytes(self) -> bytes:
        if self._encoded is None:
            encoded = IDENTITY if self._native is None else _encode_native(self._native)
            object.__setattr__(self, "_encoded", encoded)
        return self._encoded

    def add(self, other: "PointInput") -> "ECPoint":
        return _add(self, _as_point(other))

    def neg(self) -> "ECPoint":
        if self.is_identity:
            return self
        native = _ffi.new("secp256k1_pubkey *", self._native[0])
        if not _native_lib.secp256k1_ec_pubkey_negate(_CONTEXT.ctx, native):
            raise ValueError("native point negation failed")
        return ECPoint._from_raw(native)

    def sub(self, other: "PointInput") -> "ECPoint":
        return _add(self, _as_point(other).neg())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ECPoint):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __repr__(self) -> str:
        return "ECPoint(identity)" if self.is_identity else "ECPoint(secp256k1)"

PointInput = Union[bytes, ECPoint]
_ZERO = ECPoint._from_native(None, IDENTITY)

def _parse_point(point: bytes, allow_identity: bool = True) -> ECPoint:
    if not isinstance(point, bytes):
        raise TypeError("point must be immutable bytes")
    if point == IDENTITY:
        if not allow_identity:
            raise ValueError("recipient public key must not be the identity")
        return _ZERO
    if len(point) != POINT_SIZE or point[0] not in (2, 3):
        raise ValueError("point must be canonical compressed secp256k1 or IDENTITY")
    native = _ffi.new("secp256k1_pubkey *")
    if not _native_lib.secp256k1_ec_pubkey_parse(_CONTEXT.ctx, native, point, POINT_SIZE):
        raise ValueError("invalid compressed secp256k1 point")
    return ECPoint._from_raw(native, point)

def _as_point(value: PointInput, allow_identity: bool = True) -> ECPoint:
    if isinstance(value, ECPoint):
        if not allow_identity and value.is_identity:
            raise ValueError("recipient public key must not be the identity")
        return value
    return _parse_point(value, allow_identity)

def validate_point(point: bytes, allow_identity: bool = True) -> bytes:
    _parse_point(point, allow_identity)
    return point

def _add(left: ECPoint, right: ECPoint) -> ECPoint:
    if left.is_identity:
        return right
    if right.is_identity:
        return left
    native = _ffi.new("secp256k1_pubkey *")
    pair = _ffi.new("secp256k1_pubkey *[2]", [left._native, right._native])
    if _native_lib.secp256k1_ec_pubkey_combine(_CONTEXT.ctx, native, pair, 2):
        return ECPoint._from_raw(native)
    else:
        a, b = left.to_bytes(), right.to_bytes()
        if a[1:] == b[1:] and a[0] != b[0]:
            return _ZERO
        raise ValueError("native point addition failed")

def _mul_key(point: ECPoint, scalar: bytes) -> ECPoint:
    if point.is_identity:
        return _ZERO
    native = _ffi.new("secp256k1_pubkey *", point._native[0])
    if not _native_lib.secp256k1_ec_pubkey_tweak_mul(_CONTEXT.ctx, native, scalar):
        raise ValueError("native scalar multiplication failed")
    return ECPoint._from_raw(native)

def _encode_native(native, output=None, output_len=None):
    output = _ffi.new("unsigned char[33]") if output is None else output
    output_len = _ffi.new("size_t *", POINT_SIZE) if output_len is None else output_len
    output_len[0] = POINT_SIZE
    if not _native_lib.secp256k1_ec_pubkey_serialize(_CONTEXT.ctx, output, output_len, native, _COMPRESSED):
        raise ValueError("native point serialization failed")
    return bytes(_ffi.buffer(output, POINT_SIZE))

def scalar_to_point(scalar: int) -> bytes:
    return ECPoint.from_scalar(scalar).to_bytes()

def point_add(left: PointInput, right: PointInput) -> bytes:
    return _as_point(left).add(right).to_bytes()

def point_neg(point: PointInput) -> bytes:
    return _as_point(point).neg().to_bytes()

def point_sub(left: PointInput, right: PointInput) -> bytes:
    return _as_point(left).sub(right).to_bytes()

class _EncodedSlots(Mapping):
    """Read-only bytes view. Serialization is cached on each point value."""
    def __init__(self, points: Mapping[Slot, ECPoint]):
        self._points = points

    def __getitem__(self, slot: Slot) -> bytes:
        return self._points[slot].to_bytes()

    def __iter__(self):
        return iter(self._points)

    def __len__(self) -> int:
        return len(self._points)

class _SlotView(Mapping):
    __slots__ = ('_vector',)

    def __init__(self, vector):
        self._vector = vector

    def __iter__(self):
        return iter(self._vector._labels)

    def __len__(self):
        return len(self._vector)

class _PointSlots(_SlotView):
    __slots__ = ()

    def __getitem__(self, slot):
        return self._vector.point(slot)

class _WireSlots(_SlotView):
    __slots__ = ()

    def __getitem__(self, slot):
        return self._vector._encode_at(self._vector._index[slot])

class SMESlots(_Immutable):
    """Immutable Host vector, stored in one contiguous native allocation."""
    __slots__ = ("_labels", "_index", "_data", "_finite", "_encoded")

    def __init__(self, slots: Mapping[Slot, bytes]):
        _check_mapping(slots, "slots")
        labels = tuple(slots)
        data = _ffi.new("secp256k1_pubkey[]", max(1, len(labels)))
        finite = bytearray(len(labels))
        encoded = []
        for i, slot in enumerate(labels):
            value = slots[slot]
            if not isinstance(value, bytes):
                raise TypeError("point must be immutable bytes")
            if value != IDENTITY:
                if len(value) != POINT_SIZE or value[0] not in (2, 3):
                    raise ValueError("point must be canonical compressed secp256k1 or IDENTITY")
                if not _native_lib.secp256k1_ec_pubkey_parse(
                    _CONTEXT.ctx, _ffi.addressof(data, i), value, POINT_SIZE
                ):
                    raise ValueError("invalid compressed secp256k1 point")
                finite[i] = 1
            encoded.append(value)
        self._install(labels, MappingProxyType({slot: i for i, slot in enumerate(labels)}),
                      data, bytes(finite), encoded)

    def _install(self, labels, index, data, finite, encoded):
        object.__setattr__(self, "_labels", labels)
        object.__setattr__(self, "_index", index)
        object.__setattr__(self, "_data", data)
        object.__setattr__(self, "_finite", finite)
        object.__setattr__(self, "_encoded", encoded)

    @classmethod
    def _from_buffers(cls, labels, index, data, finite, encoded):
        obj = object.__new__(cls)
        obj._install(labels, index, data, bytes(finite), encoded)
        return obj

    @classmethod
    def _from_native(cls, owned_points: Dict[Slot, ECPoint]) -> "SMESlots":
        labels = tuple(owned_points)
        data = _ffi.new("secp256k1_pubkey[]", max(1, len(labels)))
        finite = bytearray(len(labels))
        encoded = []
        for i, slot in enumerate(labels):
            point = owned_points[slot]
            if not point.is_identity:
                data[i] = point._native[0]
                finite[i] = 1
            encoded.append(point._encoded)
        return cls._from_buffers(labels, MappingProxyType({slot: i for i, slot in enumerate(labels)}),
                                 data, finite, encoded)

    @property
    def _points(self):
        return _PointSlots(self)

    @property
    def slots(self) -> Mapping[Slot, bytes]:
        return _WireSlots(self)

    def point(self, slot: Slot) -> ECPoint:
        i = self._index[slot]
        if not self._finite[i]:
            return _ZERO
        return ECPoint._from_raw(_ffi.addressof(self._data, i), self._encoded[i], self._data)

    def _encode_at(self, i, output=None, output_len=None):
        encoded = self._encoded[i]
        if encoded is None:
            encoded = (_encode_native(_ffi.addressof(self._data, i), output, output_len)
                       if self._finite[i] else IDENTITY)
            self._encoded[i] = encoded
        return encoded

    def _serialize_all(self):
        output = _ffi.new("unsigned char[33]")
        output_len = _ffi.new("size_t *", POINT_SIZE)
        for i in range(len(self)):
            if self._encoded[i] is None:
                self._encode_at(i, output, output_len)

    def to_dict(self) -> Dict[Slot, bytes]:
        self._serialize_all()
        return dict(zip(self._labels, self._encoded))

    def __len__(self) -> int:
        return len(self._labels)

    def __repr__(self) -> str:
        return "SMESlots({} slots)".format(len(self))

@dataclass(frozen=True, init=False, eq=False)
class SMECiphertext:
    """Full arithmetic ciphertext. Do not use as the Host state/message."""
    _factor: ECPoint = field(repr=False)
    _vector: SMESlots = field(repr=False)

    def __init__(self, c0: bytes, slots: Mapping[Slot, bytes]):
        object.__setattr__(self, "_factor", _parse_point(c0))
        object.__setattr__(self, "_vector", SMESlots(slots))

    @classmethod
    def _from_native(cls, factor: ECPoint, vector: SMESlots) -> "SMECiphertext":
        obj = object.__new__(cls)
        object.__setattr__(obj, "_factor", factor)
        object.__setattr__(obj, "_vector", vector)
        return obj

    @property
    def c0(self) -> bytes:
        return self._factor.to_bytes()

    @property
    def c0_point(self) -> ECPoint:
        return self._factor

    @property
    def slots(self) -> Mapping[Slot, bytes]:
        return self._vector.slots

    @property
    def slot_vector(self) -> SMESlots:
        return self._vector

    def to_wire(self):
        """Canonical full mathematical ciphertext export, with cached bytes."""
        return self.c0, self._vector.to_dict()

    def __repr__(self) -> str:
        return "SMECiphertext({} slots)".format(len(self._vector))

@dataclass(frozen=True, init=False, eq=False)
class SMERecipients:
    """Immutable public-key registry; parse once and bind preprocessing."""
    _points: Mapping[Slot, ECPoint] = field(repr=False)
    _binding: frozenset = field(repr=False)
    key_epoch: int

    def __init__(self, public_keys: Mapping[Slot, bytes], key_epoch: int = 0):
        _check_mapping(public_keys, "public_keys")
        if not isinstance(key_epoch, int) or isinstance(key_epoch, bool) or key_epoch < 0:
            raise ValueError("key_epoch must be a non-negative integer")
        points = {slot: _parse_point(pk, allow_identity=False) for slot, pk in public_keys.items()}
        object.__setattr__(self, "_points", MappingProxyType(points))
        object.__setattr__(self, "_binding", frozenset((slot, p.to_bytes()) for slot, p in points.items()))
        object.__setattr__(self, "key_epoch", key_epoch)
        object.__setattr__(self, "_labels", tuple(points))
        object.__setattr__(self, "_index", MappingProxyType({slot: i for i, slot in enumerate(points)}))

    @property
    def public_keys(self) -> Mapping[Slot, bytes]:
        return _EncodedSlots(self._points)

    def compatible_with(self, other: "SMERecipients") -> bool:
        return self is other or (self.key_epoch == other.key_epoch and self._binding == other._binding)

    def __len__(self) -> int:
        return len(self._points)

def _recipients(value: Union[Mapping[Slot, bytes], SMERecipients]) -> SMERecipients:
    return value if isinstance(value, SMERecipients) else SMERecipients(value)

class PreparedConsumedError(RuntimeError):
    pass

class RecipientMismatchError(ValueError):
    pass

class PrecomputationUnavailableError(LookupError):
    pass

class SMEPrepared:
    """Confidential one-use masks. No scalar rho is retained or exported."""
    __slots__ = ("_registry", "_material", "_lock", "_used")

    def __init__(self):
        raise TypeError("preprocessing tickets must be created by SME.prepare_enc")

    @classmethod
    def _create(cls, registry: SMERecipients, material: SMECiphertext) -> "SMEPrepared":
        obj = object.__new__(cls)
        obj._registry = registry
        obj._material = material
        obj._lock = Lock()
        obj._used = False
        return obj

    @property
    def used(self) -> bool:
        with self._lock:
            return self._used

    def _take(self) -> Tuple[SMERecipients, SMECiphertext]:
        with self._lock:
            if self._used:
                raise PreparedConsumedError("preprocessing ticket already consumed/discarded")
            self._used = True
            material = self._material
            self._material = None
            return self._registry, material

    def discard(self) -> None:
        with self._lock:
            self._used = True
            self._material = None

    def __copy__(self):
        raise TypeError("one-use preprocessing tickets cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("one-use preprocessing tickets cannot be copied")

    def __reduce__(self):
        raise TypeError("one-use preprocessing tickets cannot be serialized")

    def __repr__(self) -> str:
        return "SMEPrepared(used={})".format(self.used)

def _check_ciphertext(ciphertext: SMECiphertext) -> None:
    if not isinstance(ciphertext, SMECiphertext):
        raise TypeError("ciphertext must be SMECiphertext")

class SME:
    """Stateless arithmetic. Existing seven interfaces remain available."""
    @staticmethod
    def keygen() -> Tuple[bytes, bytes]:
        sk = _random_scalar()
        return sk, PublicKey.from_valid_secret(sk).format(compressed=True)

    @staticmethod
    def init() -> SMECiphertext:
        factor = ECPoint._from_native(PublicKey.from_valid_secret(_random_scalar()))
        return SMECiphertext._from_native(factor, SMESlots._from_native({}))

    @staticmethod
    def prepare_enc(public_keys: Union[Mapping[Slot, bytes], SMERecipients]) -> SMEPrepared:
        """Offline: new r, rG, all rXi, and their cached wire encodings."""
        registry = _recipients(public_keys)
        r = _random_scalar()
        factor = ECPoint.from_scalar(int.from_bytes(r, "big"))
        data = _ffi.new("secp256k1_pubkey[]", max(1, len(registry)))
        for i, pk in enumerate(registry._points.values()):
            data[i] = pk._native[0]
            if not _native_lib.secp256k1_ec_pubkey_tweak_mul(_CONTEXT.ctx, _ffi.addressof(data, i), r):
                raise ValueError("native offline multiplication failed")
        vector = SMESlots._from_buffers(registry._labels, registry._index, data,
                                       b"\x01" * len(registry), [None] * len(registry))
        factor.to_bytes()
        vector._serialize_all()
        material = SMECiphertext._from_native(factor, vector)
        return SMEPrepared._create(registry, material)

    @staticmethod
    def finish_enc(
        prepared: SMEPrepared, messages: Mapping[Slot, PointInput],
        recipients: Union[Mapping[Slot, bytes], SMERecipients],
    ) -> SMECiphertext:
        """Consume once; add sparse point messages, with absent slots = zero."""
        if not isinstance(prepared, SMEPrepared):
            raise TypeError("prepared must be SMEPrepared")
        bound, zero_ciphertext = prepared._take()
        current = _recipients(recipients)
        if not bound.compatible_with(current):
            raise RecipientMismatchError("preprocessing does not match current keys/recipient epoch")
        _check_mapping(messages, "messages")
        if any(slot not in bound._points for slot in messages):
            raise RecipientMismatchError("message recipient absent from preprocessed vector")
        source = zero_ciphertext.slot_vector
        n = len(source)
        data = _ffi.new("secp256k1_pubkey[]", max(1, n))
        _ffi.memmove(data, source._data, n * _ffi.sizeof("secp256k1_pubkey"))
        finite = bytearray(source._finite)
        encoded = source._encoded.copy()
        pair = _ffi.new("secp256k1_pubkey *[2]")
        scratch = _ffi.new("secp256k1_pubkey *")
        for slot, value in messages.items():
            message = _as_point(value)
            if not message.is_identity:
                i = source._index[slot]
                if not finite[i]:
                    data[i] = message._native[0]
                    finite[i] = 1
                else:
                    pair[0], pair[1] = _ffi.addressof(data, i), message._native
                    if _native_lib.secp256k1_ec_pubkey_combine(_CONTEXT.ctx, scratch, pair, 2):
                        data[i] = scratch[0]
                    else:
                        a, b = source._encode_at(i), message.to_bytes()
                        if a[1:] != b[1:] or a[0] == b[0]:
                            raise ValueError("native point addition failed")
                        finite[i] = 0
                encoded[i] = None
        vector = SMESlots._from_buffers(source._labels, source._index, data, finite, encoded)
        output, output_len = _ffi.new("unsigned char[33]"), _ffi.new("size_t *", POINT_SIZE)
        for slot in messages:
            i = source._index[slot]
            if vector._encoded[i] is None:
                vector._encode_at(i, output, output_len)
        return SMECiphertext._from_native(zero_ciphertext.c0_point, vector)

    @staticmethod
    def enc(
        public_keys: Union[Mapping[Slot, bytes], SMERecipients],
        messages: Mapping[Slot, PointInput],
    ) -> SMECiphertext:
        """Full fresh Enc; backward-compatible COMPLETE message-vector API."""
        registry = _recipients(public_keys)
        _check_mapping(messages, "messages")
        if registry._points.keys() != messages.keys():
            raise RecipientMismatchError("public key and message recipient sets must match")
        return SME.finish_enc(SME.prepare_enc(registry), messages, registry)

    @staticmethod
    def shift_slots(left: SMESlots, right: SMESlots) -> SMESlots:
        """Client P1 / Host P2 online: all slot additions, NO c0 or SK."""
        if not isinstance(left, SMESlots) or not isinstance(right, SMESlots):
            raise TypeError("shift_slots requires two SMESlots objects")
        if left._index.keys() != right._index.keys():
            raise RecipientMismatchError("Shift requires identical recipient sets")
        n = len(left)
        data = _ffi.new("secp256k1_pubkey[]", max(1, n))
        finite = bytearray(n)
        encoded = [None] * n
        pair = _ffi.new("secp256k1_pubkey *[2]")
        same_order = left._labels == right._labels
        combine = _native_lib.secp256k1_ec_pubkey_combine
        address = _ffi.addressof
        for i, slot in enumerate(left._labels):
            j = i if same_order else right._index[slot]
            if not left._finite[i]:
                if right._finite[j]:
                    data[i] = right._data[j]
                    finite[i] = 1
                encoded[i] = right._encoded[j]
            elif not right._finite[j]:
                data[i] = left._data[i]
                finite[i] = 1
                encoded[i] = left._encoded[i]
            else:
                pair[0], pair[1] = address(left._data, i), address(right._data, j)
                if combine(_CONTEXT.ctx, address(data, i), pair, 2):
                    finite[i] = 1
                else:
                    a, b = left._encode_at(i), right._encode_at(j)
                    if a[1:] != b[1:] or a[0] == b[0]:
                        raise ValueError("native point addition failed")
                    encoded[i] = IDENTITY
        return SMESlots._from_buffers(left._labels, left._index, data, finite, encoded)

    @staticmethod
    def shift(left: SMECiphertext, right: SMECiphertext) -> SMECiphertext:
        """Full mathematical Shift; not a protocol ownership/transport API."""
        _check_ciphertext(left)
        _check_ciphertext(right)
        vector = SME.shift_slots(left.slot_vector, right.slot_vector)
        return SMECiphertext._from_native(_add(left.c0_point, right.c0_point), vector)

    @staticmethod
    def expand_slots(
        secret_keys: Mapping[Slot, bytes], random_factor: PointInput, slots: SMESlots,
    ) -> SMESlots:
        """Trusted Setup/DDL: add new zero slots using current private factor."""
        _check_mapping(secret_keys, "secret_keys")
        if not isinstance(slots, SMESlots):
            raise TypeError("slots must be SMESlots")
        if any(slot in slots._index for slot in secret_keys):
            raise RecipientMismatchError("Expand requires disjoint new recipients")
        factor = _as_point(random_factor)
        if not secret_keys:
            return slots
        labels = slots._labels + tuple(secret_keys)
        data = _ffi.new("secp256k1_pubkey[]", len(labels))
        _ffi.memmove(data, slots._data, len(slots) * _ffi.sizeof("secp256k1_pubkey"))
        finite = bytearray(slots._finite) + bytearray(len(secret_keys))
        encoded = slots._encoded.copy() + [None] * len(secret_keys)
        for i, sk in enumerate(secret_keys.values(), len(slots)):
            sk = _check_secret(sk)
            if factor.is_identity:
                encoded[i] = IDENTITY
            else:
                data[i] = factor._native[0]
                if not _native_lib.secp256k1_ec_pubkey_tweak_mul(_CONTEXT.ctx, _ffi.addressof(data, i), sk):
                    raise ValueError("native expansion multiplication failed")
                finite[i] = 1
        index = MappingProxyType({slot: i for i, slot in enumerate(labels)})
        return SMESlots._from_buffers(labels, index, data, finite, encoded)

    @staticmethod
    def expand(secret_keys: Mapping[Slot, bytes], ciphertext: SMECiphertext) -> SMECiphertext:
        _check_ciphertext(ciphertext)
        return SMECiphertext._from_native(
            ciphertext.c0_point,
            SME.expand_slots(secret_keys, ciphertext.c0_point, ciphertext.slot_vector),
        )

    @staticmethod
    def dec_slot_point_from_parts(
        secret_key: bytes, random_factor: PointInput,
        slots: Union[SMESlots, Mapping[Slot, bytes]], slot: Slot,
    ) -> ECPoint:
        """TEE: recover one point without assembling/scanning a full vector."""
        sk = _check_secret(secret_key)
        factor = _as_point(random_factor)
        if isinstance(slots, SMESlots):
            ci = slots.point(slot)
        else:
            _check_mapping(slots, "slots")
            ci = _parse_point(slots[slot])
        negative_sk = (ORDER - int.from_bytes(sk, "big")).to_bytes(32, "big")
        return _add(ci, _mul_key(factor, negative_sk))

    @staticmethod
    def dec_slot_from_parts(secret_key, random_factor, slots, slot) -> bytes:
        return SME.dec_slot_point_from_parts(secret_key, random_factor, slots, slot).to_bytes()

    @staticmethod
    def dec_slot_point(secret_key: bytes, ciphertext: SMECiphertext, slot: Slot) -> ECPoint:
        _check_ciphertext(ciphertext)
        return SME.dec_slot_point_from_parts(secret_key, ciphertext.c0_point, ciphertext.slot_vector, slot)

    @staticmethod
    def dec_slot(secret_key: bytes, ciphertext: SMECiphertext, slot: Slot) -> bytes:
        return SME.dec_slot_point(secret_key, ciphertext, slot).to_bytes()

    @staticmethod
    def dec(secret_keys: Mapping[Slot, bytes], ciphertext: SMECiphertext) -> Dict[Slot, bytes]:
        _check_ciphertext(ciphertext)
        _check_mapping(secret_keys, "secret_keys")
        if any(slot not in ciphertext.slots for slot in secret_keys):
            raise KeyError("decryption recipient absent from ciphertext")
        return {slot: SME.dec_slot(sk, ciphertext, slot) for slot, sk in secret_keys.items()}

class SMEPrecomputePool:
    """Optional Client/TEE helper; use separate instances for each actor."""
    def __init__(self, recipients: SMERecipients, on_empty: str = "raise"):
        if not isinstance(recipients, SMERecipients):
            raise TypeError("pool requires a persistent SMERecipients registry")
        if on_empty not in ("raise", "generate"):
            raise ValueError("on_empty must be 'raise' or 'generate'")
        self._recipients = recipients
        self._on_empty = on_empty
        self._queue = deque()
        self._lock = Lock()
        self._hits = self._misses = 0

    @property
    def recipients(self) -> SMERecipients:
        return self._recipients

    @property
    def on_empty(self) -> str:
        return self._on_empty

    def fill(self, count: int) -> None:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("count must be a non-negative integer")
        for _ in range(count):
            item = SME.prepare_enc(self.recipients)
            with self._lock:
                self._queue.append(item)

    def take(self) -> Tuple[SMEPrepared, bool]:
        with self._lock:
            if self._queue:
                self._hits += 1
                return self._queue.popleft(), True
            self._misses += 1
        if self.on_empty == "raise":
            raise PrecomputationUnavailableError("fresh preprocessing pool is empty")
        return SME.prepare_enc(self.recipients), False

    def encrypt(self, messages: Mapping[Slot, PointInput]) -> Tuple[SMECiphertext, bool]:
        item, hit = self.take()
        return SME.finish_enc(item, messages, self.recipients), hit

    @property
    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {"queued": len(self._queue), "hits": self._hits, "misses": self._misses}

    def clear(self) -> None:
        with self._lock:
            while self._queue:
                self._queue.popleft().discard()
