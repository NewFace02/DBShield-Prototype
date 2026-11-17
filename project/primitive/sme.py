"""Secp256k1 SME arithmetic for encrypted counters. Prepared masks are one-use;
Host holds encrypted slots while the trusted side holds the factor and keys."""

from dataclasses import dataclass, field, FrozenInstanceError
from importlib.metadata import version
import secrets
from threading import Lock
from types import MappingProxyType
from typing import Dict, Hashable, Mapping, Optional, Tuple, Union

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
