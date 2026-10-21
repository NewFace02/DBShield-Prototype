# Audit script 1b: follow-ups on the HMAC zero-pad collision, _pack bound, type collapsing.
import sys, os, enum, decimal
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto

print("=" * 70)
print("A. prf: HMAC key padding makes distinct key byte-strings equivalent")
print("=" * 70)
k = b"SECRET"
for other in [b"SECRET" + b"\x00", b"SECRET" + b"\x00" * 8, b"SECRET" + b"\x00" * 58,
              b"SECRET" + b"\x00" * 59]:
    print(f"  prf({other!r:70s}) == prf(b'SECRET') -> "
          f"{crypto.prf(other, 'x') == crypto.prf(k, 'x')}")
print("  prf(b'') == prf(b'\\x00'*32):",
      crypto.prf(b"", "x") == crypto.prf(b"\x00" * 32, "x"))
print("  (HMAC zero-pads keys shorter than the 64-byte block: inherent to HMAC,")
print("   but crypto.prf does not reject empty/overshort keys. cprf._check_key does.)")

print()
print("=" * 70)
print("B. _pack 4-byte length field, exact bound")
print("=" * 70)


class FakeBytes(bytes):
    """bytes whose reported len() is independent of its real content."""
    def __len__(self):
        return self._fake

    def __new__(cls, fake):
        o = super().__new__(cls, b"")
        o._fake = fake
        return o


for n in (2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1):
    try:
        out = crypto._pack(b"X", FakeBytes(n))
        print(f"  _pack(b'X', fake_len={n}) -> ok, header={out[:5]!r}")
    except Exception as ex:
        print(f"  _pack(b'X', fake_len={n}) -> {type(ex).__name__}: {ex}")

print()
print("=" * 70)
print("C. encode: unsupported types and type collapsing")
print("=" * 70)


class MyInt(int):
    pass


class MyStr(str):
    pass


class Color(enum.IntEnum):
    RED = 1


def show(label, fn):
    try:
        print(f"  {label:34s} -> {fn()!r}")
    except Exception as ex:
        print(f"  {label:34s} -> {type(ex).__name__}: {ex}")


show("encode(bytearray(b'x'))", lambda: crypto.encode(bytearray(b"x")))
show("encode(memoryview(b'x'))", lambda: crypto.encode(memoryview(b"x")))
show("encode(1.5)", lambda: crypto.encode(1.5))
show("encode(-0.0)", lambda: crypto.encode(-0.0))
show("encode(float('nan'))", lambda: crypto.encode(float("nan")))
show("encode(decimal.Decimal('1'))", lambda: crypto.encode(decimal.Decimal("1")))
show("encode({1:2})", lambda: crypto.encode({1: 2}))
show("encode({1,2})", lambda: crypto.encode({1, 2}))
show("encode(frozenset([1]))", lambda: crypto.encode(frozenset([1])))
show("encode(1j)", lambda: crypto.encode(1j))
show("encode(object())", lambda: crypto.encode(object()))
show("encode(MyInt(5)) == encode(5)", lambda: crypto.encode(MyInt(5)) == crypto.encode(5))
show("encode(MyStr('a')) == encode('a')", lambda: crypto.encode(MyStr("a")) == crypto.encode("a"))
show("encode(Color.RED) == encode(1)", lambda: crypto.encode(Color.RED) == crypto.encode(1))
show("encode(MyInt(5))", lambda: crypto.encode(MyInt(5)))
show("encode(True) == encode(Color.RED)", lambda: crypto.encode(True) == crypto.encode(Color.RED))

print()
print("  -- int sign/zero canonical form dump")
for v in (0, -0, 1, -1, 255, 256, -255, -256, 2 ** 63, -2 ** 63):
    print(f"    {v!r:22} -> {crypto.encode(v)!r}")
print("  -- is any int encoding ambiguous with a shorter one? (minimal size enforced)")
print("    encode(256)  =", crypto.encode(256))
print("    encode(-256) =", crypto.encode(-256))

print()
print("=" * 70)
print("D. hash_bytes: two TLVs, is the split unique?")
print("=" * 70)
# Independence check: for every candidate domain d there is exactly one TLV; a
# (domain, values) pair can only collide if encode(domain1)||encode(values1) ==
# encode(domain2)||encode(values2).  Since each encode() is prefix-free, the
# first TLV is recovered uniquely, so this reduces to type-level injectivity.
print("  prefix-freeness of encode (see s1) => the first TLV is uniquely decodable,")
print("  so hash_bytes(domain=..., values=...) has no cross-pair collision.")
print("  Direct check on the adversarial case from the brief (domain vs 1-tuple):")
print("    hash_bytes('A')      =", crypto.hash_bytes("A").hex()[:32])
print("    hash_bytes(('A',))   =", crypto.hash_bytes(("A",)).hex()[:32])
print("    hash_bytes('A', ())  =", crypto.hash_bytes("A", ()).hex()[:32])
print("    prf(k, 'A')          =", crypto.prf(b"K" * 32, "A").hex()[:32])
print("    prf(k, ('A',))       =", crypto.prf(b"K" * 32, ("A",)).hex()[:32])

print()
print("=" * 70)
print("E. crypto.prf vs cprf leaf (cross-primitive)")
print("=" * 70)
from _boot import cprf  # noqa: E402
g = cprf.GGMCPRF(1024)
key = bytes(range(32))
same = [x for x in range(1, 1025) if crypto.prf(key, x) == g.eval_master(key, x)]
print("  x in 1..1024 where crypto.prf(key,x) == cprf leaf:", same)
print("  crypto.prf(key,1) =", crypto.prf(key, 1).hex())
print("  cprf leaf  (key,1) =", g.eval_master(key, 1).hex())
