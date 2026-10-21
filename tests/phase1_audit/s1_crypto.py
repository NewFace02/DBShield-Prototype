# Audit script 1: crypto.encode injectivity, _pack bound, prf/hash_bytes/xor_bytes.
# Run: cd G:\Encrypted_database\project; python ..\review\_tmp\audit-primitives\s1_crypto.py
import sys, os, itertools, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto  # noqa  (adds project root to sys.path, imports primitive.crypto)

print("=" * 70)
print("A. encode(): structural TLV, injectivity, prefix-freeness")
print("=" * 70)

CASES = [
    None, True, False,
    b"", b"\x00", b"\x00\x01", b"T", b"B\x00\x00\x00\x00",
    "", "0", "T", "\u00e9", "e\u0301", "N[0,7]",
    0, 1, -1, 2, -2, 127, 128, 255, 256, -255, -256, -257,
    32768, -32768, 2 ** 31, -2 ** 31, 2 ** 63, -2 ** 63, 10 ** 40, -10 ** 40,
    (), (0,), (1,), (0, 0), ((0,),), (1, 2), (2, 1), (1, (2, 3)), ((1, 2), 3),
    [], [0], [[]], [0, 0], [[0]],
    (None, True, b"x", "y", 0), [], {},  # last two are unsupported
]


def enc_ok(v):
    try:
        return crypto.encode(v)
    except TypeError:
        return None


encs = {}
collisions = []
for v in CASES:
    e = enc_ok(v)
    if e is None:
        continue
    key = e
    if key in encs:
        prev = encs[key]
        if not (prev is v or prev == v) or type(prev) is not type(v):
            collisions.append((prev, v, e))
    encs[key] = v

print("distinct encodings produced:", len(encs))
print("collisions:", collisions)

# Distinct-but-equal-under-== pairs must still be distinguished by type.
pairs = [
    ("bool/int", True, 1), ("bool/int", False, 0),
    ("tuple/list", (1, 2), [1, 2]), ("tuple/int", (1,), 1),
    ("zero/-0", 0, -0), ("bytes/str", b"0", "0"),
    ("None/empty-bytes", None, b""), ("empty tuple/empty list", (), []),
    ("nested", (1, (2, 3)), ((1, 2), 3)),
]
for name, a, b in pairs:
    ea, eb = crypto.encode(a), crypto.encode(b)
    print(f"  {name:22s} {a!r:12} vs {b!r:10} -> distinct={ea != eb}  {ea!r} / {eb!r}")

# Prefix-freeness: needed so that tuple/list concatenation is unambiguous.
items = [v for v in CASES if enc_ok(v) is not None]
bad_prefix = []
for a, b in itertools.permutations(items, 2):
    ea, eb = crypto.encode(a), crypto.encode(b)
    if ea != eb and (ea.startswith(eb) or eb.startswith(ea)):
        bad_prefix.append((a, b, ea, eb))
print("prefix-relation violations among distinct encodings:", bad_prefix)

# Exhaustive tuple-injectivity over a mixed pool, lengths 0..3
pool = [None, True, False, 0, 1, -1, b"", b"\x00", "", "0", (), (0,), [], [0]]
seen = {}
dup = []
for n in range(0, 4):
    for t in itertools.product(pool, repeat=n):
        e = crypto.encode(t)
        if e in seen and seen[e] != t:
            dup.append((seen[e], t, e))
        seen[e] = t
print(f"tuples tested: {sum(len(pool)**n for n in range(4))}; duplicate encodings: {dup[:5]}")

# The 4-byte length field: what happens above 2**32-1?
class FakeLen:
    def __init__(self, n): self.n = n
    def __len__(self): return self.n


print()
print("=" * 70)
print("B. _pack length bound")
print("=" * 70)
for n in (2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1):
    try:
        out = crypto._pack(b"X", FakeLen(n))
        print(f"  _pack(FakeLen({n})) -> {out[:6]!r} ... SILENT")
    except Exception as ex:
        print(f"  _pack(FakeLen({n})) -> {type(ex).__name__}: {ex}")
print("  note: real bytes of that size are unreachable in practice (4 GiB).")

print()
print("=" * 70)
print("C. prf / hash_bytes / xor_bytes edges")
print("=" * 70)
k = b"K" * 32


def show(label, fn):
    try:
        r = fn()
        print(f"  {label:52s} -> {r!r}")
    except Exception as ex:
        print(f"  {label:52s} -> {type(ex).__name__}: {ex}")


show("prf(k,'x',out_len=0)", lambda: crypto.prf(k, "x", out_len=0))
show("prf(k,'x',out_len=1)", lambda: crypto.prf(k, "x", out_len=1))
show("prf(k,'x',out_len=32)", lambda: len(crypto.prf(k, "x", out_len=32)))
show("prf(k,'x',out_len=33)", lambda: crypto.prf(k, "x", out_len=33))
show("prf(k,'x',out_len=-1)", lambda: crypto.prf(k, "x", out_len=-1))
show("prf(k,'x',out_len=1.5)", lambda: crypto.prf(k, "x", out_len=1.5))
show("prf(k)  (no values)", lambda: crypto.prf(k))
show("prf(b'', 'x')  empty key", lambda: crypto.prf(b"", "x"))
show("prf(b'A'*1, 'x')  1-byte key", lambda: crypto.prf(b"A", "x"))
show("prf('strkey', 'x')  str key", lambda: crypto.prf("strkey", "x"))
show("prf(12345, 'x')  int key", lambda: crypto.prf(12345, "x"))
show("hash_bytes('D',out_len=0)", lambda: crypto.hash_bytes("D", out_len=0))
show("hash_bytes('D',out_len=-1)", lambda: crypto.hash_bytes("D", out_len=-1))
show("hash_bytes('D')  default len", lambda: len(crypto.hash_bytes("D")))
show("hash_bytes('D',out_len=64)", lambda: len(crypto.hash_bytes("D", out_len=64)))
show("hash_bytes(1,2,out_len=1)", lambda: crypto.hash_bytes(1, 2, out_len=1))
show("xor_bytes(b'',b'')", lambda: crypto.xor_bytes(b"", b""))
show("xor_bytes(b'a',b'bb')", lambda: crypto.xor_bytes(b"a", b"bb"))

print()
print("  -- same key/values, prf vs hash_bytes must not collide (different families)")
print("  prf(k,b'x')      =", crypto.prf(k, b"x").hex())
print("  hash_bytes(k,b'x') =", crypto.hash_bytes(k, b"x").hex())

print()
print("  -- prf domain separation: are the domain tag and the payload unambiguous?")
print("  prf(k,'A')      =", crypto.prf(k, "A").hex()[:24])
print("  prf(k)          =", crypto.prf(k).hex()[:24])
print("  hash_bytes('A') =", crypto.hash_bytes("A").hex()[:24])
print("  hash_bytes(('A',)) =", crypto.hash_bytes(("A",)).hex()[:24])
print("  hash_bytes('A',()) =", crypto.hash_bytes("A", ()).hex()[:24])
print("  prf(k,('A',)) vs hash? (separate families by construction)")

print()
print("  -- exhaustive 3-way collision hunt: 120k random (domain, values) pairs")
rnd = random.Random(1234)
pool2 = [None, True, False, 0, 1, -1, b"", b"\x01", "", "A", "0", (), (1,), (0, 1), [], [1]]
seen_h = {}
coll = 0
for i in range(120000):
    d = rnd.choice(pool2)
    vals = tuple(rnd.choice(pool2) for _ in range(rnd.randint(0, 3)))
    try:
        h = crypto.hash_bytes(d, *vals, out_len=32)
    except TypeError:
        continue
    key = (h,)
    if key in seen_h and seen_h[key] != (d, vals):
        coll += 1
        if coll < 5:
            print("   COLLISION", seen_h[key], (d, vals))
    seen_h[key] = (d, vals)
print("  hash_bytes collisions:", coll, "over", len(seen_h), "successful encodings")

# Same hunt for prf: (key, values) -> digest
seen_p = {}
coll = 0
for i in range(40000):
    kk = bytes([rnd.randrange(256)]) * rnd.choice([0, 1, 8, 16, 32])
    vals = tuple(rnd.choice(pool2) for _ in range(rnd.randint(0, 3)))
    try:
        p = crypto.prf(kk, *vals, out_len=32)
    except TypeError:
        continue
    if p in seen_p and seen_p[p] != (kk, vals):
        coll += 1
        if coll < 5:
            print("   COLLISION", seen_p[p], (kk, vals))
    seen_p[p] = (kk, vals)
print("  prf collisions:", coll)

print()
print("=" * 70)
print("D. docstring vs code mismatches observed above (collected at the end)")
print("=" * 70)
