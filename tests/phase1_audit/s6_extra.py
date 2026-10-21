# Audit script 6: extra adversarial probes (deep nesting, depth-4 injectivity, misc).
import sys, os, itertools
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto

print("=" * 74)
print("A. exhaustive injectivity at depth 4 (mixed leaf types)")
print("=" * 74)
pool = [None, True, 0, b"", "", ()]
seen = {}
dup = []
n = 0
for L in range(0, 5):
    for t in itertools.product(pool, repeat=L):
        n += 1
        e = crypto.encode(t)
        if e in seen and seen[e] != t:
            dup.append((seen[e], t))
        seen[e] = t
print(f"  tuples tested (lengths 0..4): {n}; duplicate encodings: {len(dup)} {dup[:3]}")
# plus 2-element tuples drawn from a richer pool
pool2 = [None, True, False, 0, -1, 1, b"", b"\x00", b"T\x00\x00\x00\x00", "", "0", [], [0], (), (0,)]
seen2 = {}
dup2 = []
n2 = 0
for a in pool2:
    for b in pool2:
        n2 += 1
        e = crypto.encode((a, b))
        if e in seen2 and seen2[e] != (a, b):
            dup2.append((seen2[e], (a, b)))
        seen2[e] = (a, b)
print(f"  2-tuples over {len(pool2)} values: {n2}; duplicates: {len(dup2)} {dup2[:3]}")

print()
print("=" * 74)
print("B. recursion depth: encode() has no depth limit")
print("=" * 74)
v = []
for _ in range(3000):
    v = [v]
try:
    crypto.encode(v)
    print("  encode(3000-deep nested list) -> ok")
except RecursionError as ex:
    print(f"  encode(3000-deep nested list) -> RecursionError: {str(ex)[:50]}")
except Exception as ex:
    print(f"  encode(3000-deep nested list) -> {type(ex).__name__}: {ex}")
try:
    crypto.prf(b"K" * 32, v)
    print("  prf(key, 3000-deep nested list) -> ok")
except RecursionError:
    print("  prf(key, 3000-deep nested list) -> RecursionError")
# self-referential structure
s = []
s.append(s)
try:
    crypto.encode(s)
except RecursionError:
    print("  encode(self-referential list) -> RecursionError (no infinite loop)")
except Exception as ex:
    print("  encode(self-referential list) ->", type(ex).__name__)

print()
print("=" * 74)
print("C. xor_bytes input types")
print("=" * 74)


def show(label, fn):
    try:
        print(f"  {label:40s} -> {fn()!r}")
    except Exception as ex:
        print(f"  {label:40s} -> {type(ex).__name__}: {str(ex)[:60]}")


show("xor_bytes(bytearray(b'ab'), b'cd')", lambda: crypto.xor_bytes(bytearray(b"ab"), b"cd"))
show("xor_bytes(memoryview(b'ab'), b'cd')", lambda: crypto.xor_bytes(memoryview(b"ab"), b"cd"))
show("xor_bytes('ab','cd')", lambda: crypto.xor_bytes("ab", "cd"))
show("xor_bytes(b'ab', b'ab')", lambda: crypto.xor_bytes(b"ab", b"ab"))

print()
print("=" * 74)
print("D. PRF/HASH output-length boundary values")
print("=" * 74)
for k in (-1, 0, 1, 31, 32, 33, 64):
    try:
        r = crypto.prf(b"K" * 32, "x", out_len=k)
        print(f"  prf out_len={k:3d} -> {len(r)} bytes")
    except Exception as ex:
        print(f"  prf out_len={k:3d} -> {type(ex).__name__}: {str(ex)[:50]}")
for k in (-1, 0, 1, 64, 1024):
    try:
        r = crypto.hash_bytes("D", out_len=k)
        print(f"  hash_bytes out_len={k:5d} -> {len(r)} bytes")
    except Exception as ex:
        print(f"  hash_bytes out_len={k:5d} -> {type(ex).__name__}: {str(ex)[:50]}")

print()
print("=" * 74)
print("E. sym frame: does a valid frame ever start with something else? / round-trip fuzz")
print("=" * 74)
import random
rnd = random.Random(99)
bad = 0
for i in range(300):
    key = bytes(rnd.randrange(256) for _ in range(rnd.choice([16, 24, 32])))
    pt = bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 200)))
    aad = None if rnd.random() < 0.5 else bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 20)))
    ct = crypto.sym_encrypt(key, pt, aad)
    if crypto.sym_decrypt(key, ct, aad) != pt:
        bad += 1
print("  fuzz round-trips failed:", bad, "/300")

print()
print("=" * 74)
print("F. BRCNode ordering: sorted() is left-to-right by (lo,hi)")
print("=" * 74)
from _boot import brc  # noqa: E402
nodes = [brc.BRCNode(4, 5), brc.BRCNode(0, 7), brc.BRCNode(2, 3), brc.BRCNode(0, 3)]
print("  sorted:", [n.label().decode() for n in sorted(nodes)])
print("  equal intervals compare equal:", brc.BRCNode(0, 3) == brc.BRCNode(0, 3))
print("  hashable:", len({brc.BRCNode(0, 3), brc.BRCNode(0, 3)}))
print("  BRCNode(0,7) < BRCNode(1,1):", brc.BRCNode(0, 7) < brc.BRCNode(1, 1),
      "(lexicographic by (lo,hi), NOT interval containment)")
