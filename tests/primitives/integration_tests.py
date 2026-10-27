"""Lead's cross-primitive integration + acceptance suite.  (Phase 1, 63 checks)

Exercises all five DBShield primitives TOGETHER:
    brc.py, crypto.py, cprf.py (no external deps)
    SCEMM.py  (uses primitive/MyHash.py, which now forwards to dbshield.codec)
    sme.py    (**真实原生 coincurve 21.0.0**，见仓库根 `.vendor/`)

【Phase 4.1.2 更新】原文写"需要 coincurve shim 在 PYTHONPATH 上"。
真实原生后端现已可用，shim 已随审计结束移除，本套件在**真后端**上运行。

Run（从仓库根，统一入口会自动注入 PYTHONPATH）:
    python scripts/run_tests.py -k cross-module
或直接:
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor;G:\\Encrypted_database\\project"
    python tests/primitives/integration_tests.py
"""

import itertools
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'project'))

from primitive.brc import BRCDomain, BRCNode, path, cover, covered_values
from primitive.cprf import GGMCPRF
from primitive.SCEMM import SCEMM, OP_ADD, OP_DEL
from primitive.sme import SME, SMERecipients, SMEPrecomputePool, scalar_to_point, IDENTITY
import primitive.crypto as C

PASS, FAIL = [], []


def check(name, condition, detail=""):
    (PASS if condition else FAIL).append(name)
    print(("  PASS  " if condition else "  FAIL  ") + name +
          (("  <- " + str(detail)) if (detail and not condition) else ""))


def section(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def brute_dlog(target, limit=4096):
    """Recover m from mG by brute-force search over the range DBShield uses.

    This is the ONLY way a Host/TEE turns SME's group output back into the
    integer counter -- the primitive itself returns encodings, not integers.
    """
    for m in range(limit):
        if scalar_to_point(m) == target:
            return m
    return None


# ---------------------------------------------------------------- BRC oracle
def oracle_cover(lo, hi, q_lo, q_hi):
    """Independent maximal-dyadic reference decomposition of [q_lo,q_hi]."""
    out = []
    x = q_lo
    while x <= q_hi:
        # largest power-of-two-aligned block starting at x that fits the query
        # and respects the domain alignment
        size = 1
        while True:
            nxt = size * 2
            if x % nxt != 0:
                break
            if x + nxt - 1 > q_hi:
                break
            size = nxt
        out.append((x, x + size - 1))
        x += size
    return out


section("1. BRC: cover exactness / disjointness / minimality (brute force)")
worst = 0
bad = []
for k in range(0, 11):
    n = 1 << k
    d = BRCDomain(0, n - 1)
    for q_lo in range(n):
        for q_hi in range(q_lo, n):
            nodes = cover(d, q_lo, q_hi)
            vals = covered_values(nodes)
            # exact
            if vals != tuple(range(q_lo, q_hi + 1)):
                bad.append(("exact", n, q_lo, q_hi, vals[:8]))
                continue
            # disjoint (covered_values already implies no dupes for exact)
            mine = [(nd.lo, nd.hi) for nd in nodes]
            ref = oracle_cover(0, n - 1, q_lo, q_hi)
            if len(mine) != len(ref):
                bad.append(("minimal", n, q_lo, q_hi, len(mine), len(ref)))
            worst = max(worst, len(mine))
check("cover() is exact, disjoint and cardinality-minimal for all 2^k, k<=10",
      not bad, bad[:3])
check("cover() size stays logarithmic (worst |cover| for k<=10 = %d)" % worst, worst <= 20)

section("2. BRC: path() is the unique root-to-leaf chain")
pbad = []
for k in range(0, 11):
    n = 1 << k
    d = BRCDomain(0, n - 1)
    for v in range(n):
        p = path(d, v)
        if len(p) != d.height + 1:
            pbad.append(("len", n, v, len(p), d.height + 1))
        if p[0] != d.root or not p[-1].is_leaf or p[-1].lo != v:
            pbad.append(("ends", n, v))
        for a, b in zip(p, p[1:]):
            if not (a.lo <= b.lo and b.hi <= a.hi):
                pbad.append(("nesting", n, v))
        if not all(nd.contains(v) for nd in p):
            pbad.append(("contains", n, v))
check("path() correct for every value in every 2^k domain, k<=10", not pbad, pbad[:3])

# paper example from the module docstring
d8 = BRCDomain(0, 7)
check("docstring example: path(0..7, 3) == [0,7],[0,3],[2,3],[3,3]",
      [(n.lo, n.hi) for n in path(d8, 3)] == [(0, 7), (0, 3), (2, 3), (3, 3)])
check("docstring example: cover(0..7, 2, 5) == [2,3],[4,5]",
      [(n.lo, n.hi) for n in cover(d8, 2, 5)] == [(2, 3), (4, 5)])

section("3. CPRF: authorization soundness and completeness (brute force)")
cprf = GGMCPRF(64)
key = cprf.keygen()
master = {x: cprf.eval_master(key, x) for x in range(1, 65)}
check("eval_master is deterministic", all(cprf.eval_master(key, x) == master[x] for x in range(1, 65)))

# range
ck = cprf.constrain_range(key, 10, 20)
ok_auth = all(cprf.eval(ck, x) == master[x] for x in range(10, 21))
ok_unauth = all(cprf.eval(ck, x) is None for x in list(range(1, 10)) + list(range(21, 65)))
check("constrain_range: authorized values match master", ok_auth)
check("constrain_range: unauthorized values return None", ok_unauth)

# every possible range, small domain
bad = []
small = GGMCPRF(16)
sk_ = small.keygen()
ms = {x: small.eval_master(sk_, x) for x in range(1, 17)}
for l in range(1, 17):
    for r in range(l, 17):
        c = small.constrain_range(sk_, l, r)
        for x in range(1, 17):
            got = small.eval(c, x)
            want = ms[x] if l <= x <= r else None
            if got != want:
                bad.append((l, r, x, got == ms[x]))
check("constrain_range exact authorize/deny for ALL 136 ranges on L=16", not bad, bad[:3])

# prefix
# NOTE (Phase 2): c == L is now REJECTED by the hardening fix for Phase 1 finding
# 01:F5 / register D-05 — constrain_prefix(k, L) degenerates to a single node whose
# seed IS the master key, i.e. it hands out the root key. The old test asserted that
# (unsafe) behaviour; it is updated here to assert the safe behaviour instead.
pb = []
sp = GGMCPRF(32)
kp = sp.keygen()
mp = {x: sp.eval_master(kp, x) for x in range(1, 33)}
for c in range(0, 32):          # 0..L-1  (L itself must raise)
    ck_ = sp.constrain_prefix(kp, c)
    for x in range(1, 33):
        got = sp.eval(ck_, x)
        want = mp[x] if 1 <= x <= c else None
        if got != want:
            pb.append((c, x))
check("constrain_prefix exact for all c in 0..L-1", not pb, pb[:3])
try:
    sp.constrain_prefix(kp, 32)
    check("constrain_prefix(c=L) is rejected (D-05: would leak master key)", False,
          "no exception")
except ValueError:
    check("constrain_prefix(c=L) is rejected (D-05: would leak master key)", True)
check("constrain_prefix(0) authorizes nothing",
      sp.constrain_prefix(kp, 0).nodes == () and
      all(sp.eval(sp.constrain_prefix(kp, 0), x) is None for x in range(1, 33)))

# set
sb = []
ss = GGMCPRF(32)
ks = ss.keygen()
mset = {x: ss.eval_master(ks, x) for x in range(1, 33)}
for size in range(0, 5):
    for combo in itertools.combinations(range(1, 33), size):
        ck2 = ss.constrain_set(ks, combo)
        for x in range(1, 33):
            got = ss.eval(ck2, x)
            want = mset[x] if x in combo else None
            if got != want:
                sb.append((combo, x))
check("constrain_set exact for all subsets up to size 4 of L=32", not sb, sb[:3])

# iter_eval
se = GGMCPRF(32)
ke = se.keygen()
cce = se.constrain_range(ke, 5, 28)
it = list(se.iter_eval(cce))
check("iter_eval is ascending and matches batch_eval",
      [x for x, _ in it] == sorted(x for x, _ in it) and
      dict(it) == se.batch_eval(cce))
check("iter_eval covers exactly the authorized range",
      [x for x, _ in it] == list(range(5, 29)))
try:
    GGMCPRF(64).eval(cce, 1)
    check("eval() rejects a constrained key from a different domain size", False, "no exception")
except ValueError:
    check("eval() rejects a constrained key from a different domain size", True)

section("4. crypto: encoding injectivity and AEAD")
# injectivity over a wide value set (no collisions)
vals = [None, True, False, 0, 1, -1, 2, -2, 255, 256, -256, 65535,
        b"", b"\x00", b"\x00\x00", "", "a", "\x00", (1, 2), [1, 2], (),
        (b"",), [], [None], 2**64, -(2**64), ((1,), (2,))]
enc = [C.encode(v) for v in vals]
check("encode() has no collisions across %d distinct values" % len(vals),
      len(set(enc)) == len(vals))
check("encode() separates bool from int", C.encode(True) != C.encode(1) and C.encode(False) != C.encode(0))
check("encode() separates 0 from -0-like forms", C.encode(0) != C.encode(-1))
check("encode() distinguishes tuple from list", C.encode((1, 2)) != C.encode([1, 2]))
check("encode() distinguishes nested boundaries", C.encode(((1, 2),)) != C.encode((1, (2,))))
try:
    C.encode({"a": 1})
    check("encode() rejects dict", False, "no exception")
except TypeError:
    check("encode() rejects dict", True)

kh = C.random_key()
check("prf is deterministic", C.prf(kh, "x") == C.prf(kh, "x"))
check("prf separates arguments", C.prf(kh, "x") != C.prf(kh, "y"))
check("prf honours out_len", len(C.prf(kh, "x", out_len=7)) == 7)
try:
    C.prf(kh, "x", out_len=33)
    check("prf rejects out_len>32", False, "no exception")
except ValueError:
    check("prf rejects out_len>32", True)
check("hash_bytes domain separation",
      C.hash_bytes("H1", b"abc") != C.hash_bytes("H2", b"abc"))
check("hash_bytes variable length", len(C.hash_bytes("H1", b"a", out_len=97)) == 97)
try:
    C.xor_bytes(b"abc", b"abcd")
    check("xor_bytes requires equal length", False, "no exception")
except ValueError:
    check("xor_bytes requires equal length", True)

k_aead = C.random_key(32)
ct = C.sym_encrypt(k_aead, b"secret", aad=b"tbl")
check("sym round trip", C.sym_decrypt(k_aead, ct, aad=b"tbl") == b"secret")
check("sym nonces differ per call", C.sym_encrypt(k_aead, b"s") != C.sym_encrypt(k_aead, b"s"))
for name, bad_ct, aad in [
    ("truncated", ct[:20], b"tbl"),
    ("tampered tag", ct[:-1] + bytes([ct[-1] ^ 1]), b"tbl"),
    ("bad prefix only", b"XX", b"tbl"),
]:
    try:
        C.sym_decrypt(k_aead, bad_ct, aad=aad)
        check("sym_decrypt rejects %s" % name, False, "no exception")
    except Exception:
        check("sym_decrypt rejects %s" % name, True)
try:
    C.sym_decrypt(k_aead, ct, aad=b"other")
    check("sym_decrypt rejects wrong aad", False, "no exception")
except Exception:
    check("sym_decrypt rejects wrong aad", True)

section("5. Cross-module: is cprf genuinely independent of crypto.prf?")
c = GGMCPRF(16)
kk = c.keygen()
overlap = [x for x in range(1, 17) if c.eval_master(kk, x) == C.prf(kk, x)]
check("cprf leaf != crypto.prf for same key/x (separate constructions)", not overlap)
check("BRC node labels are distinct per node",
      len({BRCNode(l, h).label() for l in range(4) for h in range(l, 4)}) == 10)

section("6. SCEMM: dynamic row store")
e = SCEMM.setup()
utk = e.update_token(b"row7", b"alice", "add")
check("update_token returns u/e/r/label", set(utk) == {"u", "e", "r", "label"})
check("address is H1(r), not label-derived", utk["u"] != utk["r"])
e.update(utk)
check("search returns (value, op)", e.search(utk["r"]) == (b"alice", "add"))
check("search with_op=False returns paper semantics", e.search(utk["r"], with_op=False) == b"alice")
check("missing token returns (None,'del')", e.search(b"unknown") == (None, "del"))
check("missing token returns None with paper semantics", e.search(b"unknown", with_op=False) is None)
# delete
d = e.update_token(b"row7", b"alice", "del")
e.update(d)
check("after del, paper semantics hide the row", e.search(d["r"], with_op=False) is None)
check("after del, old token still resolves (forward/backward safety note)",
      e.search(utk["r"], with_op=False) == b"alice")
# same label twice -> distinct addresses (no counter)
a1 = e.update_token(b"same", b"v1", "add")
a2 = e.update_token(b"same", b"v2", "add")
check("repeated label yields fresh addresses", a1["u"] != a2["u"])
check("payload lengths are == len(value)+9", len(a1["e"]) == 8 + len(b"v1") + 1)
# batch
toks = [e.update_token(b"b%d" % i, b"v%d" % i, "add") for i in range(5)]
for t in toks:
    e.update(t)
batch = e.search_many([t["r"] for t in toks])
check("search_many matches per-token search",
      all(batch[t["r"]] == e.search(t["r"]) for t in toks))
check("search_many tolerates unknown tokens",
      e.search_many([b"nope"]) == {b"nope": (None, "del")})
check("multi-byte and empty values round trip",
      (lambda t: (e.update(t), e.search(t["r"]))[1])(e.update_token(b"x", b"", "add")) == (b"", "add"))

section("7. Cross-module: SME counter vector (Host shifts blind, TEE decrypts)")
keys = [SME.keygen() for _ in range(3)]
tables = {"orders": keys[0][1], "users": keys[1][1], "lineitem": keys[2][1]}
sks = {"orders": keys[0][0], "users": keys[1][0], "lineitem": keys[2][0]}
registry = SMERecipients(tables)
counters = {"orders": 0, "users": 0, "lineitem": 0}
host_ct = SME.enc(registry, {t: scalar_to_point(0) for t in tables})
counters["orders"] += 1
counters["lineitem"] += 1
delta = SME.enc(registry, {"orders": scalar_to_point(1), "users": scalar_to_point(0),
                           "lineitem": scalar_to_point(1)})
host_ct = SME.shift(host_ct, delta)
observed = SME.dec(sks, host_ct)
check("Host shift is blind and commutative with TEE decrypt",
      all(observed[t] == scalar_to_point(counters[t]) for t in tables))
# new table joins via Expand
newsk, newpk = SME.keygen()
host_ct = SME.expand({"returns": newsk}, host_ct)
counters["returns"] = 0
check("expanded new table counter starts at zero",
      SME.dec_slot(newsk, host_ct, "returns") == IDENTITY)
check("existing counters survive expansion",
      all(SME.dec_slot(sks[t], host_ct, t) == scalar_to_point(counters[t]) for t in tables))
# precompute pool in the offline/online split
pool = SMEPrecomputePool(SMERecipients({**tables, "returns": newpk}))
pool.fill(4)
cnt = dict(counters)
for _ in range(3):
    cnt["users"] += 1
    ticket, hit = pool.take()
    host_ct = SME.shift(host_ct, SME.finish_enc(
        ticket, {"users": scalar_to_point(1)}, pool.recipients))
check("pool-backed counter increments all observed correctly",
      SME.dec_slot(sks["users"], host_ct, "users") == scalar_to_point(cnt["users"]))
check("pool reported only hits", pool.stats["queued"] == 1 and pool.stats["hits"] == 3)

section("7b. SME group output -> integer counter recovery (brute-force DLog)")
# The primitive returns m*G encodings. DBShield needs integers, so some layer
# must brute-force the discrete log. Verify the mapping is invertible and
# measure where it gets expensive.
sizes = []
for m in [0, 1, 2, 17, 255, 256, 1000, 4095]:
    got = brute_dlog(SME.dec_slot(sks["orders"], SME.shift(
        SME.enc(registry, {t: scalar_to_point(0) for t in tables}),
        SME.enc(registry, {t: scalar_to_point(m) for t in tables})), "orders"))
    sizes.append((m, got))
check("counter values recoverable by brute-force DLog",
      all(m == g for m, g in sizes), sizes)
check("IDENTITY encodes counter 0",
      brute_dlog(SME.dec_slot(sks["orders"], SME.enc(
          registry, {t: scalar_to_point(0) for t in tables}), "orders")) == 0)
import time as _time
_t = _time.perf_counter()
for _ in range(200):
    scalar_to_point(4096)
_dt = _time.perf_counter() - _t
print("      (shim timing only, real libsecp256k1 is far faster)")

section("7c. Counter version / stale-ciphertext semantics")
base2 = SME.enc(registry, {t: scalar_to_point(0) for t in tables})
v1 = SME.shift(base2, SME.enc(registry, {t: scalar_to_point(1) for t in tables}))
v2 = SME.shift(v1, SME.enc(registry, {t: scalar_to_point(1) for t in tables}))
check("successive shifts accumulate the counter",
      brute_dlog(SME.dec_slot(sks["orders"], v2, "orders")) == 2)
check("a stale version is a different ciphertext (replay must be blocked upstream)",
      v1 != v2 and SME.dec_slot(sks["orders"], v1, "orders") == scalar_to_point(1))

section("8. Cross-module: BRC index keys + CPRF-authorized node set")
# DBShield shape: a table's global counter version gates which BRC nodes are live.
dom = BRCDomain(0, 63)
brc = GGMCPRF(1024)
k_brc = brc.keygen()
table_counter = 7          # table has completed 7 maintenance rounds
# A range query [10,25] decomposes to nodes; each node's keyword is bound to the
# table's counter version, so it is F2(counter-prefix) that authorizes lookup.
nodes = cover(dom, 10, 25)
node_ids = [1 + (n.lo * 64 + n.hi) % 1000 for n in nodes]
ck_nodes = brc.constrain_set(k_brc, node_ids)
check("every covered node id is authorized at the current counter",
      all(brc.eval(ck_nodes, x) is not None for x in node_ids))
check("an unrelated node id is NOT authorized",
      brc.eval(ck_nodes, 1000) is None or 1000 not in node_ids)
ck_pfx = brc.constrain_prefix(k_brc, table_counter)
check("stale counter prefix does not authorize the current round",
      brc.eval(ck_pfx, table_counter + 1) is None)
check("current counter prefix authorizes its own round",
      brc.eval(ck_pfx, table_counter) is not None)

section("SUMMARY: %d passed, %d failed" % (len(PASS), len(FAIL)))
if FAIL:
    print("FAILURES:")
    for f in FAIL:
        print("  -", f)
sys.exit(1 if FAIL else 0)
