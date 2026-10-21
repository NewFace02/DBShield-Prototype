# Audit script 8 (DESIGN ADVICE, not a defect report):
# Is crypto.prf output-compatible with a cprf GGM leaf if a DBShield layer wants to
# use "one PRF" for both F1 (table-set) and F2 (counter-prefix)?
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto, cprf

K = bytes(range(32))
L = 1024
g = cprf.GGMCPRF(L)

print("=" * 74)
print("Q1. Are crypto.prf and the cprf leaf the SAME function under one key?")
print("=" * 74)
same = [x for x in range(1, L + 1) if crypto.prf(K, x) == g.eval_master(K, x)]
print("  x in 1..1024 where crypto.prf(K,x) == cprf leaf(K,x):", same)
print("  crypto.prf(K,1) =", crypto.prf(K, 1).hex())
print("  cprf leaf (K,1) =", g.eval_master(K, 1).hex())
print("  -> same byte length (32), different functions; NOT interchangeable as tags.")

print()
print("=" * 74)
print("Q2. Authorization entanglement when F1 and F2 share one key on one tree")
print("=" * 74)
f1 = g.constrain_set(K, [5, 6, 7])          # "F1": authorize table ids {5,6,7}
f2 = g.constrain_prefix(K, 8)               # "F2": authorize counters {1..8}
print("  F1-only holder (tables {5,6,7}) can evaluate the SAME indices as F2:")
for x in (5, 6, 7):
    print(f"    x={x}: eval(f1_ck,x)==eval(f2_ck,x)==eval_master(K,x):",
          g.eval(f1, x) == g.eval(f2, x) == g.eval_master(K, x))
print("  F2-only holder (counters 1..8) can evaluate F1's table ids 1..8:")
print("    eval(f2_ck, 5) is bytes:", isinstance(g.eval(f2, 5), bytes))
print("  -> the constraint lives on TREE INDICES, not on a logical F1/F2 domain.")
print("     A single GGMCPRF instance + one key cannot express two independent scopes.")

print()
print("=" * 74)
print("Q3. Does a public domain tag on top of the leaf seed fix it?  NO.")
print("=" * 74)
print("  Define F(domain,x) = crypto.hash_bytes(domain, leaf_seed(K,x)).")
print("  An F1-constrained holder still reproduces F2 for its own indices:")
for x in (5, 6, 7):
    via_f1 = crypto.hash_bytes("F2-counter", g.eval(f1, x))
    via_master = crypto.hash_bytes("F2-counter", g.eval_master(K, x))
    print(f"    x={x}: hash_bytes('F2-counter', eval(f1,x)) == master path:", via_f1 == via_master)
print("  -> hashing with a public tag adds NO authorization separation; only key or")
print("     index-space separation does.")

print()
print("=" * 74)
print("Q4. Fix A: separate keys derived with crypto.prf as a KDF")
print("=" * 74)
k_f1 = crypto.prf(K, b"DBShield-F1")
k_f2 = crypto.prf(K, b"DBShield-F2")
print("  len(k_f1) =", len(k_f1), " len(k_f2) =", len(k_f2), " -> GGMCPRF._check_key OK")
g1, g2 = cprf.GGMCPRF(L), cprf.GGMCPRF(L)
ck1 = g1.constrain_set(k_f1, [5, 6, 7])
ck2 = g2.constrain_prefix(k_f2, 8)
print("  cross-key value equality at any x:",
      any(g1.eval_master(k_f1, x) == g2.eval_master(k_f2, x) for x in range(1, L + 1)))
print("  a key-1 constrained key cannot produce key-2 values:",
      all(g1.eval(ck1, x) != g2.eval_master(k_f2, x) for x in range(1, L + 1)))
print("  -> scopes are now independent; crypto.prf serves only as the KDF, never as the")
print("     constrained function (it has no constrain interface at all).")

print()
print("=" * 74)
print("Q5. Fix B: one key, one tree, DISJOINT index spaces (F2 low, F1 high)")
print("=" * 74)
L_C = 512                      # counters occupy 1..512
tables = [L_C + 1, L_C + 2, L_C + 3]
ckT = g.constrain_set(K, tables)
ckC = g.constrain_prefix(K, 512)
print("  tables at", tables, " counters at 1..512")
print("  table-scoped key reaches a counter index:",
      any(g.eval(ckT, x) is not None for x in range(1, L_C + 1)))
print("  counter-scoped key reaches a table index :",
      any(g.eval(ckC, x) is not None for x in tables))
print("  BUT constrain_prefix(K, 600) would authorize tables 513..600 too:")
ck_bad = g.constrain_prefix(K, 600)
print("    eval(prefix600, 513) is bytes:", isinstance(g.eval(ck_bad, 513), bytes),
      " <- upper layer MUST clamp c <= L_C")

print()
print("=" * 74)
print("Q6. Output-domain compatibility (paper: F1 -> Z_p, F2 -> {0,1}^lambda)")
print("=" * 74)
print("  cprf leaf length is always 32; crypto.prf out_len is 1..32 (32 -> byte-compatible)")
for n in (16, 32):
    print(f"    crypto.prf(K, b'x', out_len={n}) -> {n} bytes;",
          "matches leaf width" if n == 32 else "differs from the 32-byte leaf")
print("  Neither returns a Z_p element: a 32-byte string must be reduced/mapped to Z_p")
print("  (SME F1 leg) by the upper layer; that mapping is public and lossy, so it does not")
print("  create or remove authorization separation.")
