# Audit script 3: BRC path/cover brute force vs independent oracles.
#
# Oracles used (all independent of brc.py):
#   O1  exact DP over every aligned dyadic node  -> true MINIMUM cardinality
#       g[a][b] = min nodes to cover [a,b] exactly with valid tree nodes.
#   O2  greedy left-to-right maximal-block decomposition -> node list
#   O3  "maximality" certificate: every returned node's parent must not fit in Q
#   O4  interval-characterisation of path(): all valid tree nodes containing v
import sys, os, math, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import brc

INF = float("inf")


def valid_node(lo, hi, dlo, L):
    """True iff [lo,hi] is a node of the complete binary tree on [dlo,dlo+L-1]."""
    if lo < dlo or hi > dlo + L - 1 or lo > hi:
        return False
    size = hi - lo + 1
    return (size & (size - 1)) == 0 and (lo - dlo) % size == 0


def oracle_dp(dlo, L):
    """g[a][b] = minimum number of tree nodes exactly covering [dlo+a, dlo+b]."""
    g = [[INF] * L for _ in range(L)]
    for a in range(L - 1, -1, -1):
        ga = g[a]
        for b in range(a, L):
            best = INF
            size = 1
            while a + size - 1 <= b:
                if (a % size) == 0:          # dlo offset cancels: (a+dlo-dlo) % size
                    cand = 1 if a + size - 1 == b else 1 + g[a + size][b]
                    if cand < best:
                        best = cand
                size <<= 1
            ga[b] = best
    return g


def greedy_nodes(dlo, L, a, b):
    """O2: repeatedly take the largest aligned block starting at the cursor."""
    out = []
    p = a
    while p <= b:
        size = 1
        while (p % (2 * size)) == 0 and p + 2 * size - 1 <= b:
            size *= 2
        out.append((dlo + p, dlo + p + size - 1))
        p += size
    return out


def check_run(k, dlo=0):
    L = 1 << k
    dom = brc.BRCDomain(dlo, dlo + L - 1)
    assert dom.size == L and dom.height == k, (k, dom.size, dom.height)
    g = oracle_dp(dlo, L)
    problems = []
    n_ranges = 0
    for a in range(L):
        for b in range(a, L):
            n_ranges += 1
            qlo, qhi = dlo + a, dlo + b
            got = brc.cover(dom, qlo, qhi)
            iv = [(n.lo, n.hi) for n in got]
            if len(iv) != g[a][b]:
                problems.append(("card", qlo, qhi, len(iv), g[a][b]))
                continue
            if not iv or iv[0][0] != qlo or iv[-1][1] != qhi:
                problems.append(("span", qlo, qhi, iv))
                continue
            for i, (x, y) in enumerate(iv):
                if not valid_node(x, y, dlo, L):
                    problems.append(("invalid-node", qlo, qhi, x, y))
                    break
                if i and iv[i - 1][1] + 1 != x:
                    problems.append(("gap/overlap", qlo, qhi, iv))
                    break
            if iv != greedy_nodes(dlo, L, a, b):
                problems.append(("greedy-mismatch", qlo, qhi, iv, greedy_nodes(dlo, L, a, b)))
            # O3: maximality - no returned node may be strictly inside a parent that fits Q
            for (x, y) in iv:
                size = y - x + 1
                if size < L:
                    for psize in (2 * size,):
                        if (x - dlo) % psize == 0 and x + psize - 1 <= qhi and x <= qhi:
                            problems.append(("non-maximal", qlo, qhi, (x, y)))
            if k <= 7:
                cv = brc.covered_values(got)
                if cv != tuple(range(qlo, qhi + 1)):
                    problems.append(("values", qlo, qhi, cv[:10], len(cv)))
    return L, n_ranges, problems


def check_paths(k, dlo=0):
    L = 1 << k
    dom = brc.BRCDomain(dlo, dlo + L - 1)
    problems = []
    for v in range(dlo, dlo + L):
        p = brc.path(dom, v)
        if len(p) != dom.height + 1:
            problems.append(("len", v, len(p), dom.height + 1))
        if p[0] != dom.root or p[-1].lo != v or p[-1].hi != v:
            problems.append(("ends", v, p[0], p[-1]))
        for n in p:
            if not n.contains(v):
                problems.append(("not-contains", v, n))
        for x, y in zip(p, p[1:]):
            if y not in brc._children(x):
                problems.append(("not-child", v, x, y))
        # O4: exactly the set of valid tree nodes containing v
        allv = []
        size = 1
        while size <= L:
            for lo in range(dlo, dlo + L, size):
                allv.append(brc.BRCNode(lo, lo + size - 1))
            size *= 2
        expect = sorted([n for n in allv if n.contains(v)])
        if sorted(p) != expect:
            problems.append(("chain-set", v, sorted(p), expect))
    return L, problems


t0 = time.time()
print("=" * 74)
print("A. exhaustive cover() verification, every range, k = 0..10")
print("=" * 74)
allbad = []
for k in range(0, 11):
    L, n, probs = check_run(k)
    allbad += [(k,) + tuple(p) for p in probs]
    print(f"  k={k:2d} L={L:5d} ranges={n:7d} problems={len(probs)}"
          + (f"  first={probs[0]}" if probs else "  OK"))
print(f"  total problems: {len(allbad)}   ({time.time()-t0:.1f}s)")

print()
print("=" * 74)
print("B. exhaustive path() verification, k = 0..10")
print("=" * 74)
for k in range(0, 11):
    L, probs = check_paths(k)
    print(f"  k={k:2d} L={L:5d} values={L:5d} problems={len(probs)}"
          + (f"  first={probs[0]}" if probs else "  OK"))

print()
print("=" * 74)
print("C. non-zero / negative domain origins (alignment is offset-dependent)")
print("=" * 74)
for dlo, k in [(5, 4), (7, 3), (-4, 3), (-1, 2), (100, 5), (3, 6)]:
    L, n, probs = check_run(k, dlo)
    print(f"  domain=[{dlo},{dlo+L-1}] k={k} ranges={n} problems={len(probs)}"
          + (f"  first={probs[0]}" if probs else "  OK"))
    _, pprobs = check_paths(k, dlo)
    print(f"     path problems: {len(pprobs)}" + (f" first={pprobs[0]}" if pprobs else ""))

print()
print("=" * 74)
print("D. domain validation, height, aliases, _children")
print("=" * 74)


def show(label, fn):
    try:
        print(f"  {label:44s} -> {fn()!r}")
    except Exception as ex:
        print(f"  {label:44s} -> {type(ex).__name__}: {ex}")


show("BRCDomain(0,3).height", lambda: brc.BRCDomain(0, 3).height)
show("BRCDomain(0,0).height", lambda: brc.BRCDomain(0, 0).height)
show("BRCDomain(0,0).size", lambda: brc.BRCDomain(0, 0).size)
show("path(BRCDomain(0,0),0)", lambda: brc.path(brc.BRCDomain(0, 0), 0))
show("cover(BRCDomain(0,0),0,0)", lambda: brc.cover(brc.BRCDomain(0, 0), 0, 0))
show("BRCDomain(5,5)", lambda: brc.BRCDomain(5, 5))
for bad in [(0, 2), (0, 4), (0, 6), (0, 8), (1, 3), (0, 1), (2, 1)]:
    show(f"BRCDomain{bad}", lambda bad=bad: brc.BRCDomain(*bad))
show("cover(dom,3,2) reversed", lambda: brc.cover(brc.BRCDomain(0, 7), 3, 2))
show("cover(dom,-1,3) out of domain", lambda: brc.cover(brc.BRCDomain(0, 7), -1, 3))
show("cover(dom,0,8) out of domain", lambda: brc.cover(brc.BRCDomain(0, 7), 0, 8))
show("path(dom,8) out of domain", lambda: brc.path(brc.BRCDomain(0, 7), 8))
show("path(dom,-1)", lambda: brc.path(brc.BRCDomain(0, 7), -1))
show("path(dom,True) -> uses bool as 1", lambda: brc.path(brc.BRCDomain(0, 7), True))
show("path(dom,1.5) float value", lambda: brc.path(brc.BRCDomain(0, 7), 1.5))
show("cover(dom,1.5,3) float range", lambda: brc.cover(brc.BRCDomain(0, 7), 1.5, 3))
show("_children(leaf)", lambda: brc._children(brc.BRCNode(3, 3)))
show("_children(BRCNode(1,2)) non-dyadic", lambda: brc._children(brc.BRCNode(1, 2)))
show("BRCNode(3,2) invalid", lambda: brc.BRCNode(3, 2))
show("BRCNode(1,2).is_leaf", lambda: brc.BRCNode(1, 2).is_leaf)
show("Path is path / Cover is cover", lambda: (brc.Path is brc.path, brc.Cover is brc.cover))
show("cover(dom,1,1) single value", lambda: brc.cover(brc.BRCDomain(0, 7), 1, 1))
show("cover(dom,0,7) full domain", lambda: brc.cover(brc.BRCDomain(0, 7), 0, 7))

print()
print("  -- height() uses log2(float) for huge domains; sweep all powers of two")
badh = []
for k in range(0, 1024):
    if brc.BRCDomain(0, 2 ** k - 1).height != k:
        badh.append(k)
print("     powers 2^0..2^1023 with wrong height:", badh[:10], "count", len(badh))
try:
    print("     BRCDomain(0, 2**1024 - 1).height ->", brc.BRCDomain(0, 2 ** 1024 - 1).height)
except Exception as ex:
    print(f"     BRCDomain(0, 2**1024 - 1).height -> {type(ex).__name__}: {ex}")
print("     (construction itself succeeds: 2**1024 is a power of two)")

print()
print("=" * 74)
print("E. paper example check (TDAG Fig.1, domain [0,7])")
print("=" * 74)
d = brc.BRCDomain(0, 7)
print("  cover(2,5) =", [n.label() for n in brc.cover(d, 2, 5)], " paper: N[2,3] and N[4,5]")
print("  cover(1,7) =", [n.label() for n in brc.cover(d, 1, 7)], " paper: N[1], N[2,3], N[4,7]")
print("  path(3)    =", [n.label() for n in brc.path(d, 3)], " docstring: [0,7],[0,3],[2,3],[3,3]")

print()
print("=" * 74)
print("F. labels: injectivity, canonicality, non-tree nodes")
print("=" * 74)
seen = {}
dup = []
for k in range(0, 12):
    L = 1 << k
    size = 1
    while size <= L:
        for lo in range(0, L, size):
            n = brc.BRCNode(lo, lo + size - 1)
            lb = n.label()
            if lb in seen and seen[lb] != (n.lo, n.hi):
                dup.append((seen[lb], (n.lo, n.hi), lb))
            seen[lb] = (n.lo, n.hi)
        size *= 2
print(f"  tree nodes labelled: {len(seen)}; distinct labels: {len(set(seen))}; collisions: {dup}")
print("  label round-trip parse of every label:", all(
    tuple(eval(lb[1:].decode())) == v for lb, v in seen.items()))
print("  sample labels:", [brc.BRCNode(0, 7).label(), brc.BRCNode(2, 3).label(),
                            brc.BRCNode(-1, 0).label(), brc.BRCNode(10, 10).label()])
print("  non-tree node BRCNode(1,2).label() =", brc.BRCNode(1, 2).label(),
      "(constructible, not a node of any power-of-two domain)")
print("  cross-domain: BRCDomain(0,7) node [0,3] label == BRCDomain(0,15) node [0,3] label ->",
      brc.cover(brc.BRCDomain(0, 7), 0, 3)[0].label() == brc.cover(brc.BRCDomain(0, 15), 0, 3)[0].label())
print("  same label always denotes the same VALUE interval, so the collision is")
print("  value-consistent; but it is NOT session/field/table-scoped (see integration grep).")

print()
print("=" * 74)
print("G. query semantics: v in Q  <=>  some cover node contains v")
print("=" * 74)
bad = []
for k in range(0, 8):
    L = 1 << k
    d = brc.BRCDomain(0, L - 1)
    for a in range(L):
        for b in range(a, L):
            nodes = brc.cover(d, a, b)
            for v in range(L):
                hit = any(n.contains(v) for n in nodes)
                if hit != (a <= v <= b):
                    bad.append((k, a, b, v, hit))
print("  exhaustive k<=7 mismatches:", bad[:5], "count", len(bad))

print()
print("=" * 74)
print("H. covered_values ordering / duplication semantics")
print("=" * 74)
print("  cover(2,5) -> covered_values:", brc.covered_values(brc.cover(d0 := brc.BRCDomain(0, 7), 2, 5)))
print("  cover(0,7) -> covered_values:", brc.covered_values(brc.cover(d0, 0, 7)))
overlapping = [brc.BRCNode(0, 3), brc.BRCNode(2, 5)]
print("  overlapping nodes [0,3],[2,5] ->", brc.covered_values(overlapping), "(duplicated, unsorted)")
print("  reversed nodes [4,5],[2,3] ->", brc.covered_values([brc.BRCNode(4, 5), brc.BRCNode(2, 3)]),
      "(not globally sorted)")
print("  empty:", brc.covered_values([]))
print(f"\nTOTAL TIME {time.time()-t0:.1f}s")
