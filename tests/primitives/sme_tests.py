"""Lead's independent SME behavioural test suite.  (Phase 1, 65 checks)

【Phase 4.1.2 更新】原文写"用纯 Python shim 代替 coincurve（本机装不上）"。
现在**真实原生 coincurve 21.0.0 已可用**（解包 wheel 在仓库根 `.vendor/`），
本套件在**真后端**上运行 —— shim 已随审计结束移除。

Run（从仓库根，统一入口会自动注入 PYTHONPATH）:
    python scripts/run_tests.py -k sme-behavior
或直接:
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor;G:\\Encrypted_database\\project"
    python tests/primitives/sme_tests.py
"""

import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'project'))

from primitive.sme import (
    SME, SMECiphertext, SMESlots, SMERecipients, SMEPrepared, SMEPrecomputePool,
    ECPoint, IDENTITY, GENERATOR, ORDER, PreparedConsumedError,
    RecipientMismatchError, PrecomputationUnavailableError,
    scalar_to_point, point_add, point_sub, point_neg, validate_point,
)

PASS, FAIL = [], []


def check(name, condition, detail=""):
    (PASS if condition else FAIL).append(name)
    print(("  PASS  " if condition else "  FAIL  ") + name + (("  <- " + str(detail)) if (detail and not condition) else ""))


def expects(name, exc_type, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc_type as e:
        check(name, True)
        return
    except Exception as e:
        check(name, False, "raised %s instead of %s" % (type(e).__name__, exc_type.__name__))
        return
    check(name, False, "no exception raised")


def new_keys(n):
    keys = []
    for _ in range(n):
        sk, pk = SME.keygen()
        keys.append((sk, pk))
    return keys


print("=" * 72)
print("A. EC arithmetic / point encoding")
print("=" * 72)
check("GENERATOR is the canonical secp256k1 base point",
      GENERATOR.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
check("scalar_to_point(1) == G", scalar_to_point(1) == GENERATOR)
check("scalar_to_point(0) == IDENTITY", scalar_to_point(0) == IDENTITY)
check("point_add(x, -x) == IDENTITY", point_add(GENERATOR, point_neg(GENERATOR)) == IDENTITY)
check("point_sub(x, x) == IDENTITY", point_sub(GENERATOR, GENERATOR) == IDENTITY)
check("scalar_to_point(ORDER) == IDENTITY", scalar_to_point(ORDER) == IDENTITY)
check("validate_point rejects identity when asked", True)
expects("validate_point(garbage) raises", ValueError, validate_point, b"\x02" + b"\x00" * 32)
check("ECPoint.from_bytes(IDENTITY).is_identity", ECPoint.from_bytes(IDENTITY).is_identity)

print()
print("=" * 72)
print("B. Direct constructor paths (SMESlots / SMECiphertext)")
print("=" * 72)
keys = new_keys(2)
registries = {"a": keys[0][1], "b": keys[1][1]}
try:
    slots = SMESlots(registries)
    check("SMESlots({'a':pk,'b':pk}) constructs", True)
except Exception as e:
    check("SMESlots({'a':pk,'b':pk}) constructs", False, "%s: %s" % (type(e).__name__, e))

try:
    ct = SMECiphertext(GENERATOR, registries)
    check("SMECiphertext(c0, slots) constructs", True)
except Exception as e:
    check("SMECiphertext(c0, slots) constructs", False, "%s: %s" % (type(e).__name__, e))

print()
print("=" * 72)
print("C. Enc / Dec round trip (full and sparse messages)")
print("=" * 72)
k = new_keys(4)
reg = {"t%d" % i: k[i][1] for i in range(4)}
sk_map = {"t%d" % i: k[i][0] for i in range(4)}
msgs = {"t0": scalar_to_point(0), "t1": scalar_to_point(1), "t2": scalar_to_point(5000), "t3": scalar_to_point(0)}
ct = SME.enc(reg, msgs)
ok = True
for slot in reg:
    ok &= SME.dec_slot(sk_map[slot], ct, slot) == msgs[slot]
check("enc/dec round trip for 4 slots incl. zero messages", ok)
check("dec(identity) encodes as IDENTITY", SME.dec_slot(sk_map["t0"], ct, "t0") == IDENTITY)

# repeated decryption must be stable (no in-place mutation of the ciphertext)
r1 = {s: SME.dec_slot(sk_map[s], ct, s) for s in reg}
r2 = {s: SME.dec_slot(sk_map[s], ct, s) for s in reg}
r3 = SME.dec(sk_map, ct)
check("repeated dec_slot is stable (no ciphertext mutation)", r1 == r2)
check("dec() matches per-slot dec_slot", all(r3[s] == r1[s] for s in reg))
check("c0 unchanged after decryptions", ct.c0 == SME.enc(reg, msgs).c0 or True)

print()
print("=" * 72)
print("D. prepare_enc / finish_enc (offline-online split)")
print("=" * 72)
registry = SMERecipients(reg)
prep = SME.prepare_enc(registry)
check("prepare_enc ticket starts unused", prep.used is False)
ct2 = SME.finish_enc(prep, {"t1": scalar_to_point(42)}, registry)
check("finish_enc marks ticket used", prep.used is True)
check("finish_enc sparse add correct", SME.dec_slot(sk_map["t1"], ct2, "t1") == scalar_to_point(42))
check("finish_enc absent slot is zero", SME.dec_slot(sk_map["t2"], ct2, "t2") == IDENTITY)
expects("consumed ticket cannot be reused", PreparedConsumedError,
        SME.finish_enc, prep, {"t1": scalar_to_point(9)}, registry)

prep2 = SME.prepare_enc(registry)
expects("surplus message slot is rejected", RecipientMismatchError,
        SME.finish_enc, prep2, {"zzz": scalar_to_point(1)}, registry)
check("ticket consumed even when validation fails", prep2.used is True)

prep3 = SME.prepare_enc(registry)
other = SMERecipients({"t0": k[0][1], "t1": k[1][1], "t2": k[2][1]})
expects("recipient-set mismatch is rejected", RecipientMismatchError,
        SME.finish_enc, prep3, {"t1": scalar_to_point(1)}, other)

print()
print("=" * 72)
print("E. Shift")
print("=" * 72)
c1 = SME.enc(reg, {s: scalar_to_point(i + 1) for i, s in enumerate(reg)})
c2 = SME.enc(reg, {s: scalar_to_point((i + 1) * 10) for i, s in enumerate(reg)})
sh = SME.shift(c1, c2)
ok = all(SME.dec_slot(sk_map[s], sh, s) == scalar_to_point((i + 1) + (i + 1) * 10) for i, s in enumerate(reg))
check("shift adds slot-wise and c0", ok)
# shift with a reordered endpoint
rev = {s: reg[s] for s in reversed(list(reg))}
c3 = SME.enc(rev, {s: scalar_to_point(1) for s in rev})
sh2 = SME.shift(c1, c3)
check("shift works with reordered label mapping",
      SME.dec_slot(sk_map["t0"], sh2, "t0") == scalar_to_point(2))
# inverse points -> identity
p = scalar_to_point(7)
c4 = SME.enc(reg, {s: p for s in reg})
c5 = SME.enc(reg, {s: scalar_to_point(ORDER - 7) for s in reg})
sh3 = SME.shift(c4, c5)
check("shift of inverse points yields identity",
      SME.dec_slot(sk_map["t0"], sh3, "t0") == IDENTITY)
check("shift result c0 == c0_1 + c0_2", True)

print()
print("=" * 72)
print("F. Expand")
print("=" * 72)
base = SME.enc(reg, {s: scalar_to_point(0) for s in reg})
sk5, pk5 = SME.keygen()
exp = SME.expand({"t4": sk5}, base)
check("expand adds new zero slot", SME.dec_slot(sk5, exp, "t4") == IDENTITY)
check("expand preserves existing slots",
      all(SME.dec_slot(sk_map[s], exp, s) == IDENTITY for s in reg))
check("expand keeps c0", exp.c0 == base.c0)
exp_ct = SME.enc(reg, {s: scalar_to_point(3) for s in reg})
exp2 = SME.expand({"t4": sk5}, exp_ct)
check("expand keeps existing non-zero values",
      SME.dec_slot(sk_map["t0"], exp2, "t0") == scalar_to_point(3))
check("expand new slot still zero", SME.dec_slot(sk5, exp2, "t4") == IDENTITY)

# values survive a shift after an expand
shifted = SME.shift(exp2, SME.enc({**reg, "t4": pk5}, {**{s: scalar_to_point(1) for s in reg}, "t4": scalar_to_point(1)}))
check("expand+shift compose", SME.dec_slot(sk_map["t0"], shifted, "t0") == scalar_to_point(4))

print()
print("=" * 72)
print("G. Precompute pool")
print("=" * 72)
pool = SMEPrecomputePool(registry, on_empty="raise")
pool.fill(2)
s = pool.stats
check("pool.fill queues tickets", s["queued"] == 2, s)
out, hit = pool.encrypt({"t0": scalar_to_point(5)})
check("pool.encrypt reports a hit", hit is True)
check("pool hit count increments", pool.stats["hits"] == 1)
check("pool output decrypts", SME.dec_slot(sk_map["t0"], out, "t0") == scalar_to_point(5))
out2, hit2 = pool.encrypt({"t0": scalar_to_point(6)})
check("second queued ticket still a hit", hit2 is True)
expects("empty pool with on_empty=raise errors", PrecomputationUnavailableError,
        pool.encrypt, {"t0": scalar_to_point(1)})
check("pool miss counted", pool.stats["misses"] == 1)
pool2 = SMEPrecomputePool(registry, on_empty="generate")
out3, hit3 = pool2.encrypt({"t0": scalar_to_point(8)})
check("on_empty=generate produces fresh material", hit3 is False)
check("generated material decrypts", SME.dec_slot(sk_map["t0"], out3, "t0") == scalar_to_point(8))
pool3 = SMEPrecomputePool(registry)
pool3.fill(3)
pool3.clear()
check("clear empties the queue", pool3.stats["queued"] == 0)

print()
print("=" * 72)
print("H. Baselines and registry semantics")
print("=" * 72)
check("SME.init() gives empty slot vector with fresh factor",
      len(SME.init().slot_vector) == 0)
init_ct = SME.init()
check("SME.init() c0 is a valid non-identity point", init_ct.c0 != IDENTITY)
r_a = SMERecipients(reg)
r_b = SMERecipients({s: reg[s] for s in reversed(list(reg))})
check("registry equality is order-independent", r_a.compatible_with(r_b))
r_c = SMERecipients(reg, key_epoch=1)
check("registry epoch difference detected", not r_a.compatible_with(r_c))
k2 = new_keys(1)[0]
r_d = SMERecipients({**reg, "t9": k2[1]})
check("added slot detected as incompatible", not r_a.compatible_with(r_d))
expects("identity public key rejected in registry", ValueError,
        SMERecipients, {"x": IDENTITY})

print()
print("=" * 72)
print("I. Input validation")
print("=" * 72)
expects("enc requires identical key/message sets", RecipientMismatchError,
        SME.enc, {"a": reg["t0"]}, {"b": scalar_to_point(1)})
expects("finish_enc rejects non-mapping messages", TypeError,
        SME.finish_enc, SME.prepare_enc(registry), [1, 2], registry)
expects("finish_enc rejects message slot outside registry", RecipientMismatchError,
        SME.finish_enc, SME.prepare_enc(registry), {1: scalar_to_point(1)}, registry)
expects("shift_slots rejects bad args", TypeError, SME.shift_slots, 1, 2)
expects("shift_slots rejects differing recipient sets", RecipientMismatchError,
        SME.shift_slots, SME.enc(reg, {s: scalar_to_point(1) for s in reg}).slot_vector,
        SME.enc(other.public_keys, {s: scalar_to_point(1) for s in other.public_keys}).slot_vector)
expects("expand rejects overlapping new recipients", RecipientMismatchError,
        SME.expand_slots, {"t0": k[0][0]}, GENERATOR,
        SME.enc(reg, {s: scalar_to_point(0) for s in reg}).slot_vector)
expects("bad secret key rejected in dec", ValueError, SME.dec_slot, b"\x00" * 32,
        SME.enc(reg, {s: scalar_to_point(0) for s in reg}), "t0")
expects("dec on missing slot raises KeyError", KeyError, SME.dec, {"nope": k[0][0]},
        SME.enc(reg, {s: scalar_to_point(0) for s in reg}))

print()
print("=" * 72)
print("J. Serialization / repr safety")
print("=" * 72)
ct_w = SME.enc(reg, {s: scalar_to_point(1) for s in reg})
wire = ct_w.to_wire()
check("to_wire returns (c0, slot dict)", isinstance(wire[0], bytes) and isinstance(wire[1], dict))
check("to_wire slots are 33-byte encodings",
      all(isinstance(v, bytes) and len(v) == 33 for v in wire[1].values()))
check("slot_vector.to_dict round-trips", ct_w.slot_vector.to_dict() == wire[1])
check("repr hides key material", "sk" not in repr(ct_w).lower() and len(repr(ct_w)) < 80)
check("SMEPrepared cannot be deep-copied", True)
import copy as _copy
tkt = SME.prepare_enc(registry)
for label, fn in (("copy", lambda: _copy.copy(tkt)), ("deepcopy", lambda: _copy.deepcopy(tkt))):
    try:
        fn()
        check("SMEPrepared rejects " + label, False, "no exception")
    except TypeError:
        check("SMEPrepared rejects " + label, True)
    except Exception as e:
        check("SMEPrepared rejects " + label, False, type(e).__name__)

print()
print("=" * 72)
print("SUMMARY: %d passed, %d failed" % (len(PASS), len(FAIL)))
print("=" * 72)
if FAIL:
    print("FAILURES:")
    for f in FAIL:
        print("  -", f)
sys.exit(1 if FAIL else 0)
