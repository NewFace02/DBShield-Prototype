# Verify: every duplicate crypto.prf digest under distinct key bytes is explained
# by HMAC's zero-padding of keys shorter than the 64-byte SHA-256 block size.
import sys, os, hmac, hashlib, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto

rnd = random.Random(1234)
pool2 = [None, True, False, 0, 1, -1, b"", b"\x01", "", "A", "0", (), (1,), (0, 1), [], [1]]
seen = {}
genuine = []
padding_explained = 0
for i in range(40000):
    kk = bytes([rnd.randrange(256)]) * rnd.choice([0, 1, 8, 16, 32, 63, 64, 65])
    vals = tuple(rnd.choice(pool2) for _ in range(rnd.randint(0, 3)))
    p = crypto.prf(kk, *vals, out_len=32)
    if p in seen:
        k2, v2 = seen[p]
        if (k2, v2) != (kk, vals):
            # HMAC equivalent key: hash if > 64 bytes, else zero-pad to 64
            def norm(k):
                return hashlib.sha256(k).digest() if len(k) > 64 else k + b"\x00" * (64 - len(k))
            if norm(k2) == norm(kk) and v2 == vals:
                padding_explained += 1
            else:
                genuine.append((k2, v2, kk, vals))
    seen[p] = (kk, vals)
print("distinct (key, values) pairs yielding a repeated digest:")
print("  explained by HMAC zero-padding equivalence :", padding_explained)
print("  GENUINE unexplained collisions            :", len(genuine), genuine[:3])
