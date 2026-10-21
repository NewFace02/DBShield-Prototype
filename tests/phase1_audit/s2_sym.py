# Audit script 2: crypto.sym_encrypt / sym_decrypt framing, aad, tamper, truncation.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _boot import crypto

print("=" * 70)
print("A. round-trip and frame layout")
print("=" * 70)
key16, key24, key32 = b"K" * 16, b"K" * 24, b"K" * 32
for k in (key16, key24, key32):
    ct = crypto.sym_encrypt(k, b"hello")
    print(f"  key={len(k)}B  len(ct)={len(ct)}  prefix={ct[:3]!r}  roundtrip="
          f"{crypto.sym_decrypt(k, ct) == b'hello'}")
pt = b"hello"
ct = crypto.sym_encrypt(key32, pt)
print(f"  overhead = {len(ct) - len(pt)} bytes (3 magic + 12 nonce + 16 tag = 31)")

print("  -- nonce uniqueness across 20k encryptions of the same plaintext")
n = 20000
nonces = {crypto.sym_encrypt(key32, pt)[3:15] for _ in range(n)}
print(f"     distinct nonces: {len(nonces)} / {n}")

print()
print("=" * 70)
print("B. key length validation")
print("=" * 70)


def show(label, fn):
    try:
        print(f"  {label:44s} -> {fn()!r}")
    except Exception as ex:
        print(f"  {label:44s} -> {type(ex).__name__}: {ex}")


for n in (0, 8, 15, 16, 17, 24, 32, 33, 64):
    show(f"sym_encrypt(b'K'*{n}, b'x')", lambda n=n: crypto.sym_encrypt(b"K" * n, b"x"))
show("sym_decrypt(b'K'*15, valid_ct16)", lambda: crypto.sym_decrypt(b"K" * 15, crypto.sym_encrypt(key16, b"x")))
show("sym_decrypt(b'K'*16, ct_of_key32)", lambda: crypto.sym_decrypt(key16, crypto.sym_encrypt(key32, b"x")))
show("sym_encrypt('strkey...', b'x')", lambda: crypto.sym_encrypt("K" * 16, b"x"))
show("sym_encrypt(key16, 'str')", lambda: crypto.sym_encrypt(key16, "text"))
show("sym_decrypt(key16, 'str')", lambda: crypto.sym_decrypt(key16, "AG1xxxxxxxxxxxx"))

print()
print("=" * 70)
print("C. aad behaviour: None vs b'' ; mismatch must raise")
print("=" * 70)
c_none = crypto.sym_encrypt(key32, b"m", None)
c_empty = crypto.sym_encrypt(key32, b"m", b"")
print("  decrypt(ct(aad=None), aad=b'')     ->", crypto.sym_decrypt(key32, c_none, b"") == b"m")
print("  decrypt(ct(aad=b''), aad=None)     ->", crypto.sym_decrypt(key32, c_empty, None) == b"m")
c_aad = crypto.sym_encrypt(key32, b"m", b"tenant=1")
for label, fn in [
    ("decrypt(ct(aad='tenant=1'), aad=None)", lambda: crypto.sym_decrypt(key32, c_aad, None)),
    ("decrypt(ct(aad='tenant=1'), aad='tenant=2')", lambda: crypto.sym_decrypt(key32, c_aad, b"tenant=2")),
    ("decrypt(ct(aad=None), aad='x')", lambda: crypto.sym_decrypt(key32, c_none, b"x")),
    ("decrypt(ct(aad='tenant=1'), aad='tenant=1')", lambda: crypto.sym_decrypt(key32, c_aad, b"tenant=1")),
]:
    show(label, fn)
print("  NOTE: aad is not stored in the ciphertext; the caller must remember it.")

print()
print("=" * 70)
print("D. malformed / truncated / tampered input: length sweep 0..40")
print("=" * 70)
good = crypto.sym_encrypt(key32, b"payload")
print(f"  valid ciphertext length = {len(good)}")
for n in range(0, 41):
    bad = good[:n]
    try:
        r = crypto.sym_decrypt(key32, bad)
        print(f"  len={n:3d} -> RETURNED {r!r}   <-- ACCEPTED TRUNCATED INPUT")
    except Exception as ex:
        tag = type(ex).__name__
        extra = ""
        if tag not in ("InvalidTag",):
            extra = "   <-- not InvalidTag"
        print(f"  len={n:3d} -> {tag}{extra}: {str(ex)[:60]}")

print()
print("=" * 70)
print("E. tampering: flip every byte of a valid ciphertext")
print("=" * 70)
accepted = []
for i in range(len(good)):
    bad = bytearray(good)
    bad[i] ^= 0x01
    try:
        crypto.sym_decrypt(key32, bytes(bad))
        accepted.append(i)
    except Exception:
        pass
print("  byte positions where a single-bit flip was ACCEPTED:", accepted)

print()
print("=" * 70)
print("F. magic-prefix handling")
print("=" * 70)
show("sym_decrypt(key32, b'')", lambda: crypto.sym_decrypt(key32, b""))
show("sym_decrypt(key32, b'AG')", lambda: crypto.sym_decrypt(key32, b"AG"))
show("sym_decrypt(key32, b'AG1')", lambda: crypto.sym_decrypt(key32, b"AG1"))
show("sym_decrypt(key32, b'AG1'+b'\\x00'*12)", lambda: crypto.sym_decrypt(key32, b"AG1" + b"\x00" * 12))
show("sym_decrypt(key32, b'AG2'+...) (wrong magic)", lambda: crypto.sym_decrypt(key32, b"AG2" + b"\x00" * 28))
show("sym_decrypt(key32, b'AG1'*8)", lambda: crypto.sym_decrypt(key32, b"AG1" * 8))
# Is the AG1 magic itself authenticated?  Splice a nonce/ct from another frame.
other = crypto.sym_encrypt(key32, b"payload")
spliced = b"AG1" + other[3:15] + good[15:]
show("decrypt(spliced nonce+ct of another frame)", lambda: crypto.sym_decrypt(key32, spliced))
print("  (note: cutting 3 bytes off the front of a frame leaves a shifted nonce,")
shifted = good[3:]
show("decrypt(frame[3:]) i.e. nonce shifted by 3", lambda: crypto.sym_decrypt(key32, shifted))
