"""Concurrency stress for SMEPrecomputePool (fill/take/finish under threads).

【Phase 4.1.3 跨平台修复】原为硬编码 Windows 路径
``r"G:\\Encrypted_database\\project\\primitive\\sme.py"``，在 Linux/WSL2 上
会 FileNotFoundError（实测）。改为经 `_boot` 解析项目根
（同样支持环境变量 ``DBSHIELD_PROJECT`` 覆盖）。
"""
import importlib.util
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _boot import PROJECT  # noqa: E402  (向上搜索仓库根，跨平台)

spec = importlib.util.spec_from_file_location(
    "sme_real", os.path.join(PROJECT, "primitive", "sme.py"))
sme = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sme)

reg = {}
for n in ("a", "b"):
    sk, pk = sme.SME.keygen()
    reg[n] = pk
pool = sme.SMEPrecomputePool(sme.SMERecipients(dict(reg)), on_empty="generate")

seen, errors, done = set(), [], [0]
keep = []  # hold tickets alive: id() alone is recycled after GC
lock = threading.Lock()


def filler():
    for _ in range(20):
        pool.fill(3)


def taker():
    for _ in range(20):
        try:
            ticket, hit = pool.take()
        except Exception as exc:  # noqa: BLE001
            with lock:
                errors.append("take: " + type(exc).__name__)
            return
        with lock:
            if ticket in seen:
                errors.append("duplicate ticket handed out")
            seen.add(ticket)
            keep.append(ticket)
        try:
            sme.SME.finish_enc(ticket, {"a": sme.scalar_to_point(1)}, reg)
            with lock:
                done[0] += 1
        except Exception as exc:  # noqa: BLE001
            with lock:
                errors.append("finish: " + type(exc).__name__ + " " + str(exc)[:40])


threads = [threading.Thread(target=filler) for _ in range(2)] + [threading.Thread(target=taker) for _ in range(6)]
for t in threads:
    t.start()
for t in threads:
    t.join()

stats = pool.stats
print("tickets handed out:", len(seen), "consumed:", done[0])
print("stats:", stats)
print("errors:", errors[:10])
print("invariants:",
      "distinct" if len(seen) == 120 else "DUPLICATES",
      "| all consumed once" if done[0] == 120 else "| CONSUME MISMATCH",
      "| stats consistent" if stats["hits"] + stats["misses"] == 120 else "| STATS MISMATCH")
sys.exit(1 if (errors or len(seen) != 120 or done[0] != 120) else 0)
