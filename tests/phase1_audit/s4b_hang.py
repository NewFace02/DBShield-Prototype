# Audit script 4b: does _derive_node_seed terminate for degenerate targets?
# Strategy: run each case in a child process, kill it after 3 s, report alive/killed.
#
# 【Phase 4.1.3 跨平台修复】子进程模板原先硬编码 Windows 路径
# ``r"G:\\Encrypted_database\\project"``。改为由父进程通过环境变量
# `DBSHIELD_PROJECT` 传入（`_boot` 同样识别该变量）。
import subprocess, sys, os, textwrap

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from _boot import PROJECT  # noqa: E402
os.environ["DBSHIELD_PROJECT"] = PROJECT

CHILD = textwrap.dedent(r"""
    import sys, os
    sys.path.insert(0, os.environ["DBSHIELD_PROJECT"])
    import primitive.brc as brc
    from primitive.cprf import GGMCPRF
    g = GGMCPRF(4)
    key = b"K" * 32
    lo, hi = int(sys.argv[1]), int(sys.argv[2])
    t = brc.BRCNode(lo, hi)
    try:
        s = g._derive_node_seed(key, t)
        print("RETURNED", s.hex()[:16])
    except Exception as ex:
        print("RAISED", type(ex).__name__, ex)
""")

CASES = [
    (0, 3, "valid root"),
    (0, 1, "valid left child"),
    (2, 3, "valid right child"),
    (1, 1, "valid leaf"),
    (0, 2, "non-dyadic, inside"),
    (1, 2, "non-dyadic, inside"),
    (-1, 0, "lo below domain"),
    (4, 4, "lo above domain"),
    (4, 7, "fully above domain"),
    (-4, -1, "fully below domain"),
    (0, 7, "spans past domain"),
]

for lo, hi, label in CASES:
    p = subprocess.Popen([sys.executable, "-c", CHILD, str(lo), str(hi)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True)
    try:
        out, _ = p.communicate(timeout=3)
        print(f"  BRCNode({lo:3d},{hi:3d})  {label:24s} -> {out.strip()}")
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        print(f"  BRCNode({lo:3d},{hi:3d})  {label:24s} -> *** HANG: killed after 3 s ***")
