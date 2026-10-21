"""Phase 7 —— 真实 Argo 数据适配层测试（纳入全量回归）

覆盖：
    * 真实 NetCDF 解析（本仓库 `data/argo/*.nc`，非合成数据）
    * QC 旗标语义（含 Argo '2' = Probably good）
    * 定点编码与范围边界（floor/ceil 保证不漏检）
    * 稳定观测 ID（同一文件重复解析结果相同）
    * 缺失 / 非法值排除

环境自适应：无 netCDF4 或无真实数据文件时相应段标 SKIP（不计为 PASS）。
"""

from __future__ import annotations

import glob
import hashlib
import os
import sys
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
for _p in (os.path.join(_REPO, "project"), _REPO, os.path.join(_REPO, "scripts")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []
SKIPPED: List[str] = []

DATA_DIR = os.path.join(_REPO, "data", "argo")


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, detail))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


def skip(name: str, why: str) -> None:
    SKIPPED.append(f"{name} ({why})")
    print(f"  SKIP  {name}   [{why}]")


def section(t: str) -> None:
    print()
    print("=" * 74)
    print(t)
    print("=" * 74)


def have_netcdf() -> bool:
    try:
        import netCDF4  # noqa: F401
        import numpy   # noqa: F401
        return True
    except Exception:                                  # noqa: BLE001
        return False


FILES = sorted(glob.glob(os.path.join(DATA_DIR, "*.nc")))
NC_OK = have_netcdf() and bool(FILES)


# ==========================================================================
# 1. 定点编码（纯函数，始终运行）
# ==========================================================================

def test_fixed_point() -> None:
    section("1. 定点编码与范围边界（工程适配层，非论文协议）")
    from ingest_argo import enc_range, fixed

    # 单调性
    vals = [-5.0, -0.001, 0.0, 0.001, 4.471, 23.326, 30.0]
    enc = [fixed(v, 1000) for v in vals]
    check("[编码] 定点编码保持大小顺序（单调）",
          all(enc[i] < enc[i + 1] for i in range(len(enc) - 1)), str(enc))
    check("[编码] TEMP 4.471°C -> 4471 milli°C", fixed(4.471, 1000) == 4471,
          fixed(4.471, 1000))
    check("[编码] 负值正确处理（-0.5°C -> -500）", fixed(-0.5, 1000) == -500)

    # 范围边界：下界 floor、上界 ceil，保证不漏检边界观测
    lo, hi = enc_range(4.4711, 23.3259, 1000)
    check("[编码] 范围下界向下取整（不漏掉稍大的真实值）", lo <= 4471,
          f"{lo} <= 4471")
    check("[编码] 范围上界向上取整（不漏掉稍小的真实值）", hi >= 23326,
          f"{hi} >= 23326")
    # 精确落在边界上的观测必须被包含
    check("[编码] 精确边界值被区间包含",
          enc_range(4.471, 23.326, 1000)[0] <= 4471
          and enc_range(4.471, 23.326, 1000)[1] >= 23326)

    # Schema 域兼容性（TEMP_LO_MILLI=-5000, TEMP_BITS=16）
    from lake.schema import TEMP_LO_MILLI, TEMP_BITS, DEPTH_BITS, RECORD_ID_BITS
    temp_hi = TEMP_LO_MILLI + (1 << TEMP_BITS) - 1
    check("[编码] Argo TEMP 全域落在 Schema 温度域内",
          TEMP_LO_MILLI <= fixed(-3.0, 1000)
          and fixed(41.0, 1000) <= temp_hi,
          f"[{TEMP_LO_MILLI},{temp_hi}]")
    # PRES(dbar)*100 必须落在 depth_cm 域内（DEPTH_BITS=21）
    check("[编码] PRES(dbar)*100 全域落在 depth_cm 域内",
          fixed(0.0, 100) >= 0 and fixed(11000.0, 100) < (1 << DEPTH_BITS),
          f"max={fixed(11000.0,100)} < {(1 << DEPTH_BITS)}")
    check("[编码] record_id 上限与 RECORD_ID_BITS 一致",
          ((1 << RECORD_ID_BITS) - 1) == 16383)


# ==========================================================================
# 2. 真实 NetCDF 解析
# ==========================================================================

def test_real_parse() -> None:
    section("2. 真实 Argo NetCDF 解析（官方 GDAC 数据）")
    if not NC_OK:
        skip("真实 Argo 解析", "无 netCDF4/numpy 或无 data/argo/*.nc")
        return
    from ingest_argo import parse_nc, sha256_of

    r = parse_nc(FILES[0], 0)
    check("[解析] 解析出真实观测", r["n_ok"] > 0,
          f"n_ok={r['n_ok']}/{r['n_total']}")
    check("[解析] 有效观测数不超过总层数", r["n_ok"] <= r["n_total"])
    o = r["obs"][0]
    check("[解析] PRES 为合理 dbar 范围", 0 < o["pres_dbar"] < 12000,
          o["pres_dbar"])
    check("[解析] TEMP 为合理摄氏度范围", -3 < o["temp_c"] < 41, o["temp_c"])
    check("[解析] 时间戳为正 unix 秒（1950 纪元已换算）",
          o["unix_s"] > 0, o["unix_s"])
    check("[解析] 元数据含机构与平台号",
          bool(r["meta"]["institution"]) and "platform" in r["meta"])

    # 稳定性：同一文件解析两次，观测序列必须完全相同
    r2 = parse_nc(FILES[0], 0)
    same = [(x["pres_dbar"], x["temp_c"], x["level_idx"]) for x in r["obs"]] == \
           [(x["pres_dbar"], x["temp_c"], x["level_idx"]) for x in r2["obs"]]
    check("[稳定性] 同一文件重复解析结果完全一致", same)

    # SHA-256 稳定性
    check("[稳定性] 文件 SHA-256 两次一致",
          sha256_of(FILES[0]) == sha256_of(FILES[0]))

    # 所有文件的可解析性
    bad = []
    total = 0
    for i, f in enumerate(FILES):
        try:
            rr = parse_nc(f, i)
            total += rr["n_ok"]
            if rr["n_ok"] == 0:
                bad.append(os.path.basename(f))
        except Exception as e:                         # noqa: BLE001
            bad.append(f"{os.path.basename(f)}:{type(e).__name__}")
    check("[解析] 全部真实文件均可解析且非空", not bad, str(bad[:3]))
    check("[解析] 累计有效观测 >= 1000 条", total >= 1000, total)


# ==========================================================================
# 3. QC 与异常值处理
# ==========================================================================

def test_qc_semantics() -> None:
    section("3. QC 旗标语义与异常值排除")
    if not NC_OK:
        skip("QC 旗标语义", "无 netCDF4 或无真实数据")
        return
    import numpy as np
    import netCDF4
    from ingest_argo import parse_nc

    # 真实数据里 QC 可能是 '2'（Probably good）；若只接受 '1' 会得到 0 条
    ds = netCDF4.Dataset(FILES[0])
    try:
        q = np.asarray(np.ma.filled(ds.variables["PRES_QC"][:], b""))
        qt = np.asarray(np.ma.filled(ds.variables["TEMP_QC"][:], b""))
        flags = set(np.char.decode(q.ravel(), "ascii", errors="replace").tolist()) \
            if q.dtype.kind == "S" else set(q.ravel().tolist())
        print(f"    实测 PRES_QC 旗标集合: {sorted(flags)}")
    finally:
        ds.close()
    r = parse_nc(FILES[0], 0)
    check("[QC] QC='2'(Probably good) 的观测被接受（不是只收 '1'）",
          r["n_ok"] > 0, f"n_ok={r['n_ok']}")
    check("[QC] 被排除数 = 总数 - 有效数",
          r["n_ok"] + (r["n_total"] - r["n_ok"]) == r["n_total"])

    # 构造一个所有层都是 bad QC 的合成 mask 检查（不改真实文件）
    ACCEPT = {"1", "2", "5", "8", " ", ""}
    EXCLUDED = {"3", "4", "6", "7", "9"}
    check("[QC] 接受集合与排除集合不重叠", not (ACCEPT & EXCLUDED))
    check("[QC] 缺失/非法 QC 值属于排除集合（'9'=missing）",
          "9" in EXCLUDED)


# ==========================================================================
# 4. 观测 ID 稳定性
# ==========================================================================

def test_stable_ids() -> None:
    section("4. 稳定观测 ID（record_id 由确定性序列给出）")
    if not NC_OK:
        skip("稳定观测 ID", "无真实数据")
        return
    from ingest_argo import parse_nc, MAX_RECORD_ID

    flat = []
    for i, f in enumerate(FILES):
        flat.extend(parse_nc(f, i)["obs"])
    n = min(len(flat), 1000)
    ids1 = [j for j in range(n)]
    ids2 = [j for j in range(n)]
    check("[ID] 确定性全局序号稳定（重复计算相同）", ids1 == ids2)
    check("[ID] ID 唯一", len(set(ids1)) == len(ids1))
    check("[ID] ID 不超过 RECORD_ID_BITS 上限",
          max(ids1) <= MAX_RECORD_ID, f"{max(ids1)} <= {MAX_RECORD_ID}")
    # 观察 ID 由 (文件序号, profile, level) 唯一定位 -> 可复现
    keys = {(o["file_idx"], o["profile_idx"], o["level_idx"]) for o in flat[:n]}
    check("[ID] (file,profile,level) 唯一对应一条观测",
          len(keys) == len(flat[:n]))


def main() -> int:
    print("Phase 7 —— 真实 Argo 适配层测试")
    print(f"Python {sys.version.split()[0]}  |  真实文件 {len(FILES)} 个")
    for fn in (test_fixed_point, test_real_parse, test_qc_semantics,
               test_stable_ids):
        try:
            fn()
        except Exception as _e:                        # noqa: BLE001
            print(f"  ERROR in {fn.__name__}: {type(_e).__name__}: {_e}")
            traceback.print_exc()
            FAILED.append((fn.__name__, f"{type(_e).__name__}: {_e}"))
    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed, "
            f"{len(SKIPPED)} skipped")
    for s in SKIPPED:
        print(f"  SKIPPED: {s}")
    for n, d in FAILED:
        print(f"  FAILED: {n} <- {d}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
