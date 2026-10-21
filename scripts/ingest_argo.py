"""Phase 7 —— 真实 Argo NetCDF -> DBShield 加密数据湖（端到端）

================================================================================
【数据来源（真实观测，非合成）】
================================================================================
Argo GDAC（CORIOLIS）：https://data-argo.ifremer.fr/
索引：ar_index_global_prof.txt.gz
文件：/dac/aoml/13857/profiles/D13857_00N.nc （NetCDF-4, Argo-3.2 CF-1.6）
SHA-256 见 `data/argo/SHA256SUMS.txt`

================================================================================
【字段映射（工程适配，不属于论文密码学协议）】
================================================================================
现有 ocean Schema 字段固定为：
    record_id, timestamp_s, depth_cm, temperature_milli_c, station_id

映射规则（**全部定点整数、单调、可复现**）：

| Schema 字段 | 真实来源 | 编码 |
|---|---|---|
| `record_id` | (文件序号, level 序号) | **确定性全局序号** `0..16383`（RECORD_ID_BITS=14） |
| `timestamp_s` | `JULD` (days since 1950-01-01 UTC) | `unix_s = JULD*86400 + 946684800`，相对 `ts_origin = min(unix_s)` |
| `depth_cm` | **`PRES` (dbar)** | `round(PRES * 100)` —— ⚠️ **这是 PRES(dbar)×100，不是深度米** |
| `temperature_milli_c` | `TEMP` (°C) | `round(TEMP * 1000)`（TEMP_LO_MILLI=-5000, TEMP_BITS=16） |
| `station_id` | 文件序号 | `0..63`（STATION_BITS=6） |

**重要诚实声明**：
  * `depth_cm` 字段装的是 **PRES 的 dbar×100**。Argo 的 PRES 是压力不是深度，
    dbar 与米的换算依赖纬度/盐温，本版**不做**换算，也不把 dbar 当米。
    报告中一律称其为 "PRES(dbar×100)"。
  * 该 profile 无 PSAL，**不使用盐度**。
  * 浮点→定点用 `round()`（银行家舍入的风险：Python round 为 half-to-even）；
    为消除边界歧义，导入与查询端**使用同一函数** `fixed()`，且范围查询
    下界用 `floor`、上界用 `ceil`（见 `enc_range()`）。

================================================================================
【一文件多记录】
================================================================================
本脚本把**同一个加密 NetCDF 对象只存一次**（挂在每个文件的第 1 条记录上），
其余记录 `files=[]`。因此：
  * 对象存储中每个原始文件只有 **1 个密文对象**（不复制）；
  * 通过该文件任一**首条记录**可定位该对象；
  * 其他记录通过 `station_id`(文件序号) 可回到同一文件 —— 这是**应用层关联**，
    **不是**论文协议的一部分。

================================================================================
【用法】
================================================================================
    python scripts/ingest_argo.py --records 100
    python scripts/ingest_argo.py --records 1000
    python scripts/ingest_argo.py --records 100 --keep   # 保留数据目录便于重启测试
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
import time
from typing import Dict, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(_HERE)
for _p in (os.path.join(_REPO, "project"), _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lake
from lake import new_object_id
from lake.blobstore import LocalFileBlobStore
from lake.lake import ObjectHandle
from lake.schema import DEFAULT_TS_ORIGIN

DERIVED = "derived"
DS_NAME = "argo"
PASS = os.environ.get("DBSHIELD_LAKE_PASS", "argo-lake-pass-2026")

#: 每个 P2 批次最多多少条（沿用既有 batch_ingest 批量语义）
BATCH = int(os.environ.get("DBSHIELD_ARGO_BATCH", "32"))
#: RECORD_ID_BITS = 14
MAX_RECORD_ID = (1 << 14) - 1
#: TS_WINDOW_BITS = 26
TS_WINDOW = (1 << 26) - 1


# ==========================================================================
# 定点编码（导入/查询共用，保证单调且无边界漏检）
# ==========================================================================

def fixed(value: float, scale: int) -> int:
    """浮点 -> 定点整数。**导入与查询共用此函数**。

    使用 `round()`（half-to-even）。为避免上下界因舍入方向不同而漏检，
    范围查询请用 `enc_range()`，它对下界取 floor、上界取 ceil。
    """
    return int(round(float(value) * scale))


def enc_range(lo: float, hi: float, scale: int) -> Tuple[int, int]:
    """把浮点闭区间 [lo, hi] 编码为**覆盖它**的定点整数闭区间。

    下界向下取整、上界向上取整 -> 保证不会因舍入漏掉边界观测。
    代价是区间可能比原区间略宽（会多回几条，由 Enclave 明文复验剔除）。
    """
    import math
    return (int(math.floor(lo * scale)), int(math.ceil(hi * scale)))


# ==========================================================================
# NetCDF 解析
# ==========================================================================

def parse_nc(path: str, file_idx: int) -> Dict[str, object]:
    """解析一个 Argo profile NetCDF，返回观测列表与统计。"""
    import netCDF4
    import numpy as np

    ds = netCDF4.Dataset(path)
    try:
        pres_v = ds.variables["PRES"]
        temp_v = ds.variables["TEMP"]
        juld_v = ds.variables["JULD"]

        pres = np.ma.filled(pres_v[:].astype("float64"), np.nan)
        temp = np.ma.filled(temp_v[:].astype("float64"), np.nan)
        juld_raw = np.ma.filled(juld_v[:].astype("float64"), np.nan)
        # JULD 形状是 (N_PROF,)，不是 (N_PROF, N_LEVELS)：按 profile 广播
        juld_1d = np.asarray(juld_raw).reshape(-1)
        juld = np.repeat(juld_1d, pres.shape[1]).reshape(pres.shape) \
            if juld_1d.size == pres.shape[0] else np.broadcast_to(
                juld_1d, pres.shape).copy()

        # QC：**Argo 旗标语义**（重要，不可只接受 '1'）
        #   1 = Good             -> 接受
        #   2 = Probably good    -> 接受（实测本数据全部为 '2'）
        #   5 = Changed          -> 接受（值已被校正）
        #   8 = Estimated        -> 接受
        #   3/4/6/7/9            -> 不可信/缺失，排除
        #   空格 = 未标记         -> 接受
        ACCEPT_QC = {"1", "2", "5", "8", " ", ""}
        EXCLUDED_QC = {"3", "4", "6", "7", "9"}

        def qc_ok(name: str):
            if name not in ds.variables:
                return np.ones(pres.shape, dtype=bool)
            q = ds.variables[name][:]
            # Argo QC 变量是 S1（字节字符），需先 fill 再按 dtype 解码
            q = np.ma.filled(q, b"")
            flat = np.asarray(q).reshape(pres.shape)
            if flat.dtype.kind == "S":
                flat = np.char.decode(flat, "ascii", errors="replace")
            else:
                flat = np.asarray(flat, dtype="U1")
            self_pass = np.isin(flat, list(ACCEPT_QC))
            return self_pass

        ok = qc_ok("PRES_QC") & qc_ok("TEMP_QC")
        ok &= np.isfinite(pres) & np.isfinite(temp) & np.isfinite(juld)
        # 物理范围粗筛（明显异常值排除；不改变协议，只做数据清洗）
        ok &= (pres > -50) & (pres < 12000)
        ok &= (temp > -3) & (temp < 41)
        ok &= (juld > 0) & (juld < 40000)

        meta = {
            "table": "Argo profile",
            "file_idx": file_idx,
            "platform": str(getattr(ds, "platform_number", "")),
            "n_prof": int(len(ds.dimensions["N_PROF"])),
            "n_levels": int(len(ds.dimensions["N_LEVELS"])),
            "institution": str(getattr(ds, "institution", "")),
            "date_update": str(getattr(ds, "date_update", "")),
        }
        n_total = int(pres.size)
        n_ok = int(ok.sum())
        obs: List[Dict[str, object]] = []
        idx = np.argwhere(ok)
        for k in range(idx.shape[0]):
            pi, li = int(idx[k][0]), int(idx[k][1])
            # JULD 纪元是 **1950-01-01T00:00:00Z**，对应 unix = -631152000。
            # （常见错误：误用 2000-01-01 的 +946684800，会让年份整体偏移 50 年）
            unix_s = int(round(float(juld[pi, li]) * 86400.0)) - 631152000
            obs.append({
                "file_idx": file_idx,
                "profile_idx": pi,
                "level_idx": li,
                "pres_dbar": float(pres[pi, li]),
                "temp_c": float(temp[pi, li]),
                "unix_s": unix_s,
            })
        return {"meta": meta, "obs": obs, "n_total": n_total, "n_ok": n_ok}
    finally:
        ds.close()


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ==========================================================================
# 主流程
# ==========================================================================

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=100)
    ap.add_argument("--data-dir", default=os.path.join(_REPO, "data", "argo"))
    ap.add_argument("--root", default=os.path.join(_REPO, "logs", "argo-lake"))
    ap.add_argument("--pg-dsn", default=os.environ.get('DBSHIELD_PG_DSN'))
    ap.add_argument("--pg-namespace-prefix", default="ds_argo")
    ap.add_argument("--s3", action="store_true", help="用 moto S3 存加密文件")
    ap.add_argument("--keep", action="store_true", help="保留数据目录")
    args = ap.parse_args()

    print("=" * 74)
    print("Phase 7 —— 真实 Argo 数据 -> DBShield 加密数据湖")
    print("=" * 74)

    files = sorted(glob.glob(os.path.join(args.data_dir, "*.nc")))
    if not files:
        print(f"!! 未找到 NetCDF 文件于 {args.data_dir}")
        return 2
    print(f"真实 Argo 文件: {len(files)} 个")

    # ---- 1. 解析 ----
    t0 = time.perf_counter()
    parsed = []
    for i, f in enumerate(files):
        r = parse_nc(f, i)
        r["path"] = f
        r["sha256"] = sha256_of(f)
        r["size"] = os.path.getsize(f)
        parsed.append(r)
        print(f"  [{i}] {os.path.basename(f):24s} {r['size']:7d}B "
              f"obs={r['n_ok']:4d}/{r['n_total']:4d} "
              f"sha256={r['sha256'][:16]}...")
    parse_s = time.perf_counter() - t0

    # ---- 2. 挑选记录（确定性顺序：文件序 -> profile -> level）----
    flat: List[Dict[str, object]] = []
    for r in parsed:
        flat.extend(r["obs"])
    n_want = min(args.records, len(flat), MAX_RECORD_ID + 1)
    if n_want < args.records:
        print(f"  !! 真实有效观测只有 {len(flat)} 条，少于请求的 {args.records}")
    chosen = flat[:n_want]
    ts_base = min(o["unix_s"] for o in chosen)
    ts_origin = 0   # 域 [0, 2^26)；timestamp_s 存相对 ts_base 的偏移
    for j, o in enumerate(chosen):
        o["record_id"] = j                     # 确定性全局序号
    print(f"解析有效观测 {len(flat)} 条，本轮导入 {n_want} 条 "
          f"(ts_origin={ts_origin}) parse={parse_s*1000:.0f}ms")

    # ---- 3. 打开数据湖（RemoteHost + PostgreSQL）----
    root = args.root
    os.makedirs(root, exist_ok=True)
    blob_backend = "local"
    s3cfg = None
    s3srv = None
    if args.s3:
        from moto.server import ThreadedMotoServer
        s3srv = ThreadedMotoServer(port=5069, verbose=False)
        s3srv.start()
        blob_backend = "s3"
        s3cfg = {"endpoint": "http://127.0.0.1:5069", "bucket": "argo-lake",
                 "access_key": "t", "secret_key": "t", "region": "us-east-1"}
        print("对象存储: moto S3 测试替身 (:5069)，**不是** MinIO/生产 S3")
    else:
        print("对象存储: 本地 LocalFileBlobStore")

    L = lake.Lake(root, PASS, split_host=True,
                  pg_dsn=args.pg_dsn,
                  pg_namespace_prefix=args.pg_namespace_prefix,
                  blob_backend=blob_backend, s3_config=s3cfg)
    if DS_NAME not in L.datasets:
        L.create_dataset(DS_NAME, ts_origin=ts_origin)
    ds = L.datasets[DS_NAME]
    print(f"数据集: {DS_NAME} | PG namespace={ds.pg_namespace} | "
          f"host={type(ds.host).__name__} | c_T={ds.enclave.counter}")

    # ---- 4. 先把每个原始文件**只加密存一次**，得到共享 ObjectHandle ----
    # 【Phase 7 一文件多记录】每个 NetCDF 文件只加密上传 1 份，
    # 之后该文件的**所有**观测记录都引用**同一个** object_id
    # （各记录的 binding_tag 仍按自己的 record_key+rtk 独立计算）。
    # 因此：对象数 = 文件数，而不是记录数；且**每条记录都能定位到原始文件**。
    file_handles: Dict[int, ObjectHandle] = {}
    t_store = time.perf_counter()
    for fi in sorted({int(o["file_idx"]) for o in chosen}):
        raw = open(parsed[fi]["path"], "rb").read()
        oid = new_object_id()
        key = LocalFileBlobStore.make_key(ds.dataset_id, oid, 1)
        info = L.blobs.put_bytes(key, raw)
        file_handles[fi] = ObjectHandle(
            object_id=oid, version=1, binding_tag=b"",
            plaintext_len=int(info["total_len"]))
    store_s = time.perf_counter() - t_store
    print(f"预存原始文件 {len(file_handles)} 个（每文件仅 1 份密文）"
          f" {store_s*1000:.0f}ms")

    # ---- 4b. 分批导入：所有记录引用同一文件对象 ----
    t0 = time.perf_counter()
    imported = 0
    batches = 0
    for start in range(0, n_want, BATCH):
        chunk = chosen[start:start + BATCH]
        recs = []
        for o in chunk:
            fi = int(o["file_idx"])
            files_for_rec = [file_handles[fi]]
            meta = {
                "record_id": int(o["record_id"]),
                "timestamp_s": int(o["unix_s"] - ts_base),
                "depth_cm": fixed(o["pres_dbar"], 100),
                "temperature_milli_c": fixed(o["temp_c"], 1000),
                "station_id": fi,
            }
            recs.append((meta, files_for_rec))
        L.batch_ingest(DS_NAME, recs)
        batches += 1
        imported += len(recs)
    ingest_s = time.perf_counter() - t0
    print(f"导入完成: {imported} 条 / {batches} 个 P2 批次 "
          f"({ingest_s*1000:.0f}ms, {imported/(ingest_s or 1e-9):.1f} rec/s) | "
          f"c_T={ds.enclave.counter}")

    # ---- 5. 密态查询 vs 明文基准 ----
    def plain(lo_pres, hi_pres, lo_c, hi_c):
        """可信侧明文基准（直接过滤原始解析结果，不经 PG）。"""
        out = set()
        for o in chosen:
            if lo_pres <= o["pres_dbar"] <= hi_pres and lo_c <= o["temp_c"] <= hi_c:
                out.add(int(o["record_id"]))
        return out

    def enc(lo_pres, hi_pres, lo_c, hi_c):
        """DBShield 密态范围查询（真实 EDB/EMM 路径）。"""
        d_lo, d_hi = enc_range(lo_pres, hi_pres, 100)
        t_lo, t_hi = enc_range(lo_c, hi_c, 1000)
        rows = L.query(DS_NAME, "depth_cm", "between", lower=d_lo, upper=d_hi)
        cand = {int(r["metadata"]["record_id"]) for r in rows}
        rows2 = L.query(DS_NAME, "temperature_milli_c", "between",
                        lower=t_lo, upper=t_hi)
        cand2 = {int(r["metadata"]["record_id"]) for r in rows2}
        return cand & cand2

    print("\n---- 密态查询 vs 明文基准 ----")
    checks = []
    lo_list = [(0.0, 1200.0, 0.0, 30.0),
               (100.0, 300.0, 10.0, 20.0),
               (500.0, 600.0, 4.0, 8.0),
               (9000.0, 9100.0, 0.0, 30.0)]        # 空结果（PRES 不可能到 9000）
    for lo_p, hi_p, lo_c, hi_c in lo_list:
        t0 = time.perf_counter()
        e = enc(lo_p, hi_p, lo_c, hi_c)
        ms = (time.perf_counter() - t0) * 1000
        p = plain(lo_p, hi_p, lo_c, hi_c)
        ok = (e == p)
        checks.append({"pres": [lo_p, hi_p], "temp": [lo_c, hi_c],
                       "enc_hits": len(e), "plain_hits": len(p),
                       "ids_equal": ok, "ms": round(ms, 2)})
        print(f"  PRES[{lo_p},{hi_p}] TEMP[{lo_c},{hi_c}]: "
              f"密态={len(e)} 明文={len(p)} ID 集合一致={ok} ({ms:.1f}ms)")
        if not ok:
            print(f"     !! 差异 多={sorted(e-p)[:5]} 少={sorted(p-e)[:5]}")

    # ---- 6. 原始文件加密存储 + 认证解密 + SHA-256 对照 ----
    print("\n---- 原始文件加密存储与认证解密 ----")
    file_checks = []
    sample = L.query(DS_NAME, "station_id", "eq", value=0)
    if sample:
        objs = sample[0]["objects"]
        if objs:
            oid = objs[0]["object_id"]
            data = L.get_object(DS_NAME, oid,lake_row_id=sample[0]['lake_row_id'])
            got = hashlib.sha256(data).hexdigest()
            want = parsed[0]["sha256"]
            same = (got == want)
            file_checks.append({"file": os.path.basename(parsed[0]["path"]),
                                "object_id": oid, "sha256_equal": same,
                                "bytes": len(data)})
            print(f"  {os.path.basename(parsed[0]['path'])}: "
                  f"{len(data)}B 解密后 SHA-256 一致={same}")
            print(f"    want={want}")
            print(f"    got ={got}")
        else:
            print("  !! 该记录无关联对象")
    stored_refs=[L.rows.get(ds.dataset_id,number) for number in L.rows.numbers(ds.dataset_id)]
    objs_total = sum(len(v) for v in stored_refs)
    # 去重后的**密文对象个数**（同一文件被多条记录共享 -> 远小于引用数）
    distinct_objs = len({h['object_id'] for v in stored_refs for h in v})
    print(f"  对象引用数: {objs_total}（每条记录 1 个引用）")
    print(f"  去重后密文对象数: {distinct_objs}"
          f"（应为 {len(file_handles)}：每文件只存 1 份置文，所有记录共享）")

    # ---- 7. PG 中是否含业务明文 ----
    print("\n---- PostgreSQL 明文泄漏检查 ----")
    pg_check = {}
    if ds.pg_namespace:
        from dbshield.pg_backend import PgBackend
        be = PgBackend(args.pg_dsn, namespace=ds.pg_namespace)
        try:
            st = be.stats()
            # 扫描所有 BYTEA 列，确认不含 ASCII 的 'PRES'/'TEMP'/温度数值文本
            hits = 0
            for tbl, cols in (("edb_blocks", ["addr", "block"]),
                              ("emm", ["u", "e"]),
                              ("edb_rows", ["label", "e"])):
                for c in cols:
                    rows = be.fetchmany(
                        f"SELECT {c} FROM {tbl} LIMIT 200")
                    for (v,) in rows:
                        b = bytes(v)
                        if (b"TEMP" in b) or (b"PRES" in b) or (b"degree" in b):
                            hits += 1
            pg_check = {"namespace": ds.pg_namespace, "stats": st,
                        "plaintext_markers_found": hits}
            print(f"  namespace={ds.pg_namespace} 行数={st}")
            print(f"  业务明文标记命中: {hits}（应为 0）")
        finally:
            be.close()

    # ---- 8. 结果落地 ----
    rep = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "data_source": "Argo GDAC https://data-argo.ifremer.fr/",
        "files": [{"path": os.path.basename(p["path"]), "size": p["size"],
                   "sha256": p["sha256"], "n_total": p["n_total"],
                   "n_ok": p["n_ok"], "institution": p["meta"]["institution"],
                   "platform": p["meta"]["platform"]} for p in parsed],
        "records_imported": imported,
        "p2_batches": batches,
        "c_T": ds.enclave.counter,
        "ts_origin": ts_origin,
        "parse_ms": round(parse_s * 1000, 1),
        "ingest_ms": round(ingest_s * 1000, 1),
        "ingest_rps": round(imported / (ingest_s or 1e-9), 2),
        "blob_backend": blob_backend,
        "pg_namespace": ds.pg_namespace,
        "query_checks": checks,
        "file_checks": file_checks,
        "objects_total": objs_total,
        "objects_distinct": distinct_objs,
        "files_stored_once": len(file_handles),
        "pg_plaintext_check": pg_check,
        "encoding": {"depth_cm": "PRES(dbar) * 100  [NOT depth in meters]",
                     "temperature_milli_c": "TEMP(degC) * 1000",
                     "timestamp_s": f"unix_s - {ts_origin}"},
    }
    out = os.path.join(_REPO, "logs", f"phase7_argo_{args.records}.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    print(f"\n结果写入 {out}")

    L.close()
    print("数据湖已正常关闭（commit 完成）")
    if s3srv is not None:
        s3srv.stop()

    ok_all = all(c["ids_equal"] for c in checks) and all(
        c["sha256_equal"] for c in file_checks)
    print("\n" + "=" * 74)
    print(f"结论: 查询一致={all(c['ids_equal'] for c in checks)} "
          f"文件SHA256一致={all(c['sha256_equal'] for c in file_checks)} "
          f"-> {'PASS' if ok_all else 'FAIL'}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
