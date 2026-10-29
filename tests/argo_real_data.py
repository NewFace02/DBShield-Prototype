"""Distinct measured Argo inputs for the row benchmark; no standalone import test.

No production module imports this file. Raw public inputs and the plaintext
oracle remain outside Host/Enclave. Insufficient input is an error, never padding.
"""
from typing import Dict, List
from pathlib import Path
import collections
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT)]
from lake.schema import ocean_domains, validate_metadata

def fixed(value: float, scale: int) -> int:
    """浮点 -> 定点整数。**导入与查询共用此函数**。

    使用 round() 的 half-to-even 规则，与此前规模测试一致。
    """
    return int(round(float(value) * scale))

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


def _string(value):
    import numpy as np
    return np.ma.filled(value, b' ').tobytes().decode('ascii').strip(' \x00')


def benchmark_domains(count):
    """Use the explicit 32-bit business ID configuration."""
    if not 20 <= count <= 1 << 32:
        raise ValueError('Observation count must fit the configured 32-bit record IDs')
    return ocean_domains(0, record_id_bits=32)


def prepare_data(directory, count, manifest_path=None):
    import netCDF4
    domains = benchmark_domains(count)
    directory = Path(directory)
    sources, observations = [], []
    excluded = collections.Counter()
    seen_files, seen_profiles, seen_samples = set(), set(), set()
    original_count = 0
    for path in sorted(directory.rglob('*.nc')):
        receipt_path = path.parent / 'download.json'
        receipt = json.loads(receipt_path.read_text()) if receipt_path.exists() else None
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest in seen_files:
            excluded['identical_files'] += 1
            continue
        seen_files.add(digest)
        source = dict(path=str(path), filename=path.name, bytes=path.stat().st_size, sha256=digest)
        if receipt and receipt['filename'] == path.name:
            if receipt['sha256'] != digest or receipt['bytes'] != source['bytes']:
                raise ValueError('Downloaded source no longer matches its receipt')
            source['download'] = receipt
        index = len(sources)
        parsed = parse_nc(str(path), index)
        source['valid'] = parsed['n_ok']
        original_count += parsed['n_ok']
        sources.append(source)
        with netCDF4.Dataset(path) as ds:
            # Require identifiable primary profiles and measured values with
            # QC=1/2. In particular, do not accept QC=8 estimated values.
            needed = ('PLATFORM_NUMBER', 'CYCLE_NUMBER', 'DIRECTION',
                      'VERTICAL_SAMPLING_SCHEME', 'PRES_QC', 'TEMP_QC', 'JULD_QC')
            if any(name not in ds.variables for name in needed):
                raise ValueError('Missing Argo identity/QC metadata in ' + path.name)
            metadata = {}
            for p in range(len(ds.dimensions['N_PROF'])):
                wmo = _string(ds['PLATFORM_NUMBER'][p])
                direction = _string(ds['DIRECTION'][p])
                scheme = _string(ds['VERTICAL_SAMPLING_SCHEME'][p])
                cycle = int(ds['CYCLE_NUMBER'][p])
                juld_qc = _string(ds['JULD_QC'][p])
                if not wmo.isdigit() or direction not in ('A', 'D') or cycle < 0:
                    raise ValueError('Invalid profile identity in ' + path.name)
                if not scheme.startswith('Primary sampling:') or juld_qc not in ('1', '2'):
                    excluded['nonprimary_or_bad_time_profiles'] += 1
                    continue
                # R/D files, aggregate/per-cycle copies, and alternate level
                # orderings cannot multiply the same float/cycle/direction.
                profile_key = (wmo, cycle, direction)
                if profile_key in seen_profiles:
                    excluded['duplicate_profiles'] += 1
                    continue
                seen_profiles.add(profile_key)
                metadata[p] = dict(wmo=wmo, cycle=cycle, direction=direction,
                                   sampling_scheme=scheme, juld_qc=juld_qc)
            pres_qc, temp_qc = ds['PRES_QC'][:], ds['TEMP_QC'][:]
            for obs in parsed['obs']:
                p, level = obs['profile_idx'], obs['level_idx']
                if p not in metadata:
                    continue
                pq, tq = _string(pres_qc[p, level]), _string(temp_qc[p, level])
                if pq not in ('1', '2') or tq not in ('1', '2'):
                    excluded['nonmeasured_or_unqualified_qc_samples'] += 1
                    continue
                pressure = fixed(obs['pres_dbar'], 100)
                temperature = fixed(obs['temp_c'], 1000)
                if not (domains['depth_cm'].lo <= pressure <= domains['depth_cm'].hi
                        and domains['temperature_milli_c'].lo <= temperature <= domains['temperature_milli_c'].hi):
                    excluded['outside_existing_value_domains'] += 1
                    continue
                meta = metadata[p]
                # Conservative: two samples at the same raw pressure in one
                # primary profile count only once, even with different levels.
                key = (meta['wmo'], meta['cycle'], meta['direction'], float(obs['pres_dbar']).hex())
                if key in seen_samples:
                    excluded['duplicate_pressure_in_profile'] += 1
                    continue
                seen_samples.add(key)
                observations.append(dict(**obs, **meta, pres_qc=pq, temp_qc=tq,
                                         observation_key=list(key)))
    observations.sort(key=lambda o: (o['unix_s'], o['wmo'], o['cycle'], o['direction'], o['level_idx']))
    if len(observations) < count:
        raise ValueError(f'Need {count} distinct measured observations; only {len(observations)} available; repetition is disabled')
    # Select an existing contiguous time window; never wrap timestamps or
    # silently widen the configured time/value domains.
    selected = None
    for start in range(len(observations) - count + 1):
        end = start + count
        if observations[end-1]['unix_s'] - observations[start]['unix_s'] <= domains['timestamp_s'].hi:
            selected = observations[start:end]
            break
    if selected is None:
        raise ValueError('No sufficient distinct observations fit the existing timestamp domain')
    used = sorted({o['file_idx'] for o in selected})
    if len(used) > domains['station_id'].size:
        raise ValueError('Too many source files for the existing station_id domain')
    remap = {old: new for new, old in enumerate(used)}
    sources = [sources[i] for i in used]
    base = selected[0]['unix_s']
    rows, lines = [], []
    for number, obs in enumerate(selected):
        station = remap[obs['file_idx']]
        row = dict(record_id=number, timestamp_s=int(obs['unix_s'] - base),
                   depth_cm=fixed(obs['pres_dbar'], 100),
                   temperature_milli_c=fixed(obs['temp_c'], 1000), station_id=station)
        validate_metadata(row, domains)
        rows.append(row)
        proof = {k: v for k, v in obs.items() if k != 'file_idx'}
        proof.update(record=row, source_filename=sources[station]['filename'],
                     source_sha256=sources[station]['sha256'])
        lines.append(json.dumps(proof, sort_keys=True, separators=(',', ':')) + '\n')
    manifest = ''.join(lines).encode('utf-8')
    if manifest_path:
        Path(manifest_path).write_bytes(manifest)
    return sources, rows, dict(original_valid_observations=original_count, records=count,
        eligible_distinct_observations=len(observations), distinct_original_observations_used=count,
        repeated_observation_rows=0, expansion='none; insufficient distinct input is rejected',
        unique_profiles_used=len({(o['wmo'],o['cycle'],o['direction']) for o in selected}),
        platforms_used=sorted({o['wmo'] for o in selected}), excluded=dict(excluded),
        qc_policy='Primary profiles; PRES_QC, TEMP_QC and JULD_QC in {1,2}; raw PRES/TEMP; no QC=8',
        uniqueness_key='WMO + cycle + direction + raw PRES; repeated primary profiles skipped across files',
        selected_observations_sha256=hashlib.sha256(manifest).hexdigest(),
        domains={name: dict(lo=d.lo, hi=d.hi) for name,d in domains.items()},
        timestamp_origin_unix_s=base, timestamp_last_unix_s=selected[-1]['unix_s'],
        pressure_encoding='PRES dbar * 100, retained legacy depth_cm column; no pressure-to-depth conversion',
        temperature_encoding='TEMP degrees C * 1000; existing fixed() rounding')
