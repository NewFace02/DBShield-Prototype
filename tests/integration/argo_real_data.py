"""Test-only acquisition and provenance for distinct measured Argo samples.

No production module imports this file. Raw public inputs and the plaintext
oracle remain outside Host/Enclave. Insufficient input is an error, never padding.
"""
from pathlib import Path
import argparse
import collections
import datetime
import hashlib
import json
import email.parser
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'project'), str(ROOT), str(ROOT / 'scripts')]
from ingest_argo import parse_nc, fixed
from lake.schema import ocean_domains, validate_metadata

SOURCE_URL = 'https://data-argo.ifremer.fr/dac/coriolis/6902746/6902746_prof.nc'


def download(directory, source_url=SOURCE_URL):
    """Download the GDAC multi-cycle profile file, without rewriting its data."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / source_url.rsplit('/', 1)[-1]
    receipt = directory / 'download.json'
    if path.exists() or receipt.exists():
        raise FileExistsError('Use a new directory; existing data is never replaced')
    # Use the system TLS trust store through curl (no insecure TLS option).
    with tempfile.TemporaryDirectory(prefix='argo-download-') as temporary:
        body, headers = Path(temporary)/'body', Path(temporary)/'headers'
        response_url = subprocess.check_output(['curl', '--fail', '--location', '--silent', '--show-error',
            '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', '10', '--max-time', '90',
            '--retry', '2', '--output', str(body), '--dump-header', str(headers),
            '--write-out', '%{url_effective}', source_url], text=True)
        raw = body.read_bytes()
        header = headers.read_text().strip().split('\n\n')[-1].split('\n', 1)[1]
        parsed_headers = email.parser.Parser().parsestr(header)
        info = dict(url=source_url, response_url=response_url,
                    downloaded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    last_modified=parsed_headers.get('Last-Modified'),
                    bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), filename=path.name)
    # Validate that the response is actually a parseable NetCDF, not an error page.
    import netCDF4
    with netCDF4.Dataset('download', memory=raw) as ds:
        info['profiles'] = len(ds.dimensions['N_PROF'])
        info['maximum_levels'] = len(ds.dimensions['N_LEVELS'])
    path.write_bytes(raw)
    receipt.write_text(json.dumps(info, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return info


def _string(value):
    import numpy as np
    return np.ma.filled(value, b' ').tobytes().decode('ascii').strip(' \x00')


def benchmark_domains(count):
    """New runs use the explicit 32-bit ID configuration; old evidence is retained."""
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


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--download-dir', type=Path, required=True)
    parser.add_argument('--source-url', default=SOURCE_URL)
    args = parser.parse_args()
    print(json.dumps(download(args.download_dir, args.source_url), indent=2, sort_keys=True))
