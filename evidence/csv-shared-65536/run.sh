#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
python_bin=/home/lenovo/.venvs/dbshield-linux/bin/python
out=evidence/csv-shared-65536
common=(--data-dir evidence/scale-65536/source --records 65536 --batch 128)
date -u
"$python_bin" -B tests/integration/shared_tables_perf.py "${common[@]}" --output "$out/timing" --mode timing > "$out/timing.log" 2>&1
date -u
"$python_bin" -B tests/integration/shared_tables_perf.py "${common[@]}" --output "$out/diagnostic-concurrent" --mode diagnostic --query-concurrency 4 > "$out/diagnostic-concurrent.log" 2>&1
date -u
"$python_bin" -B tests/integration/shared_tables_perf.py "${common[@]}" --output "$out/diagnostic-single" --mode diagnostic --query-concurrency 1 > "$out/diagnostic-single.log" 2>&1
date -u
