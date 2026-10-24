#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
python_bin=/home/lenovo/.venvs/dbshield-linux/bin/python
out=evidence/baseline32-65536
common=(--data-dir evidence/scale-65536/source --records 65536 --batch 128)
date -u
"$python_bin" -B tests/integration/multiuser_perf.py "${common[@]}" --output "$out/timing" --repeats 2 --mode timing > "$out/timing.log" 2>&1
echo 'Two formal timing rounds completed'
date -u
"$python_bin" -B tests/integration/multiuser_perf.py "${common[@]}" --output "$out/audit" --repeats 1 --mode audit --restart > "$out/audit.log" 2>&1
echo 'Untimed integrity, access control and restart audit completed'
date -u
"$python_bin" -B tests/integration/multiuser_perf.py "${common[@]}" --output "$out/diagnostic-concurrent" --repeats 1 --mode diagnostic --query-concurrency 4 > "$out/diagnostic-concurrent.log" 2>&1
echo 'Concurrent query diagnostic completed'
date -u
"$python_bin" -B tests/integration/multiuser_perf.py "${common[@]}" --output "$out/diagnostic-single" --repeats 1 --mode diagnostic --query-concurrency 1 > "$out/diagnostic-single.log" 2>&1
echo 'Single active client query diagnostic completed'
date -u
