#!/usr/bin/env python
"""统一测试入口（题目要求的标准名称）。

本脚本是 `scripts/run_tests.py` 的**薄包装**：
    python scripts/run_all_tests.py

保留 `run_tests.py` 作为实现，是为了让"门禁自检"（`selfcheck_gate.py`）
能直接 import 其判定逻辑而不产生循环依赖。
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_tests  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_tests.main())
