"""Import bootstrap: primitive/*.py has no package __init__.py, so `project`
must be the import root (matches the Lead's finding).

【Phase 4.1.2 修复】原实现硬编码 ``../../../project``（相对于旧位置
``review/_tmp/audit-*/``）。文件迁到 ``tests/phase1_audit/`` 后该路径失效，
导致 15 个诊断脚本全部 ImportError。
现改为**从本文件向上搜索**仓库根（含 ``project/`` 且有本文件所在目录的那一级），
并支持环境变量 ``DBSHIELD_PROJECT`` 覆盖。这样无论目录怎么挪都能找到。
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _find_project_root() -> str:
    """从本文件向上找含 ``project/`` 目录的那一级。"""
    env = os.environ.get("DBSHIELD_PROJECT")
    if env and os.path.isdir(env):
        return os.path.abspath(env)
    cur = _HERE
    for _ in range(8):
        cand = os.path.join(cur, "project")
        if os.path.isdir(cand):
            return os.path.abspath(cand)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    # 兜底：旧布局
    return os.path.abspath(os.path.join(_HERE, "..", "..", "project"))


PROJECT = _find_project_root()
if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)


def _vendor_is_usable(vendor: str) -> bool:
    """`.vendor/coincurve/` 里是否有**当前平台**可用的原生扩展。

    【Phase 4.1.3 跨平台修复】`.vendor/` 是 **Windows** 的 coincurve 解包
    （`_libsecp256k1.pyd`）。Linux 上 `.so` 与 `.pyd` **互不通用**；
    若无条件注入 `.vendor/`，它会**遮蔽** venv 里正确的 Linux coincurve，
    导致 `ModuleNotFoundError: No module named 'coincurve._libsecp256k1'`
    （WSL2 实测就是这个现象，见 `diag-stress-pool`）。
    """
    import os as _os
    import sys as _sys
    if _sys.platform.startswith("win"):
        sfx = (".pyd", ".dll")
    elif _sys.platform == "darwin":
        sfx = (".so", ".dylib")
    else:
        sfx = (".so",)
    pkg = _os.path.join(vendor, "coincurve")
    if not _os.path.isdir(pkg):
        return False
    return any(f.startswith("_") and f.endswith(sfx)
               for f in _os.listdir(pkg))


# 原生后端在仓库根的 .vendor 下（**仅当本平台可用时**才注入）
_VENDOR = os.path.abspath(os.path.join(PROJECT, "..", ".vendor"))
if os.path.isdir(_VENDOR) and _vendor_is_usable(_VENDOR) and _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

import primitive.crypto as crypto  # noqa: E402
import primitive.brc as brc  # noqa: E402
import primitive.cprf as cprf  # noqa: E402

