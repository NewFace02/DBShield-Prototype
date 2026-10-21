#!/usr/bin/env python
"""环境检测：报告 Python / 原生后端 / 依赖状态，并给出可复现的环境设置。

用途：
    * `run_tests.py` 在跑测试前调用 `check_environment()`；
    * 人工排查环境问题时直接运行本脚本。

【跨平台原生后端检测】
    Windows -> `_libsecp256k1.pyd`
    Linux   -> `_libsecp256k1*.so`
    macOS   -> `_libsecp256k1*.dylib`
本模块**不按文件名硬编码**，而是：
    1. 尝试 `import coincurve`；
    2. 用 `coincurve._libsecp256k1.lib` 探测真实 C 符号（证明原生库可用，
       而不只是"import 成功"）；
    3. 报告扩展文件的平台后缀与绝对路径。

若缺少原生依赖，`check_environment()` 返回 `ok=False` 并给出**明确的修复指引**，
而不是让测试静默跳过（题目要求："缺少原生依赖时必须明确报告环境失败"）。
"""

from __future__ import annotations

import importlib
import os
import platform
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

# --------------------------------------------------------------------------
# 仓库布局（scripts/ 的上一级 = 仓库根）
# --------------------------------------------------------------------------
REPO_ROOT = Path(__file__).resolve().parent.parent
PROJECT_DIR = REPO_ROOT / "project"
VENDOR_DIR = REPO_ROOT / ".vendor"

#: 原生库的平台后缀（用于识别"扩展文件是否存在"）
_NATIVE_SUFFIXES = {
    "Windows": (".pyd", ".dll"),
    "Linux": (".so",),
    "Darwin": (".so", ".dylib"),
}


def native_suffixes() -> tuple:
    return _NATIVE_SUFFIXES.get(platform.system(), (".so", ".pyd", ".dylib"))


@dataclass
class BackendReport:
    """原生后端检测结果（可序列化，供 run_tests.py 与报告引用）。"""
    ok: bool = False
    kind: str = "unavailable"        # "coincurve-native" | "unavailable"
    version: Optional[str] = None
    module_path: Optional[str] = None
    native_files: List[str] = field(default_factory=list)
    symbols_ok: bool = False
    ffi_backend: Optional[str] = None
    errors: List[str] = field(default_factory=list)
    hints: List[str] = field(default_factory=list)

    def describe(self) -> str:
        if not self.ok:
            return "原生后端不可用: " + "; ".join(self.errors)
        return (f"coincurve {self.version} (native, {len(self.native_files)} 个扩展文件, "
                f"符号探测={'OK' if self.symbols_ok else 'FAIL'})")


def detect_native_backend() -> BackendReport:
    """检测 coincurve 原生后端。**证明原生库真的能用**，而不只是 import 成功。"""
    rep = BackendReport()
    try:
        cc = importlib.import_module("coincurve")
    except Exception as exc:  # noqa: BLE001
        rep.errors.append(f"import coincurve 失败: {type(exc).__name__}: {exc}")
        rep.hints.append(
            "安装原生后端（任选其一）：\n"
            f"    (a) 使用仓库内置副本：把 PYTHONPATH 指向 {VENDOR_DIR}\n"
            "        仅需 Windows 下已有解包好的 wheel（.vendor/coincurve*）\n"
            "    (b) pip install coincurve==21.0.0   （需要可用的网络与编译环境）\n"
            "    (c) pip install --only-binary :all: coincurve==21.0.0"
        )
        return rep

    rep.version = getattr(cc, "__version__", "unknown")
    rep.module_path = str(Path(cc.__file__).resolve().parent)

    # 扩展文件（跨平台后缀）
    d = Path(rep.module_path)
    sfx = native_suffixes()
    rep.native_files = sorted(
        str(p.name) for p in d.iterdir()
        if p.is_file() and p.suffix in sfx and p.name.startswith("_")
    )

    # 原生符号探测：证明 C 库真的加载并暴露了所需符号
    try:
        from coincurve._libsecp256k1 import ffi, lib  # type: ignore
        rep.ffi_backend = type(ffi).__module__
        need = ("secp256k1_ec_pubkey_create", "secp256k1_ec_pubkey_tweak_mul",
                "secp256k1_ec_pubkey_serialize")
        missing = [n for n in need if not hasattr(lib, n)]
        rep.symbols_ok = not missing
        if missing:
            rep.errors.append(f"原生库缺少符号: {missing}")
    except Exception as exc:  # noqa: BLE001
        rep.errors.append(f"原生符号探测失败: {type(exc).__name__}: {exc}")

    # 纯 Python 替身会被抓出来：模块目录名含 shim / 无扩展文件
    if not rep.native_files:
        rep.errors.append(
            f"在 {d} 未找到任何原生扩展文件（后缀 {sfx}）—— 疑似纯 Python 替身"
        )
    if "shim" in str(d).lower():
        rep.errors.append(f"模块路径含 'shim'，这是测试替身而非真实后端: {d}")

    if not rep.errors and rep.symbols_ok:
        rep.ok = True
        rep.kind = "coincurve-native"
    return rep


def check_environment(*, require_native: bool = True) -> Dict[str, object]:
    """返回完整环境报告。

    Args:
        require_native: True 时，原生后端不可用 -> `ok=False`（测试应**报环境失败**，
                        而不是跳过）。
    """
    be = detect_native_backend()
    import_map: Dict[str, str] = {}
    for name in ("cryptography", "cffi"):
        try:
            m = importlib.import_module(name)
            import_map[name] = getattr(m, "__version__", "ok")
        except Exception as exc:  # noqa: BLE001
            import_map[name] = f"MISSING ({type(exc).__name__})"

    env = {
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "repo_root": str(REPO_ROOT),
        "project_dir": str(PROJECT_DIR),
        "vendor_dir": str(VENDOR_DIR),
        "vendor_dir_exists": VENDOR_DIR.is_dir(),
        "native_suffixes": native_suffixes(),
        "backend": be,
        "deps": import_map,
        "syspath_has_vendor": str(VENDOR_DIR) in sys.path,
        "syspath_has_project": str(PROJECT_DIR) in sys.path,
    }
    env["ok"] = (be.ok if require_native else True)

    hints: List[str] = list(be.hints)
    if require_native and not be.ok:
        hints.append(
            "测试**不会**因为缺后端而跳过 —— 这是刻意的：\n"
            "    缺少原生依赖时必须报告**环境失败**（exit code 2），"
            "以免把'没跑'误当成'跑过了'。"
        )
    env["hints"] = hints
    return env


def format_environment(env: Dict[str, object]) -> str:
    be: BackendReport = env["backend"]  # type: ignore[assignment]
    lines = [
        "=" * 74,
        "环境检测",
        "=" * 74,
        f"  Python          : {env['python_version']}  ({env['python_executable']})",
        f"  平台            : {env['platform']}",
        f"  仓库根          : {env['repo_root']}",
        f"  项目目录        : {env['project_dir']}",
        f"  vendor 目录     : {env['vendor_dir']}  (存在={env['vendor_dir_exists']})",
        f"  原生后缀        : {env['native_suffixes']}",
        f"  原生后端        : {be.describe()}",
    ]
    if be.native_files:
        lines.append(f"  扩展文件        : {', '.join(be.native_files)}")
    lines.append(f"  cffi 后端       : {be.ffi_backend}")
    lines.append(f"  依赖            : {env['deps']}")
    lines.append(f"  sys.path 含 vendor : {env['syspath_has_vendor']}")
    lines.append(f"  sys.path 含 project: {env['syspath_has_project']}")
    if be.errors:
        lines.append("  错误:")
        for e in be.errors:
            lines.append(f"    - {e}")
    if env.get("hints"):
        lines.append("  修复指引:")
        for h in env["hints"]:  # type: ignore[union-attr]
            for i, sub in enumerate(str(h).splitlines()):
                lines.append(("    " if i == 0 else "") + sub)
    lines.append(f"  结论            : {'OK' if env['ok'] else '环境失败'}")
    return "\n".join(lines)


def vendor_dir_is_usable() -> bool:
    """判断 `.vendor/` 里是否有**当前平台**可用的原生后端。

    【Phase 4.1.3 修复的跨平台缺陷】
    `.vendor/` 里放的是**Windows** 的 coincurve 解包（`_libsecp256k1.pyd`）。
    Linux 上 `.so` 与 `.pyd` **互不通用** —— 若把 `.vendor/` 无条件插到
    `sys.path` 最前面，它会**遮蔽** venv 里正确的 Linux coincurve，
    导致 `ModuleNotFoundError: No module named 'coincurve._libsecp256k1'`
    （WSL2 实测就是这个现象）。

    因此：只有当 `.vendor/coincurve/` 里存在**本平台后缀**的原生扩展时才注入。
    """
    pkg = VENDOR_DIR / "coincurve"
    if not pkg.is_dir():
        return False
    sfx = native_suffixes()
    return any(p.is_file() and p.suffix in sfx and p.name.startswith("_")
               for p in pkg.iterdir())


def ensure_import_paths() -> None:
    """把 `project/` 与**平台适用的** `.vendor/` 放进 sys.path（幂等）。

    `.vendor/` 仅在当前平台可用时才注入（见 `vendor_dir_is_usable`）。
    """
    for p in (PROJECT_DIR, VENDOR_DIR):
        if p is VENDOR_DIR and not vendor_dir_is_usable():
            continue
        s = str(p)
        if p.is_dir() and s not in sys.path:
            sys.path.insert(0, s)


def main() -> int:
    ensure_import_paths()
    env = check_environment()
    print(format_environment(env))
    return 0 if env["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
