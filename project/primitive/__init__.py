"""DBShield primitive 包导出。

Phase 1 报告指出 `project/primitive/` 缺少 `__init__.py`，导致相对导入仅在
`project` 作为导入根时成立。本文件补齐该缺口（Phase 2 任务一.8）。

注意：本包内各模块大量使用**相对导入**（如 `from .brc import ...`），因此必须以
`project` 为导入根使用，例如：

    cd G:\\Encrypted_database\\project
    python -c "import primitive.brc"
"""

__all__ = ["brc", "cprf", "crypto", "SCEMM", "MyHash", "sme"]
