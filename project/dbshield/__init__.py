"""DBShield 的协议编码和角色接口。角色按需导入以避免 SCEMM 的导入环。"""

from .codec import H1, H2, H3, encode_id

__all__ = [
    "H1", "H2", "H3", "encode_id",
    "Manager", "Client", "Host", "Enclave",
    "Schema", "SearchToken", "setup", "student_schema",
]

__phase__ = "phase2-minimal"

_ROLE_EXPORTS = {
    "Client", "Enclave", "Host", "Manager",
    "Schema", "SearchToken", "setup", "student_schema",
}


def __getattr__(name):
    """按需从 `roles` 导入角色类（避免导入环，见模块文档）。"""
    if name in _ROLE_EXPORTS:
        from . import roles
        return getattr(roles, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(list(globals().keys()) + list(_ROLE_EXPORTS))
