"""DBShield Phase 2 —— 最小加密数据库原型

    【本包的地位】单表、单用户、支持插入与等值查询的**最小原型**，
    不是完整 DBShield。未实现项见 roles.py 模块文档与
    `review/05-phase2-实现与限制.md`。

模块划分::

    codec.py       统一 Hash 角色（H1/H2/H3）与 ID 编码规则
    keys.py        密钥派生与 F1/F2 角色密钥分离
    index.py       带密钥的等值索引（不含可枚举的明文 BRC 标签）
    updates.py     行 Token / 更新载荷的类型定义与可见性边界
    sme_counter.py 表级计数器（Phase 2 仅显式初始状态）
    roles.py       Manager / Client / Host / Enclave

快速上手::

    from dbshield.roles import Manager

    manager = Manager()
    host, enclave, client = manager.bootstrap()
    client.insert(enclave, host, {"id": 1, "age": 20, "score": 90})
    client.query_equality(enclave, host, "age", 22)

【为什么 roles 用惰性导入】
    `primitive/MyHash.py` 需要引用本包的 `codec`（作为协议常量的唯一真源），
    而 `codec` 一旦加载就会触发本 `__init__`。若本文件在此处**立即**导入
    `roles`，就会形成环：

        primitive.MyHash -> dbshield.codec -> dbshield/__init__
            -> dbshield.roles -> primitive.SCEMM -> primitive.MyHash（未初始化完）

    因此 `roles` 改为按需导入（PEP 562 模块级 `__getattr__`）：导入
    `dbshield.codec` 不再拉入 `roles`，环被打断，而
    `from dbshield import Manager` 这类用法仍然照常工作。
"""

from .codec import H1, H2, H3, encode_id, self_check

__all__ = [
    "H1", "H2", "H3", "encode_id", "self_check",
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
