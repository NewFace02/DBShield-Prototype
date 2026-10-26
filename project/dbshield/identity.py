"""Lake receipt identities; no record/version ledger or protocol index state.

Protocol record IDs remain random (record_identity.py). These deterministic
logical IDs are application metadata returned to the authorized Lake caller.
"""

from .codec import H3, encode_id, encode_int


def record_key_of(dataset_id: bytes, primary_key_value: int) -> bytes:
    """`record_key = encode_id("R", dataset_id, encode_int(pk))` —— 主键编码。

    **这是稳定的**：同一数据集内同一主键永远得到同一个 `record_key`。
    显式拒绝 `bool` / `float`（沿用 `encode_int` 的严格语义）。
    """
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise TypeError("dataset_id must be non-empty bytes")
    if isinstance(primary_key_value, bool) or not isinstance(primary_key_value, int):
        raise TypeError(
            f"primary key must be int (not bool/float), got "
            f"{type(primary_key_value).__name__}"
        )
    return encode_id("R", dataset_id, encode_int(primary_key_value))


def logical_id_of(dataset_id: bytes, record_key: bytes) -> bytes:
    """`logical_id = H3(domain_tag ‖ dataset_id ‖ record_key)` —— **稳定的逻辑记录身份**。

    性质（本模块的核心不变式）：
        * 只依赖 (数据集, 主键)，**与 `rtk` 无关 -> 跨版本稳定**；
        * **与物理位置无关 -> 文件移动/合并后不变**（数据湖要求）；
        * 域分离标签 `DBShield-LID-v1` 与 `H3` 的其它用途区分开。
    """
    if not isinstance(dataset_id, bytes) or not dataset_id:
        raise TypeError("dataset_id must be non-empty bytes")
    if not isinstance(record_key, bytes) or not record_key:
        raise TypeError("record_key must be non-empty bytes")
    return H3(b"DBShield-LID-v1" + dataset_id + record_key)
