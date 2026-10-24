"""DBShield role state and INSERT/equality/range protocol implementation.

Client F1 output (or the SME-recovered group element) is explicit request data.
Long-term Enclave state has no row maps, candidate index, answer cache or k_C.
Host stores independent EDB KV, SCEMM EMM and the database-wide SME vector.
The user-approved c+1 numbering correction is documented as Q2; DELETE, general
SQL plans, hardware TEE and remote attestation are not claimed complete.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set

from primitive import crypto
from primitive.SCEMM import (
    SCEMM,
    OP_ADD as SCEMM_OP_ADD,
    _decode_payload,
    _encode_payload,
    _xor_stream,
)

from . import index as index_mod
from . import edb_block as block_mod
from . import identity as identity_mod
from . import scalar_field
from .sme_counter import CounterDivergenceError
from .counters import CounterError, CounterStore, TableCounter
from .codec import H1, H3, encode_id, encode_int
from .cprf_adapter import (
    F1,
    F2,
    F1Capability,
    F2PrefixCapability,
    MAX_COUNTER,
    TableNotAuthorized,
    TableRegistry,
    ZP_PRIME,
    derive_f1_key,
    derive_f2_key,
    f1_to_zp,
)
from .domain import AttributeDomain, OutOfDomainError, student_domains
from .index import row_binding_id
from .keys import (
    EnclaveKeys,
    KEY_LEN,
    derive_column_key,
    derive_role_keys,
)
from .record_identity import RECORD_ID_BYTES, validate_record_id
from .updates import (
    EDB,
    EMM,
    ENVELOPE_MAGIC,
    HostUpdate,
    MaskedPayload,
    OP_ADD,
    OP_DEL,
    RowContent,
    SCEMMAddress,
    TrustedRow,
    TrustedUpdate,
)

ROW_TOKEN_BYTES = 16
PROTOCOL_FORMAT = "independent-kv-point-prf-random-id-DS4-st5-counter32"


class F1AuthorizationError(TableNotAuthorized):
    """Client F1 request material is missing or outside its capability."""


class DuplicatePrimaryKeyError(ValueError):
    """插入的记录主键已存在（任务 3.0.1）。

    Phase 3 采用"拒绝重复主键"的简单一致语义，不允许静默覆盖：Phase 2 的覆盖
    会留下旧行密文与孤儿索引关键词（旧行永久不可达但占用存储），而真正的
    UPDATE 需要论文 P1/P2 的 Replace r.id = t 与索引清理，留到 Phase 4。
    """


# ==========================================================================
# Setup（任务三 / 论文 Algorithm 1）
# ==========================================================================

@dataclass
class Schema:
    """最小 Schema 描述：单表 + 整数字段。

    【简化】论文的 Schema 由 Manager 从 CREATE TABLE 构造；本原型只支持
    单表与 INTEGER 列，且**不支持 NULL**（未实现的语义必须拒绝，而不是假装支持）。
    """
    table_name: str
    columns: tuple = ()          # 列名顺序
    primary_key: str = "id"

    def __post_init__(self) -> None:
        if not isinstance(self.table_name, str) or not self.table_name:
            raise ValueError("table_name must be a non-empty str")
        if not self.columns:
            raise ValueError("columns must not be empty")
        if self.primary_key not in self.columns:
            raise ValueError("primary_key must be one of columns")
        for c in self.columns:
            if not isinstance(c, str) or not c:
                raise ValueError("column names must be non-empty str")

    @property
    def table_id(self) -> bytes:
        return encode_id("T", self.table_name)

    def column_id(self, column: str) -> bytes:
        if column not in self.columns:
            raise KeyError(f"unknown column {column!r} for table {self.table_name!r}")
        return encode_id("C", self.table_name, column)

    @property
    def all_column_ids(self) -> tuple:
        return tuple(self.column_id(c) for c in self.columns)

def student_schema() -> Schema:
    """任务四指定的 Student 表。"""
    return Schema(table_name="Student", columns=("id", "age", "score"), primary_key="id")


@dataclass
class PublicState:
    """Host 可见状态 `pt = (EDB, EMM, ctDB)` 及其辅件（任务三）。

    Phase 2 中 `ct_db`（SME 计数器密文向量）保持**明确定义的初始状态**，
    不伪造任何已完成的 SME 协议执行结果（见 sme_counter.py）。
    """
    schema: Schema
    edb: EDB = field(default_factory=EDB)
    emm: EMM = field(default_factory=EMM)
    index: index_mod.ColumnIndex = field(default_factory=index_mod.ColumnIndex)
    # 任务 3.3：论文式 EDB Block 存储（块地址 -> 块密文）
    blocks: Any = None
    ct_db: Any = None                       # SME 计数器向量密文（见下）
    counter_slots: tuple = ()               # 公开的 slot 名（表名），不含计数值
    # ---- Phase 4.3：计数器模式（**必须显式**，不得静默混用）----
    #   "simulated" —— Phase ≤4.2 行为：`ct_db is None`，`commit_batch` 直接推进整数
    #   "sme"       —— 真实 SME 密文计数器：`ct_db` 是 SMESlots，
    #                  `commit_batch` **不得**绕过密文计数器（否则抛异常）
    counter_mode: str = "simulated"
    # Phase 4.3：真实模式下的 SME 公钥注册表与 Setup 报告（模拟模式下均为 None）
    sme_recipients: Any = None
    sme_setup_report: Any = None
    # Phase 4.4：F1 实例与表编号注册表（供 Client 受限求值 f_T；均不含主密钥）
    f1_instance: Any = None
    table_registry: Any = None
    # Phase 4.4：SME 计数器宿主（`SmeCounterHost`：ct_db + 公钥注册表）。
    # 这是 ct_DB 与 pk|DB 的**唯一真源**；`ct_db` 字段是它的镜像。
    sme_counter_host: Any = None
    # Phase 4.1 **重命名**：原 `table_counters` 与 SecretState 的表级计数器同名，
    # 会在读取公共状态时造成歧义。这里改为 `public_counter_initial`：
    # 它只是 Setup 时**公开的初始值**（Phase 4.1 恒为 0），**不是**可信侧的 c_T。
    public_counter_initial: Mapping = field(default_factory=dict)


@dataclass
class SecretState:
    """Enclave state plus current P1 tuples; no record-dependent history."""
    schema: Schema
    keys: EnclaveKeys
    update_counter: int = 0
    sigma: Dict[bytes, Dict[bytes, bytes]] = field(default_factory=dict)
    table_counters: Any = None
    commit_round: int = 0
    f1: Any = None
    f2: Any = None
    K0: bytes = b""
    registry: Any = None
    stamp: Any = None
    sme_counter: Any = None
    pending_updates: List[Any] = field(default_factory=list)
    last_p1_seq: int = 0
    uc: Dict[str,int] = field(default_factory=dict)
    schemas: Dict[bytes, Any] = field(default_factory=dict)

    def register_table_sigma(self, table_id: bytes,
                             col_keys: Dict[bytes, bytes]) -> None:
        """登记一张表的属性级索引秘密（Setup / 迁移用）。"""
        if not isinstance(table_id, bytes) or not table_id:
            raise TypeError("table_id must be non-empty bytes")
        self.sigma[table_id] = dict(col_keys)

    def column_key(self, col_id: bytes, table_id: Optional[bytes] = None) -> bytes:
        """取某属性的 K1。默认作用于本 schema 的表。"""
        tid = table_id if table_id is not None else self.schema.table_id
        try:
            return self.sigma[tid][col_id]
        except KeyError:
            raise KeyError(
                f"no index key for column {col_id!r} in table {tid!r}; "
                "column not registered"
            ) from None

    def table_sigma(self, table_id: Optional[bytes] = None) -> Dict[bytes, bytes]:
        tid = table_id if table_id is not None else self.schema.table_id
        return self.sigma.get(tid, {})

    # ---- 表级计数器 ----
    @property
    def table_counter(self) -> TableCounter:
        """本表的 `TableCounter`（**整数模拟**，见 counters.py）。

        Phase 4.1 起这是**唯一**的轮次真相源；Phase 3 的 `batch`/`column_rounds` 已删除。
        """
        return self.table_counters.get(self.schema.table_id)

    # ---- 兼容层（deprecated，Phase 4.2 后移除） ----
    def column_round(self, column_or_cid) -> int:
        """**DEPRECATED**：返回本表的 `c_T`（已提交批次数）。

        Phase 3 的语义是"按列的当前轮次"，值上等于现在的 `next_write_state`。
        Phase 4.1 起轮次是**表级**的，且 `c_T` 的语义是"已提交数"而不是"下一批状态号"。
        **调用方必须自行判断需要的是 `c_T` 还是 `next_write_state`。**
        """
        return self.table_counter.c_T

    def _advance_column_round(self, cid: bytes) -> int:
        """**DEPRECATED 且已禁用**：Phase 3 允许按列推进轮次，Phase 4.1 明确禁止。

        轮次只能由 `TableCounter.commit_batch()`（即真实 P2 确认提交）推进。
        保留该名字是为了让旧的错误调用**显式失败**，而不是静默改语义。
        """
        raise CounterError(
            "advancing a per-column round is no longer allowed (Phase 4.1): "
            "table-level c_T may only advance via TableCounter.commit_batch() "
            "after a CONFIRMED P2 commit; Query/P1/Rebuilding must not advance it"
        )

    # ---- 任务 3.0.2：量化/自检可信侧内存 ----
    def trusted_bytes(self):
        """Logical serialized state size, excluding Python/native overhead."""
        import json
        if self.pending_updates:
            raise ValueError("measure long-term state at a quiescent boundary")
        document = dict(uc=self.uc, sigma={t.hex():{c.hex():k.hex() for c,k in cols.items()}
                        for t,cols in self.sigma.items()},
                        counters={t.hex():c for t,c in self.table_counters.as_dict().items()},
                        row_key=self.keys.sk_db.hex())
        if self.sme_counter is not None:
            document['sme']=dict(cr=self.sme_counter.cr.hex(),
                secret_keys={t.hex():k.hex() for t,k in self.sme_counter.secret_keys.items()})
        return len(json.dumps(document,sort_keys=True).encode())


    def holds_plaintext_fields(self):
        """Accepted P1 tuples are permitted transient plaintext until P2."""
        return bool(self.pending_updates)



@dataclass
class PendingBatch:
    """一个**待提交批次**（Phase 4.1.3，题目任务 3）。

    【三态状态机】

        （空）--stage_write--> PENDING --commit_pending--> COMMITTED
                                  |
                                  +--abort_pending-----> ABORTED

        PENDING   —— 数据只在 Enclave 内存里；**Host 完全看不到**。
        COMMITTED —— 已 flush 到 Host，且 `c_T` 已推进；可被查询检索。
        ABORTED   —— 缓冲区被丢弃；Host 与 `c_T` **零变化**（fail-closed）。

    【写入顺序（commit 时）】固定为：**块 -> 行载荷 -> 字典索引**。
        理由：查询需要"块里有条目"才能定位行。若反过来先写行再写块，
        中途失败会留下"Host 有行载荷但索引里没有"的孤儿数据（不可达、
        占空间、且对 Host 可见）。按当前顺序失败时，最坏情况是
        "块里有条目但取不到行载荷" —— Enclave 会把该候选丢弃
        （fail-closed，与"Host 隐瞒"同一种表现），不会产出错误结果。

    【异常处理】`commit_pending` 内任一步抛异常 -> 调用方**不得**推进 `c_T`；
        缓冲区保持 PENDING，可重试或 `abort_pending()`。
        **本阶段不实现崩溃恢复**：进程退出则缓冲区丢失（未落盘），
        若 Host 侧已写入部分数据会留下不可达数据 —— 该限制在报告中声明。

    【诚实声明】本状态机**不是**论文的完整 P1/P2：
        没有 `ct_DB`/`cr` 联动、没有 ACK/幂等键、没有真实 SME 计数器。
        只实现"暂存 -> 提交 -> 失败即放弃"的最小两阶段语义。
    """

    state: str = "PENDING"                      # PENDING | COMMITTED | ABORTED
    #: 块更新：{块地址: 块密文}
    blocks: Dict[bytes, bytes] = field(default_factory=dict)
    #: 行载荷与索引：[(HostUpdate, {keyword: label})]
    rows: List[Tuple[Any, Dict[bytes, bytes]]] = field(default_factory=list)
    #: 可信侧待登记项：TrustedUpdate 列表
    trusted: List[Any] = field(default_factory=list)

    def is_pending(self) -> bool:
        return self.state == "PENDING"

    def describe(self) -> Dict[str, object]:
        return {
            "state": self.state,
            "blocks": len(self.blocks),
            "rows": len(self.rows),
            "trusted_rows": len(self.trusted),
            "touches_host": self.state == "COMMITTED",
            "is_full_p1_p2": False,
        }


@dataclass(frozen=True)
class ClientState:
    """客户端状态视图（schema 视图 + 论文 Alg 2 的 `k_C` 与 `seq_u` 的**快照**）。

    【Phase 4.4】论文 Algorithm 2 l.2 要求 **Client 侧执行 `f = F̂1.Eval(k_C, T.id)`**，
    因此客户端必须持有 `k_C`（F1 **受限**能力，**不是** K0）。
    可变会话状态（`seq_u`）与受限能力放在 `Client` 角色对象上；
    本 dataclass 保持 frozen，仅作为装配期传入的静态视图。
    """
    table_name: str
    columns: tuple
    primary_key: str
    #: F1 受限能力 `k_C`（**不是** K0；只能对授权表求值）
    k_C: Any = None


def setup(schema: Optional[Schema] = None, *,
          counter_mode: str = "sme",
          _shared: Optional[Dict[str, Any]] = None,
          _issue_default_client: bool = True) -> tuple:
    """Setup(1^lambda) -> (public_state, secret_state, client_state)

    按论文 Algorithm 1 的结构初始化，但**只初始化单表单用户所需的部分**：
        1. 生成数据库主密钥 K_DB（本函数返回后不再保留）
        2. 派生 K0（F1）/ K1（F2）/ sk_DB，以及每个属性的索引密钥 Sigma[att]
        3. 建立空 EDB / EMM / 索引
        4. 计数器 ctDB 保持显式初始状态（不伪造 SME 协议结果）

    Returns:
        (PublicState, SecretState, ClientState) —— 分别交给 Host / Enclave / Client。
        主密钥不在返回值中，Setup 结束后即不可再获取。
    """
    schema = schema or student_schema()
    sh = dict(_shared or {})
    master = sh.get("master") or crypto.random_key(KEY_LEN)

    role = derive_role_keys(master)
    # 论文 Alg 1 line 8：每个属性一把独立秘密 Sigma_T[att] = K1。
    col_keys = {cid: crypto.random_key(KEY_LEN) for cid in schema.all_column_ids}

    # 【2026-10-20 协议整改 S4】论文 Alg 1 l.21 把 `st = (uc, Σ, cr, sk|DB)` 交给
    # Enclave —— **K0 不在其中**。此前这里把 `role["K0"]` 嵌套进 `EnclaveKeys.K0`，
    # 导致"外层 `secret.K0` 已清空、内层仍持有真实 32 字节 K0"的残留
    # （2026-10-19 审计 nested_master_key.nested_K0_length = 32 实测）。
    # K0 只在 Manager 的 F1 能力签发步骤使用，不进入 Enclave 运行时状态。
    enclave_keys = EnclaveKeys(K0=b"", sk_db=role["sk_db"],
                               col_keys=dict(col_keys))

    # ---- 任务 3.2：F1 / F2 与表编号注册表 ----
    # 论文 Alg 1 l.2 / l.8：K0 用于 F1、K1 用于 F2，是**两把独立密钥**。
    # 【Phase 8】多表 Setup：同一个 K0/f1/f2/registry 由调用方注入并共享，
    # 这样 `k_C = F1.Cons(K0, {多表 id})` 才能用**一把** K0 覆盖整个表集合
    # （论文 Alg 1 l.16）。单表路径（`_shared=None`）行为完全不变。
    f1 = sh.get("f1") or F1()
    f2 = sh.get("f2") or F2()
    K0 = sh.get("K0") or derive_f1_key(master)
    registry = sh.get("registry")
    if registry is None:
        registry = TableRegistry()
    # `TableRegistry.register` 对已注册表是幂等的（返回既有编号），
    # 因此多表 Setup 时重复注册同一张表是安全的。
    registry.register(schema.table_id)

    # ---- Phase 4.1 任务三：sigma 两级结构 + 表级计数器 ----
    counters = sh.get("table_counters")
    if counters is None:
        counters = CounterStore()
    counters.ensure(schema.table_id, c_T=0)      # Setup 后 c_T = 0（论文 Alg 1 l.5）

    secret = SecretState(
        schema=schema,
        keys=enclave_keys,
        update_counter=0,
        commit_round=0,
        f1=f1,
        f2=f2,
        K0=b"",
        registry=registry,
        table_counters=counters,
        # 【Phase 8】同一数据库的所有表**共享**论文的 `uc` 与客户端能力表：
        # 每个客户端只有一个 `seq_u`（论文 Alg 1 l.17），不按表分割。
        uc=(sh["uc"] if "uc" in sh else {}),
        # Phase 4.2：本数据集固定在一个标量域版本上（新建即 v2）
        stamp=scalar_field.VersionStamp(),
    )
    secret.register_table_sigma(schema.table_id, col_keys)

    # SME 计数器向量：显式初始状态，不声称已执行协议（见 sme_counter.py）
    # Phase 4.2：BlockStore 与 SecretState **共享同一个版本印记**，
    # 从而"写入的版本"与"索引的版本"不可能不一致。
    public = PublicState(schema=schema,
                         blocks=block_mod.BlockStore(version_stamp=secret.stamp))
    from . import sme_counter
    if counter_mode not in sme_counter.VALID_MODES:
        raise ValueError(
            f"unknown counter_mode {counter_mode!r}; expected one of "
            f"{sme_counter.VALID_MODES}"
        )
    public.counter_mode = counter_mode

    if counter_mode == "sme":
        # ---- Phase 4.3：**真实** SME 密文计数器 Setup ----
        # 真实执行 SME.init / SME.keygen / SME.expand_slots，并验证全零。
        # Host 只拿 ct_db(SMESlots) + 公钥；Enclave 只拿 cr + 私钥。
        bundle = sh.get("sme_bundle")
        if bundle is None:
            bundle = sme_counter.setup_counters([schema.table_name], version_stamp=secret.stamp)
        _chost, _cencl, _crep = bundle
        public.ct_db = _chost.ct_db
        public.counter_slots = tuple(sh.get("table_names", (schema.table_name,)))
        public.public_counter_initial = {name: 0 for name in public.counter_slots}
        public.sme_recipients = _chost.recipients
        public.sme_setup_report = _crep
        # Phase 4.4：计数器宿主（ct_db + 公钥注册表）作为**唯一真源**保存，
        # 供 P1/P2 协议层使用（`Host.ct_db` 是它的镜像，提交后同步）。
        public.sme_counter_host = _chost
        secret.sme_counter = _cencl
        if not _crep.all_zero_verified:
            raise sme_counter.SMECounterError(
                "SME counter Setup did not verify all-zero slots"
            )
    else:
        # ---- 模拟模式（Phase ≤4.2 行为，保持不变）----
        public.ct_db, public.counter_slots, public.public_counter_initial = \
            sme_counter.initial_state(schema)
        public.sme_recipients = None
        public.sme_setup_report = None
        secret.sme_counter = None

    # Algorithm 1: Manager distributes k_C to the Client only.
    _k_C = (f1.constrain(K0, [schema.table_id], registry)
            if _issue_default_client else None)
    if _issue_default_client:
        secret.uc["default"] = 0
    public.f1_instance = f1
    public.table_registry = registry

    secret.K0 = b""
    # 多表共享：把本表 schema 登记进 secret.schemas（单表时只有自己）
    secret.schemas[schema.table_id] = schema
    if "pending_updates" in sh:
        secret.pending_updates = sh["pending_updates"]

    # 主密钥在此处离开作用域；调用方无法再取得它
    del master
    client = ClientState(table_name=schema.table_name, columns=schema.columns,
                         primary_key=schema.primary_key, k_C=_k_C)
    return public, secret, client


# ==========================================================================
# Enclave
# ==========================================================================

@dataclass
class SearchToken:
    """查询令牌（任务 3.1.4 / 3.2.3 / 3.4）。

    令牌同时携带两种表示，**语义不同**：

      * `capabilities`：`ck^eta_c = F2.Cons(k^eta, {1..c})`（论文 Alg 3 l.17）。
        **这是唯一交给 Host 的密码学凭据**；Host 用它求 `st^eta_j` 再自行定位 EDB。
        Host **拿不到** `k^eta` 本身，因此无法计算未来轮次 `c+1, c+2, ...`。
      * `keywords`：Enclave 用 `K1` 直接算出的定位键（论文 Alg 3 l.16 的等价位）。
        保留它是为了让**本阶段的字典索引**能被检索，同时让测试可以断言
        "Host 用受限密钥独立算出的键 == Enclave 算出的键"——这正是受限密钥
        可用的证明。Phase 3.3 换成 EDB Block 后，Host 将直接用 `st` 寻址，
        不再需要 `keywords`。

    `nodes` 仅供审计/对比，**不下发**：Host 从头到尾不知道每个条目对应哪个 BRC 节点。
    """
    column_id: bytes
    keywords: Tuple[bytes, ...]
    table_id: bytes
    capabilities: Tuple[F2PrefixCapability, ...] = ()
    nodes: Tuple[Any, ...] = ()

    @property
    def keyword(self) -> bytes:
        """等值查询时的单关键词（兼容旧调用点）。"""
        return self.keywords[0]

    @property
    def c(self) -> int:
        """本令牌对应的计数器轮次（第一批为 1）。"""
        return self.capabilities[0].c if self.capabilities else 0

    def as_host_dict(self) -> Dict[str, Any]:
        """**实际下发给 Host 的字段**（capabilities + 定位键，不含 nodes）。"""
        return {"column_id": self.column_id, "keywords": list(self.keywords),
                "table_id": self.table_id,
                "capabilities": list(self.capabilities)}

    def host_visible_bytes(self) -> int:
        return (len(self.column_id) + sum(len(k) for k in self.keywords)
                + len(self.table_id))


class Enclave:
    """可信侧：持有秘密状态、生成令牌、加密行、做最终明文校验。"""

    def __init__(self, secret: SecretState,
                 sc_emm: Optional[SCEMM] = None,
                 domains: Optional[Dict[str, AttributeDomain]] = None) -> None:
        self._st = secret
        # SCEMM 原语只用于生成更新载荷；其 Host 侧映射由 EMM 承担。
        self._sc_emm = sc_emm or SCEMM()
        # 任务 3.1.2：每个属性各自的整数域，**分别保存**。
        # 默认按 Student 表的固定域构造；表名/列名变化时必须显式传入，
        # 不允许静默套用别的属性的域。
        self._domains: Dict[str, AttributeDomain] = domains or student_domains()
        # Phase 4.1.3：Enclave 侧**待提交批次**缓冲区。
        # 未提交的数据**只在这里**，Host 完全看不到（题目任务 3）。
        missing = [c for c in secret.schema.columns if c not in self._domains]
        if missing:
            raise ValueError(
                f"no attribute domain declared for columns {missing}; "
                "each attribute's domain must be declared separately (task 3.1.2)"
            )
        self.search_count = 0

    # ---- 只读属性，供测试检查状态 ----
    @property
    def update_counter(self) -> int:
        return self._st.update_counter

    @property
    def commit_round(self) -> int:
        return self._st.commit_round

    @property
    def schema(self) -> Schema:
        return self._st.schema

    # ------------------------------------------------------------------
    # 插入路径
    # ------------------------------------------------------------------
    def prepare_insert(self, record: Mapping[str, int], *, record_id: bytes) -> TrustedUpdate:
        """P1: validate, Sym.Enc(row), then call the actual SCEMM.UpdToken.

        Reference [23] separates row encryption from SCEMM masking. There is
        one SCEMM-generated row token and no public business-PK AAD.
        """
        return self._prepare_version(record, record_id=record_id, allow_existing=False)

    def prepare_update(self, record):
        raise NotImplementedError("UPDATE requires the deferred deletion protocol")

    def _prepare_version(self, record, *, record_id, allow_existing):
        if allow_existing:
            raise NotImplementedError("UPDATE requires the deferred deletion protocol")
        fields = self._validate_record(record)
        record_id = validate_record_id(record_id)
        # Reference [23], p.7527/Algorithm 4: Sym.Enc(row), then SCEMM.UpdToken.
        envelope = self._encrypt_row(record_id, b"", fields)
        utk = self._sc_emm.update_token(record_id, envelope, "add")
        row_token = utk["r"]
        host_update = HostUpdate(SCEMMAddress(utk["u"]), MaskedPayload(utk["e"]),
                                 index_mod.make_label(row_token))
        return TrustedUpdate(RowContent(row_token, dict(fields), record_id), host_update)

    def _selftest_against_sc_emm(self) -> bool:
        """Check the actual SCEMM token's address and payload encoding."""
        env = ENVELOPE_MAGIC + b"diagnostic payload"
        utk = self._sc_emm.update_token(b"probe", env, OP_ADD)
        return (utk["u"] == H1(utk["r"]) and
                _xor_stream(utk["e"], utk["r"]) == _encode_payload(env, OP_ADD))

    def _validate_record(self, record: Mapping[str, int]) -> Dict[str, int]:
        if not isinstance(record, Mapping):
            raise TypeError("record must be a mapping of column -> int")
        schema = self._st.schema
        missing = [c for c in schema.columns if c not in record]
        if missing:
            raise ValueError(f"record missing columns: {missing}")
        unknown = [k for k in record if k not in schema.columns]
        if unknown:
            raise ValueError(f"record has unknown columns: {unknown} (NULL not supported)")
        out: Dict[str, int] = {}
        for c in schema.columns:
            v = record[c]
            # 严格拒绝 bool 与 float —— Phase 1 报告 §3.2 的静默取整问题
            if isinstance(v, bool) or not isinstance(v, int):
                raise TypeError(
                    f"column {c!r} must be int (not bool/float), got "
                    f"{type(v).__name__}={v!r}; float would be silently truncated"
                )
            # 任务 3.1.2：值必须落在**该属性自己**声明的域内。
            # 这一步刻意放在类型检查之后、编码之前：越域要优先于 int64 编码错误
            # 报告出来，否则用户看到的是 "int too big to convert" 而不是
            # "score 超出域 [0,127]"。
            self._domain(c).check_value(v)
            out[c] = v
        return out

    def _column_key(self, column: str) -> bytes:
        cid = self._st.schema.column_id(column)
        return self._st.column_key(cid)

    def _encode_fields(self, fields: Mapping[str, int]) -> bytes:
        """字段序列化：定长 8 字节大端**有符号**整数，按 schema 列序。

        选择定长而不是变长，是为了让解密端可以无歧义地切分——Phase 1 报告
        §3.1 已说明变长编码必须依赖长度前缀才无歧义，这里直接用定长最省事且
        不可能解析错。

        **取值范围必须显式校验**：定长 8 字节有符号的上界是 int64。
        若不校验，超出范围的整数会在 `int.to_bytes` 处抛出底层
        `OverflowError: int too big to convert`（实测），消息既不指向列名也不
        说明合法范围。这里提前拦截并给出可诊断的错误。
        """
        body = bytearray()
        for c in self._st.schema.columns:
            v = fields[c]
            if not (-(2 ** 63) <= v <= 2 ** 63 - 1):
                raise ValueError(
                    f"column {c!r} value {v} is outside the int64 range supported by "
                    "this prototype's fixed-width field encoding "
                    "[-2^63, 2^63-1]"
                )
            body += int(v).to_bytes(8, "big", signed=True)
        return bytes(body)

    def _decode_fields(self, body: bytes) -> Dict[str, int]:
        """`_encode_fields` 的逆操作；长度不符即报错（不猜测）。"""
        cols = self._st.schema.columns
        expected = 8 * len(cols)
        if len(body) != expected:
            raise ValueError(
                f"field body length {len(body)} != expected {expected}"
            )
        out: Dict[str, int] = {}
        for i, c in enumerate(cols):
            out[c] = int.from_bytes(body[8 * i: 8 * i + 8], "big", signed=True)
        return out

    def _row_aad(self, *args, **kwargs):
        raise NotImplementedError("raw record identifiers are no longer public AAD")

    def _encrypt_row(self, record_id, row_token, fields):
        """Reference [23] encrypts the row BEFORE making its SCEMM token.

        Reuse the existing row key and randomized symmetric primitive. No raw
        business identifier or token is placed outside Sym.Enc(row).
        """
        # r.id is part of the authenticated plaintext, never public AAD. It is
        # sufficient to verify the candidate binding after any clean restart.
        plaintext = validate_record_id(record_id) + self._encode_fields(fields)
        return ENVELOPE_MAGIC + crypto.sym_encrypt(self._st.keys.sk_db, plaintext)

    def _decrypt_row(self, envelope, expected_rid=None, expected_token=None):
        if not isinstance(envelope, bytes) or not envelope.startswith(ENVELOPE_MAGIC):
            raise ValueError("unsupported row format; pre-random-ID rows require explicit migration")
        plaintext = crypto.sym_decrypt(self._st.keys.sk_db, envelope[len(ENVELOPE_MAGIC):])
        record_id = validate_record_id(plaintext[:RECORD_ID_BYTES])
        fields = self._decode_fields(plaintext[RECORD_ID_BYTES:])
        if expected_rid is not None:
            if expected_rid != index_mod.row_binding_id(self._st.schema.table_id, record_id):
                raise ValueError("candidate rid does not match the decrypted record")
        return fields

    # ------------------------------------------------------------------
    # Host 更新结果的落地（把 Host 写入后的东西登记到可信状态）
    # ------------------------------------------------------------------
    def commit_insert(self, trusted):
        """No row/rtk/rid map or version ledger survives the current batch."""
        self._st.update_counter += 1
        return trusted.host_update.label

    # ------------------------------------------------------------------
    # 属性域（任务 3.1.2）
    # ------------------------------------------------------------------
    def _domain(self, column: str) -> AttributeDomain:
        try:
            return self._domains[column]
        except KeyError:
            raise KeyError(f"unknown column {column!r} for table "
                           f"{self._st.schema.table_name!r}")

    @property
    def domains(self) -> Dict[str, AttributeDomain]:
        """每个属性各自的域（分别保存，禁止混淆）。"""
        return dict(self._domains)

    # ------------------------------------------------------------------
    # 任务 3.2：节点密钥与批次状态
    # ------------------------------------------------------------------
    @property
    def batch(self):
        """**DEPRECATED（Phase 4.1）**：Phase 3 的 `SimulationBatchState` 已移除。

        轮次的唯一真相源是 `SecretState.table_counters[table_id]`（表级 `c_T`）。
        保留该属性是为了让旧调用**显式失败**，而不是静默给出错误语义。
        """
        raise CounterError(
            "SimulationBatchState has been replaced by the table-level TableCounter "
            "(Phase 4.1). Use enclave.table_counter / enclave.committed_batches."
        )

    @property
    def table_counter(self) -> TableCounter:
        """本表的 `TableCounter`（**整数模拟**，非真实 SME 密文计数器）。"""
        return self._st.table_counter

    @property
    def counter(self) -> int:
        """本表已提交的 P2 批次数 `c_T`（Setup 后 0）。"""
        return self._st.table_counter.c_T

    @property
    def committed_batches(self) -> int:
        """`c_T` 的别名，语义更明确。"""
        return self._st.table_counter.c_T

    @property
    def next_write_state(self) -> int:
        """本批构建 EDB 时要用的状态号 `r = c_T + 1`（论文 Alg 2 l.32）。

        **这是写入用的；查询上界是 `c_T`，不是它。**
        """
        return self._st.table_counter.next_write_state

    @property
    def query_states(self) -> range:
        """查询可扫描/可授权的状态集合 `{1..c_T}`（论文 Alg 3 l.17）。

        `c_T = 0` 时返回**空 range**（正确行为：无已提交批次）。
        与 `TableCounter.query_states` 同为属性，避免"属性 vs 方法"的调用歧义。
        """
        return self._st.table_counter.query_states

    def commit_batch(self) -> TableCounter:
        """**唯一允许推进 `c_T` 的入口**（真实 P2 确认提交后调用）。

        Query / P1 / Rebuilding **不得**调用本方法。

        【Phase 4.3 硬约束：模式隔离】
        `counter_mode == "sme"` 时，**禁止**只推进整数 `c_T` ——
        那会造成"Host 持有零值 SME 密文、业务 INSERT 却推进整数 c_T"的
        **长期失步**（题目任务 3.2 明确禁止）。
        真实模式下必须走 `sme_counter` 的候选状态机；若检测到密文计数器
        与整数 `c_T` 不一致，抛 `CounterDivergenceError`。
        """
        # 模式的**权威判据**是本 Enclave 是否持有真实计数器状态：
        # `SecretState.sme_counter` 非 None <=> counter_mode == "sme"。
        # （Enclave 不持有 PublicState，故不能读 `public.counter_mode`；
        #  用状态本身判定，天然不会与模式标识漂移。）
        if getattr(self._st, "sme_counter", None) is not None:
            # 真实模式：不允许绕过密文计数器
            raise CounterDivergenceError(
                "commit_batch() is forbidden in counter_mode='sme': the trusted "
                "integer c_T must not advance without a verified SME ciphertext "
                "counter update (use sme_counter increment/commit instead). "
                "This guard prevents the silent c_T/ciphertext divergence that "
                "Phase 4.3 explicitly forbids."
            )
        return self._st.table_counters.commit_batch(self._st.schema.table_id)

    def stage_write(self, *args, **kwargs):
        raise NotImplementedError("legacy row staging removed; use accepted P1 tuples")

    def commit_pending(self, host):
        if not self._st.pending_updates:
            return False
        from .p1p2 import enclave_p2_maintain
        enclave_p2_maintain(self,host)
        return True


    def abort_pending(self):
        had_updates=bool(self._st.pending_updates)
        self._st.pending_updates.clear()
        return had_updates


    @property
    def pending_batch(self) -> Optional[PendingBatch]:
        """当前暂存批次（None 表示无）。"""
        return None

    def column_round(self, column_or_cid) -> int:
        """**DEPRECATED**：返回本表的 `c_T`。语义与 Phase 3 不同，见 `SecretState`。"""
        return self._st.table_counter.c_T

    def check_client_sequence(self, client_id: str, seq_u: int, *,
                              operation: str, advance: bool = True) -> int:
        """论文 freshness 检查 + `uc` 更新（Alg 2 l.8/l.9，Alg 3 l.10/l.22）。

        论文依据：
            * Alg 1 l.17 `Set seq_u = 0 and append (u, seq_u) to uc`
              -> `uc` 是 **(用户 u -> seq_u)** 表，每客户端独立。
            * Alg 2 l.8 `if the check of seq_u passes then`
              Alg 2 l.9 `... and update uc`
            * Alg 3 l.10 `If the check of freshness about seq_u passes`
              Alg 3 l.22 `Send qtk to the host and **update uc**`
            -> **P1 与 Query 共用同一 seq_u**，且成功后都更新 `uc[u]`。

        判定谓词（论文**未定义**具体谓词，属工程实现）：
            只接受**严格大于**当前 `uc[u]` 的 `seq_u`；相等回放、更旧的值一律拒绝。
            这与既有单客户端 `p1p2.StaleSeqError` 的语义一致。

        ⚠️ **安全边界**：`client_id` 是显式入参，本阶段**没有身份认证**。
        因此"不能冒充"这一性质**不成立**；本方法只保证
        "在调用方如实给出 client_id 的前提下，每个逻辑客户端的序列单调"。

        Returns:
            更新后的 `uc[client_id]`。
        """
        from .p1p2 import StaleSeqError
        if not isinstance(client_id, str) or not client_id:
            raise ValueError("client_id must be a non-empty str")
        # 多客户端模式（已发放过客户端）下，未注册 client_id 一律拒绝。
        if self._st.uc and client_id not in self._st.uc:
            raise ValueError(
                f"client_id {client_id!r} is not registered; "
                f"registered: {sorted(self._st.uc)}")
        if not isinstance(seq_u, int) or isinstance(seq_u, bool):
            raise StaleSeqError(f"{operation}: seq_u must be int, got {seq_u!r}")
        last = int(self._st.uc.get(client_id, 0))
        if seq_u <= last:
            raise StaleSeqError(
                f"{operation}: stale seq_u={seq_u} for client {client_id!r} "
                f"(uc[{client_id!r}]={last}); replay/reorder rejected")
        if not advance:
            return seq_u
        self._st.uc[client_id] = seq_u
        # 单客户端兼容镜像
        if client_id == "default" or len(self._st.uc) <= 1:
            self._st.last_p1_seq = max(self._st.last_p1_seq, seq_u)
        return seq_u

    def f1_value(self, column=""):
        """No Enclave-side F1 oracle: f must come from Query or SME P1."""
        raise F1AuthorizationError("f is request data; Enclave does not retain or recover a scalar from a trusted table")

    def node_key(self, col_id, node, f=None):
        if f is None:
            raise F1AuthorizationError("node derivation requires the request's f or SME-recovered [f]")
        eta = (encode_id("E", col_id, node) if isinstance(node, bytes)
               else index_mod.node_id(col_id, node))
        key = self._st.column_key(col_id)
        if isinstance(f, bytes):
            return self._st.f2.node_key_from_point(key, f, eta)
        return self._st.f2.node_key(key, f, eta)

    def node_state(self, col_id, node, c, f=None):
        return self._st.f2.state(self.node_key(col_id, node, f), c)

    def node_keyword(self, col_id, node, c, f=None):
        return index_mod.state_keyword(self.node_state(col_id, node, c, f))

    # ------------------------------------------------------------------
    # 任务 3.3：论文式 EDB Block
    # ------------------------------------------------------------------
    def _index_nodes(self, fields):
        """Algorithm 2 l.21–30: column-qualified BRC/equality nodes."""
        for col in self._st.schema.columns:
            dom = self._domain(col)
            cid = self._st.schema.column_id(col)
            nodes = dom.path(fields[col]) if dom.indexed else (encode_int(fields[col]),)
            for node in nodes:
                yield cid, node

    def _build_block_updates(self, fields, record_id, rtk, *, build=True,
                             f=None, rid=None, entries_by_state=None):
        """Algorithm 2 Phi is scoped to THIS maintenance batch, never st."""
        batch = {} if entries_by_state is None else entries_by_state
        if rid is None:
            raise ValueError("P2 requires the rid prepared in P1")
        touched = {}
        # User-approved Q2 correction: first batch writes 1; commit advances c.
        for cid, node in self._index_nodes(fields):
            state = self.node_state(cid, node, self.next_write_state, f)
            batch.setdefault(state, []).append(block_mod.EdbEntry(op="add", rid=rid, rtk=rtk))
            touched[state] = b""
        if not build:
            return touched
        result = {}
        for state in touched:
            result.update(block_mod.index_entries(state, batch[state]))
        return result

    def _serialize_dirty_blocks(self, *args, **kwargs):
        raise NotImplementedError("index build state is scoped to the P2 batch")


    def block_entries_for(self, *args, **kwargs):
        raise NotImplementedError("Enclave does not retain an index mirror")

    # ------------------------------------------------------------------
    # 索引关键词生成（Phase 3.1/3.2 的字典索引；3.3 起与 EDB Block 并存）
    # ------------------------------------------------------------------
    def index_keywords_with_label(self, fields: Mapping[str, int],
                                  label: bytes) -> Dict[bytes, bytes]:
        """插入路径：为一条记录的每个属性生成**整条 BRC 路径**上的索引项。

        论文 Alg 2：
            line 24  `Compute C_w <- BRC.Path(D, w);`
            line 32  `k^eta <- F(K1, f_T||eta); st^eta_c <- F2(k^eta, c)`

        一条记录在每个属性上会挂到**根->叶的 height+1 个节点**，
        每个节点的关键词由 `st^eta_{k_T}` 派生，其中 `k_T = c_T + 1` 是**本批写入状态**
        （Phase 4.1：用 `next_write_state`，不是 `c_T`）。

        注意：字典索引的关键词绑定**写入状态**；查询侧（`cover_keywords`）遍历
        `{1..c_T}`，因此**刚写入但尚未提交**的条目在查询中不可见——这是刻意的
        （Phase 4.0.1 §1.2：未提交状态不可检索）。

        Returns:
            `{keyword: label}` —— 每个节点关键词指向同一行标签。
        """
        k_T = self.next_write_state
        kw: Dict[bytes, bytes] = {}
        for col in self._st.schema.columns:
            dom = self._domain(col)
            if not dom.indexed:
                continue
            cid = self._st.schema.column_id(col)
            for node in dom.path(fields[col]):
                kw[self.node_keyword(cid, node, k_T)] = label
        return kw

    def cover_keywords(self, column: str, lo: int, hi: int) -> List[bytes]:
        """查询路径：`BRC.Cover` 分解 -> **每个已提交状态**上每个节点一个关键词。

        论文 Alg 3 l.14/16 + Alg 4 l.6 的多轮重放：
            line 14 `N_i <- BRC.Cover(D, x_i)`
            line 16 `k^eta <- F(K1, f_i||eta)`
            line 17 `ck^eta_c <- F2.Cons(k^eta, {1,...,c})`
        本方法在 **Enclave 侧**计算关键词，遍历 `j ∈ {1..c_T}`。
        `c_T = 0` 时返回空列表（无已提交批次）。
        """
        dom = self._domain(column)
        cid = self._st.schema.column_id(column)
        out: List[bytes] = []
        for j in self.query_states:
            for node in dom.cover(lo, hi):
                out.append(self.node_keyword(cid, node, j))
        return out

    def issue_prefix_capabilities(self, column, lo, hi, *, f=None):
        if f is None:
            raise F1AuthorizationError("missing Client F1 output")
        if self.counter < 1:
            return ()
        cid = self._st.schema.column_id(column)
        domain = self._domain(column)
        domain.check_range(lo,hi)
        if not domain.indexed and lo != hi:
            raise ValueError("non-range column supports equality only")
        nodes = domain.cover(lo,hi) if domain.indexed else (encode_int(lo),)
        from .query import canonical_capabilities
        return canonical_capabilities(self._st.f2.constrain_prefix(self.node_key(cid,node,f),self.counter,b"")
                                      for node in nodes)

    # ------------------------------------------------------------------
    # 查询路径
    # ------------------------------------------------------------------
    def issue_search_token(self, column, value, *, f=None):
        return self.issue_range_token(column, value, value, f=f)

    def issue_range_token(self, column, lo, hi, include_keywords=False, *, f=None):
        if f is None:
            raise F1AuthorizationError("missing Client F1 output; no trusted fallback")
        if include_keywords:
            raise ValueError("legacy keyword tokens have been removed")
        schema = self._st.schema
        cid = schema.column_id(column)
        domain = self._domain(column)
        domain.check_range(lo,hi)
        if not domain.indexed and lo != hi:
            raise ValueError("non-range column supports equality only")
        nodes = domain.cover(lo,hi) if domain.indexed else (encode_int(lo),)
        caps = self.issue_prefix_capabilities(column, lo, hi, f=f)
        return SearchToken(column_id=cid, keywords=(), table_id=schema.table_id,
                           capabilities=caps, nodes=tuple(nodes) if caps else ())

    def _unmask_row(self, host_payload: bytes, row_token: bytes) -> bytes:
        """Remove SCEMM masking; authorized Host also receives rtk in Search.

        The unmasked value is still Sym.Enc(row), not plaintext row data.
        """
        if not isinstance(host_payload, bytes) or not host_payload:
            raise ValueError("host payload must be non-empty bytes")
        unmasked = _xor_stream(host_payload, row_token)
        value, op = _decode_payload(unmasked)
        if op != "add":
            raise ValueError(f"payload is not a live row (op={op!r})")
        return value

    # ------------------------------------------------------------------
    # 任务 3.3：从 EDB Block 条目还原查询结果
    # ------------------------------------------------------------------
    def process_block_entries(self, column, lo, hi, entries, payloads):
        self._domain(column).check_range(lo, hi)
        by_address = dict(payloads)
        schema = self._st.schema
        seen = set()
        results = []
        for entry in entries:
            if entry.op != "add":
                raise NotImplementedError("del is deferred")
            key = (entry.rid, entry.rtk)
            if key in seen:
                continue
            seen.add(key)
            payload = by_address.get(H1(entry.rtk))
            if payload is None:
                raise ValueError("SCEMM candidate has no row payload")
            envelope = self._unmask_row(payload, entry.rtk)
            fields = self._decrypt_row(envelope, expected_rid=entry.rid)
            self._validate_record(fields)
            if lo <= fields[column] <= hi:
                results.append(fields)
        return results

    def process_candidates(self, *args, **kwargs):
        raise NotImplementedError("legacy label-to-row query path has been removed")

    # ------------------------------------------------------------------
    # 测试/审计辅助
    # ------------------------------------------------------------------
    def trusted_label_set(self):
        raise NotImplementedError("Enclave does not retain per-row labels")

    def secret_material(self) -> Dict[str, Any]:
        """**仅供测试**检查状态隔离；返回秘密材料的类型与长度，不返回其值。"""
        return {
            "K0": (type(self._st.keys.K0).__name__, len(self._st.keys.K0)),
            "sk_db": (type(self._st.keys.sk_db).__name__, len(self._st.keys.sk_db)),
            # Phase 4.1：sigma 改为两级 `{表: {列: K1}}`，
            # 因此"列数"必须**跨表求和**，不能再取 len(sigma)（那会得到表数）。
            "sigma_cols": sum(len(cols) for cols in self._st.sigma.values()),
            "sigma_tables": len(self._st.sigma),
            "trusted_rows": 0,
            "trusted_bytes": self._st.trusted_bytes(),
            "holds_plaintext_fields": self._st.holds_plaintext_fields(),
        }


# ==========================================================================
# Host
# ==========================================================================

class Host:
    """不可信侧：持有 pt = (EDB, EMM, ctDB) 与索引，执行密态检索。

    **接口层面保证**：本类的所有公开方法签名中不出现密钥、明文或行 Token；
    方法体也不访问任何秘密状态（它根本没有对 SecretState 的引用）。
    """

    def __init__(self, public: PublicState, f2: Optional[F2] = None) -> None:
        self._pt = public
        # 任务 3.2：Host 需要 F2 实例才能用前缀受限密钥求 st^eta_j
        # （论文 Alg 4 l.6）。**它拿不到 K1，也拿不到 k^eta**——只有受限密钥。
        self._f2 = f2
        self.search_count = 0        # 便于测试断言"确实走了索引"

    @property
    def edb(self) -> EDB:
        return self._pt.edb

    @property
    def emm(self) -> EMM:
        return self._pt.emm

    @property
    def index(self) -> index_mod.ColumnIndex:
        return self._pt.index

    @property
    def ct_db(self):
        """`ct_DB` 槽位向量。

        【Phase 4.4：单一真源】若存在 `sme_counter_host`（真实 SME 模式），
        直接返回它的 `ct_db`；否则返回 `PublicState.ct_db`（模拟模式为 None）。
        这样**不存在两份副本**，提交后也不会出现"Host 镜像未同步"的隐患。
        """
        ch = getattr(self._pt, "sme_counter_host", None)
        if ch is not None:
            return ch.ct_db
        return self._pt.ct_db

    # ---- 写入 ----
    def apply_update(self, host_update, keywords=None):
        """SCEMM.Update: EMM only. No duplicate row or keyword-row edges."""
        if keywords:
            raise ValueError("legacy keyword-row indexes are not part of the protocol")
        if not isinstance(host_update, HostUpdate):
            raise TypeError("apply_update expects HostUpdate")
        self._pt.emm.put(host_update.address.u, host_update.payload.e)

    def apply_index_keywords(self, keywords):
        if keywords:
            raise ValueError("legacy keyword-row indexes are not part of the protocol")

    def apply_updates(self, host_updates):
        """Apply a batch of opaque SCEMM tokens in the caller's transaction."""
        updates = {}
        for update in host_updates:
            if not isinstance(update, HostUpdate):
                raise TypeError("apply_updates expects HostUpdate items")
            updates[update.address.u] = update.payload.e
        self._pt.emm.put_many(updates)

    # ---- 任务 3.3：EDB Block 存取 ----
    def apply_block_updates(self, updates: Mapping[bytes, bytes]) -> None:
        """落库块更新：`{块地址: 块密文}`。

        版本一致性由**调用方**（`Enclave.commit_pending`，持印记）先校验，
        本方法只负责落库 —— Host 不持印记（它只是存储）。
        """
        for addr, blk in updates.items():
            self._pt.blocks.put(addr, blk)

    def _search_steps(self, token):
        """Algorithm 4, insert scope: consume queried KV, SCEMM, rebuild.

        Newest-to-oldest follows the fusion-at-latest-state / stop-at-fusion
        semantics (Fig.3); never skip a newer update after encountering fusion.
        Only this query's node candidates are transiently retained by Host.
        Q2 uses the user-approved c+1 write numbering correction.
        """
        store = self._pt.blocks
        groups, consumed = [], {}
        for cap in token.capabilities:
            node_entries = {}
            latest = self._f2.eval_constrained(cap, cap.c)
            for round_number in range(cap.c, 0, -1):
                state = self._f2.eval_constrained(cap, round_number)
                if state is None:
                    raise ValueError("state outside constrained capability")
                address = block_mod.block_address(state)
                header = store.get(address)
                if header is None:
                    continue
                count, flag = block_mod.decrypt_header(state, header)
                consumed[address] = header
                for number in range(1, count + 1):
                    key = block_mod.entry_address(state, number)
                    value = store.get(key)
                    if value is None:
                        raise ValueError("missing EDB index entry")
                    entry = block_mod.EdbEntry.unmask(value, state, number)
                    if entry.op != "add":
                        raise NotImplementedError("del is deferred")
                    consumed[key] = value
                    node_entries[(entry.rid, entry.rtk)] = entry
                if flag == 0:
                    break
            groups.append((latest, list(node_entries.values())))
        entries = list({(e.rid,e.rtk):e for _,group in groups for e in group}.values())
        payloads = self.fetch_rows_by_token(e.rtk for e in entries)
        if len(payloads) != len({H1(e.rtk) for e in entries}):
            raise ValueError("SCEMM row missing; refusing to rebuild a partial result")
        updates = {}
        for latest, group in groups:
            updates.update(block_mod.index_entries(latest, group, flag=0))
        # Parse/fetch succeeds before publishing the storage transaction. There
        # is no full-DB snapshot, Enclave mirror, or cross-query answer cache.
        backend = getattr(store, "pg_backend", None)
        transaction = backend.begin_snapshot() if backend is not None else None
        previous = {key:store.get(key) for key in updates if key not in consumed}
        try:
            for key in consumed:
                store.delete(key)
            yield entries, payloads
            if hasattr(store, "put_many"):
                store.put_many(updates)
            else:
                for key,value in updates.items():
                    store.put(key,value)
            if transaction is not None:
                backend.release_snapshot(transaction)
        except BaseException:
            if transaction is not None:
                backend.rollback_snapshot(transaction)
            else:
                for key in updates:
                    store.delete(key)
                for key,value in {**previous,**consumed}.items():
                    if value is not None:
                        store.put(key,value)
            raise

    def search_delivery(self, token):
        from contextlib import contextmanager
        @contextmanager
        def delivered():
            steps = self._search_steps(token)
            data = next(steps)
            try:
                yield data
            finally:
                try:
                    next(steps)
                except StopIteration:
                    pass
                finally:
                    steps.close()
        return delivered()

    def search(self, token):
        # Compatibility API; protocol callers receive candidates inside the
        # delivery context, before the generator performs Rebuilding.
        with self.search_delivery(token) as data:
            return data

    def search_blocks(self, token):
        """Compatibility entry point; the default also performs Rebuilding."""
        return self.search(token)[0]


    def block_count(self) -> int:
        return len(self._pt.blocks)

    def fetch_rows_by_token(self, rtks: Iterable[bytes]) -> List[tuple]:
        """按行 Token 取回加密行（论文 Alg 4 l.24 之后的 SCEMM 检索）。

        Host 用 `u = H1(rtk)` 从自己的 EMM 取掩码载荷；取得 rtk 后可移除
        SCEMM 的 H2 掩码。载荷本身仍是 Sym.Enc 的行密文，行密钥留在可信侧。

        【Phase 6.3 批量优化（实测才是真正瓶颈）】
        原实现逐 rtk 调 `emm.entries.get(u)` -> **每命中一行一次 SQL 往返**。
        实测 n=128 范围查询共 55 次 SQL，其中 54 次来自这里（块读取只有 1 次）。
        改为：若 `emm` 提供 `get_many`，则**一次批量取回**（`WHERE u = ANY(%s)`）。
        返回顺序与逐次取回**完全一致**（保持原 `rtks` 迭代顺序）。
        """
        us: List[bytes] = []
        for rtk in rtks:
            us.append(H1(rtk))
        _get_many = getattr(self._pt.emm, "get_many", None)
        if _get_many is not None and us:
            got = _get_many(us)                     # {u: e}，仅一次/少数几次 SQL
            return [(u, got[u]) for u in us if u in got]
        out = []
        for u in us:
            e = self._pt.emm.entries.get(u)
            if e is not None:
                out.append((u, e))
        return out

    # ---- 检索 ----
    def search_index(self, token: SearchToken) -> Set[bytes]:
        """用搜索令牌检索索引，返回候选行标签集合（任务 3.1.4 / 3.2.3 / 3.4）。

        **Phase 3.2 的关键变化**：Host 不再只是"拿着别人算好的键去查表"，而是
        **自己用受限密钥算出 `st^eta_j` 并独立导出定位键**（论文 Alg 4 l.6）：

            {st^eta_j}_{j in [1,c_i]} <- F2.Eval(ck^eta_{c_i}, j)
            u <- H1(st^eta_c || 0)                         （Phase 3.3 的块头寻址）

        本阶段（字典索引）用 `state_keyword` 代替块头寻址，但**计算主体是 Host**，
        因此"受限密钥确实可用、且只能覆盖 {1..c}"这件事在真实链路里被验证，
        而不只是在单元测试里。

        两种模式：
          * `token.keywords` 为空 —— 纯论文模式：Host **只**凭受限密钥自行定位。
            此时若受限密钥或派生有误，Host 会查不到任何条目（fail 表现为空结果）。
          * `token.keywords` 非空 —— 带"预期键"的校验模式：若 Host 独立算出的键
            与 Enclave 提供的键不一致，**直接报错**（fail-closed），
            避免"派生错误"被误读成"确实无匹配"。
        """
        self.search_count += 1
        if not isinstance(token, SearchToken):
            raise TypeError("search_index expects a SearchToken")

        host_derived: Set[bytes] = set()
        if token.capabilities:
            host_derived = self.derive_keywords_from_capabilities(token)
            if token.keywords and host_derived != set(token.keywords):
                raise ValueError(
                    "host-derived keywords do not match the enclave-provided keywords; "
                    "the F2 prefix capability or the state derivation is inconsistent "
                    "(failing closed instead of returning an empty result)"
                )
        lookup = host_derived if host_derived else set(token.keywords)
        return self._pt.index.lookup_many(lookup)

    def derive_keywords_from_capabilities(self, token: SearchToken) -> Set[bytes]:
        """Host 侧：用受限密钥求 `st^eta_j` 并导出定位键（论文 Alg 4 l.6）。

        只需求 `j = c_i` 即可覆盖 `{1..c_i}` 的语义（本阶段索引不区分历史轮次，
        因此每节点只取当前轮次的状态）。
        """
        if self._f2 is None:
            raise RuntimeError("Host was not given an F2 instance (see Host.__init__)")
        out: Set[bytes] = set()
        for cap in token.capabilities:
            # Phase 4.1：与 search_blocks 一致，遍历 {1..cap.c} 的**全部**已提交轮次
            for j in range(1, cap.c + 1):
                st = self._f2.eval_constrained(cap, j)
                if st is None:
                    raise ValueError(
                        f"host cannot evaluate state j={j} with its prefix capability; "
                        "refusing to continue"
                    )
                out.add(index_mod.state_keyword(st))
        return out

    def fetch_rows(self, labels: Iterable[bytes]) -> List[tuple]:
        """按标签取回加密行（任务五.4）。返回 (label, envelope) 列表。

        Host 只能返回密文；它没有行 Token，因此即使想解密也无从下手。
        """
        return [(lbl, self._pt.edb.get(lbl)) for lbl in labels if lbl in self._pt.edb.rows]

    # ---- 审计辅助 ----
    def as_visible_state(self) -> Dict[str, Any]:
        """Host 自以为可见的全部数据，用于测试断言"没有意外拿到明文/密钥"。"""
        return {
            "edb_rows": len(self._pt.edb),
            "emm_entries": len(self._pt.emm),
            "index_keywords": self._pt.index.keyword_count(),
            "ct_db_slots": tuple(self._pt.counter_slots),
            "table_counters": dict(self._pt.public_counter_initial),
        }


# ==========================================================================
# Client
# ==========================================================================

class Client:
    """客户端：提交更新请求与查询。

    【Phase 4.4 变更】此前 Client **不持有任何密钥**（单用户近似）。
    论文 Algorithm 2 明确要求 Client 持有 **F1 受限能力 `k_C`** 并执行
    `f = F̂1.Eval(k_C, T.id)`（l.2），以及会话序号 `seq_u`（l.1）。
    因此 Client 现在持有：
        * `_k_C`     —— Manager 发放的 F1 **受限**能力（**不是** K0）
        * `_f1`      —— F1 实例（受限求值用，不含主密钥）
        * `_registry`—— 表编号注册表
        * `_seq_u`   —— 会话序号（单调递增）

    `_k_C` 只能对 Manager 授权的表集合求值；未授权表 -> `TableNotAuthorized`，
    无法推出其 `f_T`（见 `cprf_adapter.F1Capability`）。
    """

    def __init__(self, state: ClientState, *, client_id: str = "default",
                 seq=None) -> None:
        self._cs = state
        # ---- Phase 4.4：Client 的密码学凭据与会话状态 ----
        self._k_C: Any = state.k_C
        self._f1: Any = None
        self._registry: Any = None
        # ---- Phase 8：逻辑客户端标识（**显式传入，非身份认证**）----
        # 同一逻辑 Client 若持有**多张表**的 Client 视图，它们必须共享
        # **同一个 seq_u**（论文 Alg 1 l.17：每个客户端只有一个 `seq_u`）。
        # 因此 seq 用一个可变单元在多个 Client 视图之间共享。
        self.client_id: str = str(client_id)
        self._seq_holder = seq if seq is not None else [0]

    @property
    def _seq_u(self) -> int:
        """会话序号（论文 Alg 2 l.1 / Alg 3 l.1）。多表视图共享同一单元。"""
        return self._seq_holder[0]

    @_seq_u.setter
    def _seq_u(self, v: int) -> None:
        self._seq_holder[0] = int(v)

    @property
    def table_name(self) -> str:
        return self._cs.table_name

    @property
    def table_id(self) -> bytes:
        """`T.id` = `encode_id("T", table_name)`（与 `Schema.table_id` 一致）。"""
        return encode_id("T", self._cs.table_name)

    @property
    def seq_u(self) -> int:
        """当前会话序号（论文 Alg 2 l.1）。"""
        return self._seq_u

    def _bind_f1(self, f1: Any, registry: Any) -> None:
        """Setup 期由 Manager 绑定 F1 实例与注册表（**不含 K0**）。"""
        self._f1 = f1
        self._registry = registry

    def stage_insert(self, enclave, host, record):
        from . import p1p2
        enclave._validate_record(record)
        req=p1p2.client_submit_p1(self,host,record)
        prepared=p1p2.enclave_accept_p1(enclave,host,req,client_id=self.client_id)
        return prepared.trusted.host_update.as_host_dict()


    def insert(self, enclave, host, record):
        result=self.stage_insert(enclave,host,record)
        enclave.commit_pending(host)
        return result


    def _do_insert(self, enclave: "Enclave", host: "Host",
                   record: Mapping[str, int], *, commit: bool) -> Dict[str, bytes]:
        return self._do_write(enclave, host, record, commit=commit, update=False)

    def update(self, enclave: "Enclave", host: "Host",
               record: Mapping[str, int]) -> Dict[str, bytes]:
        """Deferred: business UPDATE requires the unresolved del semantics."""
        return self._do_write(enclave, host, record, commit=True, update=True)

    def _do_write(self, enclave, host, record, *, commit, update):
        if update:
            raise NotImplementedError("UPDATE requires deferred del semantics")
        result=self.stage_insert(enclave,host,record)
        if commit:enclave.commit_pending(host)
        return result


    # ---- 查询 ----
    def query_equal(self, enclave: "Enclave", host: "Host",
                    column: str, value: int) -> List[Dict[str, int]]:
        """等值查询：`WHERE column = value`（任务 3.5 建议接口）。"""
        return self.query_range(enclave, host, column, value, value)

    def query_range(self, enclave, host, column, lo, hi, use_blocks=True):
        if not use_blocks:
            raise ValueError("legacy dictionary query path has been removed")
        if self._k_C is None or self._f1 is None:
            raise F1AuthorizationError("Client has no F1 capability")
        f = self._f1.eval_constrained(self._k_C, self.table_id, self._registry)
        self._seq_u += 1
        enclave.check_client_sequence(self.client_id, self._seq_u, operation="query", advance=False)
        token = enclave.issue_range_token(column, lo, hi, f=f)
        enclave.check_client_sequence(self.client_id, self._seq_u, operation="query")
        with host.search_delivery(token) as (entries, payloads):
            return enclave.process_block_entries(column, lo, hi, entries, payloads)

    def query(self, enclave, host, *, where=(), select=None, aggregates=None,
              group_by=(), joins=(), distinct=False):
        from types import SimpleNamespace
        from .query import prepare, attach_f, execute
        schema = enclave.schema
        plan, predicates = prepare([schema],where,select,aggregates,group_by,joins,distinct)
        values = {schema.table_id.hex():self._f1.eval_constrained(self._k_C,self.table_id,self._registry)}
        queries = attach_f(plan,predicates,{schema.table_id.hex():schema},values)
        self._seq_u += 1
        return execute({schema.table_id:SimpleNamespace(schema=schema,enclave=enclave)},host,
                       self.client_id,self._seq_u,plan,predicates,queries)

    def query_equality(self, enclave: "Enclave", host: "Host",
                       column: str, value: int) -> List[Dict[str, int]]:
        """等值查询（Phase 2 兼容名，等价于 `query_equal`）。"""
        return self.query_equal(enclave, host, column, value)


# ==========================================================================
# Manager
# ==========================================================================

class Manager:
    """初始化 Schema、密钥与各参与方状态（任务二 / 任务三）。

    Manager 在 Setup 之后**不保留任何密钥**：它只负责把它们分派给正确的角色。
    """

    def __init__(self, schema: Optional[Schema] = None) -> None:
        self._schema = schema or student_schema()

    @property
    def schema(self) -> Schema:
        return self._schema

    def bootstrap(self, *, counter_mode: str = "sme",
                  domains: Any = None) -> tuple:
        """执行 Setup，返回已装配好的 (host, enclave, client)。

        Host 只拿到 `F2` **实例**（用于对受限密钥求值），不拿到 `K1`；
        `K1` 只存在于 Enclave 的 `SecretState`。

        Args:
            counter_mode: `"simulated"`（默认，Phase ≤4.2 行为）或
                          `"sme"`（Phase 4.4 的 P1/P2 正式路径**必须**用这个）。
            domains: 属性域 `{列名: AttributeDomain}`。**Phase 5** 允许数据湖
                     传入自定义域（如海洋观测的温度/深度）；为 None 时使用
                     Student 表的默认域（保持既有行为不变）。
        """
        public, secret, client_state = setup(self._schema,
                                            counter_mode=counter_mode)
        client = Client(client_state)
        # Phase 4.4：把 F1 实例与注册表绑定给 Client（均不含主密钥）
        client._bind_f1(public.f1_instance, public.table_registry)
        encl = Enclave(secret) if domains is None else Enclave(secret, domains=domains)
        return Host(public, f2=secret.f2), encl, client
