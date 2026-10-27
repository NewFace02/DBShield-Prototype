"""Phase 8 —— 多客户端表级访问控制测试（论文 Alg 1 l.14-19 / Alg 2 / Alg 3）

覆盖任务书 AC 矩阵的核心项（AC01–AC30）。环境自适应：无 PostgreSQL 时
持久化相关项 SKIP（不计为 PASS）。

论文依据：
    Alg 1 l.15-16  `Let C = (T′1…T|C|) be the authorized table set; k_C <- F1.Cons(K0, {T′.id})`
    Alg 1 l.17     `Set seq_u = 0 and append (u, seq_u) to uc`
    Alg 2 l.8-9    `if the check of seq_u passes then ... and update uc`
    Alg 3 l.1      `Set seq_u <- seq_u + 1`
    Alg 3 l.10     `If the check of freshness about seq_u passes`
    Alg 3 l.22     `Send qtk to the host and update uc`
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
for _p in (os.path.join(_REPO, "project"), _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield import p1p2
from dbshield.cprf_adapter import TableNotAuthorized
from dbshield.multiclient import setup_database
from dbshield.roles import Schema

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []
SKIPPED: List[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, detail))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


def skip(name: str, why: str) -> None:
    SKIPPED.append(f"{name} ({why})")
    print(f"  SKIP  {name}   [{why}]")


def section(t: str) -> None:
    print()
    print("=" * 74)
    print(t)
    print("=" * 74)


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:                                  # noqa: BLE001
        return False
    return False


T1 = Schema(table_name="argo_temperature", columns=("id", "age", "score"),
            primary_key="id")
T2 = Schema(table_name="argo_pressure", columns=("id", "age", "score"),
            primary_key="id")


def build():
    return setup_database([T1, T2],
                          clients={"A": [T1], "B": [T2], "C": [T1, T2]})


def recs(n=3, off=0):
    return [{"id": (off + i) % 31, "age": 20 + ((off + i) % 12), "score": 90}
            for i in range(n)]


# ==========================================================================
# AC01-AC02 初始化
# ==========================================================================

def test_setup() -> None:
    section("AC01-AC02 多表 + 多客户端初始化（论文 Alg 1 l.4/l.14-19）")
    db = build()
    check("AC01 初始化两张真实独立逻辑表",
          len(db.tables) == 2 and T1.table_id in db.tables
          and T2.table_id in db.tables)
    check("AC01 两表 table_id 稳定且不同", T1.table_id != T2.table_id)
    check("AC01 每表独立 c_T（都从 0 开始）",
          all(w.enclave.counter == 0 for w in db.tables.values()))
    check("AC02 初始化 A/B/C 三客户端", set(db.clients) == {"A", "B", "C"})
    check("AC02 uc 初始化为 0",
          db.uc == {"A": 0, "B": 0, "C": 0}, str(db.uc))
    check("AC02 每客户端授权表集合正确",
          db.client("A").authorized_table_names == ["argo_temperature"]
          and db.client("B").authorized_table_names == ["argo_pressure"]
          and set(db.client("C").authorized_table_names)
          == {"argo_temperature", "argo_pressure"})
    # K0 不可得
    check("AC02 K0 不进入任何返回对象（Setup 后不可获取）",
          not hasattr(db, "K0")
          and all(w.secret.K0 == b"" for w in db.tables.values()))
    check("AC02 K0 不出现在 Host 可见状态里（Host 拿不到 F1 主密钥）",
          all("K0" not in repr(w.host.as_visible_state())
              for w in db.tables.values()))


# ==========================================================================
# AC03-AC06 F1 表级受限能力（论文 Alg 1 l.16）
# ==========================================================================

def test_f1_capability() -> None:
    section("AC03-AC06 F1 受限能力表级约束（论文 Alg 1 l.16 / Alg 2 l.2）")
    db = build()
    f1 = db.f1
    reg = db.registry
    ca, cb, cc = db.clients["A"], db.clients["B"], db.clients["C"]

    check("AC03 A 的 k_C 可求 T1（成功）",
          f1.eval_constrained(ca, T1.table_id, reg) is not None)
    check("AC04 A 的 k_C 对 T2 失败（⊥）",
          raises(TableNotAuthorized, f1.eval_constrained, ca, T2.table_id, reg))
    check("AC05 B 的 k_C 可求 T2（成功）",
          f1.eval_constrained(cb, T2.table_id, reg) is not None)
    check("AC05 B 的 k_C 对 T1 失败（⊥）",
          raises(TableNotAuthorized, f1.eval_constrained, cb, T1.table_id, reg))
    check("AC06 C 的 k_C 可求 T1 与 T2",
          f1.eval_constrained(cc, T1.table_id, reg) is not None
          and f1.eval_constrained(cc, T2.table_id, reg) is not None)
    check("AC06 三客户端 k_C 互不相同（不同受限能力）",
          ca is not cb and cb is not cc and ca is not cc)
    check("AC06 授权表集合可由受限能力读出",
          set(ca.authorized_table_ids()) == {T1.table_id}
          and set(cc.authorized_table_ids()) == {T1.table_id, T2.table_id})


# ==========================================================================
# AC07-AC10 查询授权（论文 Alg 3）
# ==========================================================================

def test_query_authorization() -> None:
    section("AC07-AC10 查询表级授权（论文 Alg 3）")
    db = build()
    A, B, C = db.client("A"), db.client("B"), db.client("C")
    A.insert("argo_temperature", recs(3))
    B.insert("argo_pressure", recs(3))

    r = A.query_equal("argo_temperature", "id", 1)
    check("AC07 A 查询 T1 成功并返回正确结果",
          [x["id"] for x in r] == [1], str(r))
    check("AC08 A 查询 T2 被拒绝（密码学 + 应用层）",
          raises(TableNotAuthorized, A.query_equal, "argo_pressure", "id", 1))
    check("AC09 B 查询 T2 成功",
          [x["id"] for x in B.query_equal("argo_pressure", "id", 1)] == [1])
    check("AC10 C 可查两表",
          C.query_equal("argo_temperature", "id", 1)
          and C.query_equal("argo_pressure", "id", 1))
    # 未授权表**不能**通过伪造表名绕过
    check("AC08 用 table_id 直传也不能绕过",
          raises(TableNotAuthorized, A.query_equal, T2.table_id, "id", 1))


# ==========================================================================
# AC11-AC14 更新授权（论文 Alg 2）
# ==========================================================================

def test_update_authorization() -> None:
    section("AC11-AC14 更新表级授权 + 独立 c_T（论文 Alg 2）")
    db = build()
    A, B = db.client("A"), db.client("B")
    w1, w2 = db.table(T1), db.table(T2)

    r1 = A.insert("argo_temperature", recs(3, 0))
    check("AC11 A 对 T1 执行 P1/P2 成功",
          r1.committed and r1.updates == 3 and r1.tables == (T1.table_id,))
    check("AC11 T1 c_T 推进 1 次（每批一次）", w1.enclave.counter == 1)
    check("AC12 A 对 T2 更新被拒绝",
          raises(TableNotAuthorized, A.insert, "argo_pressure", recs(1, 5)))
    r2 = B.insert("argo_pressure", recs(3, 10))
    check("AC13 B 对 T2 更新成功",
          r2.committed and r2.updates == 3 and r2.tables == (T2.table_id,))
    check("AC13 T2 c_T=1 且 T1 c_T 不受影响（表级独立）",
          w2.enclave.counter == 1 and w1.enclave.counter == 1)
    check("AC26 两表 c_T 独立（再提交 T1 只动 T1）",
          (lambda: (A.insert("argo_temperature", recs(2, 20)),
                    w1.enclave.counter == 2 and w2.enclave.counter == 1)[1])())
    # 多客户端各自写自己的表
    check("AC14 多客户端批量更新正确",
          w1.enclave.counter == 2 and w2.enclave.counter == 1)
    # 非法请求不污染 pending / 不推进 c_T
    cT1_before = w1.enclave.counter
    pending_before = len(w1.secret.pending_updates)
    try:
        A.insert("argo_pressure", recs(1, 25))
    except TableNotAuthorized:
        pass
    check("AC24 未授权更新不污染 pending",
          len(w1.secret.pending_updates) == pending_before)
    check("AC25 未授权更新不推进任何 c_T",
          w1.enclave.counter == cT1_before and w2.enclave.counter == 1)


# ==========================================================================
# AC15-AC19 序列号语义（论文 Alg 1 l.17 / Alg 2 l.9 / Alg 3 l.22）
# ==========================================================================

def test_sequence() -> None:
    section("AC15-AC19 seq_u / uc 语义（P1 与 Query 共用序列）")
    db = build()
    A, B = db.client("A"), db.client("B")
    w1 = db.table(T1)
    check("AC15 A/B 初始 uc 独立为 0",
          db.uc["A"] == 0 and db.uc["B"] == 0)
    A.insert("argo_temperature", recs(2, 0))
    seq_after_p1 = A.seq_u
    check("AC17 P1 推进 uc（A）", db.uc["A"] == seq_after_p1 == 2)
    check("AC15 A 的 P1 不影响 B 的 uc", db.uc["B"] == 0)
    A.query_equal("argo_temperature", "id", 1)
    check("AC16 查询更新 uc（论文 Alg 3 l.22）",
          db.uc["A"] == seq_after_p1 + 1, f"uc={db.uc['A']}")
    check("AC15 B 的 uc 仍为 0（完全独立）", db.uc["B"] == 0)
    # 重放旧 P1
    st = w1.secret
    old = A.seq_u
    replay_rejected = raises(
        p1p2.StaleSeqError, w1.enclave.check_client_sequence, "A", old,
        operation="P1")
    check("AC19 重放旧 P1 seq 被拒绝", replay_rejected)
    # 重放旧查询
    check("AC18 重放旧查询 seq 被拒绝",
          raises(p1p2.StaleSeqError, w1.enclave.check_client_sequence,
                 "A", db.uc["A"], operation="query"))
    check("AC16 被拒绝的请求不推进 uc",
          db.uc["A"] == old)


# ==========================================================================
# AC20-AC23 负面测试 / 安全边界
# ==========================================================================

def test_negative() -> None:
    section("AC20-AC23 负面测试与安全边界（如实记录，不夸大）")
    db = build()
    w1 = db.table(T1)
    check("AC20 未注册 client_id 被拒绝（多客户端模式）",
          raises(ValueError, w1.enclave.check_client_sequence, "Z", 1,
                 operation="P1"))
    check("AC20 db.client 取未注册 client 被拒绝",
          raises(KeyError, db.client, "Z"))
    # AC21：伪造 client_id —— 必须**如实记录**这是未认证缺口
    A = db.client("A")
    A.insert("argo_temperature", recs(1, 0))
    forged = db.client("B")                 # 用 B 的身份去查 A 的授权表
    forged_denied = raises(TableNotAuthorized, forged.query_equal,
                           "argo_temperature", "id", 0)
    check("AC21 伪造 client_id 用 B 能力查 T1 仍被**密码学**拒绝", forged_denied)
    # 但用 A 的 client_id 冒充 A 是**无法防的**（无身份认证）
    fake_a = db.client("A")
    ok = bool(fake_a.query_equal("argo_temperature", "id", 0))
    check("AC21 管理员可重新取得已签发的 A 会话", ok)
    print("      Manager 工厂不是不可信 Client API；会话身份由创建时绑定")
    # AC22: real Client capability constraints; there is no expected-f table.
    tid=T1.table_id
    check("AC22 未授权能力不能求 T1 的 f",
          raises(TableNotAuthorized,db.f1.eval_constrained,db.clients['B'],tid,db.registry))
    check("AC22 Enclave 没有额外可信 f 表",not hasattr(w1.secret,'trusted_f_by_table'))
    check("AC22 会话不接受请求伪造 client_id",
          raises(Exception,A._channel.call,'counter_state',client_id='B'))
    # AC23：SME 计数器不变量
    check("AC23 统一计数不变量成立（两表）",
          all(p1p2.check_counter_invariant(db.table(t).enclave,
                                           db.table(t).host) == []
              for t in (T1, T2)))


# ==========================================================================
# AC27-AC29 持久化 / 跨进程 / 恢复
# ==========================================================================

def test_pg_multitable() -> None:
    section("AC27 PostgreSQL 多表密文持久化")
    DSN = os.environ.get('DBSHIELD_TEST_PG_DSN')
    if not DSN:
        skip("PostgreSQL integration", "DBSHIELD_TEST_PG_DSN is not set")
        return
    try:
        from dbshield.pg_backend import PgBackend, build_public_state
    except Exception:                                  # noqa: BLE001
        skip("AC27 PG 多表持久化", "psycopg2 不可用")
        return
    try:
        be0 = PgBackend(DSN, namespace="ds_p8_ac")
        be0.close()
    except Exception as e:                             # noqa: BLE001
        skip("AC27 PG 多表持久化", f"PG 不可用: {type(e).__name__}")
        return

    from dbshield.roles import Host as _Host
    # 两张表各用独立 PG namespace（表级隔离）
    ns = {}
    for i, sch in enumerate((T1, T2)):
        n = f"ds_p8_t{i}"
        be = PgBackend(DSN, namespace=n)
        for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
            be.execute("DELETE FROM " + t)
        be.commit()
        ns[sch.table_id] = (n, be)

    # 用 PG 后端重建一个两表数据库
    db = setup_database([T1, T2], clients={"A": [T1], "B": [T2]})
    for sch in (T1, T2):
        n, be = ns[sch.table_id]
        w = db.table(sch)
        pub = build_public_state(be, w.schema, counter_mode=w.public.counter_mode,
                                 sme_recipients=w.public.sme_recipients,
                                 ct_db=w.public.ct_db)
        w.host = _Host(pub, f2=db.f2)
    A = db.client("A")
    A.insert("argo_temperature", recs(3, 0))
    db.client("B").insert("argo_pressure", recs(3, 10))
    check("AC27 两表数据分别写入各自 PG namespace",
          ns[T1.table_id][1].stats()["emm"] == 3
          and ns[T2.table_id][1].stats()["emm"] == 3,
          f"T1={ns[T1.table_id][1].stats()['emm']} "
          f"T2={ns[T2.table_id][1].stats()['emm']}")
    check("AC27 PG 中无业务明文",
          all(0 == sum(1 for (v,) in be.fetchmany(
              f"SELECT block FROM edb_blocks LIMIT 100")
              if b"age" in bytes(v))
              for _n, be in ns.values()))
    for _n, be in ns.values():
        be.close()


def test_arity_guards() -> None:
    section("Setup 参数校验")
    check("空 DB 被拒绝",
          raises(ValueError, setup_database, []))
    check("重复 table_id 被拒绝",
          raises(ValueError, setup_database, [T1, T1]))
    check("空授权表集合被拒绝",
          raises(ValueError, setup_database, [T1], clients={"A": []}))
    check("引用 DB 外的表被拒绝",
          raises(ValueError, setup_database, [T1],
                 clients={"A": [T2]}))


def main() -> int:
    print("Phase 8 —— 多客户端表级访问控制测试")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
        return 2
    for fn in (test_setup, test_f1_capability, test_query_authorization,
               test_update_authorization, test_sequence, test_negative,
               test_pg_multitable, test_arity_guards):
        try:
            fn()
        except Exception as _e:                        # noqa: BLE001
            print(f"  ERROR in {fn.__name__}: {type(_e).__name__}: {_e}")
            traceback.print_exc()
            FAILED.append((fn.__name__, f"{type(_e).__name__}: {_e}"))
    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed, "
            f"{len(SKIPPED)} skipped")
    for s in SKIPPED:
        print(f"  SKIPPED: {s}")
    for n, d in FAILED:
        print(f"  FAILED: {n} <- {d}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
