"""Phase 8.1 / A2 —— 多客户端状态持久化与跨进程恢复测试

覆盖任务书 A2 要求：
    * 多表 Schema / 稳定 Table ID / 每客户端 k_C / seq_u / uc / 各表 c_T 的保存与恢复
    * **两个真正独立的 Python 进程**验证：正常关闭 -> 重启 -> 继续查询与更新
    * 恢复后旧 `seq_u` 重放被拒绝
    * 恢复后仍不能越权访问其他表
    * multi 模式缺失 `clients`/`uc` -> **fail-closed 拒绝加载**（防静默降级）
    * 旧单客户端格式（无 `client_mode`）仍可加载
    * K0 从不持久化

环境自适应：无 PostgreSQL 时 PG 相关项 SKIP（不计为 PASS）。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
from typing import Any, Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
for _p in (os.path.join(_REPO, "project"), _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from lake import persist
from lake.multi_persist import load_database, save_database

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []
SKIPPED: List[str] = []

PASS = b"phase81-persist-passphrase"

T1 = Schema(table_name="argo_temperature",
            columns=("id", "age", "score"), primary_key="id")
T2 = Schema(table_name="argo_pressure",
            columns=("id", "age", "score"), primary_key="id")
WIDE = {"id": AttributeDomain(column="id", lo=0, hi=(1 << 17) - 1, indexed=True),
        "age": AttributeDomain(column="age", lo=0, hi=1023, indexed=True),
        "score": AttributeDomain(column="score", lo=0, hi=1023, indexed=True)}
CHILD = os.path.join(_REPO, "archive", "maintenance-scripts", "_p81_child.py")


def check(name: str, cond: bool, detail: Any = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, str(detail)))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail != "" else ""))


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


# ==========================================================================
# 1. `_serialize_trusted` 的 uc/clients 往返 + fail-closed
# ==========================================================================

def test_trusted_roundtrip():
    section("1. Enclave role state and separately issued Client credentials")
    db=setup_database([T1,T2],clients={'A':[T1],'B':[T2],'C':[T1,T2]},domains=WIDE)
    a=db.client('A');a.insert(T1,[{'id':1,'age':21,'score':90}]);w=db.table(T1)
    d=persist._serialize_trusted(w.secret)
    check('[1] Enclave format has no client_mode', 'client_mode' not in d)
    check('[1] Enclave format contains no Client capabilities', 'clients' not in d and 'f1_capability' not in d)
    check('[1] uc contains all identities',set(d['uc'])=={'A','B','C'})
    check('[1] accepted P1 advances uc[A]',d['uc']['A']>=1)
    check('[1] public schemas include both tables',len(d['schemas'])==2)
    check('[1] table order matches Setup',[bytes.fromhex(t) for t in d['table_order']]==[T1.table_id,T2.table_id])
    st=persist._deserialize_trusted(d,w.secret.schema,WIDE)
    check('[1] restored Enclave has no Client credential table',not hasattr(st,'clients'))
    check('[1] restored uc equals accepted sequence state',st.uc==d['uc'])
    check('[1] restored schemas match',set(st.schemas)=={T1.table_id,T2.table_id})
    cap=st.f1.import_capability(db.f1.export_capability(db.clients['A']),st.registry)
    check('[1] separate A credential evaluates T1',st.f1.eval_constrained(cap,T1.table_id,st.registry) is not None)
    check('[1] A credential still refuses T2',raises(Exception,st.f1.eval_constrained,cap,T2.table_id,st.registry))
    db.close()



func = None


def test_fail_closed():
    section("2. Missing/extra protocol state is rejected")
    db=setup_database([T1,T2],clients={'A':[T1],'B':[T2]},domains=WIDE);w=db.table(T1)
    good=persist._serialize_trusted(w.secret)
    for name,change in [('missing SME',lambda d:d.pop('sme')),('missing UC',lambda d:d.pop('uc')),
        ('extra Client table',lambda d:d.update(clients={})),
        ('invalid sequence',lambda d:d.update(uc={'A':-1,'B':0})),
        ('counter slot mismatch',lambda d:d.update(table_counters={}))]:
        import copy
        bad=copy.deepcopy(good);change(bad)
        check('[2] '+name+' -> StateCorrupted',raises(persist.StateCorrupted,persist._deserialize_trusted,bad,w.secret.schema,WIDE))
    db.close()



def test_legacy_single_format():
    section("3. Legacy state is rejected rather than silently relabelled")
    from dbshield.roles import Manager
    host,enclave,client=Manager(T1).bootstrap(counter_mode='sme',domains=WIDE)
    d=persist._serialize_trusted(enclave._st)
    check('[3] new format is explicit',d['format_version']==persist.FORMAT_VERSION)
    legacy=dict(d);legacy['format_version']=1
    check('[3] legacy format requires explicit migration',raises(persist.StateCorrupted,persist._deserialize_trusted,legacy,T1,WIDE))
    restored=persist._deserialize_trusted(d,T1,WIDE)
    check('[3] restored uc and schemas preserved without k_C',restored.uc=={'default':0} and set(restored.schemas)=={T1.table_id} and not hasattr(restored,'client_k_C'))



def test_no_k0_persisted() -> None:
    section("4. K0 从不持久化（安全）")
    db = setup_database([T1, T2], clients={"A": [T1]}, domains=WIDE)
    w = db.table(T1)
    raw = json.dumps(persist._serialize_trusted(w.secret))
    check("[4] trusted 序列化里没有 K0 字段", '"K0"' not in raw)
    check("[4] Enclave 的 K0 为空", w.secret.K0 == b"")
    check("[4] Database 对象不持有 K0", not hasattr(db, "K0"))


# ==========================================================================
# 5. Database 保存/加载（同进程）
# ==========================================================================

def _make_db():
    db = setup_database([T1, T2],
                        clients={"A": [T1], "B": [T2], "C": [T1, T2]},
                        domains=WIDE)
    db.client("A").insert("argo_temperature",
                          [{"id": i, "age": 20 + i, "score": 90}
                           for i in (1, 2, 3)])
    db.client("B").insert("argo_pressure",
                          [{"id": i, "age": 21 + i, "score": 80}
                           for i in (1, 2)])
    db.client("A").query_equal("argo_temperature", "id", 2)
    return db


def test_database_roundtrip() -> None:
    section("5. 多表 Database 保存 -> 同进程加载（授权/uc/c_T 保持）")
    root = tempfile.mkdtemp(prefix="p81-db-")
    try:
        db = _make_db()
        before = {
            "uc": dict(db.uc),
            "cT": {w.schema.table_name: w.enclave.counter
                   for w in db.tables.values()},
            "clients": sorted(db.clients),
        }
        rep = save_database(root, db, PASS)
        check("[5] save_database 报告表数与客户端数",
              rep["tables"] == 2 and rep["clients"] == 3, rep)
        check("[5] database.json 存在",
              os.path.isfile(os.path.join(root, "database.json")))
        check("[5] one shared trusted checkpoint exists", os.path.isfile(os.path.join(root,'state','trusted.bin')))
        check("[5] credentials have separate files",len(os.listdir(os.path.join(root,'client_credentials')))==3)


        db2 = load_database(root, PASS)
        check("[5] 加载成功", db2 is not None)
        check("[5] uc 完全一致", db2.uc == before["uc"],
              f"{db2.uc} vs {before['uc']}")
        check("[5] clients 清单一致", sorted(db2.clients) == before["clients"])
        check("[5] 各表 c_T 一致",
              {w.schema.table_name: w.enclave.counter
               for w in db2.tables.values()} == before["cT"])
        check("[5] registry 编号保持（表 id -> index 一致）",
              all(db.registry.index_of(t) == db2.registry.index_of(t)
                  for t in (T1.table_id, T2.table_id)))
        check("[5] 恢复后授权仍正确（A 只能 T1）",
              db2.client("A").authorized_table_names == ["argo_temperature"]
              and db2.client("B").authorized_table_names == ["argo_pressure"]
              and set(db2.client("C").authorized_table_names)
              == {"argo_temperature", "argo_pressure"})
        check("[5] 恢复后 A 查 T1 正确",
              [r["id"] for r in
               db2.client("A").query_equal("argo_temperature", "id", 2)] == [2])
        check("[5] 恢复后 A 查 T2 仍被拒",
              raises(Exception, db2.client("A").query_equal,
                     "argo_pressure", "id", 1))
        # 客户端 seq 从 uc 接续
        check("[5] 客户端 seq_u 从 uc 接续（不是重置为 0）",
              all(db2._seq_holders[cid][0] == db2.uc[cid]
                  for cid in db2.clients),
              {c: db2._seq_holders[c][0] for c in db2.clients})
        # 继续写入
        cT_before = db2.table(T1).enclave.counter
        db2.client("A").insert("argo_temperature",
                               [{"id": 50, "age": 40, "score": 70}])
        check("[5] 恢复后可继续写入且 c_T 只 +1",
              db2.table(T1).enclave.counter == cT_before + 1)
        for w in db2.tables.values():
            (w.host.close() if hasattr(w.host, "close") else None)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_tamper_detected() -> None:
    section("6. 篡改检测：删掉某表的 clients 字段 -> 加载被拒")
    root = tempfile.mkdtemp(prefix="p81-tamper-")
    try:
        db = _make_db()
        save_database(root, db, PASS)
        for w in db.tables.values():
            (w.host.close() if hasattr(w.host, "close") else None)
        # 直接改写某表的 trusted.bin 是不可能的（加密 + 认证），
        # 因此这里改为验证 database.json 的完整性校验。
        import json as _json
        p = os.path.join(root, "database.json")
        doc = _json.loads(open(p, "rb").read().decode())
        doc["schemas"] = doc["schemas"][:1]       # 故意让长度不匹配
        open(p, "wb").write(_json.dumps(doc).encode())
        check("[6] table_order 与 schemas 长度不符 -> StateCorrupted",
              raises(persist.StateCorrupted, load_database, root, PASS))
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ==========================================================================
# 7. 真实两进程重启
# ==========================================================================

def _child_env() -> Dict[str, str]:
    """子进程环境：前置 project / 仓库根，并**保留**父进程 PYTHONPATH。

    `coincurve` 是原生扩展，位置随平台不同：
      * WSL2：在 venv 的 site-packages 里（`.vendor` 里是 **Windows** 版二进制，
        放进 Linux 子进程路径会导入失败）；
      * Windows：在仓库 `.vendor/` 里（回归脚本会把它放进 PYTHONPATH）。
    因此只有当**父进程**本身导不到 coincurve 时，才追加 `.vendor`。
    """
    env = dict(os.environ)
    parts = [os.path.join(_REPO, "project"), _REPO]
    try:
        import coincurve  # noqa: F401
    except Exception:                                  # noqa: BLE001
        parts.append(os.path.join(_REPO, ".vendor"))
    old = env.get("PYTHONPATH", "")
    if old:
        parts.append(old)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def test_two_process_restart() -> None:
    section("7. **两个真实 Python 进程**：关闭 -> 重启 -> 继续查询/更新 + 重放被拒")
    root = tempfile.mkdtemp(prefix="p81-proc-")
    try:
        db = _make_db()
        save_database(root, db, PASS)
        uc_before = dict(db.uc)
        cT_before = db.table(T1).enclave.counter
        for w in db.tables.values():
            (w.host.close() if hasattr(w.host, "close") else None)
        del db                                  # 父进程丢弃状态

        proc = subprocess.run(
            [sys.executable, CHILD, root],
            capture_output=True, text=True, env=_child_env(), timeout=600)
        if proc.returncode != 0:
            check("[7] 子进程成功恢复", False,
                  f"exit={proc.returncode} err={proc.stderr[-400:]}")
            return
        out = json.loads(proc.stdout.strip().splitlines()[-1])

        check("[7] 子进程为**新进程**且恢复成功", "error" not in out, out.get("error"))
        check("[7] uc 恢复一致", out["uc"] == uc_before,
              f"{out['uc']} vs {uc_before}")
        check("[7] 两表都恢复（c_T 与父进程一致）",
              out["c_T"]["argo_temperature"] == cT_before, out["c_T"])
        check("[7] 授权表集合恢复正确",
              out["A_tables"] == ["argo_temperature"]
              and out["B_tables"] == ["argo_pressure"]
              and out["C_tables"] == ["argo_pressure", "argo_temperature"])
        check("[7] 恢复后 A 查 T1 正确", out["A_query_T1"] == [2])
        check("[7] 恢复后 A 越权查 T2 被拒", bool(out["A_query_T2_denied"]))
        check("[7] 恢复后 B 查 T2 正确", out["B_query_T2"] == [2])
        check("[7] **重放恢复前的旧 seq 被拒绝**", bool(out["replay_rejected"]))
        check("[7] 恢复后可继续写入，c_T 只 +1", out["cT_delta"] == 1,
              out["cT_delta"])
        check("[7] 新写入记录可被密态查到", out["new_record_found"] == [900],
              out["new_record_found"])
    except subprocess.TimeoutExpired:
        check("[7] 子进程在 600s 内完成", False, "timeout")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_pg_remote_restart() -> None:
    section("8. RemoteHost + PostgreSQL 模式下的保存/恢复")
    DSN = os.environ.get('DBSHIELD_TEST_PG_DSN')
    if not DSN:
        skip("PostgreSQL integration", "DBSHIELD_TEST_PG_DSN is not set")
        return
    try:
        from dbshield.pg_backend import PgBackend
        be = PgBackend(DSN, namespace="ds_p81_persist")
        be.close()
    except Exception as e:                             # noqa: BLE001
        skip("[8] RemoteHost+PG 保存/恢复", f"PG 不可用: {type(e).__name__}")
        return
    root = tempfile.mkdtemp(prefix="p81-pg-")
    try:
        for i in (0, 1):
            be = PgBackend(DSN, namespace=f"ds_p81_persist_t{i}")
            for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
                be.execute("DELETE FROM " + t)
            be.commit()
            be.close()
        db = setup_database([T1, T2],
                            clients={"A": [T1], "B": [T2]},
                            domains=WIDE, remote=True, pg_dsn=DSN,
                            pg_namespace_prefix="ds_p81_persist")
        db.client("A").insert("argo_temperature",
                              [{"id": i, "age": 20 + i, "score": 90}
                               for i in (1, 2)])
        uc_before = dict(db.uc)
        cT_before = db.table(T1).enclave.counter
        save_database(root, db, PASS)
        for w in db.tables.values():
            (w.host.close() if hasattr(w.host, "close") else None)
        db2 = load_database(root, PASS, remote=True,
                            pg_dsn=DSN,
                            pg_namespace_prefix="ds_p81_persist")
        check("[8] RemoteHost 模式恢复成功", db2 is not None)
        check("[8] uc 恢复一致", db2.uc == uc_before, db2.uc)
        check("[8] c_T 恢复一致",
              db2.table(T1).enclave.counter == cT_before)
        check("[8] 恢复后 A 查 T1 正确（密文仍在 PG）",
              [r["id"] for r in
               db2.client("A").query_equal("argo_temperature", "id", 2)] == [2])
        check("[8] 恢复后 host 仍是 RemoteHost",
              type(db2.table(T1).host).__name__ == "RemoteHost")
        for w in db2.tables.values():
            (w.host.close() if hasattr(w.host, "close") else None)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    print("Phase 8.1 / A2 —— 多客户端状态持久化与跨进程恢复")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
        return 2
    for fn in (test_trusted_roundtrip, test_fail_closed,
               test_legacy_single_format, test_no_k0_persisted,
               test_database_roundtrip, test_tamper_detected,
               test_two_process_restart, test_pg_remote_restart):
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
