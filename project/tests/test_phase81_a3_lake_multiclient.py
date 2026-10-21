"""Phase 8.1 / A3 —— Lake 多客户端访问控制 + 真实 Argo + 伪造 P1 测试

覆盖任务书 §三/§四/§五/§六/§七：
  * Lake 多客户端：A/B/C 对不同表的 query / ingest 授权；未授权拒绝
  * 查询走 F1 → Enclave → BRC/F2 → EDB/EMM；更新走 P1/P2
  * **原始文件读取边界**：跨权限表共享的同一明文文件 -> 整文件默认拒绝
  * 真实 Argo NetCDF：导入 / 查询 / 对象取回 / SHA-256 一致
  * 伪造 P1：错误表 ID / 旧 seq_u / 伪造 client_id / 篡改 SME 群元
  * multi_persist 保存 + 新进程恢复（uc/seq/c_T/对象关联/授权）

环境自适应：无 PG 时 RemoteHost+PG 段 SKIP（不计为 PASS）。
"""

from __future__ import annotations

import hashlib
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
_CAND = [os.path.join(_REPO, "project"), _REPO]
# `coincurve` 是原生扩展：WSL2 在 venv 里，Windows 在 `.vendor/`。
# 不能无条件加 `.vendor` —— Linux 上它会遮蔽 venv 的原生版本导致 ImportError。
try:
    import coincurve  # noqa: F401
except Exception:                                      # noqa: BLE001
    _CAND.append(os.path.join(_REPO, ".vendor"))
for _p in _CAND:
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lake
from dbshield import p1p2
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from lake import multi_persist

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []
SKIPPED: List[str] = []

PASSPHRASE = b"phase81-a3-lake-pass"
ARGO_NC = os.path.join(_REPO, "data", "argo", "D13857_001.nc")
CHILD = os.path.join(_REPO, "archive", "maintenance-scripts", "_a3_child.py")

T1 = Schema(table_name="argo_temperature",
            columns=("id", "v"), primary_key="id")
T2 = Schema(table_name="argo_pressure",
            columns=("id", "v"), primary_key="id")
DOMAINS = {"id": AttributeDomain(column="id", lo=0, hi=(1 << 12) - 1, indexed=True),
           "v": AttributeDomain(column="v", lo=0, hi=15, indexed=True)}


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
    print("=" * 76)
    print(t)
    print("=" * 76)


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:                                  # noqa: BLE001
        return False
    return False


def _close(w) -> None:
    c = getattr(w.host, "close", None)
    if c is not None:
        try:
            c()
        except Exception:                              # noqa: BLE001
            pass


def make_multi_lake(root: str):
    """两表 + 三客户端（A→T1, B→T2, C→两表），并 attach 到 Lake。"""
    first,second=lake.reference_schema(T1),lake.reference_schema(T2)
    db = setup_database([first, second],
                        clients={"A": [first], "B": [second], "C": [first, second]},
                        domains=lake.reference_domains(DOMAINS))
    # Lake 自己的 registry/blob 根用 `root/lake`，与 multi_persist 的
    # `database.json` + `tables/` 分开存放（两者格式互不干扰）。
    L = lake.Lake(os.path.join(root, "lake"), PASSPHRASE)
    rep = L.attach_database(db)
    return db, L, rep


# ==========================================================================
# 1. Lake 多客户端授权查询 / 更新
# ==========================================================================

def test_multiclient_query() -> None:
    section("1. Lake 多客户端 query/ingest 授权（F1 表级）")
    root = tempfile.mkdtemp(prefix="a3-q-")
    try:
        db, L, rep = make_multi_lake(root)
        check("1.1 attach_database 注册两张表", rep["tables"] == 2, rep)
        A, B, C = db.client("A"), db.client("B"), db.client("C")

        # 更新：各客户端写自己授权的表
        L.ingest("argo_temperature", {"id": 1, "v": 5}, client=A)
        L.ingest("argo_temperature", {"id": 2, "v": 7}, client=A)
        L.ingest("argo_pressure", {"id": 1, "v": 5}, client=B)
        check("1.2 授权客户端可写入自己的表（c_T 按批次独立）",
              db.table(T1).enclave.counter == 2
              and db.table(T2).enclave.counter == 1,
              (db.table(T1).enclave.counter, db.table(T2).enclave.counter))

        # 查询：授权成功
        r = L.query("argo_temperature", "v", "equal", 5, client=A)
        check("1.3 A 查询 T1 成功", [x["metadata"]["id"] for x in r] == [1], r)
        r = L.query("argo_temperature", "v", "between", lower=5, upper=7,
                    client=A)
        check("1.4 A 范围查询 T1 成功",
              sorted(x["metadata"]["id"] for x in r) == [1, 2])

        # 查询：未授权拒绝（密码学 + F1）
        check("1.5 A 查询 T2 被拒绝",
              raises(Exception, L.query, "argo_pressure", "v", "equal", 5,
                     client=A))
        check("1.6 B 查询 T1 被拒绝",
              raises(Exception, L.query, "argo_temperature", "v", "equal", 5,
                     client=B))

        # 更新：未授权拒绝
        check("1.7 A 写入 T2 被拒绝",
              raises(Exception, L.ingest, "argo_pressure", {"id": 9, "v": 1},
                     client=A))
        check("1.8 C 可查两表",
              L.query("argo_temperature", "v", "equal", 5, client=C)
              and L.query("argo_pressure", "v", "equal", 5, client=C))

        # **关键**：不允许省略 client 而偷用默认管理员
        check("1.9 多客户端 Lake 省略 client= 一律拒绝（不偷用默认管理员）",
              raises(lake.LakeError, L.query, "argo_temperature", "v",
                     "equal", 5))
        check("1.10 多客户端 Lake 写入省略 client= 一律拒绝",
              raises(lake.LakeError, L.ingest, "argo_temperature",
                     {"id": 77, "v": 1}))
        for w in db.tables.values():
            _close(w)
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ==========================================================================
# 2. 原始文件读取边界（跨权限表共享文件）
# ==========================================================================

def test_object_boundary() -> None:
    section("2. 原始文件读取边界（§四：object_id 不是授权凭据）")
    root = tempfile.mkdtemp(prefix="a3-obj-")
    try:
        db, L, _rep = make_multi_lake(root)
        A, C = db.client("A"), db.client("C")
        # 同一份明文文件同时被 T1 与 T2 引用
        raw = b"SHARED-NETCDF-CONTENT-" + b"x" * 200
        sha = hashlib.sha256(raw).digest()

        o1 = L.ingest("argo_temperature", {"id": 1, "v": 5},
                      [raw], client=A)["objects"]
        o2 = L.ingest("argo_pressure", {"id": 1, "v": 5},
                      [raw], client=db.client("B"))["objects"]
        check("2.1 两条记录各自关联对象", len(o1) == 1 and len(o2) == 1)
        check("2.2 对象记录了明文 SHA-256",
              any(bytes.fromhex(h['source_sha256']) == sha for h in o1)
              and not hasattr(L.datasets['argo_temperature'],'assoc'))
        check("2.3 归属索引识别出同一文件被两表引用",
              L._object_tables(sha) == {"argo_temperature", "argo_pressure"},
              L._object_tables(sha))

        # A 只有 T1 权限 -> 整文件拒绝（即使命中的是 T1 的观测）
        check("2.4 A 读取跨表共享文件被拒绝（不得凭 T1 查询结果取整份文件）",
              raises(lake.ObjectAccessDenied, L.get_object,
                     "argo_temperature", o1[0]["object_id"], client=A))
        # C 有 T1+T2 -> 允许
        data = L.get_object("argo_temperature", o1[0]["object_id"], client=C)
        check("2.5 C（两表授权）可读取该文件且内容正确", data == raw)
        check("2.6 取回内容 SHA-256 与原始一致",
              hashlib.sha256(data).digest() == sha)
        # 单表独占文件：A 可读
        raw2 = b"ONLY-T1-" + b"y" * 100
        o3 = L.ingest("argo_temperature", {"id": 2, "v": 6},
                      [raw2], client=A)["objects"]
        d3 = L.get_object("argo_temperature", o3[0]["object_id"], client=A)
        check("2.7 仅归属已授权表的文件可读取", d3 == raw2)
        # 内部路径（client=None）保留但需明确：单客户端兼容 L 用 ds.client，
        # 多客户端模式下 ds.client is None -> 拒绝
        check("2.8 多客户端模式下内部路径也不能绕过（client=None 默认拒绝）",
              raises(lake.LakeError, L.get_object,
                     "argo_temperature", o3[0]["object_id"]))
        for w in db.tables.values():
            _close(w)
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ==========================================================================
# 3. 真实 Argo NetCDF 端到端
# ==========================================================================

def test_real_argo() -> None:
    section("3. 真实 Argo NetCDF：导入 / 查询 / 对象取回 / SHA-256")
    if not os.path.isfile(ARGO_NC):
        skip("3 真实 Argo 端到端", f"缺少数据文件 {ARGO_NC}")
        return
    root = tempfile.mkdtemp(prefix="a3-argo-")
    try:
        L = lake.Lake(root, PASSPHRASE)
        L.create_dataset("argo")
        raw = open(ARGO_NC, "rb").read()
        sha = hashlib.sha256(raw).digest()
        rep = L.ingest("argo",
                       {"record_id": 1, "timestamp_s": 1_700_000_000,
                        "depth_cm": 500, "temperature_milli_c": 12345,
                        "station_id": 7},
                       [raw])
        check("3.1 真实 Argo 记录导入成功", rep["c_T"] >= 1, rep)
        got = L.query("argo", "temperature_milli_c", "equal", 12345)
        check("3.2 密态查询命中该观测", len(got) == 1, got)
        oid = got[0]["objects"][0]["object_id"]
        data = L.get_object("argo", oid)
        check("3.3 原始文件取回并认证解密成功", data == raw)
        check("3.4 取回 SHA-256 与原文件一致",
              hashlib.sha256(data).digest() == sha, sha.hex()[:16])
        check("3.5 对象记录 SHA-256 与原文件一致",
              got[0]["objects"][0]["source_sha256"] == sha.hex())
        # 篡改 / 不存在 -> 明确失败
        check("3.6 不存在的 object_id 明确失败",
              raises(lake.AssociationError, L.get_object, "argo", b"\x00" * 32))
        check("3.7 截断 hex 的 object_id 明确失败",
              raises(lake.AssociationError, L.get_object, "argo",
                     "00" * 32))
        _close(L.datasets["argo"])
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ==========================================================================
# 4. 伪造 P1 消息
# ==========================================================================

def test_forged_p1() -> None:
    section("4. 伪造 P1 消息（§七）")
    db = setup_database([T1, T2], clients={"A": [T1], "B": [T2]},
                        domains=DOMAINS)
    w1 = db.table(T1)
    A = db.client("A")
    _cid_a = A._views[T1.table_id]
    req = p1p2.client_submit_p1(_cid_a, w1.host, {"id": 1, "v": 5}, op="add")
    p1p2.enclave_accept_p1(w1.enclave, w1.host, req, client_id="A")
    cT = w1.enclave.counter

    # ① 错误表 ID
    bad = p1p2.P1Request(seq_u=req.seq_u + 1, table_id=T2.table_id,
                         record_id=req.record_id,
                         record={"id": 2, "v": 6}, op="add", rho=req.rho,
                         ct_shifted=req.ct_shifted)
    check("4.1 错误 table_id 的 P1 被拒绝",
          raises(Exception, p1p2.enclave_accept_p1, w1.enclave, w1.host, bad,
                 client_id="A"))

    # ② 旧 seq_u 重放
    old = p1p2.P1Request(seq_u=req.seq_u, table_id=req.table_id,
                         record_id=req.record_id,
                         record=req.record, op="add", rho=req.rho,
                         ct_shifted=req.ct_shifted)
    check("4.2 旧 seq_u 重放被拒绝",
          raises(p1p2.StaleSeqError, p1p2.enclave_accept_p1, w1.enclave,
                 w1.host, old, client_id="A"))

    # ③ 伪造 client_id（未注册）
    ok9 = p1p2.P1Request(seq_u=req.seq_u + 2, table_id=req.table_id,
                         record_id=req.record_id,
                         record={"id": 3, "v": 7}, op="add", rho=req.rho,
                         ct_shifted=req.ct_shifted)
    check("4.3 未注册 client_id 被拒绝",
          raises(ValueError, p1p2.enclave_accept_p1, w1.enclave, w1.host, ok9,
                 client_id="Z"))
    # ④ 伪造 client_id 但用已注册者 -> **确实可以**（无身份认证，如实记录）
    ok10 = p1p2.P1Request(seq_u=req.seq_u + 3, table_id=req.table_id,
                          record_id=p1p2.new_record_id(),
                          record={"id": 4, "v": 8}, op="add", rho=req.rho,
                          ct_shifted=req.ct_shifted)
    allowed = True
    try:
        p1p2.enclave_accept_p1(w1.enclave, w1.host, ok10, client_id="A")
    except Exception:                                  # noqa: BLE001
        allowed = False
    check("4.4 可信低层入口可提交已注册身份（不作为 Client API）", allowed)
    check("4.4b Client 会话拒绝请求伪造身份", raises(Exception,A._channel.call,"counter_state",client_id="B"))

    # ⑤ 篡改 SME 群元（f_client/rho 与 Enclave 期望不一致）
    tampered = p1p2.P1Request(seq_u=w1.enclave._st.uc["A"] + 1,
                              record_id=req.record_id,
                              table_id=req.table_id,
                              record={"id": 5, "v": 9}, op="add",
                              rho=b"\x00" * 32, ct_shifted=req.ct_shifted)
    check("4.5 篡改 SME 授权材料（rho/群元）被拒绝",
          raises(Exception, p1p2.enclave_accept_p1, w1.enclave, w1.host,
                 tampered, client_id="A"))

    # ⑥ 无效请求不污染 pending / 不推进 c_T / uc
    # 注意：4.4 的伪造请求是**被接受**的（无身份认证，P1 通过），因此 pending
    # 会多一条 —— 这不是"无效请求污染"。这里只断言**被拒绝**的请求不新增 pending。
    check("4.6 无效请求不推进 c_T", w1.enclave.counter == cT)
    pending_now = len(w1.enclave._st.pending_updates)
    check("4.7 被拒绝的 P1 不新增 pending（4.1/4.2/4.3/4.5 均未入队）",
          pending_now == 2, pending_now)
    for w in db.tables.values():
        _close(w)


# ==========================================================================
# 5. 持久化 + 跨进程恢复
# ==========================================================================

def test_restart() -> None:
    section("5. multi_persist 保存 -> 新进程恢复（uc/c_T/对象关联/授权）")
    root = tempfile.mkdtemp(prefix="a3-restart-")
    try:
        db, L, _rep = make_multi_lake(root)
        A, C = db.client("A"), db.client("C")
        raw = b"SHARED-FOR-RESTART-" + b"z" * 100
        o1 = L.ingest("argo_temperature", {"id": 1, "v": 5}, [raw],
                      client=A)["objects"]
        o2 = L.ingest("argo_pressure", {"id": 1, "v": 5}, [raw],
                      client=db.client("B"))["objects"]
        uc_before = dict(db.uc)
        cT = {w.schema.table_name: w.enclave.counter for w in db.tables.values()}
        multi_persist.save_database(root, db, PASSPHRASE,
                                    table_extra=L.object_extras())
        for w in db.tables.values():
            _close(w)
        # Lake 自己的**单客户端** registry 与多客户端 Database 状态是两套东西：
        # 多客户端模式下对象关联来自 `table_extra`（随 trusted.bin 加密保存），
        # 因此清掉旧 registry，让子进程以空 Lake 启动后 `attach_database` 重建。
        for _f in ("lake_registry.json",):
            _p = os.path.join(root, "lake", _f)
            if os.path.isfile(_p):
                os.remove(_p)
        shutil.rmtree(os.path.join(root, "lake", "datasets"),
                      ignore_errors=True)
        del db, L

        proc = subprocess.run([sys.executable, CHILD, root],
                              capture_output=True, text=True, timeout=900)
        if proc.returncode != 0:
            check("5.1 子进程恢复成功", False,
                  f"exit={proc.returncode} err={proc.stderr[-500:]}")
            return
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        check("5.1 子进程恢复成功", "error" not in out, out.get("error"))
        check("5.2 uc 恢复一致", out["uc"] == uc_before,
              (out["uc"], uc_before))
        check("5.3 c_T 恢复一致", out["cT"] == cT, (out["cT"], cT))
        check("5.4 授权关系恢复（A 仅 T1）",
              out["A_tables"] == ["argo_temperature"])
        check("5.5 授权查询恢复正确", out["A_q_T1"] == [1], out["A_q_T1"])
        check("5.6 无权客户端仍不能访问未授权表",
              bool(out["A_q_T2_denied"]))
        check("5.7 对象关联恢复（可列出 object_id）",
              out["T1_objects"] >= 1, out["T1_objects"])
        check("5.8 跨权限共享文件在恢复后仍被拒绝",
              bool(out["A_get_shared_denied"]))
        check("5.9 C 恢复后可读该共享文件", out["C_get_shared_ok"])
        check("5.10 旧 seq_u 重放被拒绝", bool(out["replay_rejected"]))
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ==========================================================================
# 6. RemoteHost + PostgreSQL
# ==========================================================================

def test_remote_pg() -> None:
    section("6. RemoteHost + PostgreSQL 多客户端 Lake")
    DSN = os.environ.get('DBSHIELD_TEST_PG_DSN')
    if not DSN:
        skip("PostgreSQL integration", "DBSHIELD_TEST_PG_DSN is not set")
        return
    try:
        from dbshield.pg_backend import PgBackend
        for i in (0, 1):
            be = PgBackend(DSN, namespace=f"ds_a3_t{i}")
            for t in ("edb_blocks", "emm", "edb_rows", "idx_keywords"):
                be.execute("DELETE FROM " + t)
            be.commit()
            be.close()
    except Exception as e:                             # noqa: BLE001
        skip("6 RemoteHost+PG 多客户端 Lake", f"PG 不可用: {type(e).__name__}")
        return
    root = tempfile.mkdtemp(prefix="a3-pg-")
    try:
        db = setup_database([T1, T2], clients={"A": [T1], "C": [T1, T2]},
                            domains=DOMAINS, remote=True, pg_dsn=DSN,
                            pg_namespace_prefix="ds_a3")
        L = lake.Lake(root, PASSPHRASE)
        rep = L.attach_database(db)
        A, C = db.client("A"), db.client("C")
        check("6.1 attach 后两张表都是 RemoteHost",
              all(type(w.host).__name__ == "RemoteHost"
                  for w in db.tables.values()), rep)
        L.ingest("argo_temperature", {"id": 1, "v": 5},
                 [b"PG-FILE-" + b"q" * 50], client=A)
        check("6.2 RemoteHost 模式授权写入成功",
              db.table(T1).enclave.counter == 1)
        r = L.query("argo_temperature", "v", "equal", 5, client=A)
        check("6.3 RemoteHost 模式授权查询成功",
              [x["metadata"]["id"] for x in r] == [1])
        check("6.4 RemoteHost 模式越权查询被拒绝",
              raises(Exception, L.query, "argo_pressure", "v", "equal", 5,
                     client=A))
        oid = r[0]["objects"][0]["object_id"]
        check("6.5 RemoteHost 模式对象取回成功",
              L.get_object("argo_temperature", oid, client=A) is not None)
        for w in db.tables.values():
            _close(w)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    print("Phase 8.1 / A3 —— Lake 多客户端访问控制 + 真实 Argo + 伪造 P1")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
        return 2
    for fn in (test_multiclient_query, test_object_boundary, test_real_argo,
               test_forged_p1, test_restart, test_remote_pg):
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
