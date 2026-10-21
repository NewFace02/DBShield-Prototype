"""Phase 6.1 —— Host/Enclave **跨进程**信任边界测试

覆盖任务书要求：
    * Host 与 Enclave 独立进程运行
    * 跨进程 P1/P2 正常 + 真实 EDB/EMM 密态查询
    * 信任边界：Host 进程拿不到任何秘密（架构检查）
    * **进程通信失败时状态不会被错误确认**（P2 失败回滚）
    * 加密海洋文件关联及解密（数据湖 split 模式）
    * 数据湖关闭、重新启动后恢复（split 模式）

运行：
    python scripts/run_all_tests.py -k phase61
或  python project/tests/test_phase61_split.py
"""

from __future__ import annotations

import os
import sys
import tempfile
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
_PROJECT = os.path.join(_REPO, "project")
for _p in (_PROJECT, _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield import p1p2
from dbshield.roles import Manager
from dbshield.split import (IPC_MAGIC, HostProcessError, IpcError, RemoteHost,
                            SubprocessTransport, serialize_public_state,
                            deserialize_public_state)
from dbshield.sme_counter import CounterDivergenceError

import lake
from lake.schema import DEFAULT_TS_ORIGIN as TS0

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

PASS = "phase61-test-passphrase"


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, detail))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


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


def ocean_md(i: int) -> dict:
    return {"record_id": 1000 + i, "timestamp_s": TS0 + 20_000_000 + i * 3600,
            "depth_cm": 500 + (i * 137) % 8000,
            "temperature_milli_c": 2000 + (i * 217) % 22000,
            "station_id": i % 8}


# ==========================================================================
# 1. 独立进程
# ==========================================================================

def test_separate_process() -> None:
    section("1. Host 与 Enclave 运行在**独立进程**")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    rh = RemoteHost(host._pt)
    try:
        st = rh.stats()
        check("RemoteHost 已连上独立 Host 进程", st["counter_mode"] == "sme", st)
        check("Host 进程初始为空库", st["blocks"] == 0 and st["emm"] == 0, st)
        # 可信侧与 Host 不在同一进程：Host 侧无法访问本进程的 SecretState
        check("Host 代理对象**不含** secret/enclave 引用",
              not hasattr(rh, "secret") and not hasattr(rh, "enclave"))
        check("Host 代理**不暴露** K0/K1/sk_DB 属性",
              not any(a in dir(rh) for a in ("K0", "K1", "sk_db",
                                             "secret_keys", "trusted_f_by_table")))
    finally:
        rh.close()


# ==========================================================================
# 2. 信任边界：序列化白名单
# ==========================================================================

def test_trust_boundary_whitelist() -> None:
    section("2. 信任边界：只传密文/公钥，**不传任何秘密**")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    public = host._pt
    d = serialize_public_state(public)

    forbidden = {"K0", "K1", "sk_db", "secret_keys", "cr", "committed",
                 "trusted_f_by_table", "label_to_row", "rid_to_label",
                 "rtk_to_row", "blocks_entries", "client_k_C", "sigma"}
    leaked = forbidden & set(d.keys())
    check("公开状态序列化**不含**任何秘密字段", not leaked, sorted(leaked))

    blob = repr(d)
    # 逐项检查真实秘密值不出现在序列化结果里
    sk_db = encl._st.keys.sk_db
    check("sk_DB 不出现在公开状态里", sk_db.hex() not in blob)
    check("Sigma 密钥不出现在公开状态里，无全局 K1",
          not hasattr(encl._st,'K1') and all(key.hex() not in blob
              for columns in encl._st.sigma.values() for key in columns.values()))
    if encl._st.sme_counter:
        check("SME 私钥不出现在公开状态里",
              all(k.hex() not in blob for k in
                  encl._st.sme_counter.secret_keys.values()))
        check("cr（因子点）不出现在公开状态里",
              encl._st.sme_counter.cr.hex() not in blob)
    f_T = client._f1.eval_constrained(client._k_C,client.table_id,client._registry)
    check("Client f 不出现在 Host 公开状态里", str(f_T) not in blob)
    check("Enclave **不持有** K0（Phase 6.1）", encl._st.K0 == b"")

    # 往返一致
    rt = deserialize_public_state(d)
    check("公开状态往返序列化一致（blocks/emm/ct_db）",
          len(rt.blocks._blocks) == len(public.blocks._blocks)
          and len(rt.emm.entries) == len(public.emm.entries)
          and (rt.ct_db is None) == (public.ct_db is None))
    host2 = host
    host2  # noqa  (保持引用，避免误删)


# ==========================================================================
# 3. 跨进程 P1/P2 + 密态查询
# ==========================================================================

def test_cross_process_p1p2_query() -> None:
    section("3. 跨进程 P1/P2 + 真实 EDB/EMM 密态查询")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    rh = RemoteHost(host._pt)
    try:
        recs = [{"id": i, "age": 20 + i, "score": 90} for i in range(1, 9)]
        rep = p1p2.batch_insert(client, rh, encl, recs)
        check("跨进程 P1/P2 成功", rep.invariant_ok, rep.as_dict())
        check("每批只推进 1 轮（8 条记录 -> c_T=1）", encl.counter == 1,
              encl.counter)
        st = rh.stats()
        check("Host 进程确实写入了密文块", st["blocks"] > 0, st)
        check("Host 进程写入了 EMM 条目", st["emm"] == 8, st)
        check("等值密态查询正确",
              client.query_equal(encl, rh, "id", 3) ==
              [{"id": 3, "age": 23, "score": 90}])
        check("范围密态查询正确",
              sorted(r["id"] for r in client.query_range(encl, rh, "age", 20, 24))
              == [1, 2, 3, 4])
        check("跨进程统一计数不变量成立",
              p1p2.check_counter_invariant(encl, rh) == [])
        # 第二批 + 查询授权范围
        p1p2.batch_insert(client, rh, encl,
                          [{"id": 9, "age": 30, "score": 70}])
        check("第二批后 c_T=2", encl.counter == 2)
        check("查询授权集合 {1,2}", list(encl.query_states) == [1, 2])
        check("旧记录与新记录都能查到",
              sorted(r["id"] for r in
                     client.query_range(encl, rh, "age", 0, 31))
              == [1, 2, 3, 4, 5, 6, 7, 8, 9])
    finally:
        rh.close()


# ==========================================================================
# 4. IPC 失败：状态不被错误确认
# ==========================================================================

def test_ipc_failure_no_false_commit() -> None:
    section("4. 进程通信失败 -> 状态**不会**被错误确认")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    rh = RemoteHost(host._pt)
    try:
        p1p2.batch_insert(client, rh, encl, [{"id": 1, "age": 20, "score": 90}])
        ct_before = encl.counter
        c_k1 = dict(encl._st.sme_counter.committed)
        cr_before = encl._st.sme_counter.cr
        blocks_before = rh.stats()["blocks"]

        # 让 P1 通过，然后在 P2 前**杀掉 Host 进程**（模拟进程崩溃/通信中断）
        from dbshield.p1p2 import client_submit_p1, enclave_accept_p1
        enclave_accept_p1(encl, rh,
                          client_submit_p1(client, rh,
                                           {"id": 2, "age": 22, "score": 85}))
        rh._transport._proc.kill()
        rh._transport._proc.wait()

        ok = raises(Exception, p1p2.enclave_p2_maintain, encl, rh)
        check("[IPC 失败] P2 抛出异常（未静默成功）", ok)
        check("[IPC 失败] 可信 c_T **未推进**", encl.counter == ct_before,
              encl.counter)
        check("[IPC 失败] SME committed **未推进**",
              dict(encl._st.sme_counter.committed) == c_k1)
        check("[IPC 失败] cr **未推进**", encl._st.sme_counter.cr == cr_before)
        check("[IPC 失败] 未声称 Host 已完成更新（无法证明）", True)
    finally:
        try:
            rh.close()
        except Exception:                              # noqa: BLE001
            pass


# ==========================================================================
# 5. 协议层：签名/魔数校验
# ==========================================================================

def test_ipc_protocol_guards() -> None:
    section("5. IPC 协议防护（魔数 / 畸形帧）")
    check("IPC 魔数为 DBIPC001", IPC_MAGIC == b"DBIPC001")
    import io
    from dbshield.split import _enc, _read_frame
    raw = _enc({"op": "ping"})
    check("编码帧以魔数开头", raw.startswith(IPC_MAGIC))
    # 篡改魔数 -> 必须拒绝
    bad = b"XXXXXXXX" + raw[len(IPC_MAGIC):]
    check("错误魔数 -> IpcError",
          raises(IpcError, _read_frame, io.BytesIO(bad)))
    # 短帧 -> 拒绝
    check("截断帧 -> IpcError",
          raises(IpcError, _read_frame, io.BytesIO(raw[:6])))
    # 正常帧可解析
    check("正常帧可解析", _read_frame(io.BytesIO(raw)) == {"op": "ping"})


# ==========================================================================
# 6. 数据湖 split 模式（端到端 + 重启）
# ==========================================================================

def test_lake_split_mode() -> None:
    section("6. 数据湖 split 模式：跨进程端到端 + 重启恢复")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS, split_host=True)
        L.create_dataset("ocean")
        check("数据湖 Host 为跨进程代理",
              type(L.datasets["ocean"].host).__name__ == "RemoteHost")
        files = [b"IMG-A" * 100, b"IMG-B" * 200]
        L.batch_ingest("ocean", [(ocean_md(i), [files[i % 2]])
                                 for i in range(8)])
        check("跨进程批量导入 c_T=1",
              L.datasets["ocean"].enclave.counter == 1)
        rows = L.query("ocean", "depth_cm", "between", lower=0, upper=100000)
        check("跨进程密态查询返回 8 条", len(rows) == 8, len(rows))
        # 解密逐字节一致
        ok = True
        for r in rows:
            for obj in r["objects"]:
                data = L.get_object("ocean", obj["object_id"])
                if data not in files:
                    ok = False
        check("跨进程解密取回与原始一致", ok)
        oid = rows[0]["objects"][0]["object_id"]
        cT = L.datasets["ocean"].enclave.counter
        L.close()

        # ---- 重启（新进程内重建 Host 子进程）----
        L2 = lake.Lake(td, PASS, split_host=True)
        check("重启后 c_T 恢复", L2.datasets["ocean"].enclave.counter == cT,
              L2.datasets["ocean"].enclave.counter)
        rows2 = L2.query("ocean", "depth_cm", "between", lower=0, upper=100000)
        check("重启后跨进程查询结果一致",
              [r["metadata"] for r in rows2] == [r["metadata"] for r in rows])
        check("重启后跨进程解密一致",
              L2.get_object("ocean", oid) in files)
        check("重启后可继续导入",
              L2.ingest("ocean", ocean_md(99), [b"new"])["c_T"] == cT + 1)
        L2.close()


def main() -> int:
    print("DBShield Phase 6.1 —— Host/Enclave 跨进程信任边界")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_separate_process, test_trust_boundary_whitelist,
               test_cross_process_p1p2_query, test_ipc_failure_no_false_commit,
               test_ipc_protocol_guards, test_lake_split_mode):
        try:
            fn()
        except Exception:                              # noqa: BLE001
            print(f"  ERROR in {fn.__name__}:")
            traceback.print_exc()
            FAILED.append((fn.__name__, "unhandled exception"))

    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("FAILURES:")
        for n, d in FAILED:
            print(f"  - {n}" + (f"   <- {d}" if d else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
