"""A2 子进程：在**全新 Python 进程**中恢复多表多客户端 Database 并验证。

由 `project/tests/test_phase81_multiclient_persist.py` 通过 subprocess 调用。
输出一行 JSON 到 stdout（便于父进程断言），失败时非零退出。
"""
import json
import os
import sys

# 从脚本自身位置推导仓库根（跨平台：Windows / WSL2 均可）
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
_CANDIDATES = [os.path.join(_REPO, "project"), _REPO]
# `coincurve` 是原生扩展：WSL2 在 venv 里，Windows 在 `.vendor/`。
# **不能无条件加 `.vendor`** —— Linux 上它会遮蔽 venv 的原生 coincurve
# （`.vendor` 里是 Windows 版二进制），导致 `import coincurve` 失败。
try:
    import coincurve  # noqa: F401
except Exception:                                  # noqa: BLE001
    _CANDIDATES.append(os.path.join(_REPO, ".vendor"))
for _p in _CANDIDATES:
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lake.multi_persist import load_database

PASS = b"phase81-persist-passphrase"


def main() -> int:
    root = sys.argv[1]
    out = {}
    db = load_database(root, PASS)
    if db is None:
        print(json.dumps({"error": "load_database returned None"}))
        return 2

    out["uc"] = dict(db.uc)
    out["clients"] = sorted(db.clients)
    out["tables"] = sorted(w.schema.table_name for w in db.tables.values())
    out["c_T"] = {w.schema.table_name: w.enclave.counter
                  for w in db.tables.values()}
    out["seq_holders"] = {cid: h[0] for cid, h in db._seq_holders.items()}

    A = db.client("A")
    B = db.client("B")
    C = db.client("C")
    out["A_tables"] = A.authorized_table_names
    out["B_tables"] = B.authorized_table_names
    out["C_tables"] = sorted(C.authorized_table_names)

    # 授权查询：恢复后仍可用
    out["A_query_T1"] = [r["id"] for r in
                         A.query_equal("argo_temperature", "id", 2)]
    try:
        A.query_equal("argo_pressure", "id", 2)
        out["A_query_T2_denied"] = False
    except Exception as e:                             # noqa: BLE001
        out["A_query_T2_denied"] = True
        out["A_query_T2_err"] = type(e).__name__
    out["B_query_T2"] = [r["id"] for r in
                         B.query_equal("argo_pressure", "id", 2)]

    # 重放恢复前用过的 seq（uc[cid] 就是最后已接受的 seq）
    from dbshield.p1p2 import StaleSeqError
    w = db.table("argo_temperature")
    try:
        w.enclave.check_client_sequence("A", db.uc["A"], operation="query")
        out["replay_rejected"] = False
    except StaleSeqError:
        out["replay_rejected"] = True
    except Exception as e:                             # noqa: BLE001
        out["replay_rejected"] = False
        out["replay_err"] = type(e).__name__

    # 继续写入 + 查询（seq 从 uc 接续）
    before = w.enclave.counter
    A.insert("argo_temperature", [{"id": 900, "age": 30, "score": 77}])
    out["cT_after_insert"] = w.enclave.counter
    out["cT_delta"] = w.enclave.counter - before
    out["new_record_found"] = [r["id"] for r in
                               A.query_equal("argo_temperature", "id", 900)]

    for tw in db.tables.values():
        try:
            tw.host.close()
        except Exception:                              # noqa: BLE001
            pass
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
