"""A3 子进程：在**全新 Python 进程**恢复多客户端 Database + Lake 对象关联并验证。

由 `test_phase81_a3_lake_multiclient.py` 通过 subprocess 调用。
输出一行 JSON；失败时非零退出。
"""
import json
import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
_CAND = [os.path.join(_REPO, "project"), _REPO]
try:
    import coincurve  # noqa: F401
except Exception:                                      # noqa: BLE001
    _CAND.append(os.path.join(_REPO, ".vendor"))
for _p in _CAND:
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lake
from dbshield.p1p2 import StaleSeqError
from lake import multi_persist

PASS = b"phase81-a3-lake-pass"


def main() -> int:
    root = sys.argv[1]
    out = {}
    loaded = multi_persist.load_database(root, PASS, return_extras=True)
    if loaded is None:
        print(json.dumps({"error": "load_database returned None"}))
        return 2
    db, extras = loaded
    L = lake.Lake(os.path.join(root, "lake"), PASS)
    L.attach_database(db, extras=extras)

    out["uc"] = dict(db.uc)
    out["cT"] = {w.schema.table_name: w.enclave.counter
                 for w in db.tables.values()}
    A = db.client("A")
    C = db.client("C")
    out["A_tables"] = A.authorized_table_names

    out["A_q_T1"] = sorted(x["metadata"]["id"] for x in
                           L.query("argo_temperature", "v", "equal", 5,
                                   client=A))
    try:
        L.query("argo_pressure", "v", "equal", 5, client=A)
        out["A_q_T2_denied"] = False
    except Exception as e:                             # noqa: BLE001
        out["A_q_T2_denied"] = True
        out["A_q_T2_err"] = type(e).__name__

    ds = L.datasets["argo_temperature"]
    rows=L.query('argo_temperature','v','=',5,client=C)
    objs = [h for row in rows for h in row['objects']]
    out["T1_objects"] = len(objs)

    if objs:
        oid = objs[0]['object_id']
        try:
            L.get_object("argo_temperature", oid, client=A)
            out["A_get_shared_denied"] = False
        except lake.ObjectAccessDenied:
            out["A_get_shared_denied"] = True
        except Exception as e:                          # noqa: BLE001
            out["A_get_shared_denied"] = False
            out["A_get_err"] = type(e).__name__
        try:
            data = L.get_object("argo_temperature", oid, client=C)
            out["C_get_shared_ok"] = bool(data)
        except Exception as e:                          # noqa: BLE001
            out["C_get_shared_ok"] = False
            out["C_get_err"] = type(e).__name__

    # 旧 seq 重放
    w = db.table("argo_temperature")
    try:
        w.enclave.check_client_sequence("A", db.uc["A"], operation="query")
        out["replay_rejected"] = False
    except StaleSeqError:
        out["replay_rejected"] = True
    except Exception as e:                              # noqa: BLE001
        out["replay_rejected"] = False
        out["replay_err"] = type(e).__name__

    for tw in db.tables.values():
        c = getattr(tw.host, "close", None)
        if c is not None:
            try:
                c()
            except Exception:                           # noqa: BLE001
                pass
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
