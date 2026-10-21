"""2026-10-20 协议整改验收：S4（嵌套 K0 残留）+ S5（wire 可逆节点标签）

论文依据
--------
Alg 1 l.21  `Send st = (uc, Σ, cr, sk|DB) to the enclave`  —— **K0 不在 st 中**
Alg 3 l.17  `ck^eta_c ← F̂2.Cons(k^eta, {1,...,c})`         —— qtk 只含受限能力与 c
            eta 已进入 `k^eta = F(K1, f_T||eta)`，论文不发放 η 本身。

对应方案：`review/plans/2026-10-20-protocol-remediation.md` S4 / S5；
验收矩阵 V1（状态所有权）/ V4（Host 实际视图）。

本文件只做验收，不新增任何协议步骤或秘密状态。
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from typing import Any, Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
_CAND = [os.path.join(_REPO, "project"), _REPO]
try:
    import coincurve  # noqa: F401
except Exception:                                      # noqa: BLE001
    _CAND.append(os.path.join(_REPO, ".vendor"))
for _p in _CAND:
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield.codec import encode_id
from dbshield.domain import AttributeDomain
from dbshield.multiclient import setup_database
from dbshield.roles import Schema
from dbshield.split import _cap_from_wire, _cap_to_wire, _token_to_wire

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

T1 = Schema(table_name="remed_one", columns=("id", "v"), primary_key="id")
T2 = Schema(table_name="remed_two", columns=("id", "v"), primary_key="id")
DOM = {"id": AttributeDomain(column="id", lo=0, hi=(1 << 12) - 1, indexed=True),
       "v": AttributeDomain(column="v", lo=0, hi=15, indexed=True)}


def check(name: str, cond: bool, detail: Any = "") -> None:
    if cond:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, str(detail)))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail != "" else ""))


def section(t: str) -> None:
    print()
    print("=" * 76)
    print(t)
    print("=" * 76)


def build():
    db = setup_database([T1, T2], clients={"A": [T1], "C": [T1, T2]},
                        domains=DOM)
    return db


def _close(w) -> None:
    c = getattr(w.host, "close", None)
    if c:
        try:
            c()
        except Exception:                              # noqa: BLE001
            pass


# --------------------------------------------------------------------------
# V1 / S4：嵌套对象图中的 K0
# --------------------------------------------------------------------------

def _scan_for_attr(obj: Any, want: str, *, max_depth: int = 6,
                   _seen=None) -> List[Any]:
    """有界递归扫描对象图里名为 `want` 的属性值（dataclass/dict/tuple/list）。"""
    if _seen is None:
        _seen = set()
    out: List[Any] = []
    if max_depth < 0 or id(obj) in _seen:
        return out
    _seen.add(id(obj))
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == want:
                out.append(v)
            out.extend(_scan_for_attr(v, want, max_depth=max_depth - 1,
                                      _seen=_seen))
        return out
    if isinstance(obj, (list, tuple, set, frozenset)):
        for v in obj:
            out.extend(_scan_for_attr(v, want, max_depth=max_depth - 1,
                                      _seen=_seen))
        return out
    if hasattr(obj, "__dict__") or hasattr(type(obj), "__dataclass_fields__"):
        names = (getattr(type(obj), "__dataclass_fields__", None)
                 or getattr(obj, "__dict__", {}))
        for k in list(names):
            try:
                v = getattr(obj, k)
            except Exception:                          # noqa: BLE001
                continue
            if k == want:
                out.append(v)
            out.extend(_scan_for_attr(v, want, max_depth=max_depth - 1,
                                      _seen=_seen))
    return out


def test_s4_nested_k0() -> None:
    section("S4 / V1：Enclave 对象图中不存在真实 K0（论文 Alg 1 l.21）")
    db = build()
    w = db.table(T1)
    secret = w.enclave._st

    check("S4-1 外层 SecretState.K0 为空", secret.K0 == b"", secret.K0)
    check("S4-2 嵌套 keys.K0 为空（本项此前实测为 32B）",
          secret.keys.K0 == b"", len(secret.keys.K0))

    found = _scan_for_attr(secret, "K0")
    nonempty = [v for v in found if isinstance(v, (bytes, bytearray)) and len(v)]
    check("S4-3 有界对象图中所有 K0 属性均为空", not nonempty,
          [(len(v), type(v).__name__) for v in nonempty])

    # 功能不回归：清空 keys.K0 后，索引派生仍依赖可信 f（而非 K0）
    A = db.client("A")
    A.insert("remed_one", [{"id": 1, "v": 5}])
    rows = A.query_equal("remed_one", "v", 5)
    check("S4-4 清空嵌套 K0 后写入/查询仍正确",
          [r["id"] for r in rows] == [1], rows)
    check("S4-5 Enclave 不保留额外可信 f_T 表",
          not hasattr(secret, "trusted_f_by_table"))
    _close(w)
    _close(db.table(T2))


# --------------------------------------------------------------------------
# V4 / S5：Host wire 不含可逆 BRC 节点标签
# --------------------------------------------------------------------------

def test_s5_wire_no_node_label() -> None:
    section("S5 / V4：F2 能力 wire 不含可逆 BRC 节点标签（论文 Alg 3 l.17）")
    db = build()
    A = db.client("A")
    A.insert("remed_one", [{"id": 1, "v": 5}, {"id": 2, "v": 7}])
    w = db.table(T1)

    view = A._views[T1.table_id]
    f = view._f1.eval_constrained(view._k_C, T1.table_id, view._registry)
    token = w.enclave.issue_range_token("v", 5, 7, f=f)
    check("S5-0 令牌确实含受限能力", len(token.capabilities) > 0,
          len(token.capabilities))

    wire = [_cap_to_wire(c) for c in token.capabilities]
    check("S5-1 能力 wire 中没有 node_label 字段",
          all("node_label" not in d for d in wire),
          [sorted(d) for d in wire])

    blob = json.dumps(wire).lower()
    # 精确断言：wire 字典的键集合必须恰好是论文 Alg 3 l.17 所需的
    # `ck`（受限能力）+ `c`（轮次上界）+ `domain_size`（实例化参数）。
    # 注意：**不能**用 `'"4e' in blob` 之类前缀搜索 —— 随机种子/能力字节
    # 恰好以 4e 开头会造成假阳性（本检查初版即因此误报）。
    # 真正的"可逆标签"判据由 S5-3 的逐字段穷举解码完成。
    allowed = {"ck", "c", "domain_size"}
    check("S5-2 能力 wire 键集合恰为 {ck, c, domain_size}",
          all(set(d) == allowed for d in wire),
          [sorted(d) for d in wire])
    check("S5-2b wire 中无 node_label / keyword 字段名",
          not any(k in blob for k in ('node_label', 'keyword')), blob[:100])
    # 【区分】`ck.nodes` 是 GGM 受限子树的**计数器空间**节点（lo/hi/seed），
    # 是论文 Alg 3 l.17 受限能力本身的组成部分，属**合法必需约束**；
    # 方案 S5 明确要求"不能因误删合法约束"。它不含数据值域/BRC 节点标签。
    check("S5-2c ck.nodes 仅含计数器空间 (lo,hi,seed)，不含 kind=N 标签",
          all(len(n) == 3 and isinstance(n[0], int) and isinstance(n[1], int)
              and isinstance(n[2], str)
              for d in wire for n in d["ck"]["nodes"]))

    # 逐字段尝试解码为 encode_id("N", col_id, lo, hi)：必须一个都不命中
    cid = w.schema.column_id("v")
    leaked = []
    for d in wire:
        stack = [d]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
            elif isinstance(cur, str):
                try:
                    raw = bytes.fromhex(cur)
                except ValueError:
                    continue
                for lo in range(16):
                    for hi in range(lo, 16):
                        if raw == encode_id("N", cid, lo, hi):
                            leaked.append((lo, hi))
    check("S5-3 wire 中没有任何字段能解码为 (列, lo, hi) 节点标签",
          not leaked, leaked[:4])

    # 受限语义必须保留：去掉标签后 patch=1..c 可求、c+1 不可求
    F2 = w.enclave._st.f2
    cap = token.capabilities[0]
    ok_hist = all(F2.eval_constrained(cap, j) is not None
                  for j in range(1, cap.c + 1))
    check("S5-4 去掉标签后历史轮次仍可求值（未误删合法约束）", ok_hist)
    check("S5-5 未来轮次仍然算不出（受限语义未退化）",
          F2.eval_constrained(cap, cap.c + 1) is None)

    # wire 往返仍然可用（Host 侧重建能力并求值）
    # 跨进程时 Host 的 F2 是**新实例**，按 split.py 的既定语义把能力绑到
    # Host 侧实例 id（能力内容未变；已由可信 Enclave 授权下发）。
    rt = _cap_from_wire(_cap_to_wire(cap), instance_token=id(F2))
    check("S5-6 wire 往返后能力可求值且 c 不变",
          F2.eval_constrained(rt, 1) is not None and rt.c == cap.c)

    # 完整 token wire 也不含 nodes / keywords 之外的诊断字段
    tw = _token_to_wire(token)
    check("S5-7 token wire 不含 nodes 字段", "nodes" not in tw, sorted(tw))
    _close(w)
    _close(db.table(T2))


def main() -> int:
    print("2026-10-20 协议整改验收：S4 + S5")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend NOT AVAILABLE: {e}")
        return 2
    for fn in (test_s4_nested_k0, test_s5_wire_no_node_label):
        try:
            fn()
        except Exception as _e:                        # noqa: BLE001
            print(f"  ERROR in {fn.__name__}: {type(_e).__name__}: {_e}")
            traceback.print_exc()
            FAILED.append((fn.__name__, f"{type(_e).__name__}: {_e}"))
    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed")
    for n, d in FAILED:
        print(f"  FAILED: {n} <- {d}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
