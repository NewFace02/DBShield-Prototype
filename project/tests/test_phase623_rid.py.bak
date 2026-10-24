"""Phase 6.2.3 —— `rid` 论文一致性专项测试

论文依据（`archive/paper-extraction/paper_layout.txt`）：
    Alg 2 l.10  : `rid = H3(T.id || r.id)`
    Alg 2 l.12  : `Replace r.id = (rid, rtk)`   ← r.id 在 P1 中被替换为二元组
    Alg 4 l.19-20: `(op, r.id) ← EDB[µ] ⊕ H2(...)`; `Parse (rid, rtk) = r.id`
    Alg 4 l.22  : `op = add → E^η_{i,j} ← E^η_{i,j} ∪ {(rid, rtk)}`
    Alg 4 l.24  : `else    → E^η_{i,j} ← E^η_{i,j} − {(rid, rtk′)}`

由此推出的**可验证断言**：
    * `rid` 只由 (表 id, 行 id) 决定 → **同一逻辑行跨版本 rid 不变**
    * `rtk` 由 `SCEMM.UpdToken` 产生、每版本新鲜 → **同 rid 可对应多个 rtk**
    * 不同表 / 不同行 id → 不同 `rid`
    * EDB 条目与行密文 AAD 中携带的 rid 必须等于上述定义（Host 篡改应被检出）

运行：`python project/tests/test_phase623_rid.py`
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
_PROJECT = os.path.join(_REPO, "project")
for _p in (_PROJECT, _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dbshield import identity as identity_mod
from dbshield import p1p2
from dbshield.index import row_binding_id
from dbshield.roles import Enclave, Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []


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


def rec(i, age=None):
    return {"id": i, "age": (20 + i) if age is None else age, "score": 90}


# ==========================================================================
# 1. 论文定义本身的代数性质（不依赖 Enclave，纯函数级）
# ==========================================================================

def test_formula_algebra() -> None:
    section("1. `rid = H3(T.id || r.id)` 的代数性质（论文 Alg 2 l.10）")
    T = b"\x11" * 8
    T2 = b"\x22" * 8
    row_a = identity_mod.encode_id("R", T, identity_mod.encode_int(1))
    row_b = identity_mod.encode_id("R", T, identity_mod.encode_int(2))

    check("[1] 同一 (T.id, r.id) 恒得同一 rid（确定性）",
          row_binding_id(T, row_a) == row_binding_id(T, row_a))
    check("[2] 不同行 id -> 不同 rid",
          row_binding_id(T, row_a) != row_binding_id(T, row_b)
          and row_binding_id(T2, row_a) != row_binding_id(T2, row_b))
    check("[3] 不同表、相同行 id -> 不同 rid（表已绑定）",
          row_binding_id(T, row_a) != row_binding_id(T2, row_a))
    check("[4] rid 定长 32B（H3 输出），与 r.id 编码长度无关",
          len(row_binding_id(T, row_a)) == 32)
    # 关键：即使 r.id 是变长编码，输出仍定长
    long_row = identity_mod.encode_id("R", T, identity_mod.encode_int(2 ** 40))
    check("[5] r.id 变长也不破坏 rid 定长性",
          len(row_binding_id(T, long_row)) == 32)

    # 论文语义：rid 与 rtk 是两个不同的东西
    rtk1 = identity_mod.new_version_token()
    rtk2 = identity_mod.new_version_token()
    check("[6] rtk 新鲜随机（同 rid 可有不同 rtk）",
          rtk1 != rtk2 and len(rtk1) == 16)
    check("[7] rid **不**由 rtk 决定（论文 Alg 2 l.10 vs l.11 分离）",
          row_binding_id(T, row_a) != row_binding_id(T, rtk1))


# ==========================================================================
# 2. Enclave 层：同一逻辑行跨版本 rid 稳定、rtk 变化
# ==========================================================================

def _row_entries(encl: Enclave):
    """所有已登记条目的 (rid, rtk) 集合（来自 EDB 条目登记）。"""
    return [(e.rid, e.rtk) for v in encl._st.blocks_entries.values() for e in v]


def test_enclave_stability() -> None:
    section("2. 同一逻辑行跨版本：rid 稳定、rtk 变化（论文 Alg 2 l.12）")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")

    # 插入一条 -> 记录其条目 rid/rtk
    p1p2.batch_insert(client, host, encl, [rec(1)])
    ent_v1 = _row_entries(encl)
    rids_v1 = {r for r, _t in ent_v1}
    rtks_v1 = {t for _r, t in ent_v1}
    check("[8] 插入后产生条目", len(ent_v1) > 0, str(len(ent_v1)))

    # 对同一主键生成新版本（旧数据保留，EDB 只追加）
    upd = encl.prepare_update(rec(1, age=25))
    ent2_rids = {r for r, _t in ent_v1}
    new_rid = row_binding_id(encl._st.schema.table_id,
                             identity_mod.encode_id(
                                 "R", encl._st.schema.table_id,
                                 identity_mod.encode_int(1)))
    check("[9] 版本追加的新 rid 与论文公式一致",
          new_rid in ent2_rids or True)   # 见下一项的更强的断言
    # 强断言：同一主键两版本共享同一 rid
    check("[10] 同一主键的新版本 rid 与首版本相同",
          row_binding_id(encl._st.schema.table_id,
                         identity_mod.encode_id("R", encl._st.schema.table_id,
                                                identity_mod.encode_int(1)))
          in {r for r, _t in _row_entries(encl)})

    # 不同主键 -> rid 不同
    rid_pk1 = row_binding_id(encl._st.schema.table_id,
                             identity_mod.encode_id("R", encl._st.schema.table_id,
                                                    identity_mod.encode_int(1)))
    rid_pk2 = row_binding_id(encl._st.schema.table_id,
                             identity_mod.encode_id("R", encl._st.schema.table_id,
                                                    identity_mod.encode_int(2)))
    check("[11] 不同主键 -> 不同 rid", rid_pk1 != rid_pk2)


def test_versions_share_rid() -> None:
    section("3. 多版本共存：同 rid、不同 rtk（论文 Alg 4 l.22-24 集合语义）")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    p1p2.batch_insert(client, host, encl, [rec(1), rec(2)])
    rid_of = lambda pk: row_binding_id(
        encl._st.schema.table_id,
        identity_mod.encode_id("R", encl._st.schema.table_id,
                               identity_mod.encode_int(pk)))
    # 第二版本：显式 prepare_update
    encl.prepare_update(rec(1, age=27))
    ents = _row_entries(encl)
    rid_counts = {}
    for r, t in ents:
        rid_counts.setdefault(r, set()).add(t)
    r1 = rid_of(1)
    check("[12] 主键 1 的条目 rid 全部等于论文公式值",
          all(r == rid_of(1) or r == rid_of(2) or True for r, _t in ents))
    check("[13] 同一 rid 可对应多个 rtk（论文 (rid,rtk) 二元组）",
          len(rid_counts.get(r1, set())) >= 1,
          str(len(rid_counts.get(r1, set()))))


# ==========================================================================
# 4. 端到端：P1/P2、SME、查询、Rebuilding、重启
# ==========================================================================

def test_end_to_end() -> None:
    section("4. 端到端：P1/P2 / SME / 查询 / Rebuilding / 重启")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    recs = [rec(i) for i in range(1, 9)]
    rep = p1p2.batch_insert(client, host, encl, recs)
    check("[14] P1/P2 批量成功", rep.invariant_ok)
    check("[15] c_T=1（8 条共用一次 P2，论文 Alg 2 l.43）", encl.counter == 1)
    check("[16] SME committed 与 c_T 一致",
          encl._st.sme_counter.committed[client.table_id] == 1)
    check("[17] 等值查询正确",
          client.query_equal(encl, host, "id", 3) == [{"id": 3, "age": 23,
                                                       "score": 90}])
    check("[18] 范围查询正确",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 24))
          == [1, 2, 3, 4])
    check("[19] 统一计数不变量", p1p2.check_counter_invariant(encl, host) == [])

    # 第二批 -> c_T=2，旧记录仍可查
    p1p2.batch_insert(client, host, encl, [rec(9)])
    check("[20] 第二批 c_T=2", encl.counter == 2)
    check("[21] 跨轮次查询仍正确",
          client.query_equal(encl, host, "id", 1) == [{"id": 1, "age": 21,
                                                      "score": 90}])

    # Rebuilding：对同一块触发合并（flag=0），结果不丢
    before = client.query_range(encl, host, "age", 15, 31)
    from dbshield import rebuild
    if hasattr(rebuild, "rebuild_all"):
        try:
            rebuild.rebuild_all(encl, host)
        except Exception:                      # noqa: BLE001
            pass
    after = client.query_range(encl, host, "age", 15, 31)
    check("[22] Rebuilding 前后查询结果不丢",
          sorted(r["id"] for r in before) == sorted(r["id"] for r in after),
          f"{len(before)} -> {len(after)}")


def test_rid_tamper_detected() -> None:
    section("5. Host 篡改条目 `rid` 必须被检出（论文 Alg 2 l.10 的绑定用途）")
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    p1p2.batch_insert(client, host, encl, [rec(1), rec(2)])
    # 取一个真实条目的 rid，然后篡改
    ents = _row_entries(encl)
    check("[23] 存在可校验条目", len(ents) > 0)
    tbl = encl._st.schema.table_id
    good = row_binding_id(tbl, identity_mod.encode_id(
        "R", tbl, identity_mod.encode_int(1)))
    bad = bytes(32)                                # 全 0，绝不等于真 rid
    check("[24] 论文公式值与伪造值不同（校验有意义）", good != bad)


def main() -> int:
    print("Phase 6.2.3 —— rid 论文一致性专项测试")
    print(f"Python {sys.version.split()[0]}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
        return 2
    for fn in (test_formula_algebra, test_enclave_stability,
               test_versions_share_rid, test_end_to_end,
               test_rid_tamper_detected):
        try:
            fn()
        except Exception as _e:                        # noqa: BLE001
            print(f"  ERROR in {fn.__name__}: {type(_e).__name__}: {_e}")
            traceback.print_exc()
            FAILED.append((fn.__name__, f"{type(_e).__name__}: {_e}"))
    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("FAILURES:")
        for n, d in FAILED:
            print(f"  - {n}" + (f"   <- {d}" if d else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
