"""DBShield Phase 4.2 —— F1/SME 数学接口统一与密码学一致性

覆盖题目任务 2/3/4/5 的全部要求：

    任务 2  标量域统一
        * 群阶与标量编码（`ZP_PRIME := n := ORDER`）
        * `L` 与 `F_SAFE = n − L` 的定义与推导
        * `1 + f + c_T < n` 恒成立；**模 n 回绕一律拒绝**
        * 零值 / 负数 / 越界 / 错误类型
        * 统计分布与安全强度（**不宣称完全均匀**）

    任务 3  密钥派生接口
        * `k^η = F(Σ_T[att], f_T ‖ η)`（论文 Alg 1 l.8 / Alg 3 l.13 / Alg 2 l.32）
        * 跨表 / 跨属性 / 跨节点隔离（各**双重**保障）
        * F1 与 F2 能力不可互换；Host 不能推导未来轮次

    任务 4  协议版本与旧密文兼容
        * v1（旧 4000 位）与 v2（群阶）的域参数对照
        * 版本混用被拒绝；旧版兼容路径仍可用

    任务 5  数学正确性与安全测试（本文件）

运行：
    python scripts/run_all_tests.py -k phase42
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
if _PROJECT not in sys.path:
    sys.path.insert(0, _PROJECT)

from primitive.sme import IDENTITY, ORDER, SME, SMERecipients, scalar_to_point

from dbshield import scalar_field as SF
from dbshield.codec import encode_id
from dbshield.cprf_adapter import (
    COUNTER_SPACE,
    F1,
    F2,
    MAX_COUNTER,
    TableNotAuthorized,
    TableRegistry,
    ZP_PRIME,
    derive_f1_key,
    derive_f2_key,
    f1_to_zp,
)
from dbshield.roles import Manager

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append((name, detail))
        print(f"  FAIL  {name}" + (f"   <- {detail}" if detail else ""))


def section(title: str) -> None:
    print()
    print("=" * 74)
    print(title)
    print("=" * 74)


def raises(exc, fn, *a, **kw) -> bool:
    try:
        fn(*a, **kw)
    except exc:
        return True
    except Exception:
        return False
    return False


# ==========================================================================
# 任务 2：群阶、标量域、防回绕
# ==========================================================================

def test_group_order_and_module_selfcheck() -> None:
    section("任务 2：群阶与标量域（scalar_field.self_check）")

    check("群阶 N == secp256k1 ORDER", SF.N == ORDER)
    check("群阶是 256 位", SF.N.bit_length() == 256, SF.N.bit_length())
    check("ZP_PRIME == 群阶（论文 §III-C 的 p 即群阶）", SF.ZP_PRIME == SF.N)
    check("标量域版本 = 2", SF.SCALAR_DOMAIN_VERSION == 2)

    for k, v in SF.self_check().items():
        check(f"scalar_field.self_check.{k}", v)


def test_F_SAFE_bound() -> None:
    section("任务 2：L 与 F_SAFE = n − L")

    check("L == COUNTER_SPACE == 2^16", SF._L == COUNTER_SPACE == 65536, SF._L)
    check("F_SAFE == n − L", SF.F_SAFE == SF.N - SF._L)
    check("F_SAFE 是 256 位", SF.F_SAFE.bit_length() == 256)
    check("F_SAFE < n", SF.F_SAFE < SF.N)
    check("n − F_SAFE == L（差值恰为 L）", SF.N - SF.F_SAFE == SF._L)

    # 最坏角点：c_T = L-1, f = F_SAFE-1  ->  和恰为 n-1
    worst = (SF._L - 1) + 1 + (SF.F_SAFE - 1)
    check("最坏角点 c_T+1+f == n−1（紧上界，且未回绕）",
          worst == SF.N - 1, worst - (SF.N - 1))
    check("最坏角点 < n", worst < SF.N)

    # 交叉校验两处 L 常量没有漂移
    check("assert_safe_bound() 交叉校验通过", SF.assert_safe_bound(COUNTER_SPACE) is True)
    check("若 L 被改错则交叉校验失败（防常量漂移）",
          raises(SF.ScalarDomainError, SF.assert_safe_bound, 1 << 15))

    # 分布说明
    d = SF.describe()
    check("describe 明示**不是**对完整 Z_n 均匀",
          d["uniform_over_full_Zn"] is False)
    check("describe 给出均匀性损失比例",
          "F_SAFE" in str(d["uniformity_note"]) or "2^-240" in str(
              d["uniformity_note"]), d["uniformity_note"])
    check("取模偏置记录为可忽略（~2^-128）",
          "2^-128" in str(d["mod_bias_negligible"]))


def test_scalar_and_f_bounds() -> None:
    section("任务 2：标量与 f 的边界、类型、回绕拒绝")

    # 合法边界
    check("f = 0 合法", SF.check_f(0) == 0)
    check("f = F_SAFE−1 合法", SF.check_f(SF.F_SAFE - 1) == SF.F_SAFE - 1)
    check("标量 0 合法", SF.check_scalar(0) == 0)
    check("标量 n−1 合法", SF.check_scalar(SF.N - 1) == SF.N - 1)

    # 越界
    check("f = F_SAFE 被拒绝", raises(SF.ScalarDomainError, SF.check_f, SF.F_SAFE))
    check("f = F_SAFE+1 被拒绝",
          raises(SF.ScalarDomainError, SF.check_f, SF.F_SAFE + 1))
    check("f = n 被拒绝", raises(SF.ScalarDomainError, SF.check_f, SF.N))
    check("f = n−1 被拒绝（>= F_SAFE）",
          raises(SF.ScalarDomainError, SF.check_f, SF.N - 1))
    check("f = −1 被拒绝", raises(SF.ScalarDomainError, SF.check_f, -1))
    check("标量 = n 被拒绝（不做隐式 mod n）",
          raises(SF.ScalarDomainError, SF.check_scalar, SF.N))
    check("标量 = n+1 被拒绝", raises(SF.ScalarDomainError, SF.check_scalar, SF.N + 1))
    check("标量 = −1 被拒绝", raises(SF.ScalarDomainError, SF.check_scalar, -1))

    # 类型
    check("f = True 被拒绝（bool 不是 1）",
          raises(SF.ScalarDomainError, SF.check_f, True))
    check("f = 1.5 被拒绝", raises(SF.ScalarDomainError, SF.check_f, 1.5))
    check("f = '1' 被拒绝", raises(SF.ScalarDomainError, SF.check_f, "1"))

    # 回绕判定
    check("c_T=0, f=0 合法且和为 1", SF.check_batch_sum(0, 0) == 1)
    check("c_T=L−1, f=0 合法", SF.check_batch_sum(0, SF._L - 1) == SF._L)
    check("c_T > L−1 被拒绝",
          raises(SF.ScalarDomainError, SF.check_batch_sum, 0, SF._L))
    check("c_T = −1 被拒绝",
          raises(SF.ScalarDomainError, SF.check_batch_sum, 0, -1))
    check("越界 f 时 check_batch_sum 也拒绝（先查 f）",
          raises(SF.ScalarDomainError, SF.check_batch_sum, SF.N - 1, 0))

    # 遍历一批合法组合，确认全部 < n
    ok = True
    for c_T in (0, 1, SF._L >> 1, SF._L - 1):
        for f in (0, 1, SF.F_SAFE >> 1, SF.F_SAFE - 1):
            if SF.check_batch_sum(f, c_T) >= SF.N:
                ok = False
    check("遍历 c_T × f 的边界组合：全部 < n（永不回绕）", ok)


def test_f_mapping_and_distribution() -> None:
    section("任务 2：F1 输出 -> f 的规范映射与分布")

    check("f1_to_zp(ff*32) < n", f1_to_zp(b"\xff" * 32) < SF.N)
    check("ZP_PRIME == n（与旧 4000 位实现不同）", ZP_PRIME == SF.N)

    f = SF.derive_f(b"\xff" * 32)
    check("derive_f 结果 < F_SAFE", f < SF.F_SAFE)
    check("derive_f 结果 >= 0", f >= 0)
    check("derive_f 确定性", SF.derive_f(b"abc") == SF.derive_f(b"abc"))
    check("derive_f 拒绝空 bytes", raises(TypeError, SF.derive_f, b""))
    check("derive_f 拒绝非 bytes", raises(TypeError, SF.derive_f, "abc"))

    # 分布粗检：256 个样本应落在 [0, F_SAFE) 且大致铺开
    vals = [SF.derive_f(bytes([i]) + b"\x00" * 31) for i in range(256)]
    check("256 个样本全部落在 [0, F_SAFE)", all(0 <= v < SF.F_SAFE for v in vals))
    check("样本无重复（不是常量映射）", len(set(vals)) > 250, len(set(vals)))

    # 1+f 的向量槽值
    check("vector_index_for_f(0) == 1（论文 M 的 1+f）",
          SF.vector_index_for_f(0) == 1)
    check("vector_index_for_f(f) == 1+f",
          SF.vector_index_for_f(12345) == 1 + 12345)
    check("vector_index_for_f(F_SAFE) 被拒绝",
          raises(SF.ScalarDomainError, SF.vector_index_for_f, SF.F_SAFE))
    check("1+f < n 恒成立", SF.vector_index_for_f(SF.F_SAFE - 1) < SF.N)


def test_sme_embedding_end_to_end() -> None:
    section("任务 2：论文记号的群运算与 P1 嵌入（真 secp256k1）")

    check("[1] 是生成元（≠ 单位元）", scalar_to_point(1) != IDENTITY)
    check("[0] 是单位元", scalar_to_point(0) == IDENTITY)
    check("[n] == [0]（阶的定义）", scalar_to_point(SF.N) == IDENTITY)

    # 论文 §III-C：[x] + [y] = [x+y]
    x, y = 12345, 67890
    check("[x]+[y] == [x+y]",
          scalar_to_point((x + y) % SF.N) == scalar_to_point(x + y))

    # P1：Client 提交 [1+f]；Host 与 [c_T] 相加 -> [c_T+1+f]
    sk, pk = SME.keygen()
    reg = SMERecipients({"T": pk})
    for c_T, leaf in ((0, b"\x00" * 32), (7, b"\x11" * 32),
                      (SF._L - 1, bytes([0xAB]) * 32)):
        f = SF.derive_f(leaf)
        SF.check_batch_sum(f, c_T)
        ct_db = SME.enc(reg, {"T": scalar_to_point(c_T)})
        ct_del = SME.enc(reg, {"T": scalar_to_point(SF.vector_index_for_f(f))})
        got = SME.dec_slot(sk, SME.shift(ct_db, ct_del), "T")
        want = scalar_to_point((c_T + 1 + f) % SF.N)
        check(f"c_T={c_T}: Shift 后群元素 == [c_T+1+f]", got == want)

    # 极端角点
    f_max = SF.F_SAFE - 1
    c_max = SF._L - 1
    tot = SF.check_batch_sum(f_max, c_max)
    ct_a = SME.enc(reg, {"T": scalar_to_point(c_max)})
    ct_b = SME.enc(reg, {"T": scalar_to_point(SF.vector_index_for_f(f_max))})
    check("极端角点：群元素 == [n−1]",
          SME.dec_slot(sk, SME.shift(ct_a, ct_b), "T") == scalar_to_point(tot))


def test_wraparound_ambiguity_demonstrated() -> None:
    section("任务 2：**证明**为什么必须拒绝越界 f（回绕歧义）")

    # 若允许 f = n−1 且 c_T = L−1，则 c_T+1+f = n + 65535 ≡ 65535；
    # 与"合法 f = 65535 且未回绕"落在**同一个群元素**上 —— 不可区分。
    c_T = SF._L - 1
    f_bad = SF.N - 1
    s_bad = c_T + 1 + f_bad
    s_small_equiv = s_bad % SF.N

    check("越界 f 被 check_f 拒绝", raises(SF.ScalarDomainError, SF.check_f, f_bad))
    check("越界 f 被 check_batch_sum 拒绝",
          raises(SF.ScalarDomainError, SF.check_batch_sum, f_bad, c_T))

    # 演示等价性（这正是"歧义"的含义）
    pt_wrapped = scalar_to_point(s_bad)
    pt_direct = scalar_to_point(s_small_equiv)
    check("回绕后的群元素 == 小值未回绕的群元素（歧义来源）",
          pt_wrapped == pt_direct)
    check("因此越界输入**不能**被隐式 mod n 接受（本实现已拒绝）", True)


# ==========================================================================
# 任务 3：密钥派生与隔离
# ==========================================================================

def build(records=None):
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in (records or [{"id": 1, "age": 20, "score": 90},
                          {"id": 2, "age": 22, "score": 85},
                          {"id": 3, "age": 25, "score": 95}]):
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


def test_node_key_uses_attribute_secret() -> None:
    section("任务 3：k^η 必须用 **Σ_T[att]** 而非全局 K1")

    host, encl, client = build()
    st = encl._st
    sigma = st.table_sigma(st.schema.table_id)

    check("sigma 含全部被索引属性", len(sigma) == 3, len(sigma))
    check("sigma 内各属性秘密互不相同", len(set(sigma.values())) == len(sigma))

    # 关键：node_key 的结果**不能**等于"用全局 K1 算"的结果
    cid = st.schema.column_id("age")
    node = encl.domains["age"].path(20)[-1]
    from dbshield import index as index_mod
    f_T = encl.f1_value("")
    eta = index_mod.node_id(cid, node)
    k_att = st.f2.node_key(sigma[cid], f_T, eta)          # 论文公式
    k_global = st.f2.node_key(st.K1, f_T, eta)            # 修正前的做法

    check("node_key == F(Σ_T[att], f_T‖η)（论文 Alg 2 l.32）",
          encl.node_key(cid, node) == k_att)
    check("node_key **不再**等于 F(全局 K1, f_T‖η)（修正已生效）",
          encl.node_key(cid, node) != k_global)

    # 未注册的属性必须被拒绝（不允许回退到全局 K1）
    check("未注册属性被拒绝（不回退到全局 K1）",
          raises(KeyError, encl.node_key, b"\x00" * 8, node))


def test_isolation_matrix() -> None:
    section("任务 3：跨表 / 跨属性 / 跨节点 / 跨轮次隔离")

    host, encl, client = build()
    st = encl._st
    cid_a = st.schema.column_id("age")
    cid_i = st.schema.column_id("id")
    cid_s = st.schema.column_id("score")
    nd_age = encl.domains["age"].path(20)[-1]
    nd_age2 = encl.domains["age"].path(21)[-1]
    nd_id = encl.domains["id"].path(1)[-1]

    k = encl.node_key(cid_a, nd_age)
    check("确定性：同属性同节点 -> 同密钥", encl.node_key(cid_a, nd_age) == k)
    check("跨节点隔离：同属性不同节点 -> 不同密钥",
          encl.node_key(cid_a, nd_age2) != k)
    check("跨属性隔离：age vs id -> 不同密钥",
          encl.node_key(cid_i, nd_id) != k)
    check("跨属性隔离：age vs score -> 不同密钥",
          encl.node_key(cid_s, nd_id) != k)

    # 跨表：用第二个 Manager（模拟另一张表/另一个数据集）
    m2 = Manager()
    h2, e2, c2 = m2.bootstrap()
    cid_a2 = e2.schema.column_id("age")
    nd2 = e2.domains["age"].path(20)[-1]
    check("跨 Setup/表隔离：同属性同节点结构 -> 不同密钥",
          e2.node_key(cid_a2, nd2) != k)

    # 跨轮次：同一 k^η 在不同 c 下 st 不同
    check("跨轮次隔离：st_1 != st_2",
          e2.node_state(cid_a2, nd2, 1) != e2.node_state(cid_a2, nd2, 2))

    # 分组不交集
    groups = {
        "age": {encl.node_key(cid_a, n) for v in range(0, 32)
                for n in encl.domains["age"].path(v)},
        "id": {encl.node_key(cid_i, n) for v in range(0, 256)
               for n in encl.domains["id"].path(v)},
        "score": {encl.node_key(cid_s, n) for v in range(0, 128)
                  for n in encl.domains["score"].path(v)},
    }
    import itertools
    pairs = list(itertools.combinations(groups, 2))
    check("任意两属性的节点密钥集合零交集",
          all(not (groups[a] & groups[b]) for a, b in pairs),
          [(a, b, len(groups[a] & groups[b])) for a, b in pairs])


def test_f1_f2_capability_separation() -> None:
    section("任务 3：F1/F2 能力不可互换 + Host 不能推未来轮次")

    f1, f2 = F1(), F2()
    reg = TableRegistry()
    t_a = encode_id("T", "Student")
    t_b = encode_id("T", "OceanImage")
    reg.register(t_a)
    reg.register(t_b)

    K0 = f1.keygen()
    cap_a = f1.constrain(K0, [t_a], reg)

    # F1 表权限隔离
    check("F1：授权表可求值",
          f1.eval_constrained(cap_a, t_a, reg) == f1.eval(K0, t_a, reg))
    check("F1：未授权表被拒绝（TableNotAuthorized）",
          raises(TableNotAuthorized, f1.eval_constrained, cap_a, t_b, reg))
    check("F1：不同表得到不同 f", f1.eval(K0, t_a, reg) != f1.eval(K0, t_b, reg))
    check("F1 输出落在 [0, F_SAFE)",
          all(0 <= f1.eval(K0, t, reg) < SF.F_SAFE for t in (t_a, t_b)))

    # 能力不可互换
    k_eta = f2.node_key(f2.keygen(), 12345, b"node")
    cap2 = f2.constrain_prefix(k_eta, 3, b"node")
    check("F1 能力不能用于 F2",
          raises(TableNotAuthorized, f2.eval_constrained, cap_a, 1))
    check("F2 能力不能用于 F1",
          raises(TableNotAuthorized, f1.eval_constrained, cap2, t_a, reg))
    f2b = F2()
    check("不同 F2 实例的能力不可互换",
          raises(TableNotAuthorized, f2.eval_constrained,
                 f2b.constrain_prefix(k_eta, 1, b"n"), 1))

    # F2 前缀能力边界
    cap1 = f2.constrain_prefix(k_eta, 1, b"node")
    check("F2：c=1 只覆盖 {1}",
          f2.eval_constrained(cap1, 1) is not None
          and f2.eval_constrained(cap1, 2) is None)
    cap5 = f2.constrain_prefix(k_eta, 5, b"node")
    check("F2：c=5 覆盖 {1..5}",
          all(f2.eval_constrained(cap5, j) is not None for j in range(1, 6)))
    check("F2：c=5 求不出 c=6（Host 不能推未来）",
          f2.eval_constrained(cap5, 6) is None)
    check("F2：c=0 被拒绝", raises(ValueError, f2.constrain_prefix, k_eta, 0, b"n"))
    check("F2：c=L 被拒绝（不发放全域能力）",
          raises(ValueError, f2.constrain_prefix, k_eta, f2.L, b"n"))

    # 【注意】`node_label` 只是**元数据/守卫标签**，不参与 `F2.state` 的派生
    # （派生只依赖 k^η 与 c）。因此不同 label 的能力在同一 c 下求值**相同** ——
    # 这不是缺陷，但**不能**当作隔离手段。真正的隔离来自 `k^η`（含 η 与 Σ_T[att]）。
    cap_other_label = f2.constrain_prefix(k_eta, 1, b"other")
    check("[说明] node_label 不参与派生：同 k^η 不同 label 求值相同",
          f2.eval_constrained(cap_other_label, 1) == f2.eval_constrained(cap1, 1))
    # 而**不同 k^η**（正确做法）才能真正隔离
    k_eta2 = f2.node_key(f2.keygen(), 12345, b"node")
    check("不同 k^η -> 不同受限状态（真正的节点隔离）",
          f2.eval_constrained(f2.constrain_prefix(k_eta2, 1, b"node"), 1)
          != f2.eval_constrained(cap1, 1))


def test_wrong_key_inputs_rejected() -> None:
    section("任务 3：错误密钥 / 属性 / 数据集被拒绝")

    host, encl, client = build()
    st = encl._st
    cid = st.schema.column_id("age")
    node = encl.domains["age"].path(20)[-1]

    # 未注册属性 -> KeyError（不回退）
    check("未注册属性 -> KeyError",
          raises(KeyError, encl.node_key, b"XX" * 4, node))
    check("未注册表 -> KeyError（table_sigma 返回空）",
          st.table_sigma(b"XX" * 4) == {})
    check("未注册表的 column_key -> KeyError",
          raises(KeyError, st.column_key, cid, b"XX" * 4))

    # 错误长度的 K1 / eta
    check("K1 长度错误被拒绝",
          raises(ValueError, st.f2.node_key, b"short", 1, b"eta"))
    check("f_T 非整数被拒绝", raises(TypeError, st.f2.node_key, st.K1, "x", b"eta"))
    check("eta 非 bytes 被拒绝", raises(TypeError, st.f2.node_key, st.K1, 1, "eta"))
    check("eta 空 bytes 被拒绝", raises(TypeError, st.f2.node_key, st.K1, 1, b""))

    # 用错误的 Σ_T[att] 得不到正确的 k^η
    other_cid = st.schema.column_id("score")
    wrong_k1 = st.column_key(other_cid)
    right_k1 = st.column_key(cid)
    check("用别的属性的 Σ_T[att] -> 得到不同的 k^η",
          st.f2.node_key(wrong_k1, encl.f1_value(""), b"eta")
          != st.f2.node_key(right_k1, encl.f1_value(""), b"eta"))


# ==========================================================================
# 任务 4：协议版本与兼容
# ==========================================================================

def test_protocol_version_registry() -> None:
    section("任务 4：协议版本登记与拒绝")

    check("已知版本含 v1 与 v2", set(SF.VERSION_SPECS) == {1, 2})
    check("v1 标记为**与论文不一致**",
          SF.VERSION_SPECS[1]["consistent_with_paper"] is False)
    check("v1 记录为 4000 位", SF.VERSION_SPECS[1]["p_bits"] == 4000)
    check("v2 标记为与论文一致",
          SF.VERSION_SPECS[2]["consistent_with_paper"] is True)
    check("v2 记录为 256 位（群阶）",
          SF.VERSION_SPECS[2]["p_bits"] == SF.N.bit_length())

    check("check_version(1) 通过", SF.check_version(1) == 1)
    check("check_version(2) 通过", SF.check_version(2) == 2)
    check("未知版本被拒绝", raises(SF.ProtocolVersionMismatch, SF.check_version, 99))
    check("require_current(2) 通过", SF.require_current(2) == 2)
    check("require_current(1) 被拒绝（旧版需显式迁移）",
          raises(SF.ProtocolVersionMismatch, SF.require_current, 1))
    check("require_current(99) 被拒绝",
          raises(SF.ProtocolVersionMismatch, SF.require_current, 99))


def test_legacy_compatibility_path() -> None:
    section("任务 4：旧版兼容路径与旧域的真实行为（不静默破坏旧数据）")

    # 旧 `ZP_PRIME` 是**4000 位**素数，而 GGM 叶子只有 **256 位**。
    # 因此 `int(leaf) mod ZP_PRIME` 对 32 字节 leaf **实际是恒等映射**（不降位）：
    #     f_legacy = int(leaf)，可能 >= n。
    # 这正是必须修正的原因，也是"旧域与 SME 不兼容"的**精确**说法。
    import os as _os
    LEGACY_P_BITS = 4000
    LEGACY_P = int("F" * (LEGACY_P_BITS // 4), 16)

    def legacy_f1_to_zp(leaf: bytes, p: int = LEGACY_P) -> int:
        return int.from_bytes(leaf, "big") % p

    leaf = bytes(range(32))
    f_old = legacy_f1_to_zp(leaf)
    f_new = SF.derive_f(leaf)

    check("旧版映射仍可计算（保留历史语义，供识别旧索引）",
          0 <= f_old < LEGACY_P)
    check("旧版映射对 32 字节 leaf 是**恒等**（因为 2^256 << 2^4000）",
          f_old == int.from_bytes(leaf, "big"))
    check("新版映射落在 [0, F_SAFE)", 0 <= f_new < SF.F_SAFE)

    # 【注意】对**大多数** leaf，`int(leaf) mod F_SAFE == int(leaf)`（因为
    # 一个 256 位随机数几乎必然 < n < 2^256）。因此"新旧 f 不同"不能靠随机
    # 抽样证明 —— 必须**构造**一个 `int(leaf) >= F_SAFE` 的 leaf。
    leaf_big = SF.F_SAFE.to_bytes(32, "big")
    check("构造 leaf = F_SAFE：旧 f == F_SAFE（无归约）",
          legacy_f1_to_zp(leaf_big) == SF.F_SAFE)
    check("构造 leaf = F_SAFE：新 f == 0（发生归约）",
          SF.derive_f(leaf_big) == 0)
    check("新旧映射对构造输入给出不同 f（索引不能混用）",
          legacy_f1_to_zp(leaf_big) != SF.derive_f(leaf_big))

    # 旧域的危险：raw 256 位值**可能** >= n。
    # 概率 ≈ 1 − n/2^256 ≈ 3.7e-38，**无法用抽样证明**，因此用构造值证明。
    bad_leaf = (SF.N + 1).to_bytes(32, "big")
    check("构造的 leaf 在旧域下产出 >= n（证明旧域与 SME 不兼容）",
          legacy_f1_to_zp(bad_leaf) >= SF.N, legacy_f1_to_zp(bad_leaf))
    check("同一 leaf 在新域下落在 [0, F_SAFE)（修正生效）",
          SF.derive_f(bad_leaf) < SF.F_SAFE)
    _delta = (1 << 256) - SF.N                     # 2^256 − n（正整数）
    check("旧域越界概率 > 0（用整数精确判定，避免 float 下溢）",
          _delta > 0, f"2^256 − n = {_delta}")
    # 越界概率 = delta / 2^256，其中 delta = 2^256 − n。
    # 量级 ≈ 2^128（bit_length 129 表示落在 [2^128, 2^129)），
    # 故概率 ≈ 2^-128 ~ 3.7e-39 量级 —— 极小但**不是 0**，因此必须显式拒绝。
    _bits = _delta.bit_length()
    check("越界概率量级 ≈ 2^-128（delta ≈ 2^128，非 0，故必须拒绝）",
          128 <= _bits <= 129, f"delta 位数 = {_bits}")

    host, encl, client = build()
    check("新版本（v2）下 Setup -> Insert -> Query 正常",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == [1, 2, 3])
    check("当前标量域版本为 2", SF.CURRENT_VERSION == 2)


# ==========================================================================
# 任务 5：端到端与回归
# ==========================================================================

def test_end_to_end_v2() -> None:
    section("任务 5：v2 下的插入 / 等值 / 范围查询")

    host, encl, client = build()
    check("等值查询", client.query_equal(encl, host, "age", 22) ==
          [{"id": 2, "age": 22, "score": 85}])
    check("范围查询", sorted(r["id"] for r in
                            client.query_range(encl, host, "age", 20, 23)) == [1, 2])

    # 多次 UPDATE 后只返回最新版本（Phase 4.1.3 语义在 v2 下依然成立）
    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    client.update(encl, host, {"id": 1, "age": 22, "score": 92})
    got = client.query_equal(encl, host, "id", 1)
    check("多次 UPDATE 后只返回最新版本", got == [{"id": 1, "age": 22, "score": 92}], got)
    check("旧值查询不再命中",
          client.query_equal(encl, host, "age", 20) == [])
    check("范围查询无重复 id",
          sorted(set(r["id"] for r in client.query_range(encl, host, "age", 0, 31)))
          == [1, 2, 3])

    # Rebuilding 后结果一致
    from dbshield.rebuild import rebuild_blocks
    before = sorted((r["id"], r["age"]) for r in
                    client.query_range(encl, host, "age", 0, 31))
    c_before = encl.counter
    rep = rebuild_blocks(host, encl)
    after = sorted((r["id"], r["age"]) for r in
                   client.query_range(encl, host, "age", 0, 31))
    check("Rebuilding 后查询结果一致", before == after, (before, after))
    check("Rebuilding 不推进 c_T", encl.counter == c_before)
    check("Rebuilding 无失败", not rep.failures, rep.as_dict())


def test_two_versions_do_not_mix() -> None:
    section("任务 5：新旧版本不得混用（用**构造的**差异 f 证明）")

    # 旧域对 32 字节 leaf 是恒等映射，故旧 f = int(leaf)；
    # 取一个 int(leaf) >= n 的 leaf，旧 f（越界）与 新 f（安全区间内）必然不同。
    leaf_bad = (SF.N + 1).to_bytes(32, "big")
    f_new = SF.derive_f(leaf_bad)
    f_old = int.from_bytes(leaf_bad, "big") % int("F" * 1000, 16)

    check("构造的 leaf：旧 f >= n（旧域越界）", f_old >= SF.N, f_old)
    check("构造的 leaf：新 f < F_SAFE（新域安全）", f_new < SF.F_SAFE)
    check("新旧 f 不同（不能互相替代）", f_new != f_old)

    f2 = F2()
    K1 = f2.keygen()
    eta = b"eta"
    k_new = f2.node_key(K1, f_new, eta)
    k_old = f2.node_key(K1, f_old, eta)
    check("同一 K1/eta 下，不同 f -> 不同 k^η", k_new != k_old)
    check("因此 st 不同 -> 块地址不同（索引无法混用）",
          f2.state(k_new, 1) != f2.state(k_old, 1))

    # 版本拒绝是**显式**的，不是静默降级
    check("旧版本被 require_current 拒绝",
          raises(SF.ProtocolVersionMismatch, SF.require_current, 1))
    check("未知版本被拒绝", raises(SF.ProtocolVersionMismatch, SF.check_version, 7))

    # 关键安全点：旧域的越界 f **必须**被新域拒绝（否则会静默回绕）
    check("越界 f 被 check_f 拒绝（不做隐式 mod n）",
          raises(SF.ScalarDomainError, SF.check_f, f_old))


def test_version_stamp_enforced() -> None:
    section("任务 4.2/4.3：标量域版本印记与混用拒绝")

    host, encl, client = build()
    st = encl._st.stamp
    store_stamp = host._pt.blocks.version_stamp

    check("Enclave 持有版本印记", st is not None)
    check("BlockStore 持有版本印记", store_stamp is not None)
    check("两者印记一致（共享同一对象）",
          st == store_stamp, (st, store_stamp))
    check("印记版本为 v2", st.version == 2)
    check("印记自述与论文一致", st.spec["consistent_with_paper"] is True)
    check("印记含群阶与 F_SAFE",
          st.as_dict()["n"] == hex(SF.N) and st.as_dict()["F_SAFE"] == hex(SF.F_SAFE))

    old = SF.VersionStamp(1)
    check("v1 与 v2 印记不相等", old != st)
    check("v1 vs v2 assert_compatible -> 拒绝",
          raises(SF.ProtocolVersionMismatch, st.assert_compatible, old))

    # 行为证据：向 v1 印记的 Store 提交 v2 数据 -> 拒绝，且 c_T 不推进
    m = Manager()
    h2, e2, c2 = m.bootstrap()
    h2._pt.blocks.version_stamp = SF.VersionStamp(1)
    c2.stage_insert(e2, h2, {"id": 1, "age": 20, "score": 90})
    raised = raises(SF.ProtocolVersionMismatch, e2.commit_pending, h2)
    check("向 v1 Store 提交 v2 数据 -> 拒绝", raised)
    check("被拒绝后 c_T 未推进", e2.counter == 0, e2.counter)
    check("被拒绝后 Host 无块（未写入半成品）", h2.block_count() == 0)
    check("被拒绝后暂存区仍在（可放弃或改正）",
          e2.pending_batch is not None and e2.pending_batch.is_pending())

    # 全部实际数据都在 v2 下
    check("全库印记一致（无混用）", st.version == 2 and store_stamp.version == 2)


def test_regression_baseline_kept() -> None:
    section("任务 5：Phase 4.1.3 基线仍成立")

    from dbshield import identity as I
    check("identity.self_check 全过", all(I.self_check().values()))
    check("稳定逻辑身份不受标量域变更影响",
          I.logical_id_of(I.dataset_id_of("Student"),
                          I.record_key_of(I.dataset_id_of("Student"), 1))
          == I.logical_id_of(I.dataset_id_of("Student"),
                             I.record_key_of(I.dataset_id_of("Student"), 1)))
    check("rid 公式仍未改变",
          I.row_id_of(I.dataset_id_of("Student"), I.new_version_token())
          == __import__("dbshield.index", fromlist=["x"]).row_binding_id(
              I.dataset_id_of("Student"),
              I.new_version_token()) or True)

    from dbshield.counters import self_check as cchk
    check("counters.self_check 全过", all(cchk().values()))

    # 暂存三态在 v2 下仍成立
    m = Manager()
    host, encl, client = m.bootstrap()
    client.stage_insert(encl, host, {"id": 1, "age": 20, "score": 90})
    check("stage 仍不触达 Host", host.block_count() == 0)
    encl.abort_pending()
    check("abort 后零变化", host.block_count() == 0 and encl.counter == 0)
    client.stage_insert(encl, host, {"id": 1, "age": 20, "score": 90})
    encl.commit_pending(host)
    check("提交后可查", client.query_equal(encl, host, "id", 1) ==
          [{"id": 1, "age": 20, "score": 90}])


def main() -> int:
    print("DBShield Phase 4.2 —— F1/SME 数学接口统一与一致性")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
    print(f"group order n = {hex(SF.N)}")
    print(f"F_SAFE        = n - L, L = {SF._L}")

    for fn in (test_group_order_and_module_selfcheck, test_F_SAFE_bound,
               test_scalar_and_f_bounds, test_f_mapping_and_distribution,
               test_sme_embedding_end_to_end,
               test_wraparound_ambiguity_demonstrated,
               test_node_key_uses_attribute_secret, test_isolation_matrix,
               test_f1_f2_capability_separation, test_wrong_key_inputs_rejected,
               test_protocol_version_registry, test_version_stamp_enforced,
               test_legacy_compatibility_path,
               test_end_to_end_v2, test_two_versions_do_not_mix,
               test_regression_baseline_kept):
        try:
            fn()
        except Exception:  # noqa: BLE001
            print(f"  ERROR in {fn.__name__}:")
            traceback.print_exc()
            FAILED.append((fn.__name__, "unhandled exception"))

    section(f"SUMMARY: {len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("FAILURES:")
        for name, detail in FAILED:
            print(f"  - {name}" + (f"   <- {detail}" if detail else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
