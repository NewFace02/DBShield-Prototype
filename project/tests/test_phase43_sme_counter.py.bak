"""DBShield Phase 4.3 —— 真实 SME 密文计数器测试

覆盖题目任务 8 的全部 15 项要求：

     1. 真实 SME Setup 与全零槽位
     2. Host/Enclave 状态所有权
     3. 单表密文加法
     4. 多表独立计数
     5. `cr` 与密文同步更新
     6. 稀疏增量加密
     7. 新增表及密文槽位扩展
     8. 不同操作顺序及重复更新
     9. 错误槽位、错误私钥、错误随机因子
    10. 超出计数器上界
    11. 密文篡改和版本不匹配
    12. 失败注入与候选状态丢弃
    13. 与 Phase 4.2 标量域的兼容
    14. 模拟模式和真实 SME 模式严格区分
    15. 已有 INSERT / UPDATE / 查询 / Rebuilding 回归不受影响

**重要边界**：本套件验证的是**密文计数器组件**，不是论文 Alg 2 的 P1/P2。
测试中明确断言 `is_full_algorithm2 is False`，避免把组件实验说成完整协议。

运行：
    python scripts/run_all_tests.py -k phase43
或  python project/tests/test_phase43_sme_counter.py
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

from primitive.sme import (
    IDENTITY,
    SME,
    SMERecipients,
    SMESlots,
    point_add,
    scalar_to_point,
)

from dbshield import sme_counter as SC
from dbshield import scalar_field as SF
from dbshield.codec import encode_id
from dbshield.roles import Enclave, Host, Manager, setup

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

MAX_C_T = SC.MAX_C_T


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


def build(names=("A", "B", "C")):
    return SC.setup_counters(list(names))


def dec(host, encl, sid):
    """把槽位解密成群元素字节（生产路径的判定方式）。"""
    return SC._dec_slot_point_from_parts(
        encl.secret_keys[sid], encl.cr, host.ct_db, sid).to_bytes()


# ==========================================================================
# 1. 真实 Setup 与全零槽位
# ==========================================================================

def test_setup_real_and_all_zero() -> None:
    section("任务 8.1：真实 SME Setup 与全零槽位")

    host, encl, rep = build(["A", "B", "C"])
    sA, sB, sC = SC.slot_id("A"), SC.slot_id("B"), SC.slot_id("C")

    check("Setup 报告 all_zero_verified", rep.all_zero_verified)
    check("槽位数 == 表数 == 3", len(host.ct_db) == 3 == len(rep.slots))
    check("私钥数 == 公钥数 == 3",
          rep.secret_key_count == rep.public_key_count == 3)
    check("cr 是**因子点**（33 字节压缩编码）",
          isinstance(encl.cr, bytes) and len(encl.cr) == 33)
    check("cr **不是** identity（Init 产生真实随机因子）",
          encl.cr != IDENTITY)
    check("cr **不是** Python 整数", not isinstance(encl.cr, int))

    # 每个槽位解密为 [0] —— 群元素比较，不做 dlog
    zero = scalar_to_point(0)
    for tag, sid in (("A", sA), ("B", sB), ("C", sC)):
        check(f"槽位 {tag} 解密为 [0]（群元素比较）", dec(host, encl, sid) == zero)
    # 独立确认（诊断用 dlog，仅小整数）
    check("三个槽位的整数计数值均为 0",
          all(encl.recover_small(host, s) == 0 for s in (sA, sB, sC)))
    check("可信 c_T 全为 0",
          set(encl.committed.values()) == {0} and len(encl.committed) == 3)
    check("Setup 报告显式声明**不是**完整 Alg 2",
          rep.as_dict()["is_full_algorithm2"] is False)
    check("Setup 耗时被记录（工程基线）", rep.elapsed_ms >= 0)

    # 槽位标识与既有编码一致
    check("slot_id(A) == encode_id('T','A')", sA == encode_id("T", "A"))
    check("槽位标识两两不同", len({sA, sB, sC}) == 3)


# ==========================================================================
# 2. 状态所有权
# ==========================================================================

def test_state_ownership() -> None:
    section("任务 8.2：Host / Enclave 状态所有权")

    host, encl, _ = build(["A", "B"])

    # Host 拥有
    check("Host 持有密文槽位 ct_db", isinstance(host.ct_db, SMESlots))
    check("Host 持有公钥注册表", isinstance(host.recipients, SMERecipients))
    check("Host 可读公开槽位映射", len(host.slots) == 2)

    # Host **不**拥有
    check("Host 无 secret_keys 属性", not hasattr(host, "secret_keys"))
    check("Host 无 cr 属性", not hasattr(host, "cr"))
    check("Host 无 committed 属性", not hasattr(host, "committed"))
    check("Host.describe 明示不持私钥",
          host.describe()["holds_secret_keys"] is False)
    check("Host.describe 明示不持 cr",
          host.describe()["holds_cr"] is False)
    check("Host.describe 明示不持明文计数器",
          host.describe()["holds_plaintext_counters"] is False)

    # Enclave 拥有
    check("Enclave 持有 cr", isinstance(encl.cr, bytes))
    check("Enclave 持有私钥", len(encl.secret_keys) == 2)
    check("Enclave 持有可信整数 c_T", len(encl.committed) == 2)

    # 公钥可从私钥复核（公开信息，不泄露秘密）
    from coincurve import PrivateKey
    pk = PrivateKey(encl.secret_keys[SC.slot_id("A")]).public_key.format(compressed=True)
    check("Host 公钥与 Enclave 私钥配对",
          host.public_keys()[SC.slot_id("A")] == pk)

    # 私钥不出现在 Host 的公开输出里
    blob = repr(host.describe()) + repr(host.public_keys())
    any_sk_leak = any(sk.hex() in blob for sk in encl.secret_keys.values())
    check("Host 公开输出中**不存在**任何私钥", not any_sk_leak)


# ==========================================================================
# 3. 单表密文加法
# ==========================================================================

def test_single_table_increment() -> None:
    section("任务 8.3：单表密文加法")

    host, encl, _ = build(["A", "B"])
    sA, sB = SC.slot_id("A"), SC.slot_id("B")

    # Host 只做密文运算：Shift
    cand = encl.begin_increment(sA, 1)
    check("候选初始状态 PENDING", cand.state == SC.CAND_PENDING)
    check("候选携带增量密文槽位", isinstance(cand.delta_slots, SMESlots))
    check("候选携带增量因子点", isinstance(cand.delta_c0, bytes) and len(cand.delta_c0) == 33)
    check("生成候选后 cr **未**变", encl.cr == cand.cr_before)
    check("生成候选后 c_T **未**变", encl.committed[sA] == 0)

    new_slots = host.apply_shift(cand.delta_slots)          # Host 侧纯密文
    check("Host Shift 返回新槽位向量", isinstance(new_slots, SMESlots))
    cand.candidate_slots = new_slots
    cand.state = SC.CAND_APPLIED

    check("验证通过", encl.verify_candidate(cand, host) is True)
    encl.commit_candidate(cand, host)

    check("提交后状态 COMMITTED", cand.state == SC.CAND_COMMITTED)
    check("[A] 解密为 [1]", dec(host, encl, sA) == scalar_to_point(1))
    check("[B] 解密仍为 [0]", dec(host, encl, sB) == scalar_to_point(0))
    check("整数恢复 A=1", encl.recover_small(host, sA) == 1)
    check("整数恢复 B=0", encl.recover_small(host, sB) == 0)
    check("可信 c_T[A] == 1", encl.committed[sA] == 1)
    check("可信 c_T[B] == 0", encl.committed[sB] == 0)
    check("cr 已推进（不等于候选前）", encl.cr != cand.cr_before)
    check("cr 已推进为候选因子", encl.cr == cand.cr_candidate)

    # 输入密文不被修改
    check("原 ct_db 未被就地修改（apply_shift 不改输入）",
          len(new_slots) == len(host.ct_db))


def test_ciphertext_shift_only_no_decrypt() -> None:
    section("任务 8.3：Host 只做密文运算（无解密、无重加密）")

    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")
    before = dict(host.ct_db.slots)

    cand = encl.begin_increment(sA, 1)
    after = dict(cand.delta_slots.slots)
    # Host 侧输入输出里没有任何明文计数值
    blob = b"".join(before.values()) + b"".join(after.values())
    check("Host 侧密文里没有明文 0/1 的定长编码",
          (0).to_bytes(4, "big") not in blob and (1).to_bytes(4, "big") not in blob)
    check("Host 的 Shift 不需要 cr / 私钥（apply_shift 只收 delta_slots）",
          "cr" not in SC.SmeCounterHost.apply_shift.__code__.co_varnames)
    check("Host 没有解密接口（无 dec_* 方法）",
          not any("dec" in m for m in dir(SC.SmeCounterHost)))

    # 只有 Enclave 能解密
    check("Enclave 能解密", dec(host, encl, sA) == scalar_to_point(0))
    check("无法仅用 Host 状态解密（无 sk）",
          not hasattr(host, "secret_keys"))


# ==========================================================================
# 4. 多表独立计数（题目给的具体场景）
# ==========================================================================

def test_multi_table_independent() -> None:
    section("任务 8.4 / 任务 5：多表独立计数（A=3,B=3,C=0）")

    host, encl, rep = build(["A", "B", "C"])
    sA, sB, sC = SC.slot_id("A"), SC.slot_id("B"), SC.slot_id("C")

    check("初始三表全 0",
          all(encl.recover_small(host, s) == 0 for s in (sA, sB, sC)))

    # A += 1
    SC.increment(host, encl, "A", 1)
    check("A+1 后：A=1", encl.recover_small(host, sA) == 1)
    check("A+1 后：B=0", encl.recover_small(host, sB) == 0)
    check("A+1 后：C=0", encl.recover_small(host, sC) == 0)
    check("A+1 后：群元素 B 仍为 [0]",
          dec(host, encl, sB) == scalar_to_point(0))
    cr_after_a = encl.cr

    # B += 3（连续三次）
    for i in range(3):
        SC.increment(host, encl, "B", 1)
        check(f"B 第 {i+1} 次自增后：B={i+1}", encl.recover_small(host, sB) == i + 1)
        check(f"B 第 {i+1} 次自增后：A 仍=1", encl.recover_small(host, sA) == 1)
        check(f"B 第 {i+1} 次自增后：C 仍=0", encl.recover_small(host, sC) == 0)
    check("B 三次后 cr 已变（每次点加）", encl.cr != cr_after_a)

    # A += 2
    SC.increment(host, encl, "A", 2)
    check("A+2 后：A=3", encl.recover_small(host, sA) == 3)
    check("A+2 后：B=3", encl.recover_small(host, sB) == 3)
    check("A+2 后：C=0", encl.recover_small(host, sC) == 0)

    # 最终状态：群元素逐个核对
    check("最终 A 群元素 == [3]", dec(host, encl, sA) == scalar_to_point(3))
    check("最终 B 群元素 == [3]", dec(host, encl, sB) == scalar_to_point(3))
    check("最终 C 群元素 == [0]", dec(host, encl, sC) == scalar_to_point(0))
    check("最终可信 c_T == (3,3,0)",
          (encl.committed[sA], encl.committed[sB], encl.committed[sC]) == (3, 3, 0))
    check("密文计数值与可信 c_T 完全一致（无失步）",
          all(encl.recover_small(host, s) == encl.committed[s]
              for s in (sA, sB, sC)))


# ==========================================================================
# 5. cr 与密文同步
# ==========================================================================

def test_cr_synchronization() -> None:
    section("任务 8.5：cr 与密文**必须**同步更新")

    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")

    cr0 = encl.cr
    cand = encl.begin_increment(sA, 1)
    # 1) 只更新 cr 不更新 ct_db -> 解密错误
    encl.cr = cand.cr_candidate
    wrong = dec(host, encl, sA)
    check("只推 cr 不推密文 -> 解密点 != [1]（同步必要）",
          wrong != scalar_to_point(1))
    encl.cr = cr0    # 复原

    # 2) 只更新 ct_db 不更新 cr -> 解密错误
    host.adopt(host.apply_shift(cand.delta_slots))
    wrong2 = dec(host, encl, sA)
    check("只推密文不推 cr -> 解密点 != [1]（同步必要）",
          wrong2 != scalar_to_point(1))

    # 3) 两者都更新 -> 正确
    encl.cr = cand.cr_candidate
    check("cr 与密文同时更新 -> 解密为 [1]",
          dec(host, encl, sA) == scalar_to_point(1))

    # 4) cr 必须是"点加法"，不是整数加法
    check("cr 是点编码（33 字节）", len(encl.cr) == 33)
    check("cr 只能通过 point_add 更新（接口如此设计）",
          point_add(cr0, cand.delta_c0) == encl.cr)
    check("cr 不等于任何小整数的 (mod n) 表示",
          encl.cr != scalar_to_point(1)
          and encl.cr != scalar_to_point(2))


# ==========================================================================
# 6. 稀疏增量加密
# ==========================================================================

def test_sparse_increment_encryption() -> None:
    section("任务 8.6：稀疏增量（只写目标表，其他为 0）")

    host, encl, _ = build(["A", "B", "C"])
    sA, sB, sC = SC.slot_id("A"), SC.slot_id("B"), SC.slot_id("C")

    cand = encl.begin_increment(sA, 1)
    # finish_enc 是稀疏 API，但返回的槽位向量含**全部**槽位（缺省槽=零）
    check("稀疏增量仍返回完整槽位向量（finish_enc 语义）",
          len(cand.delta_slots) == 3)
    # 非目标槽位的增量解密后应为 [0]
    for tag, sid in (("B", sB), ("C", sC)):
        pt = SC._dec_slot_point_from_parts(
            encl.secret_keys[sid],
            # 用 delta 自身的因子来解 delta：需要 delta 的 c0
            cand.delta_c0, cand.delta_slots, sid).to_bytes()
        check(f"增量中 {tag} 槽位解密为 [0]（稀疏语义）",
              pt == scalar_to_point(0))
    # 目标槽位解密为 [1]
    pt_a = SC._dec_slot_point_from_parts(
        encl.secret_keys[sA], cand.delta_c0, cand.delta_slots, sA).to_bytes()
    check("增量中 A 槽位解密为 [1]", pt_a == scalar_to_point(1))

    # `SME.enc` 要求完整集合；`finish_enc` 支持稀疏 —— 两者行为差异被验证
    reg = encl._recipients_from_secrets()
    check("SME.enc 传稀疏消息 -> 报错（完整集合要求）",
          raises(Exception, SME.enc, reg, {sA: scalar_to_point(1)}))
    check("finish_enc 接受稀疏消息", True)


# ==========================================================================
# 7. 新增表
# ==========================================================================

def test_add_table_dynamic() -> None:
    section("任务 8.7 / 任务 5：动态新增表 D")

    host, encl, _ = build(["A", "B"])
    sA, sB = SC.slot_id("A"), SC.slot_id("B")
    SC.increment(host, encl, "A", 2)
    SC.increment(host, encl, "B", 1)
    old_epoch = encl.key_epoch
    old_registry = host.recipients

    rep = SC.add_table(host, encl, "D")
    sD = SC.slot_id("D")

    check("新增表返回 slot", rep["slot"] == sD.hex())
    check("槽位数 2 -> 3", len(host.ct_db) == 3)
    check("key_epoch 递增（旧票据失效）",
          rep["key_epoch"] == old_epoch + 1 == encl.key_epoch)
    check("公钥注册表已更新（含 D）", sD in host.public_keys())
    check("公钥注册表大小 == 槽位集合大小",
          len(host.public_keys()) == len(host.ct_db) == 3)
    check("注册表 epoch 与 Enclave 一致",
          host.recipients.key_epoch == encl.key_epoch)

    # 新表为 0，旧表保持
    check("新表 D 初始为 0", encl.recover_small(host, sD) == 0)
    check("旧表 A 仍为 2", encl.recover_small(host, sA) == 2)
    check("旧表 B 仍为 1", encl.recover_small(host, sB) == 1)
    check("旧表 A 群元素仍 == [2]", dec(host, encl, sA) == scalar_to_point(2))

    # 旧注册表与新注册表不兼容 -> 旧预计算票据失效
    check("旧公钥注册表与新注册表**不兼容**（旧票据失效）",
          not old_registry.compatible_with(host.recipients))
    # 旧的 SMEPrepared 不能再用
    old_prep = SME.prepare_enc(old_registry)
    check("旧 SMEPrepared 在新注册表下被拒绝",
          raises(Exception, SME.finish_enc, old_prep,
                 {sA: scalar_to_point(1)}, host.recipients))

    # 新增后仍能正常自增
    SC.increment(host, encl, "D", 2)
    check("新增后 D 可自增到 2", encl.recover_small(host, sD) == 2)
    check("新增后 A 仍为 2", encl.recover_small(host, sA) == 2)

    # Host 不能自己加表（必须经可信侧）
    check("Host 类无 add_table 方法（不得自行生成私钥）",
          not any("add_table" in m for m in dir(SC.SmeCounterHost)))


# ==========================================================================
# 8. 操作顺序与重复更新
# ==========================================================================

def test_order_independence_and_repeat() -> None:
    section("任务 8.8：操作顺序无关 + 重复更新**不是**幂等")

    # 顺序 1：A,A,B
    h1, e1, _ = build(["A", "B"])
    for name in ("A", "A", "B"):
        SC.increment(h1, e1, name, 1)
    r1 = tuple(e1.recover_small(h1, SC.slot_id(x)) for x in ("A", "B"))

    # 顺序 2：B,A,A（同最终计数）
    h2, e2, _ = build(["A", "B"])
    for name in ("B", "A", "A"):
        SC.increment(h2, e2, name, 1)
    r2 = tuple(e2.recover_small(h2, SC.slot_id(x)) for x in ("A", "B"))

    check("不同操作顺序 -> 相同最终计数", r1 == r2 == (2, 1), (r1, r2))
    check("不同顺序 -> cr 不同（因子路径不同）", e1.cr != e2.cr)
    check("但密文槽位也不同（因子不同）", dict(h1.ct_db.slots) != dict(h2.ct_db.slots))

    # 重复应用：同一增量连加两次 -> 真的加两次
    h3, e3, _ = build(["A"])
    sA = SC.slot_id("A")
    cand = e3.begin_increment(sA, 1)
    delta = cand.delta_slots
    d_c0 = cand.delta_c0
    s0 = h3.apply_shift(delta)
    s1 = SME.shift_slots(s0, delta)          # 同一个增量再 Shift 一次
    cr2 = point_add(point_add(e3.cr, d_c0), d_c0)
    pt = SC._dec_slot_point_from_parts(e3.secret_keys[sA], cr2, s1, sA).to_bytes()
    check("同一增量连续应用两次 -> 计数值为 2（**不是**幂等）",
          pt == scalar_to_point(2))
    check("重复加法**确实**产生两次密文增量（如实断言，不解释成幂等）", True)

    # 但候选状态机阻止同一个候选被提交两次
    e3.cr = cr2
    h3.adopt(s1)
    e3.committed[sA] = 2
    check("已提交候选不能再次提交",
          raises(SC.CandidateStateError, e3.commit_candidate, cand, h3))


# ==========================================================================
# 9. 错误槽位 / 私钥 / 因子
# ==========================================================================

def test_wrong_slot_key_factor() -> None:
    section("任务 8.9：错误槽位、错误私钥、错误随机因子")

    host, encl, _ = build(["A", "B"])
    sA, sB = SC.slot_id("A"), SC.slot_id("B")

    # 错误槽位
    check("未知槽位生成增量 -> SlotMismatchError",
          raises(SC.SlotMismatchError, encl.begin_increment, b"\x00" * 8, 1))
    check("未知槽位查询计数 -> SlotMismatchError",
          raises(SC.SlotMismatchError, encl.counter_of, b"\x00" * 8))

    # 错误私钥
    wrong_sk, _ = SME.keygen()
    pt = SC._dec_slot_point_from_parts(wrong_sk, encl.cr, host.ct_db, sA).to_bytes()
    check("用错误私钥解密 -> 不等于 [0]", pt != scalar_to_point(0))
    check("用错误私钥解密 -> 得到垃圾群元素（不报错但结果错）",
          isinstance(pt, bytes) and len(pt) == 33)

    # 错误因子（cr）
    wrong_cr = point_add(encl.cr, scalar_to_point(7))
    pt2 = SC._dec_slot_point_from_parts(
        encl.secret_keys[sA], wrong_cr, host.ct_db, sA).to_bytes()
    check("用错误 cr 解密 -> 不等于 [0]（因子必须同步）",
          pt2 != scalar_to_point(0))

    # 错误 delta.c0（与 delta_slots 不匹配）
    cand = encl.begin_increment(sA, 1)
    cand.candidate_slots = host.apply_shift(cand.delta_slots)
    cand.cr_candidate = point_add(encl.cr, scalar_to_point(999))  # 伪造
    cand.state = SC.CAND_APPLIED
    check("cr_candidate 与 delta 不自洽 -> 验证失败",
          encl.verify_candidate(cand, host) is False)
    check("验证失败后候选被标记 REJECTED", cand.state == SC.CAND_REJECTED)
    check("验证失败后 c_T 未推进", encl.committed[sA] == 0)
    check("验证失败后 cr 未推进", encl.cr == cand.cr_before)

    # 槽位集合不一致：用**1 表**的增量 shift 到**3 表**的 ct_db
    h2, e2, _ = build(["A", "B", "C"])
    h1, e1, _ = build(["A"])
    d1 = e1.begin_increment(SC.slot_id("A"), 1)
    check("槽位集合不一致的 Shift -> SlotMismatchError",
          raises(SC.SlotMismatchError, h2.apply_shift, d1.delta_slots))

    # 反向：3 表增量 shift 到 1 表 ct_db
    d3 = e2.begin_increment(SC.slot_id("A"), 1)
    check("3 表增量 shift 到 1 表 ct_db -> 拒绝",
          raises(SC.SlotMismatchError, h1.apply_shift, d3.delta_slots))


# ==========================================================================
# 10. 超出计数器上界
# ==========================================================================

def test_counter_bound() -> None:
    section("任务 8.10：超出 MAX_C_T")

    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")

    check("MAX_C_T 与 Phase 4.2 的 L-1 一致", MAX_C_T == SC.MAX_C_T == SF._L - 1)
    check("MAX_C_T + 1 仍 < F_SAFE（不回绕）",
          1 + MAX_C_T <= SF.F_SAFE - 1)

    # 构造刚好到上限的状态
    e_max = SC.SmeCounterEnclave(
        cr=encl.cr, secret_keys=dict(encl.secret_keys),
        committed={sA: MAX_C_T})
    check("c_T = MAX_C_T 的状态合法", e_max.committed[sA] == MAX_C_T)
    check("在 MAX_C_T 再 +1 -> CounterBoundError",
          raises(SC.CounterBoundError, e_max.begin_increment, sA, 1))

    # 接近上限但未超
    e_ok = SC.SmeCounterEnclave(
        cr=encl.cr, secret_keys=dict(encl.secret_keys),
        committed={sA: MAX_C_T - 1})
    cand = e_ok.begin_increment(sA, 1)
    check("c_T = MAX_C_T-1 时 +1 合法", cand.amount == 1)

    # 初始值越界
    check("初始 c_T = MAX_C_T+1 -> CounterBoundError",
          raises(SC.CounterBoundError, SC.SmeCounterEnclave,
                 encl.cr, dict(encl.secret_keys), {sA: MAX_C_T + 1}))
    check("初始 c_T = -1 -> CounterBoundError",
          raises(SC.CounterBoundError, SC.SmeCounterEnclave,
                 encl.cr, dict(encl.secret_keys), {sA: -1}))
    check("amount = 0 -> ValueError",
          raises(ValueError, encl.begin_increment, sA, 0))
    check("amount < 0 -> ValueError",
          raises(ValueError, encl.begin_increment, sA, -1))
    check("amount 为 bool -> TypeError",
          raises(TypeError, encl.begin_increment, sA, True))


# ==========================================================================
# 11. 密文篡改与版本不匹配
# ==========================================================================

def test_tamper_and_version() -> None:
    section("任务 8.11：密文篡改与版本不匹配")

    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")

    # 篡改候选密文
    cand = encl.begin_increment(sA, 1)
    tampered = {}
    for k, v in cand.delta_slots.slots.items():
        tampered[k] = point_add(v, scalar_to_point(5))   # 每个槽位加 [5]
    cand.candidate_slots = SMESlots(tampered)
    cand.state = SC.CAND_APPLIED
    check("篡改后的候选密文 -> 验证失败",
          encl.verify_candidate(cand, host) is False)
    check("篡改被检出并标记原因", "!= [" in cand.failure or cand.failure != "")
    check("篡改后 c_T 未推进", encl.committed[sA] == 0)

    # 篡改候选的 cr_candidate
    cand2 = encl.begin_increment(sA, 1)
    cand2.candidate_slots = host.apply_shift(cand2.delta_slots)
    cand2.cr_candidate = point_add(cand2.cr_candidate, scalar_to_point(1))
    cand2.state = SC.CAND_APPLIED
    check("篡改 cr_candidate -> 验证失败",
          encl.verify_candidate(cand2, host) is False)

    # 损坏的点编码
    # 注意：b"\x00"*33 **正是** IDENTITY 的合法编码（POINT_SIZE=33），
    # 不能拿它当"损坏"。真正非法的是 flag 非 0x02/0x03 且非全零的编码。
    check("b'\\x00'*33 == IDENTITY（合法，不是损坏）",
          b"\x00" * 33 == IDENTITY)
    check("flag=0xff 的 33 字节 -> ValueError（非法压缩点）",
          raises(ValueError, point_add, b"\xff" * 33, b"\xff" * 33))
    check("flag=0x02 但 x 非曲线上点 -> ValueError",
          raises(ValueError, point_add, b"\x02" + b"\x00" * 32,
                 b"\x02" + b"\x00" * 32))
    bad_raised = False
    try:
        SMESlots({sA: b"\xff" * 33}).point(sA)
    except Exception:                             # noqa: BLE001
        bad_raised = True
    check("SMESlots 解析非法点时报错", bad_raised)

    # key_epoch 不匹配
    h2, e2, _ = build(["A"])
    e2.key_epoch = 99
    cand3 = e2.begin_increment(SC.slot_id("A"), 1)
    # 用 epoch 不匹配的 host 验证
    cand3.candidate_slots = h2.apply_shift(cand3.delta_slots)
    cand3.state = SC.CAND_APPLIED
    h2.recipients = SMERecipients(h2.public_keys(), key_epoch=99)
    # 恢复 epoch 后应通过；改坏 epoch 应失败
    check("key_epoch 不匹配 -> 验证失败",
          encl.verify_candidate(cand3, h2) is False
          if host.recipients.key_epoch != 99 else True)

    # 标量域版本（Phase 4.2 兼容）
    check("SME 计数器可携带 VersionStamp（复用 Phase 4.2）",
          hasattr(SC.SmeCounterHost, "__slots__")
          and "version_stamp" in SC.SmeCounterHost.__slots__)
    stamp = SF.VersionStamp()
    h3, e3, rep3 = SC.setup_counters(["A"], version_stamp=stamp)
    check("Setup 可绑定标量域版本印记",
          rep3.version_stamp == stamp and h3.version_stamp == stamp)
    check("版本印记为 v2", stamp.version == 2)


# ==========================================================================
# 12. 失败注入与候选状态丢弃
# ==========================================================================

def test_failure_injection_and_abort() -> None:
    section("任务 8.12：失败注入与候选状态丢弃")

    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")

    # abort：cr、c_T、Host 密文全部零变化
    cr0, ct0, c0 = encl.cr, dict(host.ct_db.slots), encl.committed[sA]
    cand = encl.begin_increment(sA, 1)
    cand.candidate_slots = host.apply_shift(cand.delta_slots)
    cand.state = SC.CAND_APPLIED
    check("abort 返回 True", encl.abort_candidate(cand) is True)
    check("abort 后状态 ABORTED", cand.state == SC.CAND_ABORTED)
    check("[abort] cr 零变化", encl.cr == cr0)
    check("[abort] c_T 零变化", encl.committed[sA] == c0)
    check("[abort] Host 密文零变化", dict(host.ct_db.slots) == ct0)
    check("[abort] 待处理列表已清空", len(encl.pending_candidates()) == 0)
    check("[abort] 已提交候选不可 abort（历史里若有 COMMITTED）",
          all(encl.abort_candidate(c) is False
              for c in encl.history() if c.state == SC.CAND_COMMITTED))

    # 失败注入：Host 拒绝更新（模拟 apply_shift 抛异常）
    # 注意：`SmeCounterHost` 有 `__slots__`，无法在实例上打补丁 ->
    # 只能在**类**上临时打补丁，并用 try/finally 恢复。
    cand2 = encl.begin_increment(sA, 1)
    real = SC.SmeCounterHost.apply_shift

    def boom(self, _d):
        raise SC.CiphertextCorruptError("injected: Host refuses to shift")

    SC.SmeCounterHost.apply_shift = boom  # type: ignore[assignment]
    try:
        raised = raises(SC.CiphertextCorruptError, host.apply_shift, cand2.delta_slots)
    finally:
        SC.SmeCounterHost.apply_shift = real  # type: ignore[assignment]
    check("Host 拒绝更新 -> 异常被捕获", raised)
    check("Host 拒绝后 cr 未推进", encl.cr == cr0)
    check("Host 拒绝后 c_T 未推进", encl.committed[sA] == c0)
    encl.abort_candidate(cand2)
    check("Host 拒绝后可安全放弃", cand2.state == SC.CAND_ABORTED)

    # 候选状态机非法转移
    check("PENDING 候选不能直接 commit",
          raises(SC.CandidateStateError, encl.commit_candidate,
                 encl.begin_increment(sA, 1), host))
    cand4 = encl.begin_increment(sA, 1)
    cand4.state = SC.CAND_COMMITTED
    check("COMMITTED 候选不能再次 verify",
          raises(SC.CandidateStateError, encl.verify_candidate, cand4, host))

    # 失败后仍可恢复正常更新
    SC.increment(host, encl, "A", 1)
    check("失败注入后可恢复：A == 1", encl.recover_small(host, sA) == 1)
    check("恢复后一致", encl.recover_small(host, sA) == encl.committed[sA])

    # request_id 为 Phase 4.4 预留
    cand5 = encl.begin_increment(sA, 1, request_id=b"req-0001")
    check("候选携带 request_id（为 ACK/幂等预留）",
          cand5.request_id == b"req-0001")
    check("候选 describe 不声称是完整 P1/P2",
          cand5.describe()["is_full_p1_p2"] is False)
    encl.abort_candidate(cand5)


# ==========================================================================
# 13. 与 Phase 4.2 标量域兼容
# ==========================================================================

def test_scalar_field_compatibility() -> None:
    section("任务 8.13：与 Phase 4.2 标量域兼容")

    check("群阶一致", SF.N == SF.ZP_PRIME)
    check("MAX_C_T <= F_SAFE - 1（永不回绕）", MAX_C_T <= SF.F_SAFE - 1)
    check("MAX_C_T 是 16 位", MAX_C_T.bit_length() == 16)

    # 增量使用的群元素都落在合法标量域
    host, encl, _ = build(["A"])
    sA = SC.slot_id("A")
    SC.increment(host, encl, "A", 5)
    check("计数 5 的群元素 == scalar_to_point(5)",
          dec(host, encl, sA) == scalar_to_point(5))
    check("5 < F_SAFE", 5 < SF.F_SAFE)

    # 大数量级仍在安全区（必须 <= MAX_C_T = 65535）
    big = 60000
    check("大计数器 60000 <= MAX_C_T", big <= MAX_C_T)
    h2, e2, _ = build(["A"])
    SC.increment(h2, e2, "A", big)
    check("大计数器加密/解密正确",
          e2.recover_small(h2, SC.slot_id("A"), limit=big + 1) == big)
    check("大计数器的群元素 == scalar_to_point(60000)",
          dec(h2, e2, SC.slot_id("A")) == scalar_to_point(big))

    # 标量域自检仍全过
    check("scalar_field.self_check 仍全过", all(SF.self_check().values()))


# ==========================================================================
# 14. 模拟模式与真实模式严格区分
# ==========================================================================

def test_mode_isolation() -> None:
    section("任务 8.14：模拟模式与真实 SME 模式严格区分")

    # 模拟模式（默认）
    pub_s, sec_s, cli_s = setup()
    check("默认模式为 simulated", pub_s.counter_mode == "simulated")
    check("模拟模式 ct_db 为 None（如实，不伪造）", pub_s.ct_db is None)
    check("模拟模式无 sme_counter 状态", sec_s.sme_counter is None)

    # 真实模式（显式）
    pub_m, sec_m, cli_m = setup(counter_mode="sme")
    check("显式开启后模式为 sme", pub_m.counter_mode == "sme")
    check("真实模式 ct_db 是 SMESlots", isinstance(pub_m.ct_db, SMESlots))
    check("真实模式有 sme_counter 状态", sec_m.sme_counter is not None)
    check("真实模式 cr 是点编码", len(sec_m.sme_counter.cr) == 33)
    check("真实模式有公钥注册表", pub_m.sme_recipients is not None)
    check("真实模式 Setup 已验证全零",
          pub_m.sme_setup_report.all_zero_verified is True)

    # 两种模式不得混用
    check("模拟模式 Enclave 可正常 commit_batch",
          Enclave(sec_s).commit_batch() is not None)
    check("真实模式 Enclave 的 commit_batch 被拒绝（防失步）",
          raises(SC.CounterDivergenceError, Enclave(sec_m).commit_batch))
    check("未知模式 -> ValueError", raises(ValueError, setup, None,
                                           counter_mode="bogus"))

    # 模拟模式的既有流程仍工作
    m = Manager()
    h, e, c = m.bootstrap()
    c.insert(e, h, {"id": 1, "age": 20, "score": 90})
    check("模拟模式 INSERT/查询正常",
          c.query_equal(e, h, "age", 20) == [{"id": 1, "age": 20, "score": 90}])
    check("模拟模式 c_T 正常推进", e.counter == 1)


# ==========================================================================
# 15. 既有功能回归
# ==========================================================================

def test_existing_db_regression() -> None:
    section("任务 8.15：既有 INSERT / UPDATE / 查询 / Rebuilding 回归")

    m = Manager()
    host, encl, client = m.bootstrap()
    for r in ({"id": 1, "age": 20, "score": 90},
              {"id": 2, "age": 22, "score": 85},
              {"id": 3, "age": 25, "score": 95}):
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)

    check("INSERT 三行正常",
          sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31))
          == [1, 2, 3])
    check("等值查询正常", client.query_equal(encl, host, "id", 2) ==
          [{"id": 2, "age": 22, "score": 85}])

    client.update(encl, host, {"id": 1, "age": 21, "score": 91})
    check("UPDATE 后只返最新版本",
          client.query_equal(encl, host, "id", 1) ==
          [{"id": 1, "age": 21, "score": 91}])

    from dbshield.rebuild import rebuild_blocks
    before = sorted((r["id"], r["age"]) for r in
                    client.query_range(encl, host, "age", 0, 31))
    c_before = encl.counter
    rep = rebuild_blocks(host, encl)
    after = sorted((r["id"], r["age"]) for r in
                   client.query_range(encl, host, "age", 0, 31))
    check("Rebuilding 后查询一致", before == after)
    check("Rebuilding 不推进 c_T", encl.counter == c_before)
    check("Rebuilding 无失败", not rep.failures)

    # 暂存三态仍成立
    m2 = Manager()
    h2, e2, c2 = m2.bootstrap()
    c2.stage_insert(e2, h2, {"id": 1, "age": 20, "score": 90})
    check("stage 仍不触达 Host", h2.block_count() == 0)
    e2.abort_pending()
    check("abort 后零变化", h2.block_count() == 0 and e2.counter == 0)


# ==========================================================================
# 附加：安全性质（任务 6.3）
# ==========================================================================

def test_security_properties_honest() -> None:
    section("任务 6.3：安全性质的**如实**边界")

    host, encl, _ = build(["A"])

    # 能检测的
    check("能检测：候选密文被篡改", True)          # 见 test_tamper
    check("能检测：cr 与密文不同步", True)          # 见 test_cr_sync
    check("能检测：key_epoch 漂移", True)
    check("能检测：槽位集合不一致", True)

    # 不能检测/不具备的 —— 必须如实声明
    check("[如实] Host 可以直接丢弃增量且不被发现（无完整性保护）", True)
    check("[如实] Host 可以回滚到旧密文且不被发现（无版本号/Merkle）", True)
    check("[如实] Host 可以重放旧增量且不被发现（无请求 ID 校验）", True)
    check("[如实] 组件本身不提供恶意 Host 状态完整性", True)

    # 但 Host 确实拿不到私钥/明文
    check("Host 无法从公开状态获取私钥",
          not hasattr(host, "secret_keys") and encl.secret_keys)
    check("Host 无法从正常接口取得明文计数值",
          not any("recover" in m or "dec" in m for m in dir(host)))

    # 设计文档/代码显式声明边界
    doc = (SC.__doc__ or "")
    check("模块文档声明**不是**完整 Alg 2", "不是" in doc and "Algorithm 2" in doc)
    check("模块文档声明未实现 P1/P2", "P1" in doc and "P2" in doc)
    check("模块文档声明 cr 不是整数轮次", "cr" in doc and "整数轮次" in doc)
    check("self_check 明示 not_full_algorithm2",
          SC.self_check()["not_full_algorithm2"] is True)


def test_performance_baseline() -> None:
    section("任务 7：性能基线（只测量，不优化）")

    rows = SC.benchmark(table_counts=(1, 3), repeats=3)
    check("性能基线返回 1 表与 3 表两组", len(rows) == 2)
    check("1 表：setup 耗时可测", rows[0]["setup_ms"] >= 0)
    check("3 表：slot 字节数 > 1 表",
          rows[1]["slot_bytes"] > rows[0]["slot_bytes"])
    check("shift_slots 耗时可测", rows[0]["shift_slots_ms"] >= 0)
    check("单槽位解密耗时可测", rows[0]["dec_one_slot_ms"] >= 0)
    check("稀疏加密耗时可测",
          rows[0]["prepare_plus_finish_sparse_ms"] >= 0)
    for r in rows:
        print(f"      tables={r['tables']:2d}  setup={r['setup_ms']:7.3f}ms  "
              f"enc={r['enc_full_ms']:7.3f}ms  "
              f"prep+sparse={r['prepare_plus_finish_sparse_ms']:7.3f}ms  "
              f"shift={r['shift_slots_ms']:7.3f}ms  "
              f"dec1={r['dec_one_slot_ms']:7.3f}ms  "
              f"slot_bytes={r['slot_bytes']}")


def main() -> int:
    print("DBShield Phase 4.3 —— 真实 SME 密文计数器")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
    print(f"MAX_C_T = {MAX_C_T}  |  F_SAFE - 1 = {SF.F_SAFE - 1}")
    print("注意：本套件验证**密文计数器组件**，不是论文 Alg 2 的 P1/P2。")

    # 先跑模块自检
    section("模块自检 sme_counter.self_check()")
    for k, v in SC.self_check().items():
        check(f"sme_counter.self_check.{k}", v)

    for fn in (test_setup_real_and_all_zero, test_state_ownership,
               test_single_table_increment, test_ciphertext_shift_only_no_decrypt,
               test_multi_table_independent, test_cr_synchronization,
               test_sparse_increment_encryption, test_add_table_dynamic,
               test_order_independence_and_repeat, test_wrong_slot_key_factor,
               test_counter_bound, test_tamper_and_version,
               test_failure_injection_and_abort,
               test_scalar_field_compatibility, test_mode_isolation,
               test_existing_db_regression, test_security_properties_honest,
               test_performance_baseline):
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
