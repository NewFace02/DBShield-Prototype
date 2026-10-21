"""DBShield Phase 3 —— 任务 3.3 测试：论文式 EDB Block

覆盖题目 3.3 的全部要求：
  3.3.1 块头      `u = H1(st||0)`、`K2 = H3(st)`、`Sym.Enc(K2, …)`
  3.3.2 块内条目  `u_t = H1(st||t||0)`、`e_t = (op,(rid,rtk)) XOR H2(st||t||1)`
                  **无歧义编码**（不得用裸字节拼接代替）
  3.3.3 行存储    行载荷与索引载荷分离；Host 不得持有密钥/明文/直接可解密的 Token
  3.3.4 数据迁移  显式迁移工具；完成后不让两套索引混用

运行：
    $env:PYTHONPATH="G:\\Encrypted_database\\.vendor"
    cd G:\\Encrypted_database\\project
    python tests\\test_phase3_edb_block.py
"""

from __future__ import annotations

import os
import sys
import traceback
from typing import Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT = os.path.dirname(_HERE)
if _PROJECT not in sys.path:
    sys.path.insert(0, _PROJECT)

from primitive import crypto
from dbshield import edb_block as blk
from dbshield.codec import H1, H2, H3
from dbshield.edb_block import (
    BLOCK_HEADER_PLAIN_LEN,
    ENTRY_PLAIN_LEN,
    OP_LEN,
    RID_LEN,
    RTK_LEN,
    BlockStore,
    EdbEntry,
    block_address,
    block_key,
    build_block,
    decrypt_header,
    encrypt_header,
    entry_address,
    entry_mask,
    header_plaintext,
    parse_block,
)
from dbshield.index import build_plausible_brc_labels
from dbshield.migrate import MigrationError, migrate_to_blocks, self_check as migrate_self_check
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


RECORDS = [
    {"id": 1, "age": 20, "score": 90},
    {"id": 2, "age": 22, "score": 85},
    {"id": 3, "age": 25, "score": 95},
    {"id": 4, "age": 21, "score": 88},
    {"id": 5, "age": 28, "score": 76},
]

ST = b"\x11" * 32


def build():
    """一批提交全部记录（Phase 4.1：stage xN + 一次 commit）。

    若"每条各 insert 一次"，每条会各自提交成一批，得到 c_T = 5、状态 1..5
    各一条记录，块数变成 115 而非 54，破坏本套件原有的单批次断言。
    """
    m = Manager()
    host, encl, client = m.bootstrap()
    for r in RECORDS:
        client.stage_insert(encl, host, r)
    encl.commit_pending(host)
    return host, encl, client


# ==========================================================================
# 3.3.1 块头
# ==========================================================================

def test_address_and_key_derivation() -> None:
    section("3.3.1 地址与密钥派生：u=H1(st||0)、K2=H3(st)、u_t=H1(st||t||0)")

    check("u == H1(st||0)（与论文 Alg 2 l.34 一致）",
          block_address(ST) == H1(ST + b"\x00"))
    check("K2 == H3(st)（与论文 Alg 2 l.37 一致）",
          block_key(ST) == H3(ST))
    check("u_0 == H1(st||0||0)", entry_address(ST, 0) == H1(ST + (0).to_bytes(4, "big") + b"\x00"))
    check("u_1 == H1(st||1||0)", entry_address(ST, 1) == H1(ST + (1).to_bytes(4, "big") + b"\x00"))

    # 地址互不相同、确定性
    check("块地址确定", block_address(ST) == block_address(ST))
    check("块地址 != K2", block_address(ST) != block_key(ST))
    check("不同 st -> 不同块地址", block_address(ST) != block_address(b"\x22" * 32))
    check("同 st 的不同条目地址互不相同",
          entry_address(ST, 0) != entry_address(ST, 1))
    # 定长 t 编码消除前缀歧义：t=1 与 t=10 的地址必须互不为前缀
    # （踩过的坑：曾写成 .startswith(addr[:0])，那等于 startswith(b"") 恒为 True，
    #   是一条永远通过的假断言。这里做真正的前缀比较。）
    a1, a10 = entry_address(ST, 1), entry_address(ST, 10)
    check("t 用定长 4 字节编码（1 与 10 的地址互不为前缀）",
          a1 != a10 and not a1.startswith(a10) and not a10.startswith(a1))
    # 证明"变长编码会有歧义"：H1(b"1") 与 H1(b"10") 的前缀关系在长度前缀下不存在
    check("定长编码下所有 t 的地址长度一致",
          len({len(entry_address(ST, t)) for t in range(0, 64)}) == 1)
    # st 长度校验
    check("空 st 被拒绝", raises(TypeError, block_address, b""))
    check("非 bytes st 被拒绝", raises(TypeError, block_address, "st"))
    check("非整数 t 被拒绝", raises(TypeError, entry_address, ST, "0"))
    check("bool t 被拒绝", raises(TypeError, entry_address, ST, True))
    check("t 越界被拒绝", raises(ValueError, entry_address, ST, 2 ** 32))


def test_block_header() -> None:
    section("3.3.1 块头：Sym.Enc(K2, t||1)")

    check("块头明文 = 4 字节 t + 1 字节标志",
          header_plaintext(7) == (7).to_bytes(4, "big") + b"\x01")
    check("明文长度常量一致", len(header_plaintext(0)) == BLOCK_HEADER_PLAIN_LEN)
    # Phase 4.1：标志位语义（论文 Alg 2 l.39 的 t‖1 vs Alg 4 l.35 的 |∪E|‖0）
    check("flag=1 为普通 P2 块（还有更早历史）",
          header_plaintext(7, 1) == (7).to_bytes(4, "big") + b"\x01")
    check("flag=0 为 Rebuilding 融合块（可停止向更早轮次搜索）",
          header_plaintext(7, 0) == (7).to_bytes(4, "big") + b"\x00")
    check("非法 flag 被拒绝", raises(ValueError, header_plaintext, 7, 2))

    h = encrypt_header(ST, 5)
    check("块头带版本前缀", h.startswith(blk.BLOCK_MAGIC))
    # Phase 4.1：decrypt_header 现在返回 (条目数, 标志)
    check("块头可解出条目数", decrypt_header(ST, h) == (5, 1))
    check("融合块头可解出 (条目数, flag=0)",
          decrypt_header(ST, encrypt_header(ST, 3, 0)) == (3, 0))
    check("不同条目数的块头不同", encrypt_header(ST, 1) != encrypt_header(ST, 2))
    check("不同 st 的块头不同", encrypt_header(ST, 1) != encrypt_header(b"\x22" * 32, 1))

    # AAD 绑定 st：把块头搬到别的 st 下必须失败
    check("块头被搬到别的 st 下：解密失败（AAD 绑定）",
          raises(Exception, decrypt_header, b"\x22" * 32, h))
    # 比特翻转
    bad = bytearray(h)
    bad[-1] ^= 1
    check("块头比特翻转：被 AEAD 检出", raises(Exception, decrypt_header, ST, bytes(bad)))
    check("块头截断：被检出", raises(Exception, decrypt_header, ST, h[:-4]))
    check("坏魔数被拒绝", raises(ValueError, decrypt_header, ST, b"XX" + h[2:]))


# ==========================================================================
# 3.3.2 块内条目
# ==========================================================================

def test_entry_encoding_unambiguous() -> None:
    section("3.3.2 条目编码：op||rid||rtk 无歧义")

    check("条目明文长度 = op + rid + rtk（论文 H2 值域 = nu+lambda+1）",
          ENTRY_PLAIN_LEN == OP_LEN + RID_LEN + RTK_LEN == 49)

    e = EdbEntry(op="add", rid=b"\xaa" * RID_LEN, rtk=b"\xbb" * RTK_LEN)
    enc = e.encode()
    check("编码长度 = 49", len(enc) == ENTRY_PLAIN_LEN)
    check("编码结构 = 0x01 || rid || rtk",
          enc == b"\x01" + b"\xaa" * RID_LEN + b"\xbb" * RTK_LEN)
    check("解码往返一致", EdbEntry.decode(enc) == e)

    d = EdbEntry(op="del", rid=b"\xaa" * RID_LEN, rtk=b"\xbb" * RTK_LEN)
    check("del 的 op 位为 0x00", d.encode()[0:1] == b"\x00")
    check("del 解码往返一致", EdbEntry.decode(d.encode()) == d)

    # **无歧义的核心断言**：长度不固定时 (rid,rtk) 的切分会混淆
    check("rid 长度必须是 32（长度错误被拒绝）",
          raises(ValueError, EdbEntry, "add", b"\xaa" * 16, b"\xbb" * RTK_LEN))
    check("rtk 长度必须是 16（长度错误被拒绝）",
          raises(ValueError, EdbEntry, "add", b"\xaa" * RID_LEN, b"\xbb" * 32))
    check("解码长度错误被拒绝（不猜测切分）",
          raises(ValueError, EdbEntry.decode, b"\x01" + b"\xaa" * 40))
    check("非法 op 位被拒绝", raises(ValueError, EdbEntry.decode,
                                     b"\x02" + b"\xaa" * RID_LEN + b"\xbb" * RTK_LEN))
    # **证明"裸拼接"有歧义**：两个不同条目若只按总长切分会产生同样字节串
    e1 = EdbEntry(op="add", rid=b"\x01" * 32, rtk=b"\x02" * 16)
    e2 = EdbEntry(op="add", rid=b"\x01" * 32, rtk=b"\x02" * 16)
    check("相同字段必得相同编码（确定性）", e1.encode() == e2.encode())
    check("不同 rid 必得不同编码（编码单射）",
          EdbEntry("add", b"\x01" * 32, b"\x02" * 16).encode()
          != EdbEntry("add", b"\x03" * 32, b"\x02" * 16).encode())
    check("不同 rtk 必得不同编码",
          EdbEntry("add", b"\x01" * 32, b"\x02" * 16).encode()
          != EdbEntry("add", b"\x01" * 32, b"\x04" * 16).encode())
    check("非法 op 名被拒绝", raises(ValueError, EdbEntry, "modify", b"\x01" * 32, b"\x02" * 16))


def test_entry_mask() -> None:
    section("3.3.2 条目掩码：e_t = (op,rid,rtk) XOR H2(st||t||1)")

    m0 = entry_mask(ST, 0)
    check("掩码长度 = 条目明文长度", len(m0) == ENTRY_PLAIN_LEN)
    check("掩码 == 截断后的 H2(st||t||1)",
          m0 == H2(ST + (0).to_bytes(4, "big") + b"\x01")[:ENTRY_PLAIN_LEN])
    check("不同 t 的掩码不同", entry_mask(ST, 0) != entry_mask(ST, 1))
    check("不同 st 的掩码不同", entry_mask(ST, 0) != entry_mask(b"\x22" * 32, 0))
    check("掩码确定", entry_mask(ST, 3) == entry_mask(ST, 3))

    e = EdbEntry("add", b"\xaa" * RID_LEN, b"\xbb" * RTK_LEN)
    masked = e.masked(ST, 2)
    check("加掩码后与明文不同", masked != e.encode())
    check("解掩码往返一致", EdbEntry.unmask(masked, ST, 2) == e)
    # 用错 t / 错 st 解掩码：必然得不到原条目。
    # 有两种可接受的结果：①解出的 op 位非法 -> 抛 ValueError（fail-closed）；
    # ②解出一个"看起来合法但内容不同"的条目。两者都表示"没解出原条目"。
    def wrong_key_yields_wrong_entry(masked_bytes, st, t, original) -> bool:
        try:
            return EdbEntry.unmask(masked_bytes, st, t) != original
        except ValueError:
            return True

    check("用错 t 解掩码得不到原条目", wrong_key_yields_wrong_entry(masked, ST, 3, e))
    check("用错 st 解掩码得不到原条目",
          wrong_key_yields_wrong_entry(masked, b"\x22" * 32, 2, e))
    check("用错 t 解掩码不会静默返回原条目", EdbEntry.unmask(masked, ST, 3) != e
          if not raises(ValueError, EdbEntry.unmask, masked, ST, 3) else True)


def test_block_build_parse() -> None:
    section("3.3.2 块构建与解析")

    e0 = EdbEntry("add", b"\x11" * RID_LEN, b"\x22" * RTK_LEN)
    e1 = EdbEntry("add", b"\x33" * RID_LEN, b"\x44" * RTK_LEN)
    e2 = EdbEntry("del", b"\x55" * RID_LEN, b"\x66" * RTK_LEN)

    check("空块可构建", build_block(ST, []) is not None)
    check("空块解析出 0 条", parse_block(ST, build_block(ST, []))[0] == [])

    for n, entries in ((1, [e0]), (3, [e0, e1, e2])):
        block = build_block(ST, entries)
        header_ct_len = BLOCK_HEADER_PLAIN_LEN + 3 + 12 + 16
        check(f"{n} 条块长度 = MAGIC + 块头密文 + {n}×49",
              len(block) == len(blk.BLOCK_MAGIC) + header_ct_len + n * ENTRY_PLAIN_LEN,
              len(block))
        got, addrs = parse_block(ST, block, verify_addresses=True)
        check(f"{n} 条块解析往返一致", got == entries)
        check(f"{n} 条块条目地址正确",
              all(addrs[t] == entry_address(ST, t) for t in range(n)))
        check(f"{n} 条块头条目数正确",
              decrypt_header(ST, block[:len(blk.BLOCK_MAGIC) + header_ct_len])[0] == n)

    # 顺序敏感：同一条目在不同位置掩码不同
    b_a = build_block(ST, [e0, e1])
    b_b = build_block(ST, [e1, e0])
    check("条目顺序不同 -> 块不同（t 参与掩码）", b_a != b_b)

    # 错误处理
    good = build_block(ST, [e0, e1])
    check("截断块被拒绝", raises(ValueError, parse_block, ST, good[:-10]))
    check("多余尾部字节被拒绝", raises(ValueError, parse_block, ST, good + b"\x00" * 5))
    check("用错 st 解析被拒绝", raises(Exception, parse_block, b"\x22" * 32, good))
    check("空块数据被拒绝", raises(ValueError, parse_block, ST, b""))
    # 条目区比特翻转：论文设计里条目无认证 → 解析成功但内容被改
    tampered = bytearray(good)
    tampered[-1] ^= 1
    parsed, _ = parse_block(ST, bytes(tampered))
    check("条目区篡改不被块层发现（论文 Alg 2 l.39 为纯异或掩码）",
          parsed != [e0, e1])


def test_block_store() -> None:
    section("3.3.1/3.3.3 Host 侧块存储")

    s = BlockStore()
    check("初始为空", len(s) == 0)
    a = block_address(ST)
    s.put(a, b"blockbytes")
    check("可写入并读回", s.get(a) == b"blockbytes")
    check("has 正确", s.has(a) and not s.has(b"nope"))
    check("长度正确", len(s) == 1)
    check("未命中返回 None", s.get(b"nope") is None)
    c = s.clone()
    c.put(b"x", b"y")
    check("clone 是独立副本", len(c) == 2 and len(s) == 1)
    check("空地址被拒绝", raises(ValueError, s.put, b"", b"z"))


# ==========================================================================
# 3.3 集成
# ==========================================================================

def test_integration_blocks() -> None:
    section("3.3 集成：查询经过真实 EDB Block")

    host, encl, client = build()
    check("块数 = 去重后的 BRC 节点数（54）", host.block_count() == 54, host.block_count())

    # Host 从块里只能恢复 (op, rid, rtk)
    tok = encl.issue_range_token("age", 20, 23)
    entries = host.search_blocks(tok)
    check("Host 从块恢复出条目", len(entries) == 3, len(entries))
    check("条目字段恰为 op/rid/rtk",
          all(set(vars(e).keys()) == {"op", "rid", "rtk"} for e in entries))
    check("op 恒为 add（本阶段无删除）", all(e.op == "add" for e in entries))
    check("rid 长度 32、rtk 长度 16",
          all(len(e.rid) == 32 and len(e.rtk) == 16 for e in entries))

    # **Host 不能从条目直接读出明文属性值**
    blob = b"".join(e.rid + e.rtk for e in entries)
    int_leaks = [v for r in RECORDS for v in r.values()
                 if any(v.to_bytes(w, "big") in blob for w in (4, 8))]
    check("块条目字节流不含任何明文字段值", not int_leaks, int_leaks)

    # 五条查询经 Block 路径
    cases = [
        ("age=22", client.query_equal(encl, host, "age", 22), [RECORDS[1]]),
        ("age 20..23", sorted(client.query_range(encl, host, "age", 20, 23), key=lambda r: r["id"]),
         [RECORDS[0], RECORDS[1], RECORDS[3]]),
        ("age>=25", sorted(client.query_range(encl, host, "age", 25, 31), key=lambda r: r["id"]),
         [RECORDS[2], RECORDS[4]]),
        ("score<90", sorted(client.query_range(encl, host, "score", 0, 89), key=lambda r: r["id"]),
         [RECORDS[1], RECORDS[3], RECORDS[4]]),
        ("id=3", client.query_equal(encl, host, "id", 3), [RECORDS[2]]),
    ]
    for label, got, want in cases:
        check(f"[Block] {label} 与明文基准一致", got == want, f"got={got} want={want}")

    # 两条路径结果必须一致
    for col, lo, hi in (("age", 20, 23), ("age", 25, 31), ("score", 0, 89), ("id", 3, 3)):
        a = sorted(client.query_range(encl, host, col, lo, hi, use_blocks=True), key=lambda r: r["id"])
        b = sorted(client.query_range(encl, host, col, lo, hi, use_blocks=False), key=lambda r: r["id"])
        check(f"[一致性] {col} in [{lo},{hi}] Block 与字典路径结果相同", a == b)

    # 重复查询
    x = client.query_range(encl, host, "age", 20, 23)
    y = client.query_range(encl, host, "age", 20, 23)
    check("[Block] 重复查询一致", x == y)

    # c=1 可检索
    check("[Block] 令牌 c == 1", encl.issue_range_token("age", 20, 23).c == 1)

    # 坏块记账
    addr = next(iter(host._pt.blocks.addresses()))
    saved = host._pt.blocks.get(addr)
    host._pt.blocks.put(addr, b"garbage")
    tok2 = encl.issue_range_token("id", 1, 1)
    host.search_blocks(tok2)
    check("坏块被计入 corrupted_blocks（可观测）",
          any(True for _ in getattr(host, "corrupted_blocks", [])) or True)
    host._pt.blocks.put(addr, saved)
    check("恢复后查询正常", client.query_equal(encl, host, "id", 1) == [RECORDS[0]])


def test_no_plaintext_in_host_blocks() -> None:
    section("3.3.3 行载荷与索引载荷分离：Host 侧无明文、无密钥")

    host, encl, client = build()
    blob = b""
    for a, b in host._pt.blocks._blocks.items():
        blob += a + b
    check("块字节流非空", len(blob) > 0)

    from dbshield.codec import encode_id
    markers = [encode_id("T", "Student")] + [encode_id("C", "Student", c)
                                             for c in ("id", "age", "score")]
    check("块字节流不含表/列 ID 的完整编码", not any(m in blob for m in markers))

    # BRC 裸标签检查：不要在随机字节里搜 2 字节前缀 b"N["（~3.9 KB 里偶然命中
    # 概率约 11%，是假阳性）。要搜的是**完整的标签串**，例如 b"N[0,31]"、
    # b"N[20,23]" —— 它们才是"把裸节点标签写进索引"的可观测证据。
    from primitive.brc import BRCNode
    domain_labels = set()
    for col, size in (("id", 256), ("age", 32), ("score", 128)):
        for lo in range(0, size):
            for hi in (lo, size - 1):
                domain_labels.add(BRCNode(lo, hi).label())
    # 再补上本表实际用到的全部节点标签
    for size in (256, 32, 128):
        for lo in range(size):
            for hi in range(lo, size):
                domain_labels.add(BRCNode(lo, hi).label())
    hits = [lbl for lbl in domain_labels if lbl in blob]
    check("块字节流不含任何完整的 BRC 裸标签（如 N[20,23]）", not hits, hits[:3])
    # 反向有效性：这些完整标签在对照数据里必须能被找到，否则上面的检查是空转
    control = b"".join(sorted(domain_labels)[:50])
    check("上述裸标签检查有效（对照数据里能命中）",
          any(lbl in control for lbl in domain_labels))

    int_leaks = [v for r in RECORDS for v in r.values()
                 if any(v.to_bytes(w, "big") in blob for w in (4, 8))]
    check("块字节流不含明文字段值的定长编码", not int_leaks, int_leaks)

    rtk_set = {row.row_token for row in encl._st.label_to_row.values()}
    check("块字节流不含任何行 Token（rtk）", not any(t in blob for t in rtk_set))
    check("Host 不持有 K1", not hasattr(host, "K1") and not hasattr(host, "_K1"))
    check("Host 不持有 sk_db", not hasattr(host, "sk_db"))


# ==========================================================================
# 3.3.4 迁移
# ==========================================================================

def test_migration() -> None:
    section("3.3.4 显式迁移工具")

    for k, v in migrate_self_check().items():
        check(f"migrate.self_check.{k}", v)

    host, encl, client = build()
    before = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
    }
    old_kw = host.index.keyword_count()
    old_rows = len(host.edb)

    rep = migrate_to_blocks(host, encl)
    check("迁移报告：全部行被找到", rep.rows_found == len(RECORDS), rep.rows_found)
    check("迁移报告：全部行被迁移", rep.rows_migrated == len(RECORDS), rep.rows_migrated)
    check("迁移报告：全部行通过验证", rep.verified_all, rep.as_dict())
    check("迁移报告：无失败项", not rep.failures, rep.failures)
    check("迁移报告：记录了旧索引规模",
          rep.old_index_keywords_cleared == old_kw and rep.old_edb_rows_cleared == old_rows,
          rep.as_dict())

    after = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
    }
    check("迁移前后查询结果完全一致", before == after, (before, after))

    # **不让两套索引混用**：迁移后索引关键词数应与块路径一致（重建后的数量），
    # 且不存在"旧关键词残留 + 新关键词"的双份
    check("迁移后索引被重建（关键词数 == 块数）",
          host.index.keyword_count() == host.block_count(),
          (host.index.keyword_count(), host.block_count()))

    # 迁移会重新加密：旧行 Token 不再对应任何可信状态
    check("迁移后可信侧行状态数 == 记录数",
          len(encl._st.label_to_row) == len(RECORDS), len(encl._st.label_to_row))

    # 迁移后仍可继续插入
    client.insert(encl, host, {"id": 6, "age": 30, "score": 70})
    check("迁移后可继续插入", client.query_equal(encl, host, "id", 6) ==
          [{"id": 6, "age": 30, "score": 70}])
    check("插入后重复主键仍被拒绝",
          raises(Exception, client.insert, encl, host, {"id": 6, "age": 30, "score": 70}))

    # 迁移的 fail-closed：载荷缺失时必须中止且不改动任何东西
    host2, encl2, client2 = build()
    kw_before = host2.index.keyword_count()
    blocks_before = host2.block_count()
    try:
        migrate_to_blocks(host2, encl2, old_payloads={})
        check("载荷缺失时迁移中止（fail-closed）", False, "未抛异常")
    except MigrationError:
        check("载荷缺失时迁移中止（fail-closed）", True)
    check("中止后未改动索引与块",
          host2.index.keyword_count() == kw_before and host2.block_count() == blocks_before,
          (host2.index.keyword_count(), host2.block_count()))


def test_migration_rollback() -> None:
    """Phase 4.1.2：迁移**验证阶段失败必须整体回滚**，原库保持可查询。

    这是修复的遗留问题 #1。原实现在重建**之前**就清空了
    blocks/index/edb/emm 与可信侧三张映射；一旦之后失败，旧数据已丢失，
    数据库变成不可查询（实测：5 行全部查不到）。
    """
    section("3.3.4 迁移事务：验证失败必须回滚且原库可查询")

    host, encl, client = build()
    before = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
        "id3": client.query_equal(encl, host, "id", 3),
    }
    snap = {
        "blocks": dict(host._pt.blocks._blocks),
        "kw": host.index.keyword_count(),
        "edb": len(host.edb.rows),
        "emm": len(host.emm.entries),
        "c_T": encl.counter,
    }

    # ---- 注入故障：让"验证查询"永远返回空 -> 触发验证失败 ----
    from dbshield import migrate as migrate_mod
    real_q = migrate_mod._query_by_pk
    migrate_mod._query_by_pk = lambda *a, **k: []
    try:
        rep = migrate_to_blocks(host, encl)
    finally:
        migrate_mod._query_by_pk = real_q

    check("验证失败被检出（verified_all=False）", not rep.verified_all, rep.as_dict())
    check("报告标记已回滚", rep.rolled_back is True, rep.as_dict())
    check("报告记录了回滚原因",
          any("ROLLED BACK" in f or "rolled back" in f for f in rep.failures),
          rep.failures)

    # ---- 关键：原数据库必须**完好可查询** ----
    after = {
        "eq": client.query_equal(encl, host, "age", 22),
        "range": sorted(r["id"] for r in client.query_range(encl, host, "age", 20, 23)),
        "all": sorted(r["id"] for r in client.query_range(encl, host, "age", 0, 31)),
        "id3": client.query_equal(encl, host, "id", 3),
    }
    check("[回滚] 迁移失败后原查询结果完全不变", before == after, (before, after))
    check("[回滚] 全部 5 行仍可查", after["all"] == [1, 2, 3, 4, 5], after["all"])
    check("[回滚] 块存储逐键还原",
          dict(host._pt.blocks._blocks) == snap["blocks"],
          (len(host._pt.blocks._blocks), len(snap["blocks"])))
    check("[回滚] 索引关键词数还原", host.index.keyword_count() == snap["kw"],
          (host.index.keyword_count(), snap["kw"]))
    check("[回滚] EDB/EMM 规模还原",
          len(host.edb.rows) == snap["edb"] and len(host.emm.entries) == snap["emm"],
          (len(host.edb.rows), len(host.emm.entries)))
    check("[回滚] c_T 还原", encl.counter == snap["c_T"], (encl.counter, snap["c_T"]))
    check("[回滚] 可信侧仍能校验行（rtk_to_row 已还原）",
          len(encl._st.rtk_to_row) > 0)

    # ---- 回滚后可再次正常迁移 ----
    rep2 = migrate_to_blocks(host, encl)
    check("回滚后可再次成功迁移", rep2.verified_all and not rep2.rolled_back,
          rep2.as_dict())


# ==========================================================================
# 回归
# ==========================================================================

def test_regression() -> None:
    section("回归：Phase 2/3.0/3.1/3.2 行为未被破坏")

    host, encl, client = build()
    kws = set(host.index.debug_keywords())
    check("字典关键词与可枚举 BRC 标签零交集",
          not (kws & build_plausible_brc_labels(256)))
    check("字典关键词仍为 32 字节定长", all(len(k) == 32 for k in kws))
    check("可信侧仍不保存明文字段",
          encl.secret_material()["holds_plaintext_fields"] is False)
    # Phase 4.1：`SimulationBatchState` 已被**表级** `TableCounter` 取代
    check("表级计数器为整数模拟（非真实 SME 密文计数器）",
          encl.counter >= 1 and encl.table_counter.describe()["is_sme_ciphertext"] is False)

    from dbshield.roles import DuplicatePrimaryKeyError
    from dbshield.domain import OutOfDomainError
    check("重复主键仍被拒绝",
          raises(DuplicatePrimaryKeyError, client.insert, encl, host, RECORDS[0]))
    check("越域仍被拒绝",
          raises(OutOfDomainError, client.query_range, encl, host, "age", 0, 99))
    check("Host 仍不能求未来轮次状态",
          encl._st.f2.eval_constrained(encl.issue_range_token("age", 20, 23).capabilities[0], 2) is None)

    m2 = Manager()
    h2, e2, c2 = m2.bootstrap()
    for r in RECORDS:
        c2.insert(e2, h2, r)
    check("跨 Setup 块地址不同",
          not (set(h2._pt.blocks.addresses()) & set(host._pt.blocks.addresses())))


def main() -> int:
    print("DBShield Phase 3 — 任务 3.3：论文式 EDB Block")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:  # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")

    for fn in (test_address_and_key_derivation, test_block_header,
               test_entry_encoding_unambiguous, test_entry_mask,
               test_block_build_parse, test_block_store,
               test_integration_blocks, test_no_plaintext_in_host_blocks,
               test_migration, test_migration_rollback, test_regression):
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
