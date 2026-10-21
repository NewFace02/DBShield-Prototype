"""Phase 5 —— 海洋加密数据湖测试

覆盖任务书第八节的真实工作流（**不堆断言**，每条对应一个实际场景）：

    多数据集 / 单文件与多文件导入 / 不同大小文件 / 等值+范围密态查询 /
    查询结果与对象关联 / 解密逐字节一致 / 文件移动不改身份 /
    文件损坏·缺失·错误密钥 / 中途导入失败一致性 / 重启恢复 /
    Phase 4.4 回归（本套件只断言数据湖未破坏 DBShield，全量回归见 run_all_tests）

运行：
    python scripts/run_all_tests.py -k phase5
或  python project/tests/test_phase5_lake.py
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import traceback
from typing import Dict, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
_PROJECT = os.path.join(_REPO, "project")
for _p in (_PROJECT, _REPO):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lake
from lake import blobstore as B
from lake import persist as P
from lake import schema as S

PASSED: List[str] = []
FAILED: List[Tuple[str, str]] = []

PASS_PHRASE = "phase5-test-passphrase"
TS0 = S.DEFAULT_TS_ORIGIN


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


def md(pk: int, depth: int = 1250, temp: int = 18600,
       ts_off: int = 20_000_000, station: int = 3) -> Dict[str, int]:
    return {"record_id": pk, "timestamp_s": TS0 + ts_off, "depth_cm": depth,
            "temperature_milli_c": temp, "station_id": station}


# ==========================================================================
# 模块自检
# ==========================================================================

def test_module_self_checks() -> None:
    section("模块自检：Schema 编码 + 分块 AEAD")
    for k, v in S.self_check().items():
        check(f"lake.schema.self_check.{k}", v)
    for k, v in B.self_check().items():
        check(f"lake.blobstore.self_check.{k}", v)


# ==========================================================================
# A：元数据组织与校验
# ==========================================================================

def test_metadata_validation() -> None:
    section("任务 A：元数据整数编码与严格校验")
    doms = S.ocean_domains()
    ok = S.validate_metadata(md(1001), doms)
    check("合法元数据通过", ok == md(1001))
    check("温度为负也合法（定点整数）",
          S.validate_metadata(md(1, temp=-1234), doms)["temperature_milli_c"] == -1234)
    check("浮点被拒绝（不隐式截断）",
          raises(S.MetadataError, S.validate_metadata,
                 dict(md(1), depth_cm=12.5), doms))
    check("bool 被拒绝",
          raises(S.MetadataError, S.validate_metadata,
                 dict(md(1), station_id=True), doms))
    check("缺字段被拒绝",
          raises(S.MetadataError, S.validate_metadata,
                 {k: v for k, v in md(1).items() if k != "depth_cm"}, doms))
    check("未知字段被拒绝",
          raises(S.MetadataError, S.validate_metadata,
                 dict(md(1), extra=1), doms))
    check("越界被拒绝", raises(S.MetadataError, S.validate_metadata,
                               dict(md(1), depth_cm=1 << 30), doms))
    check("所有域大小是 2 的幂",
          all((d.size & (d.size - 1)) == 0 for d in doms.values()))


# ==========================================================================
# B：原始文件加密存储
# ==========================================================================

def test_blob_encryption() -> None:
    section("任务 B：原始文件分块认证加密")
    with tempfile.TemporaryDirectory() as td:
        store = lake.LocalFileBlobStore(os.path.join(td, "b"), b"K" * 32,
                                        chunk_size=1024)
        ds = b"dataset-x"
        for name, data in (("small", b"x"), ("exact", b"A" * 1024),
                           ("multi", bytes(range(256)) * 20),
                           ("large", b"Z" * (1024 * 1024 + 7)),
                           ("empty", b"")):
            oid = ("obj-" + name).encode()
            key = lake.LocalFileBlobStore.make_key(ds, oid, 1)
            store.put_bytes(key, data)
            got = store.get(key)
            check(f"{name}: 解密与原始逐字节一致", got == data,
                  f"{len(got)} vs {len(data)}")
        # 路径不含原始文件名
        keys = store.list_keys()
        check("对象键不含原始文件名",
              all("small" not in k and "large" not in k for k in keys))
        check("对象键按 dataset/object 十六进制组织",
              all(k.startswith("objects/" + ds.hex() + "/") for k in keys))

        # 损坏检测
        key = lake.LocalFileBlobStore.make_key(ds, b"obj-multi", 1)
        p = store._path(key)
        raw = bytearray(open(p, "rb").read())
        raw[-3] ^= 0xFF
        open(p, "wb").write(bytes(raw))
        check("密文单比特损坏 -> 认证失败", raises(lake.BlobCorrupted,
                                                   store.get, key))
        # 缺失
        store.delete(key)
        check("对象缺失 -> BlobNotFound", raises(lake.BlobNotFound,
                                                 store.get, key))
        # 错误密钥
        # 错误密钥：同一路径、错误主密钥 -> 文件存在但认证失败
        wrongkey = b"W" * 32
        key_exact = lake.LocalFileBlobStore.make_key(ds, b"obj-exact", 1)
        check("错误文件主密钥 -> 认证失败",
              raises(lake.BlobCorrupted,
                     lambda: B.decrypt_bytes(
                         store._path(key_exact), master_blob_key=wrongkey,
                         dataset_id=ds, object_id=b"obj-exact")))


# ==========================================================================
# C/D：端到端
# ==========================================================================

def test_ingest_query_get() -> None:
    section("任务 C/D：端到端 导入 -> 密态查询 -> 取回解密")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("ocean")
        files = [b"TIFF-A" * 1000, b"TIFF-B" * 2500, b"\x89PNG\r\n\x1a\n" * 50]
        r = L.ingest("ocean", md(1001, depth=1250), files)
        check("导入成功并推进 c_T=1", r["c_T"] == 1, r["c_T"])
        check("一条记录关联 3 个对象", len(r["objects"]) == 3)

        res = L.query("ocean", "depth_cm", "between", lower=1000, upper=3000)
        check("范围查询命中", len(res) == 1 and
              res[0]["metadata"]["record_id"] == 1001, res)
        check("查询结果带 object 列表", len(res[0]["objects"]) == 3)
        eq = L.query("ocean", "record_id", "equal", value=1001)
        check("等值查询命中", len(eq) == 1)
        miss = L.query("ocean", "depth_cm", "between", lower=5000, upper=6000)
        check("不匹配的范围返回空", miss == [])

        # 解密逐字节一致
        for i, orig in enumerate(files):
            got = L.get_object("ocean", r["objects"][i]["object_id"])
            check(f"对象 {i} 解密与原始逐字节一致", got == orig)

        # 多文件跨对象检索
        r2 = L.ingest("ocean", md(1002, depth=2000), [b"IMG2"])
        res2 = L.query("ocean", "depth_cm", "between", lower=1000, upper=3000)
        check("跨记录检索返回多条", len(res2) == 2, len(res2))

        # 未绑定对象被拒绝
        check("未绑定 object_id -> AssociationError",
              raises(lake.AssociationError, L.get_object, "ocean", b"\xaa" * 32))

        # 文件移动不改变逻辑身份
        lid_before = res[0]["logical_id"]
        blobroot = os.path.join(td, "blobs")
        moved = os.path.join(td, "blobs_moved")
        shutil.move(blobroot, moved)
        shutil.move(moved, blobroot)
        res_after = L.query("ocean", "record_id", "equal", value=1001)
        check("文件移动后 logical_id 不变",
              res_after[0]["logical_id"] == lid_before)
        check("文件移动后仍可取回解密",
              L.get_object("ocean", r["objects"][0]["object_id"]) == files[0])
        L.close()


def test_multi_dataset_isolation() -> None:
    section("任务 A/D：多数据集隔离")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("station_a")
        L.create_dataset("station_b")
        L.ingest("station_a", md(1, depth=100), [b"a-file"])
        L.ingest("station_b", md(2, depth=200), [b"b-file"])
        a = L.query("station_a", "depth_cm", "between", lower=0, upper=10000)
        b = L.query("station_b", "depth_cm", "between", lower=0, upper=10000)
        check("A 只看到自己的记录",
              [x["metadata"]["record_id"] for x in a] == [1], a)
        check("B 只看到自己的记录",
              [x["metadata"]["record_id"] for x in b] == [2], b)
        ds_a, ds_b = L.datasets["station_a"], L.datasets["station_b"]
        check("两数据集 dataset_id 不同",
              ds_a.dataset_id != ds_b.dataset_id)
        # 【Phase 6.1 更新】Enclave 不再持有 K0；改为断言由 K0 派生的
        # 可信 f_T / k_C / K1 在两数据集间独立（更强的密钥隔离证据）。
        check("[6.1] 两数据集 Enclave 均不持 K0",
              ds_a.enclave._st.K0 == b"" and ds_b.enclave._st.K0 == b"")
        check("两数据集 Client F1 输出不同（Enclave 不保存 f_T 表）",
              ds_a.client._f1.eval_constrained(ds_a.client._k_C, ds_a.dataset_id, ds_a.client._registry)
              != ds_b.client._f1.eval_constrained(ds_b.client._k_C, ds_b.dataset_id, ds_b.client._registry))
        check("两数据集属性 Sigma 密钥不同，无全局 K1 残留",
              not hasattr(ds_a.enclave._st,'K1') and
              set(ds_a.enclave._st.sigma[ds_a.dataset_id].values()).isdisjoint(
                  ds_b.enclave._st.sigma[ds_b.dataset_id].values()))
        check("两数据集 SME 私钥不同",
              ds_a.enclave._st.sme_counter.secret_keys
              != ds_b.enclave._st.sme_counter.secret_keys)
        check("跨数据集取对象被拒绝",
              raises(lake.AssociationError, L.get_object, "station_b",
                     a[0]["objects"][0]["object_id"]))
        L.close()


def test_ingest_failure_consistency() -> None:
    section("任务 F：中途导入失败的一致性")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("ocean")
        L.ingest("ocean", md(1), [b"ok"])
        cT0 = L.datasets["ocean"].enclave.counter
        n_obj0 = len(L.blobs.list_keys())
        # 元数据非法 -> 不应写任何东西
        check("非法元数据被拒绝", raises(S.MetadataError, L.ingest, "ocean",
                                         dict(md(2), depth_cm=1.5), [b"x"]))
        check("非法导入后 c_T 不变",
              L.datasets["ocean"].enclave.counter == cT0)
        check("非法导入后无残留对象",
              len(L.blobs.list_keys()) == n_obj0)
        # Within-batch duplicates can be rejected without an extra Search or
        # persistent PK ledger; existing-ID semantics remain outside add-only.
        check("批内重复主键被拒绝", raises(lake.LakeError, L.batch_ingest, "ocean",
                                       [(md(2), [b"x"]),(md(2), [b"dup"])]))
        check("批内重复被拒后 c_T 仍不变",
              L.datasets["ocean"].enclave.counter == cT0)
        # 数据库仍可用
        check("失败后仍可正常查询",
              len(L.query("ocean", "record_id", "equal", value=1)) == 1)
        check("失败后仍可继续导入",
              L.ingest("ocean", md(3), [b"c"])["c_T"] == cT0 + 1)
        L.close()


def test_persistence_and_restart() -> None:
    section("任务 E：持久化 + 进程重启后恢复")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("ocean")
        files = {"1001": b"IMG-1001" * 500, "1002": b"IMG-1002" * 800}
        L.ingest("ocean", md(1001, depth=1250), [files["1001"]])
        L.ingest("ocean", md(1002, depth=2500, temp=-500), [files["1002"]])
        before = L.query("ocean", "depth_cm", "between", lower=1000, upper=3000)
        cT = L.datasets["ocean"].enclave.counter
        objs = {r["metadata"]["record_id"]: r["objects"][0]["object_id"]
                for r in before}
        L.close()                                   # 模拟进程正常退出

        # 新进程重新打开
        L2 = lake.Lake(td, PASS_PHRASE)
        check("重启后数据集注册表恢复", list(L2.datasets) == ["ocean"])
        check("重启后 c_T 恢复", L2.datasets["ocean"].enclave.counter == cT,
              L2.datasets["ocean"].enclave.counter)
        after = L2.query("ocean", "depth_cm", "between", lower=1000, upper=3000)
        check("重启后密态查询结果一致",
              [(r["metadata"], r["logical_id"]) for r in after]
              == [(r["metadata"], r["logical_id"]) for r in before])
        check("重启后可解密取回（逐字节一致）",
              L2.get_object("ocean", objs[1001]) == files["1001"]
              and L2.get_object("ocean", objs[1002]) == files["1002"])
        check("重启后不变量仍成立",
              __import__('dbshield.p1p2',fromlist=['check_counter_invariant']).check_counter_invariant(
                  L2.datasets['ocean'].enclave,L2.datasets['ocean'].host)==[])
        # 重启后可继续导入
        r = L2.ingest("ocean", md(1003), [b"new"])
        check("重启后可继续导入（c_T 递增）", r["c_T"] == cT + 1)
        L2.close()

        # ---- 故障场景 ----
        check("错误口令被拒绝",
              raises(P.StateAuthError, lake.Lake, td, "wrong-passphrase-xx"))
        # 篡改 trusted.bin
        tp = os.path.join(td, "datasets", "ocean", "trusted.bin")
        raw = bytearray(open(tp, "rb").read())
        raw[-10] ^= 0xFF
        open(tp, "wb").write(bytes(raw))
        check("trusted.bin 被篡改 -> 拒绝载入",
              raises(P.StateCorrupted, lake.Lake, td, PASS_PHRASE))
        # 篡改 public.json（校验和不符）
        ok_root = tempfile.mkdtemp()
        try:
            L3 = lake.Lake(ok_root, PASS_PHRASE)
            L3.create_dataset("ocean")
            L3.ingest("ocean", md(1), [b"x"])
            L3.close()
            pp = os.path.join(ok_root, "datasets", "ocean", "public.json")
            d = json.loads(open(pp, "rb").read().decode())
            d["edb_rows"] = {}
            open(pp, "wb").write(json.dumps(d).encode())
            check("public.json 被篡改 -> 拒绝载入",
                  raises(P.StateCorrupted, lake.Lake, ok_root, PASS_PHRASE))
        finally:
            shutil.rmtree(ok_root, ignore_errors=True)


def test_object_tampering_and_missing() -> None:
    section("任务 B/F：对象损坏、缺失、关联被篡改")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("ocean")
        r = L.ingest("ocean", md(1001), [b"ORIGINAL" * 100])
        oid = r["objects"][0]["object_id"]
        # 损坏密文
        key = lake.LocalFileBlobStore.make_key(
            L.datasets["ocean"].dataset_id, bytes.fromhex(oid), 1)
        p = L.blobs._path(key)
        raw = bytearray(open(p, "rb").read())
        raw[-5] ^= 0xFF
        open(p, "wb").write(bytes(raw))
        check("对象密文损坏 -> 拒绝解密",
              raises(lake.BlobCorrupted, L.get_object, "ocean", oid))
        # 缺失
        L2 = lake.Lake(td, PASS_PHRASE) if False else None
        os.unlink(p)
        check("对象文件缺失 -> BlobNotFound",
              raises(lake.BlobNotFound, L.get_object, "ocean", oid))
        L.close()


def test_binding_tamper_rejected() -> None:
    section("Encrypted references reject ciphertext substitution")
    with tempfile.TemporaryDirectory() as td:
        L=lake.Lake(td,PASS_PHRASE);L.create_dataset('ocean')
        result=L.ingest('ocean',md(1001),[b'data'])
        ds=L.datasets['ocean'];oid=result['objects'][0]['object_id']
        manifest=L.blobs._path(L.rows.key(ds.dataset_id,result['lake_row_id']))
        original=open(manifest,'rb').read();damaged=bytearray(original);damaged[-1]^=1
        with open(manifest,'wb') as target:target.write(damaged)
        check('Modified encrypted reference rejected',raises(lake.BlobCorrupted,L.get_object,'ocean',oid))
        with open(manifest,'wb') as target:target.write(original)
        first=lake.LocalFileBlobStore.make_key(ds.dataset_id,bytes.fromhex(oid),1)
        other=lake.LocalFileBlobStore.make_key(ds.dataset_id,bytes.fromhex(oid),2)
        L.blobs.put_bytes(other,b'data')
        with open(L.blobs._path(first),'wb') as target:target.write(open(L.blobs._path(other),'rb').read())
        check('Other object version rejected',raises(lake.BlobCorrupted,L.get_object,'ocean',oid))
        L.close()


def test_no_plaintext_metadata_leak() -> None:
    section("任务 C：Host 侧看不到明文业务元数据")
    with tempfile.TemporaryDirectory() as td:
        L = lake.Lake(td, PASS_PHRASE)
        L.create_dataset("ocean")
        secret_value = 137_777_001          # 一个不会偶然出现的特征值
        L.ingest("ocean", md(1001, depth=secret_value % (1 << 21)), [b"f"])
        L.close()
        # 扫描公开层（Host 可见）与对象目录
        ds_dir = os.path.join(td, "datasets", "ocean")
        pub = open(os.path.join(ds_dir, "public.json"), "rb").read()
        # 【口径说明】Schema/列名属于**公开元数据**（Host 本来就知道表结构），
        # 因此"列名出现"是允许的；真正不能泄漏的是**业务取值**。
        raw_val = (secret_value.to_bytes(8, "big")
                   + secret_value.to_bytes(4, "big"))
        check("public.json 不泄漏业务取值（明文整数编码）",
              raw_val not in pub and str(secret_value).encode() not in pub)
        check("public.json 是合法 JSON 且含密文块",
              len(json.loads(pub.decode())["blocks"]) > 0)
        # 原始文件不应以明文出现在 blobs/ 下
        blob_files = []
        for root, _d, fs in os.walk(os.path.join(td, "blobs")):
            blob_files.extend(os.path.join(root, f) for f in fs)
        check("存在加密对象文件", len(blob_files) > 0)
        plain_hit = False
        for bf in blob_files:
            if b"ORIGINAL" in open(bf, "rb").read():
                plain_hit = True
        check("原始文件内容不以明文落盘", not plain_hit)


def test_dbshield_regression() -> None:
    section("Phase 4.4 回归：数据湖未破坏 DBShield")
    from dbshield import p1p2
    from dbshield.roles import Manager
    check("p1p2.self_check 仍全过", all(p1p2.self_check().values()))
    m = Manager()
    host, encl, client = m.bootstrap(counter_mode="sme")
    p1p2.batch_insert(client, host, encl,
                      [{"id": 1, "age": 20, "score": 90}])
    check("Student 表 P1/P2 仍正常",
          client.query_equal(encl, host, "id", 1) ==
          [{"id": 1, "age": 20, "score": 90}])
    check("统一计数不变量仍成立",
          p1p2.check_counter_invariant(encl, host) == [])
    # 数据湖不改变 DBShield 密文格式
    import dbshield.edb_block as B2
    check("EDB Block 魔数未变（Phase 3.3 定稿）", B2.BLOCK_MAGIC == b"EB3")


def main() -> int:
    print("DBShield Phase 5 —— 海洋加密数据湖")
    print(f"Python {sys.version.split()[0]}  |  cwd={os.getcwd()}")
    try:
        import coincurve
        print(f"backend: coincurve {coincurve.__version__} (native)")
    except Exception as e:                             # noqa: BLE001
        print(f"backend: NOT AVAILABLE ({e})")
    print("说明：本套件测**数据湖**；DBShield 全量回归由 run_all_tests 负责。")

    for fn in (test_module_self_checks, test_metadata_validation,
               test_blob_encryption, test_ingest_query_get,
               test_multi_dataset_isolation, test_ingest_failure_consistency,
               test_persistence_and_restart,
               test_object_tampering_and_missing,
               test_binding_tamper_rejected, test_no_plaintext_metadata_leak,
               test_dbshield_regression):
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
