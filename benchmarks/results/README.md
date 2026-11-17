# DBShield 性能结果

结果来自本机 Gramine Direct、普通 Host 和 PostgreSQL，批大小均为 128。每行取对应负载下已验证的最佳单次结果，测试日期和精确计时见下方记录。

| 测试 | 上传耗时 | 上传吞吐 | Q6 查询 |
|---|---:|---:|---|
| 32,768 行 LINEITEM，空库 | 52.61 秒 | 622.85 行/秒 | 首次 0.97 秒 |
| 65,536 行 LINEITEM，空库 | 553.67 秒 | 118.37 行/秒 | 首次 7.42 秒 |
| 100 万行 LINEITEM，空库，开启诊断计时 | 3,831.24 秒 | 261.01 行/秒 | 首次 242.08 秒，含索引重建 |
| 100 万行 LINEITEM，已有融合索引 | — | — | 连续复查的第二次 26.38 秒 |
| 4,096 张 Flowers 原图，空库 | 43.06 秒 | 95.13 张/秒 | — |

上传计时包括 Lake 写入及 DBShield 的 P1/P2 提交。输入准备、进程启动和 checkpoint 在上传计时之外。32,768 行的上传时间是三个连续导入区间的耗时之和。Q6 的结果均与明文 SQL 一致。

图片测试重启后逐张授权下载共 36.49 秒，整表元数据查询 0.335 秒，并通过越权拒绝与逐张完整性校验。 [图片来源](../data/images/manifest.json)

## 优化

- Lake 上传流水线在提交当前批 P1/P2 时准备下一批 Lake 数据，图片归属表按批保存。32,768 行测试每批用一次 SQLite 事务提交加密引用行。 [流水线](../../lake/reference_flow.py) · [Lake 批量写入](../../lake/rows.py)
- P2 先按节点汇集本批记录，再用原生 GGM 批量求值。Host 按密文地址排序，通过二进制 `COPY` 批量写入 PostgreSQL。 [P2](../../project/dbshield/p1p2.py) · [PostgreSQL 写入](../../project/dbshield/pg_backend.py)
- 查询计划先合并同列范围条件，再生成 BRC 查询令牌。Host 批量读取同一节点的索引条目，Enclave 解密候选行后完成过滤和聚合。 [查询计划](../../project/dbshield/query.py) · [索引读取](../../project/dbshield/roles.py)

精确计时和校验值见[测量记录](measurements.json)。

## 重现测试

在 Linux 上安装 `requirements-integration.txt`，按[运行说明](../../docs/GRAMINE_RUNTIME.md)编译 `_ggm`。TPC-H 输入由 [DBGEN](https://github.com/databricks/tpch-dbgen) 的提交 `6985da461c641fd0d255b214f2d693f1bf08bc33` 生成；65,536 行取 SF=0.1 的前 65,536 条不同 LINEITEM，百万行用 SF=1。测试与 `manage.py init` 共用 [LINEITEM 模板](../templates/lineitem.json)。

```bash
git clone https://github.com/databricks/tpch-dbgen.git /tmp/tpch-dbgen
cd /tmp/tpch-dbgen
git checkout 6985da461c641fd0d255b214f2d693f1bf08bc33
make MACHINE=LINUX DATABASE=ORACLE WORKLOAD=TPCH
./dbgen -s 0.1 -T L -f
cd /path/to/DBShield-Prototype
python -B tests/multiuser_perf.py --data-dir /tmp/tpch-dbgen --output logs/q6 --restart
python -B tests/lake_images_perf.py --output logs/images-4096
```

测试入口均使用 Lake 流水线，默认 batch=128；`--records`、`--batch` 可调整规模和批大小。Q6 筛选 1994 年发货、5%～7% 折扣、数量小于 24，Enclave 计算 `SUM(价格×折扣)`；价格以分计、折扣以整数百分数计，结果除以 10,000。明文 SQLite 单独核对结果。Lake 单件上传和取回、重启验证在 Q6 计时之外；测试不清空系统缓存，也不代表完整 TPC-H 套件性能。
