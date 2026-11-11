# 两项性能测试

测试调用 Gramine Direct、普通 Host、临时 PostgreSQL 和加密 Lake；Direct 不提供硬件 SGX 隔离。运行前安装 requirements-integration.txt，并按 docs/GRAMINE_RUNTIME.md 编译当前版本的原生 GGM 模块。

- `multiuser_perf.py` 默认用一个客户端向 LINEITEM 表导入 65,536 行，batch=128，执行一轮 Q6。
- `tpch_data.py`：LINEITEM 输入编码及独立明文 SQLite 校验。建库通过与 `manage.py init` 相同的解析器读取 [LINEITEM 模板](../benchmarks/templates/lineitem.json)。
- `lake_images_perf.py`：4,096 张真实图片的上传、授权下载和恢复测试。
- `benchmark_support.py`、`profile_runtime.py`：临时数据库及诊断探针；正式计时不启用探针。

## 准备 Q6 输入

```bash
git clone https://github.com/databricks/tpch-dbgen.git /tmp/tpch-dbgen
cd /tmp/tpch-dbgen
git checkout 6985da461c641fd0d255b214f2d693f1bf08bc33
make MACHINE=LINUX DATABASE=ORACLE WORKLOAD=TPCH
./dbgen -s 0.1 -T L -f
```

DBGEN 2.17.2、SF=0.1，取前 65,536 条不同 LINEITEM。返回项目目录运行，输出目录须为新目录：

```bash
python -B tests/multiuser_perf.py --data-dir /tmp/tpch-dbgen --output logs/q6 --restart
python -B tests/multiuser_perf.py --data-dir /tmp/tpch-dbgen --output logs/q6-diagnostic --mode diagnostic
python -B tests/lake_images_perf.py --output logs/images-4096
```

Q6 条件为 1994 年发货、折扣 5%～7%、数量小于 24。日期编码为距 1992-01-01 的天数，价格为分，折扣为整数百分数；Enclave 计算 SUM(价格×折扣)，输出除以 10,000。不是完整 TPC-H 套件，不报告 QphH，也不支持原始 DATE/INTERVAL 字面量语法。

记录编号为 orderkey×8+linenumber（32 位）。日期、折扣、数量分别声明为 12/4/6 位范围列；价格为 32 位等值列，仅参与聚合、不做范围筛选。Lake 引用为原有 63 位等值列。结果中记录完整数据来源和编码。

Q6 使用整张表并核对明文求和。单条原始行的 Lake 上传、DBShield 定位、引用读取和授权取回另行计时。原始行逐字节核对和正常重启验证均在 Q6 计时之外。诊断记录 Q6 前后快照，可区分取行、解密、重建及 Lake 写入。

同列 AND 条件在生成 BRC 令牌前归并区间，不同列仍取协议候选并集。节点批量 GGM 不改变密码函数、计数器或提交顺序，没有跨批次缓存。更新原生代码后必须重新编译；部署旧的 .so 会缺少 leaves 接口。

Host 每页发送最多 4096 条候选标识 E 及其行密文 R。Enclave 处理当前页时预取下一页，在本次查询内完成筛选与聚合。按算法 4 第 11–12 行，Host 最后一页交付后才执行所需重建。交付中断会回滚未完成的重建事务，正式 Q6 计时包含等待提交。Host 与 Enclave 须使用同一版 IPC。Host 仍会在查询期间保留候选与重建所需数据。

两个测试入口均使用已有 Lake 流水线：当前批 P1/P2 提交期间准备下一批 Lake 数据，P1/P2 仍有序执行。通过 --batch 设置批大小（默认 128），末批可不足一批；旧串行对照分支已删除。百万行也复用同一入口与流水线，使用 --records 1000000；输入须包含足够的不同记录（例如 DBGEN SF=1），不重复扩充数据。

```bash
python -B tests/multiuser_perf.py --data-dir /home/lenovo/q6-1m/tpch-sf1 --output logs/q6-1m-pipeline --records 1000000 --batch 128 --restart
```

准备输入和进程启动不计时；未清空系统缓存，不是公网吞吐测试。图片输入仍为 benchmarks/data/images，可通过 --source 指定；行测试小规模检查可用 --records 256。流水线诊断分别记录 Lake.prepare 和 Lake.submit，两段可以重叠，不能将其耗时相加作为墙钟时间。

持久化 PostgreSQL 的维护在正式查询计时之外。初始化时为 edb_blocks 设置 2% 的 autovacuum 和 1% 的 autoanalyze 比例阈值。短时测试频繁停库可能中断自动维护。诊断分别记录主连接批量读取 `PostgreSQL.select_sql` 和工作线程读取 `PostgreSQL.select_sql_parallel`。并行线程的累计耗时与实际墙钟时间应分别报告。
