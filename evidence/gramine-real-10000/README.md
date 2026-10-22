# Gramine Direct：10,000 条不同真实 Argo 观测验证

## 结论

按用户要求重新获取真实数据，使用 10,000 个不同原始采样点完成测试，重复扩充数为 0。真实 Gramine Direct、PostgreSQL 和加密 Lake 的两阶段测试通过，共 214 个显式检查点；另有 5 个数据真实性/去重测试通过。

此次只修改独立测试代码和文档。相对 cb933a6，所有既有项目运行代码逐字节未变；唯一改动的既有 Python 文件为 tests/integration/gramine_scale.py，新增数据工具和验证也都位于 tests/integration/。运行期间源码摘要一致，两个实际 worker manifest 都不包含测试代码、数据证据或明文预期答案。

此前报告 50 的 1,473 条观测重复扩充结果保留为历史规模负载，不再作为“真实万条不同观测”的结果。本次不是对此前数字重新命名，而是重新取数、重新核验和重新运行。

## 数据来源和真实性

- 官方来源：[Argo GDAC 数据说明](https://argo.ucsd.edu/data/data-from-gdacs/)；[本次 NetCDF 原始文件](https://data-argo.ifremer.fr/dac/coriolis/6902746/6902746_prof.nc)。
- 浮标 6902746，文件 6902746_prof.nc，1,069,316 字节，包含 138 个剖面、每剖面最多 110 层。
- 原适配器初筛及本次严格筛选后均有 14,345 个不同有效点；选取其中前 10,000 个，来自 95 个剖面，时间为 2017-07-06T14:49:00+00:00 至 2019-05-24T07:08:00+00:00。
- “10,000 条”指压力层上的真实观测点，不是 10,000 个剖面；文件本身的主采样可包含仪器平均采样，没有在测试中生成、插值或复制观测。
- 仅接受主采样剖面且 PRES_QC、TEMP_QC、JULD_QC 为 1 或 2；使用原文件 PRES/TEMP，不把 QC=8 估计值用于本次数据。
- 浮标号 + 周期 + 升降方向识别剖面；不同文件版本的相同剖面只取一份；同一剖面相同原始压力只计一次。因此不同 record_id、文件名或文件摘要不能将相同观测变成不同观测。
- 文件 SHA-256：`92a71e58b80e0f92371be9a04b9bb99cec17e469b6f9c830c554e9d68d1a730c`。
- 原始下载凭据和文件归档于 source/；逐条来源清单为 selected-observations.jsonl.gz，解压后 SHA-256 为 `15641dd6b78f5612e094345a882d9de90376d32dd8d909209e6c708393bb3191`。每行记录源文件摘要、浮标/周期/方向、剖面及层号、原始值、质量标志和实际摄入行。

独立测试逐条直接读取 NetCDF 验证全部 10,000 个压力值、温度值、时间及整数编码，核对采样点唯一性。另验证：原有 1,473 条不足时失败；复制同一小文件 100 份仍不足；文件内容摘要不同但剖面相同不会增数；下载凭据摘要不匹配会拒绝。

继续沿用现有字段编码：时间减去记录起始 Unix 秒；PRES(dbar)×100 存入历史名称 depth_cm，并非物理深度换算；TEMP(℃)×1000。没有修改 DBShield 属性域、计数器、P1/P2 或查询协议。

## 实际操作和检查

1. 先认证加密保存完整 NetCDF 文件；每条记录的 Lake 引用行也先加密写入，再调用真实 Client.insert。
2. 36 批 × 250 条写入 9,000 条，执行查询；再追加 500 条并重新查询。
3. Enclave 内部认证加密 checkpoint 后正常关闭 Manager、Host 和 worker；新进程恢复并核对 9,500 条。
4. 再追加 500 条至 10,000 条，进行完整查询对拍。最终 c=40，EMM=10,000，pending_updates=0。
5. 两阶段均经真实 DBShield 授权和 Lake 读取原始文件，认证解密后 SHA-256 与官方输入一致；所有进程正常退出，独立临时 PostgreSQL 已停止，既有数据库未改动。

40 个批次全部验证 Lake 密文和引用先存在、P2 实际提交、计数递增一次且插入期间 Host Search 没有增加。查询覆盖首末等值、缺失主键、包含边界的范围、重复查询、全量逐行比对、压力范围、AND、投影、空结果、GROUP BY、DISTINCT 和 Count/Sum/Avg/Min/Max；查询不改变更新计数。

本数据只有一个源文件，station_id 只有一组，因此分组和 DISTINCT 的本次结果只有一组；此前多文件的多组检查仍单独保留。这也是检查点数与历史 264 点不同的原因：文件来源从 14 个变成 1 个，每个来源在两阶段各有元数据和摘要两项检查，共减少 52 点，另增加两阶段的数据清单一致性检查 2 点。

“更新”仍指 P1/P2 的追加写入；SQL UPDATE/DELETE 及非 add P1 的明确拒绝也已验证，但修改已有记录和删除功能没有因此实现。

## 单次本机性能

环境为 Linux-6.18.54.1-microsoft-standard-WSL2-x86_64-with-glibc2.39，Python 3.9.25、Gramine 1.9、PostgreSQL 16；普通 Client/Host，Direct worker，真实密码运算和存储。计时包含测试观察开销，未并行执行其他本任务压测。

| 操作 | 本次结果 |
|---|---:|
| 10,000 条 / 40 个摄入批次合计 | 195.405 秒 |
| 批次摄入吞吐 | 51.18 条/秒 |
| 初始 9,000 条阶段（含批间检查） | 183.342 秒 |
| 查询后追加 500 条阶段 | 10.036 秒 |
| 重启后追加 500 条阶段 | 10.198 秒 |
| 原文件读取、加密及本地 Lake 写入 | 0.0546 秒 / 1,069,316 字节 |
| 上述单文件观测吞吐 | 18.68 MiB/秒 |
| 两阶段测试主体墙钟时间 | 287.068 秒 |

单个约 1 MiB 文件的本地写入不能代表稳定网络上传带宽；没有进行 S3 或公网上传。记录条/秒和文件 MiB/秒是不同指标。单次 Direct 性能不能代替 SGX 性能或多次统计。

最终 10,000 条阶段查询：

| 查询 | 返回行数 | 秒 |
|---|---:|---:|
| equal_first | 1 | 0.0048 |
| equal_last | 1 | 0.0115 |
| missing_key | 0 | 0.0050 |
| inclusive_range | 15 | 0.0176 |
| repeat_range | 15 | 0.0107 |
| all_rows | 10000 | 4.1798 |
| aggregate_count_sum_avg_min_max | 1 | 3.2482 |
| pressure_range | 2503 | 1.1643 |
| and_predicates | 1159 | 2.6178 |
| projection | 15 | 0.0133 |
| empty_temperature_range | 0 | 0.0139 |
| group_by | 1 | 4.3173 |
| distinct | 1 | 4.5094 |

## 可见性与适用边界

真实 Host 观察器没有记录到禁止的明文业务字段/查询计划；实际 PostgreSQL 的额外 edb_rows/index_keys 为 0。扫描实际 PG/Lake 密文字节，未发现选定的源文件片段、记录 JSON 标记及 Client 能力密钥。检查的是指定标记和操作完成后的状态，不是“所有信息零泄漏”证明；密文长度、访问模式和 Lake 物理地址仍可见。

Direct 不提供硬件 TEE、远程证明或恶意 OS 下的机密性。并发、掉电恢复、防回滚及恶意 Host 完整性不在此次验收范围。历史完整回归的 13 个失败套件/129 项失败未在本轮处理或重跑；此前协议专项 67 项通过的证据仍保留，本轮不将旧结果冒充重新运行。

## 复现和证据

安装集成依赖、curl、Gramine 1.9 及 PostgreSQL 服务端工具后，以普通 Linux 用户执行：

```bash
# 使用本次已归档且摘要固定的官方原始文件
python -B tests/integration/gramine_scale.py \
  --data-dir evidence/gramine-real-10000/source \
  --output logs/real-10000-new --records 10000 --batch 250

# 也可重新下载；GDAC 可能更新，需比较 download.json 摘要
python -B tests/integration/argo_real_data.py --download-dir /path/to/new-argo
```

原始主结果见 result.json，全部检查见 phase1-checks.json 和 phase2-checks.json，计时见 measurements.json，源码/实际 worker 清单核验见 source-audit.json，五项数据检查见 data-tests.log。selected-observations.jsonl.gz 是测试侧公共数据来源清单，不被项目运行代码导入。
