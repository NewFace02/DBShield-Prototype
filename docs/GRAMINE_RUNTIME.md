# Gramine Direct 应用入口与规模测试

`deploy/gramine/runtime.py` 提供可复用的 `DirectRuntime`。它不包含测试数据、预期查询结果或压测循环；新增测试统一位于 `tests/integration/`。原来的 `direct_smoke.py` 仍保留为历史最小烟测。

## 运行边界

- Manager 在普通进程完成 Setup，随后通过匿名管道把初始可信状态交给 Gramine worker。
- Client 仅持有自己的能力、序号、公开 schema 和会话。每个会话由 Manager 预先绑定身份，查询与 P1/P2 复用现有实现。
- Enclave、共享协议状态和查询计算在 Gramine Direct 内；禁止其创建子进程。
- 业务 Host 在普通 Linux 进程，只有 Host 接收 PostgreSQL 连接配置并访问数据库。
- Lake 的文件加密和引用管理在应用侧，使用真实 Client 会话提交记录；文件及引用行先落为密文，再执行 DBShield 插入。Lake 不持有远程 Enclave/Host 对象，也不读取秘密计数器。

Direct 依赖可信本机 OS 和本机连接。它不提供 SGX 硬件隔离、远程证明或证明后的认证加密通道；不应将这里的本地监听端口暴露为网络服务。

## 应用调用

需要 Linux、Python 3.9、本项目依赖和 Gramine 1.9。以下为调用结构，`schemas`、`domains`、记录与文件由应用提供：

```python
from deploy.gramine.runtime import DirectRuntime
from lake import Lake

with DirectRuntime(
    output="logs/app-runtime",
    passphrase=checkpoint_passphrase,  # bytes；由可信管理员提供
    schemas=schemas, clients={"reader": schemas}, domains=domains,
    pg_dsn=postgres_dsn, pg_namespace="my_dbshield_namespace",
) as runtime:
    client = runtime.client("reader")
    lake = Lake("runtime/lake", lake_passphrase)
    lake.attach_session(client, schemas, domains)
    lake.batch_ingest(table_name, records_and_files, client=client, commit=False)
    result = client.query_sql(sql)
    runtime.checkpoint("runtime/checkpoint")
```

Lake 接入前必须使用 `reference_schema` / `reference_domains` 声明引用列。远程会话的 Lake 批次使用 `commit=False`，由应用在静止边界显式保存运行时；直接要求 Lake 提交会在写入前拒绝。插入返回中的 `c_T_before/c_T_after` 为 `None`，不向 Client 增加秘密计数器查询接口。

恢复时向 `DirectRuntime` 传入 `checkpoint="runtime/checkpoint"`、原口令及原 PostgreSQL 配置，省略 Setup 的 schema/client 参数；重新打开同一路径的 Lake 并 `attach_session`。传输中断后不自动重试、不删除可能已被提交记录引用的加密文件。

## 正常关闭与恢复

`checkpoint()` 通过独立 Manager 控制管道请求静止快照。Enclave 内按现有可信状态白名单序列化并认证加密，外部只保存密文 `enclave.bin`；Client 凭据另存为加密的 `clients.bin`。PG 模式的 `public.json` 只保存恢复元数据，实际密文仍在 PostgreSQL。

`close()` 关闭 Client 会话并等待 Enclave/Host 正常退出，不隐式保存。测试覆盖正常关闭后恢复和继续追加；这些文件与 PostgreSQL 之间没有跨存储原子提交、防回滚或掉电恢复保证。管理口令不是 SGX 密封密钥。

## 独立测试

```bash
# 小规模的多表、多客户端权限、恢复与篡改拒绝测试
python -B tests/integration/test_direct_runtime.py

# 独立临时PostgreSQL：批量SQL失败回滚、跨进程P2回滚、重复地址
python -B tests/integration/test_batch_pg.py

# 获取官方 Argo 6902746 浮标原始文件及下载凭据（目录须为新目录；需要 curl）
python -B tests/integration/argo_real_data.py --download-dir /path/to/argo-real

# 规模测试：只接受不同的真实观测，数量不足报错
python -B tests/integration/gramine_scale.py \
  --data-dir /path/to/argo-real --output logs/gramine-10000 \
  --records 10000 --batch 128
```

规模脚本需要 `requirements-integration.txt` 依赖、PostgreSQL 的 `pg_config/initdb/pg_ctl`，以普通 Linux 用户执行。脚本创建私有临时 PostgreSQL 实例（仅 Unix socket）和新的 Lake 目录，不使用现有业务数据库。结束后停止测试数据库，保留加密文件供检查；临时管理口令由父进程传给Manager后立即从环境取出，启动Host前已删除，不写进结果文件。

测试数据不足时直接报错，禁止重复扩充。独立数据工具只选主采样剖面，PRES/TEMP/JULD 的 QC 必须为 1 或 2；按浮标号、周期和升降方向去重剖面，同一剖面同一原始压力只计一次，复制文件或不同文件版本不能增加观测数。每条记录对应原文件中的真实采样层，10,000 条观测并不等于 10,000 个剖面。

工具选择可容纳在现有时间域的真实观测窗口，不修改协议或截断时间。`dataset.json` 保存来源及筛选统计，`selected-observations.jsonl` 逐条记录文件摘要、剖面/层索引、原始值和编码后的行，供独立核对；它们不进入 Host/Enclave。沿用现有 Argo 整数编码，`depth_cm` 实际装入 `PRES(dbar)×100`，没有进行压力到物理深度的转换。GDAC 文件可能更新，复现时应先核对下载凭据中的 SHA-256。

默认流程为 9,000 条初始写入、查询、500 条追加、所有应用进程关闭并重启、再追加 500 条。预期答案只由测试脚本独立计算，不传给项目的查询实现。测试 Host 观察器直接调用原有 `HostService`，只记录操作计数和消息字段名，不改变返回值、不保存载荷。

查询覆盖等值、边界范围、空结果、多条件、投影、DISTINCT、分组与聚合，并与外部明文逐行比较；另核对文件摘要、插入无 Search、计数器不变量、Host 无额外行映射及正常恢复。SQL UPDATE/DELETE 和对应非 add 的 P1 应被明确拒绝，拒绝测试通过不代表已经实现这些功能。

所有时延均为单机实测，包含真实加密、IPC、存储及测试观察开销。原始文件写入与 DBShield 行摄入分别计时，不能把后者的条/秒换算成文件上传 MB/s。Direct 结果也不能替代 SGX 性能数据。

## 无检查点的性能运行

```bash
python -B tests/integration/gramine_perf.py \
  --data-dir evidence/gramine-real-10000/source \
  --output logs/perf-10000.json --records 10000 --batch 128
```

此入口不运行正确性断言、预期结果对拍、Host 观察器、逐批状态查询、额外 Lake 复读、存储扫描、拒绝用例或文件摘要回读；没有逐批打印/进度文件/检查日志。输入只在父进程准备一次，经匿名管道交给两阶段测试进程；采样计时保存在内存，结束后一次性写出结果 JSON。

仍执行 9,000 条初始摄入、查询后追加 500 条、真实进程重启、恢复后追加 500 条，以及原先的主要查询序列。重启前必须保存一次真实加密状态；运行时启动文件、错误日志、PostgreSQL WAL 和 Lake 密文写入仍由正常项目代码完成，没有关闭持久化或安全校验。临时运行文件放在 Linux 本地目录，结果 JSON 最后才写入指定路径。

结果标记 `correctness_revalidated=false`，表示本次仅计时，不能称为“检查全部通过”。`--batch` 可增大以减少批次及通信，但它会改变更新轮数和索引形态，应和原来的 250 条批次结果分别报告。

纯计时入口默认批大小为128。这个参数与论文的一个实验点一致，但数据库已有规模、数据模式、Lake计时边界及运行环境仍不同；详见 [128条批次与论文对照](../evidence/gramine-b128/README.md)。

三项优化后的同数据复测及协议对照见 [优化实施记录](../evidence/gramine-optimized/README.md)。批内Φ与Lake认证元数据仅在当前操作内使用；行密文批量传输/落库仍保留同一P2事务。

## 四用户并发与独立阶段诊断

```bash
python -B tests/integration/multiuser_perf.py \
  --data-dir evidence/gramine-real-10000/source --output logs/four-user-audit \
  --records 10000 --batch 128 --repeats 1 --mode audit
python -B tests/integration/multiuser_perf.py \
  --data-dir evidence/gramine-real-10000/source --output logs/four-user-timing \
  --records 10000 --batch 128 --repeats 3 --mode timing
python -B tests/integration/profile_single.py \
  --data-dir evidence/gramine-real-10000/source --output logs/single-profile.json \
  --records 10000 --batch 128
```

四客户端各持自己表的凭据并在屏障后并发上传。每人使用只包含自己观测的加密JSONL文件，不能与之前关联整个NetCDF文件的单用户负载直接比吞吐。`audit`逐行对拍并绕过SDK探测服务端权限，修复后69项通过；`timing`不安装探针或运行对拍，三轮各用户全表均返回2500条。另用同一多用户命令的 `--mode diagnostic --repeats 1` 运行独立分层诊断。

会话表视图由Manager从既有能力导出，重启时从认证加密凭据重新导出。原始 `insert_batch` 消息必须附带Client读到的公开 `counter_state`；服务端在同一协议锁内比较并执行P1/P2。SDK只对“尚未接受任何P1”的过期快照拒绝自动重构，其他异常不自动重试。底层P1/P2函数是内部接口，直接调用时由调用者负责授权和状态一致性。

`profile_single`复用原单用户性能工作流，但仅为独立诊断：测试包装器测量Client/Lake、Enclave、Host/PG，并通过专用Manager响应取回方法调用次数与耗时。生产代码不安装这些探针；测试不输出密钥、f值、记录或查询答案。当前结果见 [修复后报告](../evidence/multiuser-fixed/README.md)，失败历史见 [修复前报告](../evidence/multiuser-10000/README.md)。

四用户驱动还支持 `--query-concurrency 1`：上传仍为四人并发，查询按用户逐个执行；默认 `4` 同时查询。`diagnostic` 模式逐次记录等待全库锁、持锁执行及锁外耗时，`timing` 模式不加载这些探针。比较两种调度时使用不同的新输出目录，每次从空库重新摄入，保持每张表的查询顺序。

65,536 条真实观测运行可将上述命令改为 `--data-dir evidence/scale-65536/source --records 65536`，每用户得到 16,384 条。历史运行使用 16 位编号/计数域；新版驱动显式使用 32 位编号，计数域也是 32 位，不能把新运行当作历史性能的相同条件复测。数据工具支持子目录中的多个官方 NetCDF 文件，继续按原始观测身份去重，绝不复制扩充。历史方法、实测结果及关键验收见 [SQL 优化与 65,536 条报告](../evidence/scale-65536/README.md)。
