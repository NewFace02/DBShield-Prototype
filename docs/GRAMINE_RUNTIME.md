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

# 规模测试：输入为已有 Argo NetCDF 文件目录
python -B tests/integration/gramine_scale.py \
  --data-dir /path/to/argo --output logs/gramine-10000 \
  --records 10000 --batch 250
```

规模脚本需要 `requirements-integration.txt` 依赖、PostgreSQL 的 `pg_config/initdb/pg_ctl`，以普通 Linux 用户执行。脚本创建私有临时 PostgreSQL 实例（仅 Unix socket）和新的 Lake 目录，不使用现有业务数据库。结束后停止测试数据库，保留加密文件供检查；临时管理口令仅在测试进程环境中传递，不写进结果文件。

测试数据不足时会按确定顺序重复已有观测并使用不同记录 ID，结果中明确记录原始有效数及重复数。这是规模工作负载，不代表有同等数量的独立实测观测。沿用现有 Argo 适配的整数编码，`depth_cm` 字段在此实际装入 `PRES(dbar)×100`，没有进行压力到物理深度的转换。

默认流程为 9,000 条初始写入、查询、500 条追加、所有应用进程关闭并重启、再追加 500 条。预期答案只由测试脚本独立计算，不传给项目的查询实现。测试 Host 观察器直接调用原有 `HostService`，只记录操作计数和消息字段名，不改变返回值、不保存载荷。

查询覆盖等值、边界范围、空结果、多条件、投影、DISTINCT、分组与聚合，并与外部明文逐行比较；另核对文件摘要、插入无 Search、计数器不变量、Host 无额外行映射及正常恢复。SQL UPDATE/DELETE 和对应非 add 的 P1 应被明确拒绝，拒绝测试通过不代表已经实现这些功能。

所有时延均为单机实测，包含真实加密、IPC、存储及测试观察开销。原始文件写入与 DBShield 行摄入分别计时，不能把后者的条/秒换算成文件上传 MB/s。Direct 结果也不能替代 SGX 性能数据。
