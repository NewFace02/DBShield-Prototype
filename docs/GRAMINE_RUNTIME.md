# Gramine Direct 应用入口与规模测试

`manage.py` 是日常命令入口；`deploy/gramine/runtime.py` 提供其复用的 `DirectRuntime`。
运行时不包含测试数据、预期查询结果或压测循环。旧的独立烟测启动器已删除，
启动与恢复由 `tests/integration/test_direct_runtime.py` 验证，四图演示复用同一运行时。

## 运行边界

论文区分 Host 与 TEE 职责，没有要求两个业务角色必须处于同一个操作系统进程。
当前 Gramine 接入保留普通 Host 进程和可信应用进程；合并两个 Python 对象不会自动形成
SGX SDK 式的可信／不可信隔离。早期进程模型与启动验证记录见 [原始证据](../evidence/gramine-direct/README.md)。

- Manager 在普通进程完成 Setup，随后通过匿名管道把初始可信状态交给 Gramine worker。
- Client 仅持有自己的能力、序号、公开 schema 和会话。每个会话由 Manager 预先绑定身份，查询与 P1/P2 复用现有实现。
- Enclave、共享协议状态和查询计算在 Gramine Direct 内；禁止其创建子进程。
- 业务 Host 在普通 Linux 进程，只有 Host 接收 PostgreSQL 连接配置并访问数据库。
- Lake 的文件加密和引用管理在应用侧，使用真实 Client 会话提交记录；文件及引用行先落为密文，再执行 DBShield 插入。Lake 不持有远程 Enclave/Host 对象，也不读取秘密计数器。

Direct 依赖可信本机 OS 和本机连接。它不提供 SGX 硬件隔离、远程证明或证明后的认证加密通道；不应将这里的本地监听端口暴露为网络服务。

PostgreSQL 连接角色需具有数据库的 `TEMP` 权限：索引批量写入使用只含不透明地址和密文的事务临时表，提交后自动删除。COPY 通过现有连接的 STDIN 发送，不要求数据库服务器读取本地文件或超级用户权限。

## 应用调用

需要 Linux、Python 3.9、本项目依赖和 Gramine 1.9。以下为调用结构，`schemas`、`domains`、记录与文件由应用提供：

```python
from deploy.gramine.runtime import DirectRuntime
from lake import Lake

with DirectRuntime.open(
    checkpoint="runtime/checkpoint",  # 已有则恢复；不存在时才使用下方 Setup 配置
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
# 离开 with：拒绝新 SDK 操作 → 等待在途操作 → 保存 → 停止 Host/Enclave
```

Lake 接入前必须使用 `reference_schema` / `reference_domains` 声明引用列。远程会话的 Lake 批次使用 `commit=False`，由运行时保存协议状态；直接要求 Lake 提交会在写入前拒绝。插入返回中的 `c_T_before/c_T_after` 为 `None`，不向 Client 增加秘密计数器查询接口。

恢复时仍调用 `DirectRuntime.open`，传入相同 checkpoint、原口令及原 PostgreSQL 配置；重新打开同一路径的 Lake 并 `attach_session`。`schemas/clients/domains` 仅用于首次创建，已有库使用认证保存的配置，不通过此入口改表或授权。已有存档缺文件、口令不符或损坏会直接报错，不退回 Setup。传输中断后不自动重试、不删除可能已被提交记录引用的加密文件。

## 正常关闭与恢复

`checkpoint()` 通过独立 Manager 控制管道请求静止快照。Enclave 内按现有可信状态白名单序列化并认证加密，外部只保存密文 `enclave.bin`；Client 凭据另存为加密的 `clients.bin`。PG 模式的 `public.json` 只保存恢复元数据，实际密文仍在 PostgreSQL。

推荐使用 `DirectRuntime.open(checkpoint=...)`。它的 `stop()`、`close()` 和退出 `with` 都会先停止接收新的 SDK 操作，等待已经开始的完整操作结束，再保存并关闭进程。完整操作包含客户端请求构造、序号推进、公开快照过期重试和最终回复，不能只等待某一次 socket 通信结束。不同客户端仍能并发准备请求，Enclave 原有协议锁和 P1/P2 顺序不变。

显式 `stop()` 保存失败会抛出异常，保持进程存活和新操作暂停；修复磁盘或路径后可重试 `stop()`，也可指定 `stop(other_path)`。退出 `with` 时若保存失败，则清理进程并报错，不声称已安全保存。需要失败后保留现场供重试的服务，应显式调用 `stop()` 并处理异常。底层构造方式 `DirectRuntime(...)` 为兼容现有调用者仍不自动保存；可使用 `stop(path)` 完成保存退出，或保持原有 `checkpoint(path)` 后 `close()` 的调用方式。`close(graceful=False)` 是放弃保存的强制清理，不用于日常停机。

同一 checkpoint 只应由一个 Manager 管理。输入 CLI 已持有目录锁，使用同一 `--root` 会自动恢复；SIGINT（Ctrl+C）/SIGTERM 请求在操作或批次边界生效，保存成功后才报告停止。Host/Enclave 使用独立进程组，避免终端信号先把子进程杀死。直接使用 Python API 的应用需自行将停止请求交给 `stop()`；SDK 不安装全局信号处理器。

自动等待覆盖该 Manager 持有的 SDK 会话。若应用像独立多用户性能脚本一样，将 socket 和凭据移交给其他客户端进程，仍需先停止并等待这些进程完成、交回最新客户端序号，再调用保存停止；本次没有增加跨进程客户端的停机协商协议。

检查点由多个文件构成，保存中途失败可能留下混合版本；不能保证每次失败都保留完整旧存档。显式 `stop()` 失败后应优先修复存储并用仍存活的运行时重试；不要把中途写出的目录当成成功检查点。

这些文件与 PostgreSQL 之间没有跨存储原子提交、防回滚或掉电恢复保证。操作系统必须给保存和退出留足时间；SIGKILL、突然断电或保存中途被强制结束不属于正常停机。管理口令不是 SGX 密封密钥。本次小规模验证见 [运行管理验收](../evidence/lifecycle-20261026/README.md)。

## 独立测试

```bash
# 主要协议；缺少依赖或断言失败均报错
python -B scripts/run_tests.py --filter protocol-
# Gramine 生命周期、输入与 PostgreSQL 回滚
python -B tests/integration/test_direct_runtime.py
python -B tests/integration/test_table_input.py
python -B tests/integration/test_batch_pg.py
# 四客户端独立表：完整行、越权拒绝和 checkpoint 重启
python -B tests/integration/multiuser_perf.py \
  --data-dir evidence/scale-65536/source --output logs/four-user-audit \
  --records 2048 --batch 128 --repeats 1 --mode audit --restart
# 同样输入，独立计时；不含正确性断言与诊断探针
python -B tests/integration/multiuser_perf.py \
  --data-dir evidence/scale-65536/source --output logs/four-user-timing \
  --records 2048 --batch 128 --repeats 2 --mode timing
```

集成测试需要 `requirements-integration.txt`、Gramine、PostgreSQL 的 `pg_config/initdb/pg_ctl`，
以普通 Linux 用户执行，创建仅监听 Unix socket 的隔离数据库；不使用业务数据库。
输出目录必须不存在。真实观测不足会报错，禁止重复扩充；数据准备工具为 `argo_real_data.py`。
测试预期答案只保存在外部驱动中，不传给 Host/Enclave。

`multiuser_perf.py` 同时支持 `--mode diagnostic` 分阶段计时和 `--query-concurrency 1`
单活跃用户查询；上传仍为四人并发。正式计时、诊断和正确性验收分开运行。
65536 行使用 `--records 65536`，四人各 16384 条；当前编号及计数均使用 32 位配置。
共享表授权场景另由 `shared_tables_perf.py` 驱动。

四个客户端可以并发准备请求，Enclave 仍按全库锁串行处理协议状态。
SDK 仅对尚未接受 P1 的过期公开计数快照重构请求；提交结果未知等其他错误不自动重试。
内部 P1/P2 调用者必须自行保证状态一致及授权，不能绕开会话入口当作公开 API。

P2 的异常恢复同时还原 PostgreSQL 事务、Host 内存中的 ct_DB 和 Enclave 计数，随后复核计数一致性。
恢复失败或复核不通过时，全库进入停止服务状态，拒绝后续协议请求和新 checkpoint。
这属于异常处理，未改变论文的加密或计数公式；也不意味着已解决断电或提交确认丢失后的自动恢复。
出现该错误应保留现场及最近的成功存档，核实 PostgreSQL 提交状态后再处理，不能盲目重试批次或覆盖旧存档。

正式计时可添加 `--restart`：上传和 16 个查询计时结束后，再进行完整结果、跨表权限及重启核对。
这些核对不进入正式时间。65,516 行使用 `--records 65516`，四人各 16,379 条，
batch=128 时每人 128 批，最后一批 123 条。

最新性能与重启证据见 [查询/更新优化](../evidence/query-update-20261026/README.md)。
旧单用户性能入口及一次性诊断已删除，历史结果保留；完整清单见 [测试清理说明](TEST_CLEANUP.md)。
