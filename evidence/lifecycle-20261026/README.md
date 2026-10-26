# 正常启动、保存与停止：2026-10-26

已完成统一运行入口与针对性验收。Enclave 仍在 Gramine Direct 中，Host 在普通 Linux 进程中。这里验证的是应用进程正常停启，没有实际关机，也没有验证突然断电恢复或硬件 SGX。

## 改动范围

仅修改三个生产文件，没有增加运行脚本：

| 文件 | 本次改动 |
|---|---|
| `deploy/gramine/runtime.py` | `DirectRuntime.open` 自动选择创建/恢复；`stop` 等待在途操作、保存、关闭；保存失败可显式重试；管理管道串行化；子进程独立进程组；过滤 Manager 口令的环境继承 |
| `project/dbshield/multiclient.py` | 四个 SDK 操作入口加同一会话锁和停止标志，覆盖请求构造、序号更新和最终回复 |
| `scripts/table_input.py` | 使用新入口；在批次/操作边界响应 SIGINT/SIGTERM；保存退出成功后才报告成功 |

对比本次开始前的源码快照，三文件合计净增 115 行，包含注释和空行。测试扩展在已有的两个测试文件中，未增加压测脚本。

`change-audit.json` 的 AST 对照确认：Enclave `worker`、Host 启动函数、检查点 `_seal/_unseal`，以及 SDK 插入和查询方法体没有变化。SDK 方法增加了操作边界装饰器；加密计算、P1/P2 顺序、索引重建和权限判断沿用原实现。没有新增可信长期行映射、查询答案缓存或新的论文协议步骤。生命周期控制属于工程管理，不作为论文中的新算法。

启动检查发现输入 CLI 的环境口令可能被普通 Host 继承，因此在派生子进程环境时去除 `DBSHIELD_INPUT_PASSWORD`；Enclave 仍通过原有 Manager 控制管道取得检查点口令。测试在 Manager 环境放入专用测试口令，并通过 `/proc` 检查两个子进程均不继承该环境变量，不输出环境内容。

## 使用方式

输入 CLI 命令保持不变：第一次 `init`，以后对同一 `--root` 执行导入、查询或下载，自动恢复原状态。已有损坏/不完整存档直接报错，不重新 Setup 覆盖。

API 推荐：

```python
with DirectRuntime.open(
    checkpoint="runtime/checkpoint", output="logs/app-runtime",
    passphrase=password, schemas=schemas, clients=grants, domains=domains,
) as runtime:
    client = runtime.client("A")
    # 使用已有客户端和 Lake 接口。
# 自动等待完整操作、保存、停止。
```

`schemas/clients/domains` 仅用于新库创建，恢复采用原认证配置。PostgreSQL 仍需提供原 DSN 和 namespace；Lake 仍需保留原目录与密钥。

显式调用 `runtime.stop()` 时，若保存失败，运行时保持存活并暂停新 SDK 操作，可修复磁盘后重试；离开 `with` 时若保存失败，则报错并清理进程，不宣称保存成功。原底层 `DirectRuntime(...)` 保留显式保存语义，可用 `stop(path)`，或 `checkpoint(path)` 后 `close()`。`close(graceful=False)` 是强制清理，不能用于要求保存的正常停机。

CLI 正常完成时向 stderr 输出 `Checkpoint saved; runtime stopped.`，退出码为 0。导入的 `completed` 只表示当前运行中 P2 已确认数量，最终保存前不代表检查点落盘。SIGINT/SIGTERM 在当前操作或批次结束后保存，分别退出 130/143；剩余输入不会自动重传。

## 验证结果

WSL / Linux Python 3.9.25 / Gramine Direct，Host 使用内存密文后端并通过真实检查点恢复。只运行四个测试方法，没有重跑全量协议回归或 65,536 行性能测试。

| 测试 | 结果 |
|---|---|
| `test_managed_stop_drains_saves_and_recovers` | 在取得公开计数快照后、P1 构造前暂停一个真实插入；发起停止后仍等待它完成，另一会话的新请求被拒绝且不推进序号。无效保存路径报错后两个进程仍存活；重试保存成功。三次真实 Gramine 启动，恢复后续写，最后完整取回 `65536`、`4294967295` 两行；权限和计数正确 |
| `test_multitable_sessions_and_encrypted_restart` | 原有底层 API 多表查询/连接、权限、加密检查点恢复及篡改拒绝通过 |
| `test_cli_signal_stop_and_failed_save` | 实发 SIGTERM 和向整个 CLI 前台进程组发 SIGINT；各完成 2 条后保存退出，恢复分别为 2/4 条。再撤销目录写权限，当前运行接受 2 条但首个检查点写入失败，退出码 1，没有保存成功提示；旧检查点仍恢复出先前 4 条 |
| `test_cli_file_roundtrip` | 原有模板、元数据+文件、JSONL、CSV、查询、下载及越权拒绝通过，每次 CLI 命令都重新启动和恢复 |

`runtime.log`：2/2 通过，24.685 秒；`cli.log`：2/2 通过，79.856 秒。这是测试总时间，包含多次 Gramine 启动和失败注入，不是数据库上传或查询性能。

`MANAGED_RESTART` 记录三代真实进程，均通过 `/proc` 确认 Enclave 加载 Gramine Direct PAL；对应 Host 不加载 PAL，正常停止退出码均为 0。模拟终端信号不会先结束 Host/Enclave。

测试日志中的 `*-before-signal-groups.log`、`*-before-env-filter.log` 是两次小修正前的通过记录；最终结果以 `runtime.log`、`cli.log` 为准。

复现命令（项目根目录、Linux Python 3.9 环境）：

```bash
python -B tests/integration/test_direct_runtime.py
DBSHIELD_TEST_DIRECT=1 python -B tests/integration/test_table_input.py \
  TableInputTests.test_cli_signal_stop_and_failed_save \
  TableInputTests.test_cli_file_roundtrip
```

## 保留的边界

- 自动等待覆盖 Manager 持有的 SDK 会话。将 socket/凭据移交其他客户端进程的应用，仍需先等待这些进程完成并交回最新客户端序号，再保存停止；不增加跨进程停机协议。
- 多文件检查点和 PostgreSQL 没有统一原子提交。本次磁盘失败发生在首个文件写入前，不能推导出任意保存中途失败都保留完整旧存档。显式停止失败时优先修复存储并重试。
- SIGKILL、突然断电、系统不给保存留时间、硬件 TEE/远程证明不在本次验证范围。
- 运行接口要求同一状态目录只有一个 Manager；CLI 保留目录锁。没有新增常驻后台服务或系统关机服务配置。
