# Gramine 运行入口与 SGX 准备

`manage.py` 是日常命令入口；`deploy/gramine/runtime.py` 提供其复用的 `DirectRuntime`。
默认使用 Gramine Direct；显式传入 `--sgx` 后，启动器签名清单并使用 `gramine-sgx` 启动 Enclave worker。
运行时不包含测试数据、预期查询结果或压测循环。正常启停和恢复由现有运行时管理；保留的两项性能入口也核对正常重启。

## 运行边界

论文区分 Host 与 TEE 职责，没有要求两个业务角色必须处于同一个操作系统进程。
当前 Gramine 接入保留普通 Host 进程和可信应用进程；合并两个 Python 对象不会自动形成
SGX SDK 式的可信／不可信隔离。

- Manager 在普通进程完成 Setup，随后通过匿名管道把初始可信状态交给 Gramine worker。
- Client 仅持有自己的能力、序号、公开 schema 和会话。每个会话由 Manager 预先绑定身份，查询与 P1/P2 复用现有实现。
- Enclave、共享协议状态和查询计算在 Gramine Direct 内；禁止其创建子进程。
- 业务 Host 在普通 Linux 进程，只有 Host 接收 PostgreSQL 连接配置并访问数据库。
- Lake 的文件加密和引用管理在应用侧，使用真实 Client 会话提交记录；文件及引用行先落为密文，再执行 DBShield 插入。Lake 不持有远程 Enclave/Host 对象，也不读取秘密计数器。

`project/dbshield/split.py` 编码跨进程调用，Host 按页交付候选标识和行密文；本次候选交付完成后才执行所需的索引重建。Client 可并发准备请求，P1/P2 与查询仍由全库协议锁依次提交。

Direct 依赖可信本机 OS 和本机连接。SGX 模式只改变 worker 的执行环境；当前 Manager 仍在普通进程完成 Setup，并通过管道发送初始秘密和口令。尚未建立远程证明后的密钥交付及认证加密通道，因此不能把 `--sgx` 当作已完成的端到端机密计算部署。本地监听端口不可作为公网接口。

PostgreSQL 连接角色需具有数据库的 `TEMP` 权限，供批量删除和冲突回退使用。临时表只包含不透明地址及密文，提交时清空行。COPY 通过现有连接的 STDIN 发送。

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

`checkpoint()` 通过独立 Manager 控制管道请求静止快照。Enclave 状态认证加密后保存为 `enclave.bin`，Client 凭据另存为 `clients.bin`。PostgreSQL 模式恢复时只打开已有命名空间，并核对库指纹和保存时的 EMM 行数。带有原公开行数统计的旧存档仍可读取。

推荐使用 `DirectRuntime.open(checkpoint=...)`。它的 `stop()`、`close()` 和退出 `with` 都会先停止接收新的 SDK 操作，等待已经开始的完整操作结束，再保存并关闭进程。完整操作包含客户端请求构造、序号推进、公开快照过期重试和最终回复，不能只等待某一次 socket 通信结束。不同客户端仍能并发准备请求，Enclave 原有协议锁和 P1/P2 顺序不变。

显式 `stop()` 保存失败会抛出异常，保持进程存活和新操作暂停；修复磁盘或路径后可重试 `stop()`，也可指定 `stop(other_path)`。退出 `with` 时若保存失败，则清理进程并报错，不声称已安全保存。需要失败后保留现场供重试的服务，应显式调用 `stop()` 并处理异常。底层构造方式 `DirectRuntime(...)` 为兼容现有调用者仍不自动保存；可使用 `stop(path)` 完成保存退出，或保持原有 `checkpoint(path)` 后 `close()` 的调用方式。`close(graceful=False)` 是放弃保存的强制清理，不用于日常停机。

同一 checkpoint 只应由一个 Manager 管理。输入 CLI 已持有目录锁，使用同一 `--root` 会自动恢复；SIGINT（Ctrl+C）/SIGTERM 请求在操作或批次边界生效，保存成功后才报告停止。Host/Enclave 使用独立进程组，避免终端信号先把子进程杀死。直接使用 Python API 的应用需自行将停止请求交给 `stop()`；SDK 不安装全局信号处理器。

自动等待覆盖该 Manager 持有的 SDK 会话。若应用把 socket 和凭据交给其他客户端进程，应先等待这些进程完成并收回最新客户端序号，再保存停机。

检查点由多个文件构成，保存中途失败可能留下混合版本；不能保证每次失败都保留完整旧存档。显式 `stop()` 失败后应优先修复存储并用仍存活的运行时重试；不要把中途写出的目录当成成功检查点。

这些文件与 PostgreSQL 之间没有跨存储原子提交、防回滚或掉电恢复保证。操作系统必须给保存和退出留足时间；SIGKILL、突然断电或保存中途被强制结束不属于正常停机。管理口令不是 SGX 密封密钥。


## 必需的原生模块

同一个 `_ggm` 模块提供 GGM 叶子求值、SCEMM 掩码和单表 `SUM(a*b)`。算法输入、密文格式及计数器不变。需要 C 编译器、当前 Python 的开发头文件及 OpenSSL 3 开发包（Ubuntu 系统包：`build-essential python3-dev libssl-dev`；自带 Python 需使用其匹配的头文件）。安装 requirements 后，在项目根目录、运行项目的同一个 Python 环境中编译（更换 Python ABI 或平台后重编译）：

```bash
python - <<'PY'
import subprocess, sysconfig
from pathlib import Path
p = Path('project/primitive/_ggm')
subprocess.run(['cc', '-O3', '-shared', '-fPIC',
                '-I' + sysconfig.get_path('include'), str(p.with_suffix('.c')),
                '-o', str(p) + sysconfig.get_config_var('EXT_SUFFIX'), '-lcrypto'], check=True)
PY
```

编译产物不提交 Git；启动时 Gramine 将模块及其 libcrypto 依赖纳入可信文件清单。构建在启动前完成，Enclave 内不执行编译器。模块缺失或加载失败会直接报错；checkpoint 格式不变。修改源码或重编模块后必须重新生成 SGX 签名，不能复用旧的测量值。

## SGX 启动准备

在具备 SGX 的 Linux 主机上安装与 Python 3.9 匹配的依赖和 Gramine SGX，先运行 `is-sgx-available`。签名密钥在该主机上生成并保留，不放进项目目录或 Git：

```bash
gramine-sgx-gen-private-key
python manage.py --sgx --root /path/to/dbshield init benchmarks/templates/lineitem.json --pg-namespace q6
python manage.py --sgx --root /path/to/dbshield query 'SELECT COUNT(*) FROM lineitem' --client user1
```

`--sgx` 读取当前用户的 `~/.config/gramine/enclave-key.pem`。`DirectRuntime` 的 Python API 也可传 `sgx_key=Path(...)`。普通 Host 与 PostgreSQL 留在 SGX 外；worker 的 `.manifest.sgx`、`.sig` 和签名日志保存在运行输出目录供核对。签名的代码及依赖包括本次编译的 `_ggm` 模块。模板中的 2 GiB Enclave 地址空间和 16 个线程槽是启动配置，实际内存需求需在目标机器上核验。

现有 LINEITEM Q6 入口可用 `python tests/multiuser_perf.py --sgx --data-dir /path/to/dbgen --output /path/to/new-output --records 256 --restart` 做小规模启动与恢复检查。只有 SGX 实例上的实际启动、硬件状态和 Quote 核验完成后，才能报告硬件隔离和证明结果；当前检查点仍使用管理口令加密，不具备 SGX 防回滚保证。

## 保留测试

Q6 和图片性能入口的命令及计时范围见[性能结果](../benchmarks/results/README.md)。
