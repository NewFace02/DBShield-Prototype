# Gramine 运行入口与 SGX 准备

在 Linux 或 WSL 中按[项目 README](../README.md#三种启动方式)建库、导入和查询。`manage.py` 默认用 Gramine Direct 启动 Enclave worker，Host 与 PostgreSQL 运行在普通进程。Direct 依赖可信本机操作系统。

## 编译原生模块

安装项目依赖、C 编译器、与运行环境匹配的 Python 开发头文件和 OpenSSL 3 开发包。在项目根目录用运行项目的同一个 Python 环境编译：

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

## 启动 SGX

在支持 SGX 的 Linux 主机上安装 Gramine SGX。先确认 `is-sgx-available` 通过，首次运行时生成签名密钥。默认密钥路径为 `~/.config/gramine/enclave-key.pem`，密钥保留在主机上。

```bash
is-sgx-available
test -f "$HOME/.config/gramine/enclave-key.pem" || gramine-sgx-gen-private-key

db_root="$(mktemp -d "$HOME/dbshield-sgx.XXXXXX")"
python -B manage.py --sgx --root "$db_root" init benchmarks/templates/template.json
python -B manage.py --sgx --root "$db_root" import people --client A --csv benchmarks/templates/people.csv
python -B manage.py --sgx --root "$db_root" query 'SELECT COUNT(*) FROM people' --client A
```

`--sgx` 为 worker 签名并使用 `gramine-sgx` 启动。当前 Manager 仍在普通进程执行 Setup，远程证明及证明后的密钥交付仍待实现。

## 停止与恢复

CLI 完成保存后会显示 `Checkpoint saved; runtime stopped.`。恢复时使用相同的数据库目录和 Manager 口令，PostgreSQL 模式还需保留原数据库并使用原连接配置。检查点用于正常停机后的恢复。

Python 应用可用 `DirectRuntime.open(checkpoint=...)`，退出 `with` 或显式调用 `stop()` 会等待在途操作、保存并关闭。
