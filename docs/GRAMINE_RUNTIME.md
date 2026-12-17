# Gramine 运行入口与 SGX 准备

在 Linux 或 WSL 中按[项目 README](../README.md#三种启动方式)建库、导入和查询。`manage.py` 默认用 Gramine Direct 启动 Enclave worker，RocksDB 由普通 Host 进程打开。Direct 依赖可信本机操作系统。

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

## SGX 服务器环境准备

以下步骤适用于只有系统 Python 3.14 的 Ubuntu 24.04/26.04 SGX 主机。运行时要求 Python 3.9（与系统 Python 版本无关）。

```bash
# 1) 系统依赖、SGX 运行库与 Python 3.9
sudo apt update
sudo apt install -y build-essential python3-dev libssl-dev \
    python3-venv python3-pip software-properties-common curl \
    libsgx-enclave-common libsgx-urts libsgx-dcap-ql libsgx-dcap-default-qpl
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt update
sudo apt install -y python3.9 python3.9-venv python3.9-dev

# 2) Gramine 1.9（Ubuntu 26.04 不在官方 codename 列表中时用版本 suite 1.9）
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSL https://packages.gramineproject.io/gramine-keyring.gpg \
    -o /etc/apt/keyrings/gramine-keyring.gpg
echo "deb [arch=amd64 trusted=yes] https://packages.gramineproject.io/ 1.9 main" \
    | sudo tee /etc/apt/sources.list.d/gramine.list
sudo apt update
sudo apt install -y gramine

# 3) 项目虚拟环境与依赖（PyPI 访问不稳定时可加 -i https://pypi.tuna.tsinghua.edu.cn/simple）
python3.9 -m venv ~/.venvs/dbshield-sgx
source ~/.venvs/dbshield-sgx/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
# 跑 Argo 基准时再执行：python -m pip install -r requirements-integration.txt
```

确认 `id` 中包含 `sgx` 组且 `/dev/sgx_enclave` 存在；`is-sgx-available --quiet` 返回 0 才表示 PSW 与 AESM 都已就绪。若 `is-sgx-available` 显示的 EPC 小于 2G（例如 `0x7ec00000` ≈ 2028 MiB），把 `deploy/gramine/runtime.manifest.template` 的 `sgx.enclave_size` 从 `2G` 改为 `1G`，再按上一节编译 `_ggm`、按下一节生成签名密钥并以 `--sgx` 启动。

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

CLI 完成保存后会显示 `Checkpoint saved; runtime stopped.`。恢复时使用原数据库目录及 Manager 口令。目录包含 RocksDB、Lake 和检查点，三者一起保留。检查点用于正常停机后的恢复。

Python 应用可用 `DirectRuntime.open(checkpoint=...)`，退出 `with` 或显式调用 `stop()` 会等待在途操作、保存并关闭。
