# DBShield：加密数据库与数据湖原型

基于 DBShield 论文的研究原型。

## 协议与支持

Manager 声明表结构、字段类型和值域，以及表权限。Lake 先保存加密记录和附件密文并产生 `lake_row_id`，Client 再提交 P1，Enclave 执行 P1/P2，Host 保存密文与索引。查询校验权限、解密计算并重建索引。

新 Lake 附件可由用户端加密上传，收件人用自己的文件私钥在本地解密。

支持批量插入、整数与定点小数的等值/范围查询、字符串等值查询、受限 SQL 聚合/连接、授权文件下载及 checkpoint 正常停止恢复。业务编号和计数域为 32 位。输入层预取下一批 Lake 数据，P1/P2 仍按全库协议锁顺序提交。

SQL UPDATE/DELETE、突然断电恢复、恶意 Host 完整性、硬件 TEE 和远程证明尚未完成。

## 启动前准备

在 Linux 或 WSL 中进入项目根目录，激活 Python 环境并安装依赖。安装 Gramine Direct 后，用同一个 Python 环境编译原生模块 `_ggm`。[运行环境与编译步骤](docs/GRAMINE_RUNTIME.md)

```bash
python -m pip install -r requirements.txt
```

`manage.py` 会启动运行时，并在命令完成后保存检查点和退出。默认状态目录是项目的 `state/`，也可用 `DBSHIELD_HOME` 或 `--root` 指定。下一条命令使用同一数据库目录和 Manager 口令即可恢复。首次为新库设置至少 8 字节的口令。升级到本版 SCEMM 编码时，请保留旧库并另建新库。

## 三种启动方式

### 1. 运行性能测试

性能测试还需要 PostgreSQL 的服务端工具（`pg_config`、`initdb`、`pg_ctl`）和集成测试依赖。脚本为每轮创建独立的 PostgreSQL 实例。先按[数据准备说明](benchmarks/results/README.md#准备测试输入)生成或取得输入文件，再在项目根目录执行所需的一条测试命令。

```bash
python -m pip install -r requirements-integration.txt
bench_input="$HOME/dbshield-bench-input"
bench_state="$HOME/dbshield-bench"
run_id="$(date +%Y%m%d-%H%M%S)"

# 100 万行 TPC-H LINEITEM，使用 SF=1 的输入
python -B tests/multiuser_perf.py \
  --data-dir "$bench_input/tpch-1" --records 1000000 --batch 128 --restart \
  --state-dir "$bench_state" --output "logs/q6-million-$run_id"

# 4,096 张图片，加密入库、授权取回和完整性核对
python -B tests/lake_images_perf.py \
  --source "$bench_input/images" --images 4096 --batch 128 \
  --state-dir "$bench_state" --output "logs/images-4096-$run_id"

# 65,536 行 TPC-H LINEITEM，使用 SF=0.1 的输入
python -B tests/multiuser_perf.py \
  --data-dir "$bench_input/tpch-0.1" --records 65536 --batch 128 --restart \
  --state-dir "$bench_state" --output "logs/q6-65536-$run_id"
```

`--data-dir` 指向包含 `lineitem.tbl` 的目录，`--source` 指向包含图片清单和原图的目录。`--state-dir` 是 PostgreSQL、Lake 和检查点的父目录，WSL 下建议放在 Linux 文件系统中。`--output` 必须是新路径，TPC-H 测试在此保存 `summary.json`，图片测试保存 `result.json`。两种 TPC-H 规模均执行 Q6 并与明文结果核对。[历史性能结果](benchmarks/results/README.md)

### 2. 用自带模板和两行数据体验

样例模板定义 `people` 和 `orders` 两张表。以下命令以 A 的身份把自带的 [people.csv](benchmarks/templates/people.csv) 导入 `people`，然后按年龄查询。

```bash
export DBSHIELD_HOME="$(mktemp -d "$HOME/dbshield-demo.XXXXXX")"
python -B manage.py init benchmarks/templates/template.json
python -B manage.py import people --client A --csv benchmarks/templates/people.csv
python -B manage.py query 'SELECT id, age FROM people WHERE age BETWEEN 20 AND 25' --client A
```

导入时会看到 `"completed": 2`。查询返回 `id=1, age=22` 和 `id=2, age=20`。把查询的 `--client A` 改成 `--client B` 可以演示权限校验，样例模板只给了 B 查询 `orders` 的权限。

### 3. 用自定义模板和数据

模板和输入文件可以放在任意可读目录。模板声明表名、整数主键、列类型、值域、索引和表权限。只按编号查的列可以选 `"index": "equality"`，用于 `BETWEEN` 的数值列选 `"index": "range"`。CSV 用 UTF-8 保存，首行与模板列名一致，主键在整张表中唯一。[自定义字段、CSV 和附件格式](docs/TABLE_INPUT.md)

例如，把下面的模板保存为 `$HOME/dbshield-input/template.json`：

```json
{
  "tables": [{
    "name": "observations",
    "primary_key": "record_id",
    "columns": [
      {"name": "record_id", "type": "integer", "min": 0, "max": 4294967295, "index": "equality"},
      {"name": "station_name", "type": "text", "max_bytes": 64},
      {"name": "temperature", "type": "decimal", "scale": 3, "min": "-5.000", "max": "60.000", "index": "range"}
    ]
  }],
  "clients": {"A": ["observations"]}
}
```

把数据保存为 `$HOME/dbshield-input/observations.csv`：

```csv
record_id,station_name,temperature
1,青岛站,18.625
2,青岛站,19.250
3,烟台站,17.800
```

按自己的路径设置下面三个变量。`--root` 指定数据库状态目录。首次用模板建库时选择新目录执行 `init`，以后可以向同一个库导入新记录或查询。

```bash
template="$HOME/dbshield-input/template.json"
data="$HOME/dbshield-input/observations.csv"
db_root="$HOME/dbshield-observations"

python -B manage.py --root "$db_root" init "$template"
python -B manage.py --root "$db_root" import observations --client A --csv "$data"
python -B manage.py --root "$db_root" query \
  "SELECT record_id, temperature FROM observations
   WHERE station_name = '青岛站' AND temperature BETWEEN 18.000 AND 20.000" --client A
```

这条查询返回编号 1 和 2。换用自己的模板时，同时替换命令里的表名、客户端和 SQL 字段名。字段类型、值域或索引有变化时，用新目录重新初始化。

## 代码入口

`manage.py` 是命令入口；`lake/` 校验输入、加密保存原始数据并取得 `lake_row_id`；`deploy/gramine/runtime.py` 启动 Host 与 Enclave。协议实现位于 `project/dbshield/`：`p1p2.py` 处理更新，`query.py` 处理查询计划，`roles.py` 管理角色状态与索引重建，`split.py` 负责进程通信，`pg_backend.py` 存取密文。`project/primitive/` 实现密码原语。
