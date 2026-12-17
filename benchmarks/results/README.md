# DBShield 性能结果

## RocksDB · 百万 Argo 观测

从 26 个 GDAC NetCDF 提取 1,000,000 条有效观测，每批 1,024 行。本机 WSL 原生模式测得流水线导入 1,423.77 秒（702.36 行/秒），RocksDB 落盘 3.63 GiB。

按 2017-02-08 至 2017-02-14、100 至 125 dbar 筛选，530 条观测的平均温度为 10.229466 °C，与明文 SQLite 一致。首次聚合含索引重建 6.69 秒，重复查询 1.02 秒。独立从 Lake 取回 8,271,296 字节原文件耗时 0.11 秒，SHA-256 与源文件一致。

## 历史结果

下表为保留的历史 PostgreSQL 实验结果，批大小均为 128。当前运行入口统一使用 RocksDB。

| 测试 | 上传耗时 | 上传吞吐 | Q6 查询 |
|---|---:|---:|---|
| 32,768 行 LINEITEM，空库 | 52.61 秒 | 622.85 行/秒 | 首次 0.97 秒 |
| 65,536 行 LINEITEM，空库 | 553.67 秒 | 118.37 行/秒 | 首次 7.42 秒 |
| 100 万行 LINEITEM，空库，开启诊断计时 | 3,831.24 秒 | 261.01 行/秒 | 首次 242.08 秒，含索引重建 |
| 100 万行 LINEITEM，已有融合索引 | — | — | 连续复查的第二次 26.38 秒 |
| 4,096 张 Flowers 原图，空库 | 43.06 秒 | 95.13 张/秒 | — |

上传计时包括 Lake 写入及 DBShield 的 P1/P2 提交。输入准备、进程启动和 checkpoint 在上传计时之外。32,768 行的上传时间是三个连续导入区间的耗时之和。Q6 的结果均与明文 SQL 一致。

图片测试重启后逐张授权下载共 36.49 秒，整表元数据查询 0.335 秒，并通过越权拒绝与逐张完整性校验。 [图片来源](../data/images/manifest.json)

## 优化

- Lake 上传流水线在提交当前批 P1/P2 时准备下一批 Lake 数据，图片归属表按批保存。32,768 行测试每批用一次 SQLite 事务提交加密引用行。 [流水线](../../lake/reference_flow.py) · [Lake 批量写入](../../lake/rows.py)
- P2 每行只编码一次，对每个索引节点保留原有地址和掩码计算。Host 将 EDB 和 EMM 放入同一个 RocksDB 写批次，保留同步 WAL。 [P2](../../project/dbshield/p1p2.py) · [RocksDB](../../project/dbshield/rocks_backend.py)
- Host 批量读取索引和记录，对重复候选只解码一次。Rebuilding 在同一个 RocksDB 批次中删除已读到的旧地址、写入融合条目。 [查询与重建](../../project/dbshield/roles.py)

精确计时和校验值见[测量记录](measurements.json)。

## 准备测试输入

在项目根目录运行所需的数据准备命令。已有输入时，把测试的 `--data-dir` 或 `--source` 改成实际目录即可。

### Argo NetCDF

从 [Argo GDAC](https://argo.ucsd.edu/data/data-from-gdacs/) 取得足量的 Core Argo `*_prof.nc`，保存到同一输入目录。测试记录参与导入的源文件和 SHA-256。它在观测日和压力上建范围索引，记录编号只建等值索引，温度随加密记录保存，用于 `AVG`。首次与重复聚合、Lake 原文件取回单独计时。

### TPC-H LINEITEM

65,536 行取 SF=0.1 的前 65,536 条 LINEITEM。以下命令用固定版本的 [DBGEN](https://github.com/databricks/tpch-dbgen) 生成输入。

```bash
bench_input="$HOME/dbshield-bench-input"
dbgen_dir="$bench_input/dbgen"
mkdir -p "$bench_input"
git clone https://github.com/databricks/tpch-dbgen.git "$dbgen_dir"
git -C "$dbgen_dir" checkout 6985da461c641fd0d255b214f2d693f1bf08bc33
make -C "$dbgen_dir" MACHINE=LINUX DATABASE=ORACLE WORKLOAD=TPCH

data_dir="$bench_input/tpch-0.1"
mkdir -p "$data_dir"
(cd "$data_dir" && cp "$dbgen_dir/dists.dss" . && "$dbgen_dir/dbgen" -s 0.1 -T L)
```

### 图片

图片目录应包含 `manifest.json` 与 `originals/`。已有完整的 `benchmarks/data/images` 时可以直接使用。新环境可按清单中的来源和归档校验值准备 Oxford Flowers 原图。[图片清单](../data/images/manifest.json)

```bash
image_dir="$HOME/dbshield-bench-input/images"
archive="$image_dir/102flowers.tgz"
mkdir -p "$image_dir/originals"
cp benchmarks/data/images/manifest.json "$image_dir/"
curl -fL https://www.robots.ox.ac.uk/~vgg/data/flowers/102/102flowers.tgz -o "$archive" &&
  printf '%s  %s\n' 2d01ecc807db462958cfe3d92f57a8c252b4abd240eb955770201e45f783b246 "$archive" |
  sha256sum -c - &&
  tar -xzf "$archive" -C "$image_dir/originals" --strip-components=1 --wildcards 'jpg/*.jpg'
```

准备好输入后，按项目 README 里的[性能测试命令](../../README.md#1-运行性能测试)启动。结果文件中的 `state_directory` 记录本轮实际状态路径。

测试使用 Lake 流水线，`--batch` 可调整批大小。TPC-H Q6 筛选 1994 年发货、5%～7% 折扣、数量小于 24，由 Enclave 计算 `SUM(价格×折扣)`。Argo 和 TPC-H 均用明文 SQLite 核对，Lake 单件上传和取回在聚合查询计时之外。
