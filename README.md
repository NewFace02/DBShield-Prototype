# DBShield：加密数据库与数据湖原型

基于 DBShield 论文的研究原型。Enclave 在 Linux 的 Gramine Direct 中运行，Host 为普通进程；Direct 不提供 SGX 硬件隔离。

## 协议与支持

Manager 声明表结构、整数值域和表权限。Lake 先加密保存记录/任意文件并产生 `lake_row_id`，Client 再提交 P1，Enclave 执行 P1/P2，Host 保存密文与索引。查询校验权限、解密计算并重建索引。

支持批量插入、整数等值/范围、受限 SQL 聚合/连接、授权文件下载及 checkpoint 正常停止恢复。业务编号和计数域为 32 位。输入层预取下一批 Lake 数据，P1/P2 仍按全库协议锁顺序提交。

SQL UPDATE/DELETE、突然断电恢复、恶意 Host 完整性、硬件 TEE 和远程证明尚未完成。协议位置见 [对应表](docs/PROTOCOL_CODE_MAP.md)。

## 运行

在安装 Gramine 和依赖的 Linux Python 环境中执行；每次使用同一 Manager 口令：

```bash
python manage.py init benchmarks/templates/template.json
python manage.py import people --client A --csv benchmarks/templates/people.csv
python manage.py query 'SELECT * FROM people' --client A
```

默认状态目录为 `state/`，命令自动启动、恢复、保存和停止；`init` 只执行一次。
[模板与文件输入](docs/TABLE_INPUT.md) · [Gramine 与恢复](docs/GRAMINE_RUNTIME.md) · [架构](docs/ARCHITECTURE.md)

## 保留的两项性能测试

```bash
python -B tests/multiuser_perf.py --output logs/rows-65536 --restart
python -B tests/lake_images_perf.py --output logs/images-4096
```

行测试默认四用户、独立表、共 65,536 行、batch=128、两轮；图片测试默认 4,096 张真实图片、batch=128。
`benchmarks` 是测试资料目录：`templates/` 放输入模板，`data/` 放真实数据，`results/` 放最新性能报告与测量数据。测试程序位于 `tests/`，运行代码不导入 `benchmarks`。图片原图仅本机保留，不提交 Git。
测试用途、依赖和计时范围见 [tests/README.md](tests/README.md)。

| 最近测量（2026-10-29） | 结果 |
|---|---|
| 65,536 行、四用户、两轮清理后基线 | 上传中位 381.68 秒，171.75 行/秒；四人共 16 个查询 13.90 秒 |
| 4,096 图、权限表批量保存前后各一次 | 上传 102.08 → 43.06 秒；40.13 → 95.13 张/秒 |

图片每批保存一次权限归属，成功后才提交 P1/P2；未改密码协议。行结果早于此改动，改动后另通过 128 行四用户恢复回归。全部图片的授权下载、完整性与正常重启均通过。
[行结果与热点](benchmarks/results/rows-65536/README.md) · [图片优化与边界验证](benchmarks/results/images-4096/README.md)
