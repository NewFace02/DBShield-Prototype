# DBShield：加密数据库与数据湖原型

基于 DBShield 论文的研究原型。Enclave 在 Linux 的 Gramine Direct 中运行，Host 为普通进程；Direct 不提供 SGX 硬件隔离。

## 协议与支持

Manager 声明表结构、整数值域和表权限。Lake 先保存加密记录和附件密文并产生 `lake_row_id`，Client 再提交 P1，Enclave 执行 P1/P2，Host 保存密文与索引。查询校验权限、解密计算并重建索引。

新 Lake 附件可由用户端加密上传，收件人用自己的文件私钥在本地解密。

支持批量插入、整数等值/范围、受限 SQL 聚合/连接、授权文件下载及 checkpoint 正常停止恢复。业务编号和计数域为 32 位。输入层预取下一批 Lake 数据，P1/P2 仍按全库协议锁顺序提交。

SQL UPDATE/DELETE、突然断电恢复、恶意 Host 完整性、硬件 TEE 和远程证明尚未完成。

## 运行

在安装 Gramine 和依赖的 Linux Python 环境中执行；每次使用同一 Manager 口令：

安装 requirements 后，须按[运行说明](docs/GRAMINE_RUNTIME.md)编译原生模块；缺少模块时不会回退到 Python。

```bash
python manage.py init benchmarks/templates/template.json
python manage.py import people --client A --csv benchmarks/templates/people.csv
python manage.py query 'SELECT * FROM people' --client A
```

默认状态目录为 `state/`，命令自动启动、恢复、保存和停止；`init` 只执行一次。
[模板与文件输入](docs/TABLE_INPUT.md) · [Gramine 与恢复](docs/GRAMINE_RUNTIME.md)

## 代码入口

`manage.py` 是命令入口；`lake/` 校验输入、加密保存原始数据并取得 `lake_row_id`；`deploy/gramine/runtime.py` 启动 Host 与 Enclave。协议实现位于 `project/dbshield/`：`p1p2.py` 处理更新，`query.py` 处理查询计划，`roles.py` 管理角色状态与索引重建，`split.py` 负责进程通信，`pg_backend.py` 存取密文。`project/primitive/` 实现密码原语。

## 性能测试

```bash
python -B tests/multiuser_perf.py --data-dir /tmp/tpch-dbgen --output logs/q6 --restart
python -B tests/lake_images_perf.py --output logs/images-4096
```

行测试默认用单客户端导入 65,536 行 TPC-H LINEITEM 并执行 Q6。图片测试默认使用 4,096 张真实图片。两项测试的默认批大小都是 128。输入准备和运行选项见[性能结果](benchmarks/results/README.md)。

上传吞吐、首次 Q6、融合索引复查及对应优化见 [性能结果](benchmarks/results/README.md)。
