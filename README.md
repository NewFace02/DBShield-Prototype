# DBShield：加密数据库与数据湖原型

基于 DBShield 论文的研究原型。Linux 下 Enclave 运行于 Gramine Direct，Host 使用普通进程。
命令入口默认使用内存密文后端并保存 checkpoint，也支持 PostgreSQL；Direct 不提供 SGX 硬件隔离。

## 协议

1. Manager 配置表、整数值域和用户表权限，发放受限能力。
2. Lake 先加密保存原始记录或文件，生成 `lake_row_id`；Client 提交 P1，Enclave 执行 P1/P2，Host 保存密文及索引。
3. 查询经过受限能力、索引检索、Enclave 解密验证和计算，并按协议重建索引。
4. checkpoint 保存可信状态，正常停止后可恢复并继续读写。

业务编号与计数使用 32 位；P2 共享全库协议锁。未增加长期查询答案缓存。论文与工程约定见 [协议对应表](docs/PROTOCOL_CODE_MAP.md)，文献位于 [references](references/README.md)。

## 运行

```bash
python manage.py init examples/tables/template.json
python manage.py import people --client A --csv examples/tables/people.csv
python manage.py query 'SELECT * FROM people' --client A
```

在已安装 Gramine、项目依赖的 Linux Python 3.9 环境执行。每次输入同一 Manager 口令。
数据默认保存在项目的 `state/`；命令自动启动、恢复、保存并停止。`init` 只运行一次。
更换数据目录可设置 `DBSHIELD_HOME`，也可在子命令前传 `--root 路径`。

模板、文件上传、查询与 PostgreSQL 配置见 [输入说明](docs/TABLE_INPUT.md)；
进程和恢复细节见 [运行说明](docs/GRAMINE_RUNTIME.md)。四图演示：`python -B examples/demo_images.py`。

## 代码阅读

| 位置 | 职责 |
|---|---|
| `manage.py` | 建库、导入、查询、下载的唯一日常命令入口 |
| `lake/` | 模板、原始数据加密、Lake 行号关联 |
| `project/dbshield/` | 角色、授权、P1/P2、查询、密文存储 |
| `project/primitive/` | 密码原语及 BRC |
| `deploy/gramine/` | Gramine 进程装配和生命周期 |
| `tests/` | 原语、协议、集成与性能测试 |
| `examples/`、`scripts/` | 独立演示、测试与数据工具 |
| `docs/`、`references/`、`evidence/`、`data/` | 设计说明、论文、实验记录、真实样例 |

建议按 [架构与阅读顺序](docs/ARCHITECTURE.md) 查看。正常入口不加载测试和演示观察器。

## 支持与边界

- 整数等值、范围、AND；受限 SQL 投影、DISTINCT、等值连接、分组与 Count/Sum/Avg/Min/Max。
- 批量插入、表级授权、Lake 加密文件、checkpoint 正常停启恢复。
- SQL UPDATE/DELETE、掉电恢复、恶意 Host 完整性、硬件 TEE 与远程证明尚未完成。

## 结果

| 场景 | 实测 |
|---|---|
| 四用户独立表，65,516 条，32 位，两轮 | 上传中位 379.50 秒，172.66 行/秒；四人共 16 个查询 13.95 秒 |
| 计时后的验收 | 每人 16,379 条完整记录、跨表拒绝及 Gramine 重启恢复均正确 |
| 4,096 张不同真实图片，164.6 MiB，单次对照 | 流水线上传 97.66 秒，对照串行 114.29 秒；重启后所有图片哈希一致、越权拒绝 |

数据为不同的真实 Argo 观测，batch=128。完整性、权限及重启检查在计时后执行。
导入默认将下一批 Lake 准备与当前批 DBShield 提交重叠，P1/P2 仍顺序执行。
P2 失败时同步恢复 Host 内存计数器；无法确认恢复结果时停止服务并拒绝新 checkpoint。
详见 [图片流水线](evidence/lake-pipeline-20261028/README.md)、[行测试与异常恢复](evidence/release-20261028/README.md)。

测试统一放在 `tests/`；运行 `python -B scripts/run_tests.py --filter protocol-insert` 可检查主要插入协议。
入口、目录与无用函数清理见 [清理说明](docs/CLEANUP.md)；历史实验结果保留，不能视为当前版本已重跑。
