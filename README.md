# DBShield：加密数据库与数据湖原型

基于 DBShield 论文的研究原型。Linux 下 Enclave 运行于 Gramine Direct，Host 使用普通进程，密文存储使用 PostgreSQL；Direct 尚不提供 SGX 硬件隔离。

## 协议

1. Manager 配置表、整数值域和用户表权限，发放受限能力。
2. Lake 先加密保存原始记录或文件，生成 `lake_row_id`；Client 提交 P1，Enclave 执行 P1/P2，Host 保存密文及索引。
3. 查询经过受限能力、索引检索、Enclave 解密验证和计算，并按协议重建索引。
4. checkpoint 保存可信状态，正常停止后可恢复并继续读写。

业务编号与计数使用 32 位；P2 共享全库协议锁。未增加长期查询答案缓存。论文与工程约定见 [协议对应表](docs/PROTOCOL_CODE_MAP.md)，文献位于 [references](references/README.md)。

## 运行

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B examples/demo_prototype.py
python -B scripts/run_tests.py --filter protocol-
```

Gramine、PostgreSQL 安装要求和启停调用见 [运行说明](docs/GRAMINE_RUNTIME.md)。输入使用 JSON 表模板，支持 CSV、JSONL、元数据和任意格式文件，见 [模板与文件输入](docs/TABLE_INPUT.md)。四图演示见 [examples](examples/README.md)。

## 支持与边界

- 整数等值、范围、AND；受限 SQL 投影、DISTINCT、等值连接、分组与 Count/Sum/Avg/Min/Max。
- 批量插入、表级授权、Lake 加密文件、checkpoint 正常停启恢复。
- SQL UPDATE/DELETE、掉电恢复、恶意 Host 完整性、硬件 TEE 与远程证明尚未完成。

## 结果

| 场景 | 实测 |
|---|---|
| 四用户独立表，65,536 条，32 位，两轮 | 上传中位 431.63 秒；完整性、越权拒绝与重启验收通过 |
| 最新优化，2,048 条，两轮 | 上传中位 14.56 → 13.02 秒；四人共 16 个查询 1.37 → 0.42 秒 |
| 最新优化的独立验证 | 12 项关键协议、5 项 PostgreSQL 测试通过；每人全部 512 条、跨表拒绝及 Gramine 重启恢复正确 |

数据为不同的真实 Argo 观测，batch=128。计时与正确性验收分开；本轮优化未重跑 65,536 条，不能直接外推大规模性能。详见 [优化方法与证据](evidence/query-update-20261026/README.md)、[32 位规模基线](evidence/baseline32-65536/README.md)。

测试集中在 `project/tests` 和 `tests/integration`。一次性诊断和重复入口已精简，关键安全与恢复验证保留；见 [删除清单](docs/TEST_CLEANUP.md)。历史证据保留，旧脚本可从 Git 历史恢复。

清理后复验：插入协议 27/27、会话权限 8/8、真实 PostgreSQL 5/5、Gramine 启停恢复 2/2。
