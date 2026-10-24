# DBShield：加密数据库与数据湖原型

本目录是唯一开发入口。旧代码归档及 `.bak` 已从工作目录移除，保存在本仓库 Git 快照 `6e646b3`；历史报告中的旧路径对应当时快照。

基于论文协议的 Python 研究原型。已完成四用户独立表并发验证：每人上传并完整查询 16,384 条不同真实观测，合计 65,536 条，跨表查询和写入由服务端拒绝。

新库业务编号默认 32 位，批次计数域已同步扩大为 32 位；其他字段在建库时明确配置。配置会持久化并在恢复时核对。旧库需要显式重建，详见 [建库配置与兼容性](docs/DOMAIN_CONFIGURATION.md)。该升级通过 30 项关键检查（含真实 Direct 恢复），尚未做千万条性能测试；下方性能表保留升级前的实验结果。

32 位版本已完成两轮 65,536 条四用户测试：上传中位 431.63 秒、151.84 条/秒，完整性、越权拒绝及 Host/Enclave 重启验收通过；最新结果和查询排队拆分见 [32 位性能基线](evidence/baseline32-65536/README.md)。

## 协议流程

1. Manager 初始化表、密钥、客户端受限能力及全库 SME 密文计数器。
2. Lake 先加密保存文件与引用行，取得 lake_row_id；Client 按 P1 构造请求，Enclave 执行 P1/P2，Host 保存密文及索引。
3. Client 发起查询，Host 检索加密索引，Enclave 解密、验证和计算结果，随后重建索引。
4. 根据查询返回的 Lake 行号取回并认证解密文件。

并发入口检查公开计数快照；已过期且尚未进入 P1 的请求重新构造。表权限由 Manager 绑定服务端会话。密码公式不变，不保存长期 f 答案或查询缓存；这些工程约束与论文步骤的区别见 [协议对应表](docs/PROTOCOL_CODE_MAP.md)。

## 运行（Linux）

已验证 Python 3.9：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -X utf8 examples/demo_prototype.py
python -X utf8 scripts/run_tests.py --filter protocol-
```

Gramine Direct、PostgreSQL 和真实 Argo 测试需安装集成依赖，命令见 [运行与测试](docs/GRAMINE_RUNTIME.md)。Enclave 在 Direct 内，Host 在普通进程中；尚未验证 SGX 硬件隔离和远程证明。

## 支持功能

- 整数等值、范围、AND；受限 SQL 的投影、DISTINCT、等值连接、GROUP BY 与 Count/Sum/Avg/Min/Max。
- 批量插入、表级授权、正常保存和重启续写。
- DBShield 内存或 PostgreSQL 密文存储；Lake 本地加密文件。S3 适配器及旧迁移、模拟批次、独立重建模块已移除；当前查询后的协议重建保留。

## 验证结果

| 项目 | 结果 |
|---|---|
| 本次关键检查 | 协议 21/21、真实 PG 4/4；6 项来源检查通过；未重跑历史全量回归 |
| 四用户、一人一表 | 10,000 和 65,536 条独立验收各 69/69，完整行及 count/sum 正确，跨表查询/写入拒绝 |
| 索引 SQL 优化，万条各测三次 | 上传中位数 67.20 → 53.89 秒，降低 19.8%；生产代码仅改一个方法的三行 |
| 65,536 条上传，batch=128，单次无探针计时 | 398.54 秒，164.44 条/秒 |
| 65,536 条并发查询，每类四个样本 | 等值中位数 247 ms；25 条范围 430 ms；每人全表 16,384 条 22.92 s；含排队 |

使用不同真实 Argo 观测，没有重复扩充。正确性验收、纯计时和分阶段诊断分别运行；查询已拆分等待锁与执行时间，详见 [SQL 优化与 65,536 条报告](evidence/scale-65536/README.md)。历史结果及失败证据保留。

主要热点为 Lake 引用行加密持久化、Host 索引块写入和 Enclave 节点派生；并发请求还存在全库协议锁等待。当前仍是原型：DELETE/相关 UPDATE、掉电恢复、恶意 Host 完整性和真实 TEE 尚未完成，详见 [实现状态](docs/STATUS.md)。
