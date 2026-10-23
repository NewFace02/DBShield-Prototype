# DBShield：加密数据库与数据湖原型

基于论文协议的 Python 研究原型。已完成四用户独立表并发验证：每人上传并完整查询 2,500 条真实观测，跨表查询和写入由服务端拒绝。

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
- DBShield 内存或 PostgreSQL 密文存储；Lake 本地加密文件及 S3 适配器。

## 验证结果

| 项目 | 结果 |
|---|---|
| 协议回归 | 88/88；真实 PG 3/3；Direct 权限与加密恢复综合场景通过 |
| 四用户、一人一表、各 2500 条 | 万条逐行/查询/授权验收 69/69；绕过 SDK 的 12 次跨表查询、4 次跨表写入均拒绝 |
| 并发上传，batch=128，三次独立计时 | 中位数 62.25 秒，范围 59.82～73.93 秒；总吞吐中位数 160.63 条/秒 |
| 并发查询，12 次/类 | 等值中位数 46 ms；25 条范围 111 ms；每人全表 2500 条 2.97 s；含排队 |
| 历史完整回归 | 35 套件中 13 个失败，129 项失败；本次未重跑或修复这些历史失败 |

使用 10,000 条不同真实 Argo 观测，没有重复扩充。正确性验收、纯计时和分阶段诊断分别运行，详见 [修复及复测报告](evidence/multiuser-fixed/README.md)。修复前漏行与越权写入的失败证据仍保留。

主要热点为 Lake 引用行加密持久化、Host 索引块写入和 Enclave 节点派生；并发请求还存在全库协议锁等待。当前仍是原型：DELETE/相关 UPDATE、掉电恢复、恶意 Host 完整性和真实 TEE 尚未完成，详见 [实现状态](docs/STATUS.md)。
