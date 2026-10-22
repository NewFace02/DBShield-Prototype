# DBShield：加密数据库与数据湖原型

基于论文协议实现的 Python 研究原型，面向加密记录查询和原始文件管理。

## 协议流程

1. **初始化**：Manager建立表、密钥、客户端权限及SME密文计数器。
2. **插入**：Lake先加密保存文件和引用行，取得 `lake_row_id`；Client生成随机记录标识，将业务字段与Lake行号交给P1/P2，完成密文和索引更新。
3. **查询**：Client生成请求，Host检索加密索引，可信端解密、验证、过滤并计算结果，随后完成索引重建。
4. **文件读取**：根据查询记录中的Lake引用取回文件并认证解密。

## 运行（Linux）

已验证Python 3.9环境。在仓库根目录执行：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -X utf8 examples/demo_prototype.py
```

演示包含插入、范围查询、聚合、文件读取及重启恢复。运行协议专项测试：

```bash
python -X utf8 scripts/run_tests.py --filter protocol-
```

可选：安装集成依赖并验证真实Argo数据。

```bash
python -m pip install -r requirements-integration.txt
python -X utf8 scripts/verify_protocol_insert.py --argo
```

可选：已安装Gramine 1.9时，运行 `python -B deploy/gramine/direct_smoke.py` 验证Enclave在Direct内、Host在外部运行；详见 [部署说明](docs/GRAMINE_DIRECT.md)。

可复用的Direct运行入口、Lake/PG接入及独立10,000条测试命令见 [运行与测试](docs/GRAMINE_RUNTIME.md)。

## 支持功能

- **查询**：整数等值、范围、AND，以及受限SQL中的投影、DISTINCT、等值连接、GROUP BY和Count/Sum/Avg/Min/Max。
- **存储**：DBShield默认使用内存，可接入PostgreSQL保存密文；Lake默认使用本地文件，也有S3适配器。
- **管理**：多客户端表级权限、批量插入、正常关闭后的保存与重启恢复。

## 已记录结果

| 验证 | 结果 |
|---|---|
| 协议专项 | 67项全部通过 |
| Linux完整回归 | 35套件：22通过、13失败；1539项通过、129项失败 |
| 真实Argo | 官方数据中10,000个不同采样点，来自95个剖面；5个来源/去重测试通过 |
| PostgreSQL + Gramine Direct | 9,000条初始写入、两次500条追加、查询及新进程恢复通过，共214个检查点；不是SGX硬件验证 |
| 无检查点性能运行 | 同一万条数据，128/250/1000条批次分别约55.31/51.15/52.20条每秒；单次计时，不重新验收正确性 |

当前为阶段性原型：DELETE/相关UPDATE、真实TEE与远程证明尚未完成。本次真实万条观测没有重复扩充，摄入约51条/秒、全量查询约4.18秒；详见 [真实万条测试记录](evidence/gramine-real-10000/README.md) 和 [实现状态](docs/STATUS.md)。

移除测试观察器、对拍和逐批I/O后的对比见 [纯计时记录](evidence/gramine-perf/README.md)，写入提速有限。

纯计时默认batch为128；[论文对照与优化分析](evidence/gramine-b128/README.md)记录了本批共享节点的重复求值，核心优化尚未实施。
