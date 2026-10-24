# 32 位业务编号和计数域验证

运行环境：WSL/Linux、Python 3.9、Gramine Direct；PostgreSQL 使用独立临时集群。没有运行全量历史套件。

| 日志 | 范围 | 结果 |
|---|---|---|
| boundaries.log | 新增边界、配置恢复、防篡改、旧格式拒绝、真实 Direct 查询/恢复 | 5/5 |
| batch.log | 批内分组与批量协议 | 13/13 |
| sessions.log | 并发快照与表级授权 | 8/8 |
| postgres.log | 真实 SQL 批量写入、回滚及丢失确认 | 4/4 |

```bash
DBSHIELD_TEST_DIRECT=1 python -B tests/integration/test_domains32.py
python -B project/tests/test_protocol_batch_20261023.py
python -B project/tests/test_protocol_sessions_20261023.py
python -B tests/integration/test_batch_pg.py
```

边界检查覆盖编号 65,536、10,000,000、2^32−1，以及计数 65,536、78,125、2^32−1。超限拒绝；F_SAFE 最坏合法组合为群阶−1。序列化测试的大计数为隔离构造，非实际摄入次数；Direct 测试是真实查询及重启。本次不声称完成千万条性能验收。

原有代码中的未关闭文件 ResourceWarning 在日志中保留；它们未造成这些检查失败。实现说明见 ../../docs/DOMAIN_CONFIGURATION.md。

另完成 128 条真实观测的四用户验收（每人独立表 32 条，batch 配置为 128），运行于 Gramine Direct，贯通 Lake 与 PostgreSQL。69 项数据完整性及访问控制检查全部通过，Host 与 Enclave worker 均正常退出。日志为 four-user.log，明细为 four-user-smoke/run1/result.json。这是小规模正确性验收，不作为性能对比结果，也不代表硬件 TEE 验证。
