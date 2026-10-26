# 集成测试

运行时代码位于 `project/`、`lake/` 和 `deploy/gramine/runtime.py`；此目录只负责测试。

| 文件 | 用途 |
|---|---|
| `test_direct_runtime.py` | Gramine 启停、会话权限、checkpoint 恢复及篡改拒绝 |
| `test_table_input.py` | 模板、CSV、文件输入与授权读取 |
| `test_batch_pg.py` | 真实 PostgreSQL 批量写入、覆盖、失败回滚 |
| `test_domains32.py` | 32 位编号/计数及兼容边界 |
| `test_argo_real_data.py` | 真实观测来源、去重和不足输入拒绝 |
| `multiuser_perf.py` | 四用户独立表：计时、验收、诊断 |
| `shared_tables_perf.py` | 四用户共享表授权与性能 |
| `argo_real_data.py` | 下载、筛选真实 Argo 观测 |
| `benchmark_support.py` | 隔离 PostgreSQL 等公共支持 |
| `profile_runtime.py` / `host_observer.py` | 独立诊断和验收观察器；正式计时不加载 |

命令见 [运行说明](../../docs/GRAMINE_RUNTIME.md)，已移除文件见 [清理说明](../../docs/TEST_CLEANUP.md)。
