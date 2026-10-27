# 集成测试

运行时代码位于 `project/`、`lake/` 和 `deploy/gramine/runtime.py`；此目录只负责测试。

| 文件 | 用途 |
|---|---|
| `test_direct_runtime.py` | Gramine 启停、会话权限、checkpoint 恢复及篡改拒绝 |
| `test_table_input.py` | manage.py 短命令、模板、CSV、文件输入、权限与正常停机 |
| `test_batch_pg.py` | 真实 PostgreSQL 批量写入、覆盖、失败回滚 |
| `test_domains32.py` | 32 位编号/计数及兼容边界 |
| `test_argo_real_data.py` | 真实观测来源、去重和不足输入拒绝 |
| `multiuser_perf.py` | 四用户独立表：计时、验收、诊断 |
| `lake_images_perf.py` | 不同真实图片：Lake 加密上传、DBShield 行号关联、授权下载及 Gramine 重启 |
| `append_perf.py` | 单表已有 65,536 行后追加 128 行，区分 Lake 与 DBShield 耗时 |
| `shared_tables_perf.py` | 四用户共享表授权与性能 |
| `argo_real_data.py` | 下载、筛选真实 Argo 观测 |
| `benchmark_support.py` | 隔离 PostgreSQL 等公共支持 |
| `profile_runtime.py` / `host_observer.py` | 独立诊断和验收观察器；正式计时不加载 |

命令见 [运行说明](../../docs/GRAMINE_RUNTIME.md)，已移除文件见 [清理说明](../../docs/TEST_CLEANUP.md)。

`multiuser_perf.py --mode timing --restart` 先完成正式计时，再核对完整结果、权限和重启恢复。
核对阶段不计入正式耗时，不加载诊断观察器。图片测试的 `--source` 目录需包含
`originals/` 与来源清单 `manifest.json`（`source_page`、`files` 中的 `file/bytes/sha256`）；下载与准备不计时。
`lake_images_perf.py` 默认使用正式输入层的流水线，`--serial` 使用原有逐批接口作对照；
两种模式都保留图片哈希、权限和 Gramine 重启验证，使用不同的新输出目录。
