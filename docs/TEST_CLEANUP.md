# 测试与文件清理（2026-10-26）

本次删除 16 个 Python 文件和过期的根目录 MANIFEST.json，运行时协议代码不再改动。
删除依据是重复或一次性用途，不是测试运行失败。历史失败结果与性能报告继续保留。

| 移除项 | 原因与保留的覆盖 |
|---|---|
| `tests/phase1_audit/` 中 10 个 Python 文件 | 早期诊断、碰撞抽样、穷举和票据池压力实验；保留真实 SME/跨模块行为测试，以及 BRC、CPRF、标量和计数检查 |
| `project/tests/test_phase2_e2e.py` | 旧单用户链路重复；保留当前独立 KV、SCEMM、重建、权限和恢复协议测试 |
| `tests/integration/gramine_scale.py`、`gramine_perf.py`、`profile_single.py` | 日常统一使用 multiuser_perf 的 audit/timing/diagnostic 模式及单活跃用户查询选项。旧 9000+500+500 工作负载不再作为当前入口，其历史报告保留 |
| `tests/integration/analyze_batch_nodes.py` | 节点重复计算调查已完成；保留批次逐条协议对照回归 |
| `tests/integration/reproduce_multiuser_snapshot.py` | 刻意绕过会话边界的旧错误复现；保留真实会话快照、重构和授权回归 |
| `MANIFEST.json` | 2026-10-23 文件清单与失败计数已不是当前状态，避免误认为当前验收；论文摘要已写入 references/README.md，历史清单可从 Git 恢复 |

统一测试入口移除相应条目，现有断言、失败判定和原生依赖门禁保留。
本轮没有删减权限、认证加密、回滚、随机 ID、32 位计数或 checkpoint 恢复检查。

删除文件在父版本 `262674e` 中可恢复；工作区另有
`review/test-cleanup-20261026/removed-files.zip`，不上传备份副本。
例如 `git show 262674e:tests/integration/gramine_perf.py` 可查看旧入口。

论文沿用用户现有的 `references/` 目录。生成的 checkpoint、运行 manifest 和重复 CSV
只排除上传，保留本地；正常运行所需的 checkpoint 功能没有移除。

清理后验证：统一入口的插入协议 27/27、会话一致性与授权 8/8；真实 PostgreSQL 5/5、
真实 Gramine Direct 启停和恢复 2/2。结果位于 [验收记录](../evidence/test-cleanup-20261026/)。
未重跑全量历史测试或规模性能测试，未将删除的诊断计作通过。
