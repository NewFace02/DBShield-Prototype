# 2026-10-24 历史模块清理验证

经用户确认，删除 `project/dbshield/{migrate,rotation,batch_state,rebuild}.py`、`lake/{pg_migrate,s3store}.py`。S3 原来是可选后端，不参与此前万条/65,536 条本地 Lake + PostgreSQL 性能测试。Lake 保留本地分块加密存储；配置 S3 时明确拒绝，不静默回退。查询后的协议重建仍在 roles.py，未修改。

依赖已删除模块的历史测试以 `.py.txt` 原样归档并在测试入口 EXCLUDED 中记录。没有把归档测试计为通过，没有宣称全量历史回归通过。历史性能报告及 MANIFEST.json 是当时快照，不是清理后的完整文件清单。

| 清理后检查 | 日志 | 结果 |
|---|---|---|
| 批处理协议 | batch.log | 13/13 |
| 并发快照与授权 | sessions.log | 8/8 |
| 32 位边界、Lake 恢复、真实 Gramine Direct 查询和重启 | domains32.log | 5/5 |
| 真实 PostgreSQL 批量写入和回滚 | postgres.log | 4/4 |

共 30 项通过；环境为 WSL/Linux，Direct 不代表硬件 SGX 验证。本次未重新测量大数据性能。原有日志中的 ResourceWarning 保留。

另检查两份源码的 Python 语法、测试注册路径，以及 19 个归档文件 SHA-256 与移动前一致。源码和数据的旧交付快照、备份、论文及历史证据保留；未提交或推送远程仓库。
