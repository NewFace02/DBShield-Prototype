# 历史测试归档

2026-10-24 经用户确认，移除旧 migrate、pg_migrate、rotation、batch_state、rebuild 模块和 S3 适配器。依赖这些模块的历史测试原样保存为 `.py.txt`，不再进入当前测试发现或运行清单。原始修改和失败记录没有被改成通过；本次没有宣称全量历史回归通过。

当前协议的查询后重建仍由 `project/dbshield/roles.py` 实现。当前批处理、并发授权、32 位配置与恢复、PostgreSQL 回滚检查仍保留，清理后验证日志见 `../../evidence/cleanup-20261024/`。
