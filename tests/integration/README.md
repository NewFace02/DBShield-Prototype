# 集成测试代码

这里存放测试驱动和观察器；项目运行时代码位于 `project/`、`lake/` 和 `deploy/gramine/runtime.py`。

- `test_direct_runtime.py`：小规模多表、会话授权、加密恢复及篡改拒绝。
- `gramine_scale.py`：Argo 数据准备、独立明文预期、10,000 条工作负载、查询核对和存储扫描。
- `argo_real_data.py`：从官方 GDAC 下载原始文件、筛选和去重真实采样点，数量不足时拒绝；逐条来源清单仅供外部测试使用。
- `test_argo_real_data.py`：核对 10,000 条记录均对应原始采样值，并检查不足输入、复制文件、重复剖面版本及来源摘要不匹配的拒绝行为。
- `host_observer.py`：只观察真实 HostService 的操作计数和消息字段；没有预期答案，不替换密码运算或查询结果。

数据文件、临时数据库和运行结果不放入项目源码目录。命令及测试边界见 [运行说明](../../docs/GRAMINE_RUNTIME.md)。
