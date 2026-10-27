# 入口与源码精简 2026-10-27

本轮为阅读代码和后续优化整理结构，不改变密码运算或存储格式。原有未提交的追加性能测试与证据保留。

## 已完成

| 范围 | 处理 |
|---|---|
| 日常入口 | scripts/table_input.py 合并至根目录 manage.py；模板、表名、SQL 改为位置参数；数据目录默认为项目 state/，可用 DBSHIELD_HOME 或 --root 指定 |
| 控制流程 | 参数、停止请求、输入迭代、操作、建库恢复、生命周期各有明确函数；用提前返回展开命令分支，没有新增通用框架或兼容转发入口 |
| 测试目录 | project/tests 移至 tests/protocol；tests/phase1 改为 tests/primitives；保留全部 20 个已登记套件及其检查下限 |
| 重复启动器 | 删除 deploy/gramine/direct_smoke.py、direct.manifest.template 及旧操作说明；唯一 Gramine 运行时仍为 runtime.py + runtime.manifest.template |
| 无用函数 | 删除 BlockStore.clone/has、ColumnIndex.clone/lookup/lookup_many、PgBlockStore.has、PgColumnIndex.add_many/lookup/lookup_many、derive_column_key、keys.public_state、Enclave._selftest_against_sc_emm |
| SME 状态 | 删除 _history 和 history()；提交或放弃后只从待处理表移除候选，不长期积累候选及其计数快照 |
| 资源释放 | PostgreSQL 回归暴露原普通 Host 子进程管道未关闭；close() 现等待终止完成并关闭 stdout/stderr，不改 RPC 内容 |
| 本机缓存 | 删除 4 个 __pycache__ 目录中的 24 个字节码文件；不删除 checkpoint、真实数据和历史证据 |
| 阅读材料 | README 给出三条常用命令；ARCHITECTURE.md 按角色与调用链导航；更新输入说明，保留协议对照、论文及原始证据 |

本轮共删除 13 个未使用的函数／方法。运行时和工具 Python 源码由 14,752 行降至 14,344 行，净减少 408 行；统计范围为 project/dbshield、project/primitive、lake、deploy、scripts 及新入口 manage.py，不包含测试、演示和文档。

SME 旧测试对空历史使用 all(...)，不能证明“已提交候选不可放弃”。现改为实际提交一个候选后验证 abort 拒绝。
这不是降低断言。当前插入测试也检查候选表为空且不存在 _history。

## 保留理由

- project/dbshield、project/primitive、lake、deploy/gramine 分别承担协议、原语、原始数据与进程部署，继续分离。
- RPC 方法可能通过字符串动态分发，不能凭“静态引用为零”删除。
- 空 EDB/ColumnIndex facade、旧关键词对照函数仍被存储装配或历史测试引用；本轮只删确认无调用的操作，不修改数据库兼容格式。
- checkpoint、客户端能力、会话序号、全库协议锁、公开快照前置检查与文件权限目录均保留。
- tests 中历史失败用例和 evidence 中失败记录保留；本轮不声称全量回归通过。

## 协议与安全边界

P1/P2、受限密钥算法、会话处理、查询计划、Lake 先加密再提交、可信状态白名单和 Gramine 生命周期保持原有实现。
SME 的 cr、正式槽位向量、可信计数及候选验证逻辑保留；只移除提交后的诊断历史引用。
模板密封 AAD、checkpoint 格式与旧库读取路径不变。已有库用原 --root 和原口令恢复，不重新 init。

默认命令仍要求 --client 明确选择受限会话；先授权再写 Lake，下载不覆盖已有文件。
导入的整个文件仍非原子事务；保存失败不报成功，提交结果未知不自动重试。
Direct 尚无硬件隔离／远程证明，掉电恢复与恶意 Host 完整性也未新增保证。

## 本轮验证

结果与命令见 [验证记录](../evidence/readability-20261027/README.md)。
本次只运行与入口、候选状态、存储、权限和恢复直接相关的检查，没有重新压测 65,536 行。

随后单独清理了 19 个源码文件的冗余注释，净减少 210 行，包括装饰性分隔线、重复标题和失效的历史说明。论文步骤、密钥归属、事务回滚与恢复边界说明保留。与这次注释清理前的工作区逐文件对比，非注释代码、文档字符串和语法树一致（忽略行号变化）；未重复运行功能测试。

历史清理记录：[2026-10-25](CLEANUP_REVIEW_20261025.md)、[测试精简](TEST_CLEANUP.md)。
