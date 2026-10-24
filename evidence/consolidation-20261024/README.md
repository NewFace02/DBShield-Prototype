# 工作区精简（2026-10-24）

用户确认以后只维护 `publish/DBShield-Prototype`，并要求用 Git 保存后删除无用代码。

- 根目录旧 `project/`、`lake/`、`examples/`、`tests/`、`scripts/`、`archive/`、`submission/` 和两份旧依赖清单已移除；完整副本在根仓库 Git 快照 `ee9898c`。
- 当前仓库旧 `archive/` 和 14 个 `.bak` 已移除；内容在本仓库 Git 快照 `6e646b3`。
- 两处合计删除 459 个文件，14,336,440 字节。论文、真实数据、报告及性能证据保留；历史报告中的已删除路径对应当时版本。
- 原语、协议实现、Lake、Gramine 运行时、请求处理及有效测试继续保留。根目录 README 指向当前项目；运行清单的退役测试记录改为 Git 快照位置，不算作通过。

验证：当前生产与基准源码逐文件 SHA-256 与 `../baseline32-65536/timing/source-hashes.json` 一致；所有注册测试路径存在；`scripts/run_tests.py --list` 正常；5 项边界/持久化检查通过，其中包含实际 Gramine Direct 查询与重启恢复。日志见 `direct-check.log`。未重复运行全量历史测试或性能基准。

恢复示例：在本仓库运行 `git restore --source=6e646b3 -- archive` 可恢复旧代码归档；在根仓库运行 `git restore --source=ee9898c -- project` 可恢复根目录旧源码。两个仓库的快照不能混用。
