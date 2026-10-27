# 入口与源码精简验证 · 2026-10-27

环境：Windows 上的 WSL Ubuntu，Python 3.9.25，Gramine Direct。测试与运行时代码分开；没有重新进行 65,536 行性能测试，也没有运行全部历史套件。

## 运行结果

| 验证 | 结果 | 原始记录 |
|---|---|---|
| 主要插入协议 | 27/27 测试通过 | [insert.log](insert.log) |
| 会话、快照一致性与表权限 | 8/8 测试通过 | [sessions.log](sessions.log) |
| CLI 与模板输入 | 7/7 测试通过 | [cli.log](cli.log) |
| Gramine 生命周期与恢复 | 2/2 测试通过 | [runtime.log](runtime.log) |
| 真实 PostgreSQL 批量事务 | 5/5 测试通过 | [pg.log](pg.log) |
| SME 候选提交／放弃 | 一个定向测试内的 17 个检查全部通过 | [sme.log](sme.log) |

不同文件的计数粒度不同，未将检查项与测试方法累加成统一数字。

CLI 检查包含 CSV、JSON 元数据加文件、JSONL 导入，授权下载与越权拒绝，以及不依赖当前工作目录的默认数据路径。调用真实 Gramine 的测试通过 DBSHIELD_TEST_DIRECT=1 启用，没有跳过。

停止测试分别注入 SIGTERM 和 SIGINT，退出码为 143 和 130，恢复后记录数分别为 2 和 4；故意令保存失败时退出码为 1，不打印保存成功，仍能读取此前已成功保存的 4 条。运行时日志证明 Enclave 使用 Gramine 的 libpal.so，Host 使用普通 Python 进程。

PostgreSQL 使用独立临时实例。首次复验发现旧 Host 子进程退出时 stdout/stderr 未关闭；修复释放逻辑后重跑 5 项，所附 pg.log 为重跑结果，没有原先的 ResourceWarning。

## 复现命令

在项目根目录、已配置依赖的 Linux Python 环境运行：

```bash
python -B scripts/run_tests.py -k protocol-insert --log-dir logs/readability-20261027/insert
python -B scripts/run_tests.py -k protocol-sessions --log-dir logs/readability-20261027/sessions
DBSHIELD_TEST_DIRECT=1 python -B tests/integration/test_table_input.py
python -B tests/integration/test_direct_runtime.py
python -B tests/integration/test_batch_pg.py
```

SME 仅执行与本次删除诊断历史有关的现有测试，不另写测试框架：

```bash
python -B - <<'PY'
import runpy
test = runpy.run_path('tests/protocol/test_phase43_sme_counter.py')
test['test_failure_injection_and_abort']()
print('TARGETED_SUMMARY', len(test['PASSED']), len(test['FAILED']))
raise SystemExit(bool(test['FAILED']))
PY
```

另以 AST 解析检查全部 79 个 Python 文件，并确认全部 20 个登记套件的文件存在。移目录未降低检查下限；历史失败用例保留。

## 修改范围与结论边界

运行时与工具源码由 46 个 Python 文件、14,752 行变为 45 个文件、14,344 行，净减少 408 行。范围：project/dbshield、project/primitive、lake、deploy、scripts，加新入口 manage.py；不计测试、演示、文档。删除 13 个未使用函数／方法、重复的 Gramine smoke 启动器与模板，统一测试目录，并删除本机 24 个字节码文件。

P1/P2、查询、会话通道、CPRF 适配器、Lake 状态持久化、Lake 写入流程及 Gramine 运行时源码与本轮开始时的版本一致。SME 仅取消候选完成后的历史列表保留；正式计数、cr、待处理候选与验证规则不变。命令入口保留显式身份、先授权后写 Lake、密封模板、checkpoint 和停止信号处理。

这些检查说明本次精简覆盖的路径能正常工作，不构成全项目安全证明或完整论文符合性证明。原有 Direct 无硬件 TEE、尚未完成的掉电恢复和恶意 Host 完整性边界不变。详见 [清理说明](../../docs/CLEANUP.md)、[协议对应表](../../docs/PROTOCOL_CODE_MAP.md)。
