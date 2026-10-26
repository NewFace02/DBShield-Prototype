# 查询与批量更新优化（2026-10-26）

先删除已确认无调用者的旧定义，再修改 Host 的索引存储访问。这里的更新是既有
Algorithm 2 的批量 INSERT/P1/P2，不表示实现了尚未完成的业务 SQL UPDATE/DELETE。

## 删除与保留

删除 19 处定义（17 个函数/方法、2 个异常类），清理相关无用导入。计入新增优化后，
生产 Python 源码相对开工快照净减 130 行（含注释、空行）：

| 文件 | 删除内容 |
|---|---|
| `counters.py` / `domain.py` | 无调用的计数别名、查询上界辅助、反向索引转换 |
| `edb_block.py` | 旧打包格式 `build_block/parse_block/block_flag`，未调用的版本检查转发方法 |
| `roles.py` | 已废弃的 `_row_aad` 空壳、计数别名 |
| `sme_counter.py` | 无调用的异常类、计数合计属性、旧能力探针 |
| `p1p2.py` | 已废弃的 `init_trusted_f/trusted_f_for` 空壳、未调用的 `_raises` |
| `pg_backend.py` / `updates.py` | 无调用的元数据包装方法、行大小辅助 |

完整定义清单见 [cleanup.json](cleanup.json)，相对开工快照的差异见
[source-delta.json](source-delta.json)。开工前已有修改保留；未以 Git HEAD 覆盖它们。
原始源码备份位于工作区 `review/query-update-20261026/source-before.zip`。

checkpoint 仍使用的 `index/edb` facade、原语接口、授权/版本/认证检查、回滚和
Gramine 生命周期代码保留。Argo 适配器和独立性能脚本仍有复现用途。
没有把“主业务没有直接调用”等同于可以删除，也不声称剩余每个公开 API 都已证明不可裁剪。

## 优化方法与协议对应

1. **查询读取与删除。** `Host._search_steps` 仍逐轮读取块头，校验并解码，遇融合标志停止。
   一个块内的原地址按最多 500 项一页读取，逐项按原编号解除掩码。缺项仍报错；
   不提前读取融合块之前的历史。查询消费的原地址分批删除，交付后仍生成融合索引。
   PG 失败由原 savepoint 回滚；内存后端保留查询范围内的临时恢复副本。
   同时去除 PG 路径为内存回滚准备的多余读取，由数据库事务承担恢复。
2. **索引写入。** `PgBlockStore.put_many` 原先把字节值转义成多页 SQL VALUES。
   现在按 PostgreSQL binary COPY 格式传输同一批不透明地址与密文，写入连接内的
   `pg_temp.dbshield_block_batch`，再执行 `INSERT ... SELECT ... ON CONFLICT DO UPDATE`。
   临时表可在同一事务重复使用，每次先清空；`ON COMMIT DROP` 保证提交后删除，
   在 savepoint 后创建的临时表也随回滚撤销。方法本身不提交事务。
   原来的字节内容、覆盖规则、P2 整批回滚和计数推进边界保留。
3. **没有加入新的可信缓存。** 未修改密钥派生、SME 计算、SCEMM、Client 请求或
   Enclave 长期字段。临时表仅保存 Host 原本即需持有的密文 KV，不保存业务明文或查询答案。
   P2 仍在原全库协议锁内执行；本次不是并行执行 P2。

对应原论文 PDF 第 8 页 Algorithm 2 的 Host 落库、第 9 页 Algorithm 4 的搜索/消费/重建。
SQL 分页和 COPY 属于实现优化，不是论文新增密码步骤。已有获批准的首轮编号约定保持不变。
详见 [协议对应表](../../docs/PROTOCOL_CODE_MAP.md)。

COPY 需要连接角色具备数据库 `TEMP` 权限，使用 STDIN 而非服务器文件。
格式依据 [PostgreSQL 16 COPY](https://www.postgresql.org/docs/16/sql-copy.html)，
接口依据 [psycopg2 copy_expert](https://www.psycopg.org/docs/cursor.html#cursor.copy_expert)。

## 两轮正式对照

同一批 2,048 条不同真实 Argo 观测，四个实际 Client 进程，每人独立表 512 条，
batch=128；一个普通 Host、一个 Gramine 1.9 Direct Enclave，真实 PostgreSQL 16。
数据摘要 `4fbebd93b44a2d014aeac9268f849e8f72c661254816cd8cc377571f1e01e53d`。
编号和计数沿用当前 32 位配置。

| 方案 | 上传两轮（秒） | 上传中位（秒） | 四人整组 16 查询两轮（秒） | 查询中位（秒） |
|---|---|---:|---|---:|
| 清理后、优化前 | 13.743 / 15.368 | 14.555 | 1.325 / 1.407 | 1.366 |
| 数组 UNNEST 候选，未保留 | 14.845 / 15.725 | 15.285 | 0.440 / 0.408 | 0.424 |
| 最终 COPY＋批量查询 | 12.740 / 13.297 | 13.018 | 0.417 / 0.424 | 0.420 |

本次样本的上传中位耗时减少 **10.6%**，查询整组耗时减少 **69.2%**。
数组候选虽具有相同查询优化，但上传较慢，已经替换，没有留下两条可选生产写入路径。
两轮样本较少，包含系统调度波动；没有重跑 65,536 行，也不外推千万行表现。

上传包括 Lake 加密持久化和 DBShield 提交；查询为四人各做等值、范围、全表、COUNT/SUM
共 16 个操作的整组墙钟时间，含锁等待及协议检索/结果处理，**不是单次查询时延**。
进程启动、数据解析、checkpoint、结果核对均不放入正式计时。
每轮沿用同样查询次序，因此查询重建对后续查询的影响也按同样方式存在。

原始记录：[before](before/summary.json)、[未保留的数组候选](candidate/summary.json)、
[COPY](copy/summary.json)。各运行目录保存数据来源与源码摘要，运行期间源码未改变。
性能测试后只进一步清理无用导入/空行，并补充测试与文档；优化方法实现相同。

## 独立正确性与安全边界验收

- [关键协议日志](protocol-focused.log)：12 个定向测试通过，含表计数、逐条协议对照、
  P2 回滚、融合停止、SCEMM 缺失、第二页索引缺失拒绝、交付后重建和权限/Host 可见性。
- [真实 PG 日志](pg-final.log)：5 个测试通过，含 COPY 二进制字节一致、重复调用覆盖、
  提交后临时表消失、写入失败回滚、删除第二页失败回滚、丢失写入确认与计数回滚。
- [独立四用户验收](audit/run1/result.json)：四人分别查回完整 512 条，等值、范围、
  COUNT/SUM 正确；SDK 与改写请求的跨表读取/写入拒绝，无外表写入和计数副作用。
  checkpoint 后关闭并重启 Host/Direct，四人全部记录与跨表拒绝再次通过。
  现有验收脚本的 77 个断言全部通过，重启后的两个子进程退出码均为 0。
- 测试在项目外层驱动中保存预期答案，没有将答案传给 Host/Enclave。未跑历史全量套件。
- 定向测试仍出现现有 `RemoteHost.close` 子进程管道的 ResourceWarning；测试均实际执行并通过，
  本轮未修改该生命周期路径。

复用测试文件 `tests/integration/multiuser_perf.py`；新增边界用例位于
`project/tests/test_protocol_insert_20261021.py` 和 `tests/integration/test_batch_pg.py`，
没有加入生产性能探针或新的性能主脚本。Linux 复现（输出路径必须不存在）：

```bash
python -B tests/integration/multiuser_perf.py --data-dir evidence/scale-65536/source \
  --output /tmp/dbshield-copy-timing --records 2048 --batch 128 --repeats 2 --mode timing
python -B tests/integration/multiuser_perf.py --data-dir evidence/scale-65536/source \
  --output /tmp/dbshield-copy-audit --records 2048 --batch 128 --repeats 1 --mode audit --restart
python -B tests/integration/test_batch_pg.py
```

通过这些检查说明本次改动的关键协议行为保持一致，不等于完整安全证明。
Direct 不提供硬件 SGX 隔离；恶意 Host 的完整性保证、远程证明、掉电恢复和 DELETE/相关
SQL UPDATE 仍属既有未完成边界。checkpoint 正常停启已验证，不能据此声称任意掉电都可恢复。
