# 2026-10-23 四用户并发及服务端授权修复与复测

修复后，四个用户各自表中的 2,500 条均可完整查询。独立万条验收 69 项全部通过；三次无探针纯计时中，12 次各用户全表查询均返回 2,500 条。没有修改预期行数或隐藏修复前的失败证据。

## 修复及论文边界

1. **旧快照请求不再被直接接受**：Client 提交时附带本次读取的公开 ct_DB/公钥/key_epoch。服务端在原协议锁内比较当前快照，在任何 P1 接受、序号推进和写入前拒绝不匹配请求。Client 只针对该明确拒绝重新读取公开状态、重新构造 P1；P2 异常、连接中断或提交结果未知不自动重试。Lake 已写的加密文件和引用行不重写。
2. **授权绑定服务端会话**：Manager 从既有受限能力导出允许访问的表 ID，向可信端绑定每个会话的表视图。整批写入、基本查询、计划来源和子查询均检查。恢复时从既有认证加密 Client 凭据导出同样的权限，跨表请求不能靠修改 table_id 绕过。

这是对 Algorithm 2 一致状态前提及论文 G0 授权预处理假设的工程实现。论文没有明确规定这套并发重试消息，不能称其为原文逐字实现。核心 SME/F1/F2/SCEMM 公式、随机记录标识、Phi 分组、P2 计数推进、查询重建均未改变。没有增加 f 答案表、历史快照、行映射或查询缓存；新增授权表 ID 是会话访问控制元数据。

改动集中在 channel.py、multiclient.py、p1p2.py 的错误类型、Gramine runtime 的 Manager 启动绑定。测试与计时仍在 project/tests 和 tests/integration，探针不进入生产入口。详细映射见 docs/PROTOCOL_CODE_MAP.md。

## 条件与正确性

- 同一官方 Argo 文件中的 10,000 个不同真实采样点；数据集摘要 15641dd6b78f5612e094345a882d9de90376d32dd8d909209e6c708393bb3191。无重复扩充。
- Gramine Direct 运行 Enclave，Host 在普通进程；真实私有临时 PostgreSQL；每用户单独的加密 Lake。运行数据与PG目录均在Linux /tmp，项目代码在/mnt/g。四个独立 Client 进程，各持自己表的能力，屏障同时开始，batch=128（每人 19×128+68，共 80 个 P2）。
- 四个应用用户使用同一 Linux OS 账号；Direct 依赖可信 OS/本机连接，没有 SGX 硬件或远程证明保证。
- 独立验收逐行比较全部业务字段（不比较随机生成的 Lake 行号）、等值、25 条范围及 count/sum。每表计数均为 20，EMM=10000，无待提交元组，计数不变量通过。本次没有逐条取回 Lake 文件，文件链路由既有专项覆盖。
- 12 次 SDK 跨表查询、12 次 SDK 跨表插入拒绝；绕过 SDK 的 12 次跨表查询、4 次跨表写入均返回 TableNotAuthorized；4 次请求伪造身份拒绝。越权前后 EMM 和各表计数不变。
- Host 观察器记录 80 次正常写入，未发现配置的禁用明文字段，管理口令未在 Host 环境中出现。这是有限的消息字段检查，不是完整信息流或零泄漏证明。
- 协议专项 88/88、真实 PG 3/3、真实 Direct 权限及加密恢复 1 个综合场景通过。未重跑历史完整回归，旧有 13 套件/129 项失败保留。

## 独立纯计时

上传从四个 Client 开始写加密私有观测文件至全部 Lake+DBShield 批次确认结束；不含数据下载、解析、Setup、进程启动。包括密码计算、持久化和本次发生的安全快照重构。

| 轮次 | 全部上传秒数 | 总吞吐 条/秒 | 各用户完整查询行数 |
|---|---:|---:|---|
| 1 | 59.816 | 167.18 | 2500 / 2500 / 2500 / 2500 |
| 2 | 73.933 | 135.26 | 2500 / 2500 / 2500 / 2500 |
| 3 | 62.253 | 160.63 | 2500 / 2500 / 2500 / 2500 |

上传中位数 **62.253 秒**，范围 59.816～73.933 秒；总吞吐中位数 **160.63 条/秒**。纯计时没有对拍/观察器/分层探针，没有逐批文件写日志或 checkpoint；69 项验收在另一次运行中完成。

每轮四个 Client 同时开始查询，每个依次执行 equal → range → all_rows → aggregate。下表每类汇总三轮×四用户共 12 次客户端耗时，包括排队、传输和当前执行路径；不是隔离的服务时间，也不是 p95。

| 查询 | 中位数秒 | 最小～最大秒 |
|---|---:|---:|
| equal | 0.0458 | 0.0228～0.1029 |
| range | 0.1110 | 0.0554～0.1872 |
| all_rows | 2.9678 | 1.0909～6.0248 |
| aggregate | 3.4339 | 2.6973～5.0177 |

equal 返回 1 条，range 返回 25 条，all_rows 返回各自 2500 条，aggregate 返回一份 count/sum。四人完成整组 16 个查询的墙钟中位数 6.985 秒。查询次序触发既有索引重建，后续查询的状态不同，不能把不同次序的测量混用。

## 独立分阶段诊断与瓶颈

既重跑了原单用户 9000+500+重启+500 工作流，也额外诊断四用户负载。原单用户摄入 119.711 秒，四用户诊断上传 72.842 秒；这些带探针结果不计入上面的正式三次性能。

| 阶段 | 单用户累计秒 | 四用户累计秒 |
|---|---:|---:|
| client / Lake.encrypt_write_reference | 52.582 | 46.768 |
| client / Client.P1 | 1.684 | 7.134 |
| worker / Enclave.P1 | 2.447 | 2.322 |
| worker / Enclave.P2 | 60.255 | 57.362 |
| worker / Enclave.node_state | 14.982 | 14.400 |
| worker / Enclave.index_entries | 9.989 | 9.691 |
| worker / HostRPC.apply_block_updates | 26.829 | 25.131 |
| worker / HostRPC.apply_updates | 0.344 | 0.317 |
| host / PostgreSQL.rows_bulk | 0.144 | 0.140 |
| worker / Enclave.lock_wait | 0.002 | 130.040 |

阶段存在嵌套：P2 包含节点派生、索引构造、Host RPC；Client RPC 包含排队和 Enclave 处理。因此不能跨层相加。四用户的 Client/Lake/锁等待累计值还包含相互重叠时间，不能当作总墙钟。锁等待汇总包含上传与查询，不可全部归给查询。PG.blocks_bulk 包含查询重建，详见原始阶段 JSON。

四用户阶段记录了 207 次提交尝试、80 次实际 P2，即 127 次过期快照拒绝后重构；Enclave.P1 仍只有 10000 次，未把重试变成重复插入。节点派生仍为真实密码计算，不缓存长期状态。

四用户场景的主要串行瓶颈是 P2，诊断累计57.362秒；其中 Host 索引块写入25.131秒、节点状态派生14.400秒。查询也受到全库协议锁排队影响。Lake 引用行的加密持久化仍是单用户主要热点，但四用户下可部分重叠，不能把它的累计值全部视为串行关键路径。LakeRows.put 每条独立写加密对象，底层存在 fsync；当前计时没有将加密、随机号检查、文件系统调用和 fsync 单独拆开，不能把全部时间归给磁盘。索引块 SQL 仍用 execute_batch，行密文 SQL 已用 execute_values，后者占比很小。

务实的下一步：优先对索引块批量 SQL 做独立对照，同时进一步拆分 LakeRows.put 的加密与文件系统耗时，再评估批量持久化；保留“先写加密 Lake、再 P1”和现有事务/持久化保证。当前数据已经位于 Linux /tmp，不能未测量就归因于 Windows 挂载盘。不要直接撤掉协议锁、关闭 fsync、缓存 f 或历史节点状态来换速度。全库 cr 共享，取消锁需要另外论证一致性；此次没有这么做。

修复前约 61 秒但漏行的数据不能作为正确系统的性能基线；单用户关联整个 NetCDF 与本次每用户私有 JSONL 文件的负载也不同。batch=128 只对齐论文一个参数，不代表实验条件全面一致。

## 证据与复现

本目录保留 audit/timing/diagnostic 原始结果和实际源码 SHA-256；修复前证据位于 ../multiuser-10000，保留历史失败原文。源码哈希在各轮开始和结束一致，并与交付文件再次核对。不存在将答案传入 Host/Enclave 的测试回填。

```bash
python -B scripts/run_tests.py --filter protocol-
python -B tests/integration/test_batch_pg.py
python -B tests/integration/test_direct_runtime.py
python -B tests/integration/multiuser_perf.py --data-dir evidence/gramine-real-10000/source --output logs/new-audit --records 10000 --batch 128 --repeats 1 --mode audit
python -B tests/integration/multiuser_perf.py --data-dir evidence/gramine-real-10000/source --output logs/new-timing --records 10000 --batch 128 --repeats 3 --mode timing
python -B tests/integration/multiuser_perf.py --data-dir evidence/gramine-real-10000/source --output logs/new-diagnostic --records 10000 --batch 128 --repeats 1 --mode diagnostic
python -B tests/integration/profile_single.py --data-dir evidence/gramine-real-10000/source --output logs/new-single-profile.json --records 10000 --batch 128
```

旧快照最小实验直接调用内部 P1/P2，刻意跳过已修复的会话入口，仍保留为负面对照。新入口的通过证据来自本次强制交错回归和真实 Direct 万条测试。DELETE/SQL UPDATE、恶意 Host 完整性、掉电恢复和提交结果未知后的 exactly-once 均未实现。
