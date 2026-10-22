# Gramine Direct、Lake、PostgreSQL：10,000条验证

## 结论与数据口径

最终代码完成10,000条摄入、查询、两次追加和正常重启续写，264个显式检查点全部通过；原有3套协议回归67项通过。新增运行时边界测试1个unittest场景通过，包含多表、多客户端授权、恢复后追加及篡改checkpoint拒绝。不同类型的统计不合并成一个“套件数”。

本地14个Argo NetCDF文件只有1,473条有效原始观测。本次按固定顺序重复扩充，使用不同record_id，总共10,000条，其中8,527条为重复观测的负载记录；不是10,000条不同的真实观测。沿用已有整数编码，depth_cm字段实际装入PRES(dbar)×100，没有进行压力到物理深度的转换。

## 修改及代码隔离

- 运行代码：`deploy/gramine/runtime.py`、`runtime.manifest.template`；提供Manager启动、独立Client会话、外部Host、加密保存和恢复。
- Lake接入：`lake/reference_flow.py`新增attach_session；Lake持有SDK，不复制Enclave/Host。秘密计数不通过新增Client接口暴露；远程摄入返回计数为None。
- 测试代码：`tests/integration/gramine_scale.py`、`host_observer.py`、`test_direct_runtime.py`。预期答案在外部测试驱动，测试源文件不在worker可信文件清单内。
- 相对c5b690c的89个原有Python文件，88个逐字节未变，只有Lake会话适配发生修改；P1/P2、密码算法、查询和Host源码保持原样。
- 两次worker实际manifest中的项目文件哈希均与最终代码核对通过，运行期间源码哈希不变。详见source-audit.json及result.json。

原生Client、Manager和业务Host位于普通Linux进程，实际worker映像为Gramine Direct libpal.so；PG连接只交给Host。测试额外启动独立PG实例，仅使用私有目录的Unix socket，未修改既有数据库。原始文件及Lake引用行使用真实认证加密。没有更换密码后端、植入预期答案或用内存字典代替PG。

## 实际流程

1. 加密保存14个原始文件，每个文件只保存一份。
2. 36批×250条，初始摄入9,000条；执行查询及独立逐行对拍。
3. 查询后追加2批×250条，到9,500条；再次查询。
4. 在Enclave内部加密可信状态后保存；Client凭据独立加密保存。正常关闭应用、Host和worker。
5. 新应用进程加载checkpoint，查询核对9,500条；从真实查询恢复文件引用，不使用持久化的测试映射。
6. 追加2批×250条，到10,000条；执行完整查询矩阵和文件验证。最终c=40、EMM=10,000。

40个批次均在真正调用Client.insert前验证加密Lake引用已能认证读取、引用的加密文件已存在；所有批次的Host Search计数均未增加。每批确认P2提交、计数加一、pending_updates清空及SME不变量成立。

## 查询与更新边界

查询验证等值首末记录、缺失主键、包含边界的范围、重复查询、全量逐行比较、多条件AND、投影、DISTINCT、GROUP BY及Count/Sum/Avg/Min/Max。全量结果的10,000个Lake行号均有效且互不相同。查询前后更新计数保持不变。

“更新”实测的是论文P1/P2的追加写入，分别发生在查询重建之后、进程恢复之后。修改已有记录的SQL UPDATE和DELETE仍暂缓：SQL层拒绝不支持语法；绕过SQL层提交非add P1时Enclave也明确拒绝，计数/记录数/pending没有改变。拒绝测试通过不代表UPDATE/DELETE功能已经实现。

两阶段均取回14个原始文件并核对SHA-256。数据湖读取仍经过实际DBShield授权查询、引用行认证解密、文件认证解密与摘要核对。

## 性能记录

环境：Linux-6.18.54.1-microsoft-standard-WSL2-x86_64-with-glibc2.39，Python3.9.25、Gramine1.9、真实coincurve、PostgreSQL16，本机WSL/Linux临时存储。单次工作负载；不与其他测试并行压测。阶段计时包含记录构造、密码运算、IPC、存储和测试观察开销；不等同SGX基准或网络上传速度。

| 测量 | 结果 |
|---|---:|
| 10,000条的40个摄入批次合计 | 172.204秒 |
| 对应批次吞吐 | 58.07条/秒 |
| 初始9,000条阶段（含阶段间检查） | 162.828秒 |
| 查询后追加500条阶段 | 9.331秒 |
| 重启后追加500条阶段 | 8.884秒 |
| 14个原始文件的读取+加密+本地写入 | 0.1480秒 / 259,272字节 |
| 上述小文件观测吞吐 | 1.67MiB/秒 |
| 测试主体墙钟时间 | 272.089秒 |

原始文件总共约0.247MiB，因此这项小文件数字不能作为稳定的大文件上传带宽；没有进行公网/S3上传。条/秒与MiB/秒不能混用。

最终10,000条阶段的实测查询：

| 查询 | 返回行数 | 秒 |
|---|---:|---:|
| equal_first | 1 | 0.0037 |
| equal_last | 1 | 0.0117 |
| missing_key | 0 | 0.0035 |
| inclusive_range | 15 | 0.0195 |
| repeat_range | 15 | 0.0160 |
| all_rows | 10000 | 4.5941 |
| aggregate_count_sum_avg_min_max | 1 | 3.4070 |
| pressure_range | 2565 | 1.2478 |
| and_predicates | 2495 | 2.8888 |
| projection | 15 | 0.0123 |
| empty_temperature_range | 0 | 0.0081 |
| group_by | 14 | 3.0241 |
| distinct | 14 | 3.0483 |

## 可见性检查与限制

Host观察器记录真实HostService的操作次数及消息字段名，不存载荷、不更改回复。未发现业务record、rho、seq_u、查询谓词/计划或秘密键字段进入Host RPC。实际PG中edb_rows、额外index均为0；EMM为10,000，索引块KV为1,052,205，blocks字节数为222,765,056。

扫描实际PG密文字节与10,016个Lake文件，未发现所选的14个原始文件片段、明文记录JSON标记和Client能力密钥（同时检查原始及十六进制编码）。这不是针对所有可能明文、所有内存残留或所有攻击的证明，也没有把Enclave秘密导出给测试来构造答案。

可信状态逻辑序列化大小在9,500条/10,000条时分别为1292/1293字节；这是既有trusted_bytes()的逻辑量，不是Python RSS、SGX EPC或内存擦除测量。查询/P2临时数据可以存在，检查的是操作完成后的pending为空。

Direct不是硬件TEE；远程证明、证明后安全通道、掉电一致性、并发重试、防回滚和恶意Host完整性仍未验收。密文长度、访问模式及Lake物理行号/对象地址仍可见。历史全量13个失败套件没有在本轮修复，也没有声称本轮全量35套全部通过。

## 调试记录与复现

初次20条预检发现测试观察日志读写竞争，已将测试日志原子替换并在stats回复前记录。初次附加篡改测试发现Direct退出诊断不能稳定作为启动错误解析；运行入口现在通过Manager控制帧明确返回checkpoint认证失败，没有退回空库或绕过认证。早期失败日志保留为runtime-boundaries-attempt1/2.log。最终版本再次实跑10,000条，通过上述全部检查。

命令及应用API见 `docs/GRAMINE_RUNTIME.md`。测试入口：

```bash
python -B tests/integration/gramine_scale.py --data-dir /path/to/argo --output logs/gramine-10000 --records 10000 --batch 250
python -B tests/integration/test_direct_runtime.py
python -B scripts/run_tests.py --filter protocol-
```

原始数据、PG文件、Lake密文、口令和凭据不进入发布证据目录。测试结束已停止专用PG实例，运行文件留在结果记录的临时目录中；测试口令没有落盘。
