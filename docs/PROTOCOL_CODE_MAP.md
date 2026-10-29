# 论文、代码与验证对应（更新于 2026-10-29）

页码按 references/DBShield.pdf 的 PDF 页序。密码运算与工程入口约束分别说明：论文没有给出多客户端并发调度协议，不能把本次的快照重试机制声称为论文新增的一行算法。

| 论文位置 | 实现位置 | 验证与边界 |
|---|---|---|
| p.6 Algorithm 1：表/列密钥、SME、受限客户端能力 | multiclient.py::setup_database、keys.py、cprf_adapter.py | 一份全库向量；每个 Client 只取得自己的受限能力；不保存 K0 |
| p.8 Algorithm 2 l.1–5：读 ct_DB、计算 f、构造 SME 请求 | multiclient.py::MultiClient.insert_batch、p1p2.py::client_submit_p1 | 加密公式不变；Client 附带本次已读取的公开状态，作为提交前置条件 |
| p.8 Algorithm 2 l.8–12：freshness、恢复 f、SCEMM token | channel.py::_serve、p1p2.py::enclave_accept_p1 | 同一锁内先比较当前公开快照，再接受整批 P1/P2。过期批次在任何 P1 前拒绝，Client 才可重新构造；不增加预期 f 表 |
| p.8 Algorithm 2 l.16–45：Φ、节点派生、索引、SME 更新 | p1p2.py::enclave_p2_maintain、roles.py::_index_nodes、edb_block.py、sme_counter.py | 本批先按表和节点分组；P2 每受更新表加一次计数，更新全库 cr；本次不改变公式或分组方式 |
| p.8 Algorithm 2 l.46–51：Host 落库 | split.py::RemoteHost.apply_updates、pg_backend.py::PgEMM.put_many / PgBlockStore.put_many | 索引 KV 通过二进制 COPY 写入事务临时表，再按原规则 UPSERT；临时表提交后删除。地址/密文字节、覆盖规则、事务边界与计数推进不变；EMM 原路径保留。存储地址/密文及事务语义保持不变；旧独立协议测试已按要求删除 |
| p.8 Algorithm 3：Client 授权求值与搜索请求 | multiclient.py::query_range/query/query_sql、channel.py::_serve、query.py::execute | 入口检查基本查询、计划所有来源和子查询的表权限；同表共享权限仍可用 |
| p.9 Algorithm 4：Host 搜索、交付和重建 | roles.py::Host.search_delivery、split.py::rpc_search/complete_response | 每个已解析块头下按 500 项批量读取，原有融合停止条件保留；批量删除已消费地址，交付后重建。缺失条目报错；PG 使用原事务回滚。独立核对具体行、范围与聚合，不能用 EMM 行数替代查询正确性 |
| p.10 Lemma 2 / G0 的授权预处理假设 | channel.py::create_channel/_serve、deploy/gramine/runtime.py | Manager 从既有受限能力导出允许的表 ID，绑定可信端会话。恢复时从认证加密的 Client 凭据重新导出。只传授权表标识，不传 Client 能力密钥或 f |
| Lake 文件及行号关联（应用层扩展） | lake/reference_flow.py、lake/rows.py | 仍先加密写 Lake，再构造 DBShield P1；快照重构不重写 Lake 文件或引用行 |

JSON 表模板、CSV 与元数据/文件输入是应用入口：`lake/tabular.py` 将模板转换为已有的 Schema、逐表
AttributeDomain 和 Manager 授权集合，数据仍调用 `ReferenceFlow.batch_ingest`。
新写入的 `LakeRow2` 将原始输入记录与文件引用一起认证加密保存，随后把生成的
`lake_row_id` 作为 DBShield 的额外整数列提交。这里保存的是用户原始输入，不是查询答案。
该列沿用既有非索引行号配置；P1/P2、受限能力、全库计数和查询重建算法不变。
连续导入可提前准备下一批 Lake 数据，与当前批提交重叠；P1 请求到该批提交时才构造，
不预读或缓存全库计数，不并行推进 P2。此调度只在普通应用进程的输入层，见 [流水线验证](../benchmarks/results/images-4096/README.md)。
这部分是用户要求的 Lake 关联层，不能称为论文额外定义的密码协议。
2026-10-29 将 Lake 文件归属表的持久化合并到每批一次：内存归属仍逐条登记，
认证加密保存成功后才允许提交该批 P1/P2；准备失败也保存已经登记的归属。
保存失败会阻止提交、清理未提交文件，并保留待保存标记，防止相同输入重试跳过持久化。
没有改归属判断、文件格式或 DBShield 状态；验证见上述图片结果。
文件入口仅将路径交给已有的 `_write_files` 分块认证加密，不根据扩展名改写内容；
JSONL 是输入清单，不是新索引格式。文件下载仍调用 `get_object`，先进行真实授权查询，
再验证 Lake 引用与文件密文；没有增加按对象标识绕过权限的读取路径或长期结果缓存。

新增的 counter_state 提交前置条件属于传输层并发控制；它复用公开的 ct_DB、接收者公钥和 key_epoch，不引入新秘密或历史快照。过期拒绝发生在序号推进、入队、写入前；重构仅重做 Algorithm 2 Client P1，序号保持单调增加。P2 错误、连接中断、提交结果未知均直接交给调用者，不自动重试。

2026-10-28 的 P2 异常修复让 Host 的 PG 事务快照同时恢复内存 ct_DB；恢复后复核计数，
恢复结果不确定时停止接受请求并拒绝 checkpoint。这是工程异常处理，未改论文加密公式、
正常提交顺序或状态持久化格式；仍不提供掉电恢复或恶意 Host 完整性保证。
异常处理实现在 p1p2.py 与 split.py；此处不把已删除的历史验收当成当前测试。

可信授权预处理是对论文所依赖边界的工程实现，不是另造密码学证明。允许访问的表集合只保存在 Manager 绑定的会话视图中，SME 向量和 Enclave 内部全表注册表仍完整。授权检查覆盖整个批次，不能先接受本表 P1、再遇到越权表时才拒绝。

本次整理保留行/图片性能入口中的结果完整性、表权限和正常恢复检查，旧专用协议/原语测试不再保留。删除测试不代表扩大安全保证。

业务编号和计数域为 32 位，建库配置见 [输入说明](TABLE_INPUT.md)。DELETE/SQL UPDATE、硬件 TEE、远程证明、恶意 Host 完整性、掉电恢复仍未完成。Gramine Direct 是开发运行框架，不能当成硬件隔离或安全证明。
