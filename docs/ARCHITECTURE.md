# 架构与阅读顺序

先看调用链，再读密码原语。`manage.py` 是可信 Manager 工具，用户输入并不绕过会话授权。

```text
manage.py                         建库、导入、查询、下载
  lake/tabular.py                 模板与输入校验
  lake/reference_flow.py          先加密写 Lake，再提交带 lake_row_id 的记录
  deploy/gramine/runtime.py       启动与恢复；分开创建普通 Host 和 Gramine Enclave
    project/dbshield/multiclient.py   Client 能力、请求构造
    project/dbshield/channel.py      会话授权、旧快照拒绝、协议锁
    project/dbshield/p1p2.py          P1 接受、当前批次 Φ、P2 提交
    project/dbshield/query.py        查询计划与可信计算
    project/dbshield/roles.py        索引派生、行验证、Host 检索与融合重建
    project/dbshield/split.py        Host RPC 和交付后的重建时机
    project/dbshield/pg_backend.py   密文 KV 的 PostgreSQL 存取
```

上图为调用关系，不是要继续增加目录层级。

## 各层负责什么

| 层 | 输入 → 输出 | 应保留的边界 |
|---|---|---|
| 模板与 Manager | 表、整数值域、用户表集合 → Schema 与受限会话 | 模板建库后不可通过普通请求改写；用户身份由会话绑定 |
| Lake | 原始记录／文件 → 密文对象、lake_row_id | 先加密再落盘；数据写入 DBShield 前已取得行号 |
| Client | 授权能力、记录／条件 → P1／Query 请求 | 每条插入生成新鲜随机协议 ID；不缓存查询答案 |
| Enclave | 已授权请求 → 索引更新／验证后的结果 | 保留密钥、序号、计数；行与 Φ 仅作当前操作数据 |
| Host | 地址、密文、受限查询能力 → 存储与候选项 | 不取得业务字段明文或秘密密钥；查询交付后按协议重建 |
| 生命周期 | checkpoint → 新进程状态 | 等待在途操作、保存成功后报告成功；损坏状态拒绝恢复 |

## 读一个操作

导入：`manage.run_operation` → `Lake.batch_ingest` → `MultiClient.insert` →
会话通道 → `enclave_accept_p1` → `enclave_p2_maintain` → Host 密文写入。

查询：`Client.query_sql` → 会话授权 → `query.execute` → Host 受限检索 →
Enclave 解密与过滤／聚合 → 结果交付与索引融合重建。

停止：退出 `DirectRuntime.open` 的上下文 → 等待操作完成 →
保存可信状态、公开恢复元数据和 Client 凭据 → 停止进程。

加密与编码实现集中于 `project/primitive/`、`cprf_adapter.py`、`edb_block.py`、
`codec.py` 和 `record_identity.py`，无需从命令入口跟进每个底层运算。

## 测试和历史代码

- `tests/primitives/`：真实密码原语行为；`tests/protocol/`：协议和攻击边界。
- `tests/integration/`：Gramine、PostgreSQL、文件往返与独立性能测试。
- `examples/demo_images.py`：公开图片演示的观察包装，正常入口不会导入。
- `index.py` 的旧关键词对照函数及空索引 facade 仍有历史测试或存储装配引用。
  不应当作当前查询路径；删除整个 facade 需要单独处理存储兼容与历史测试。
- `evidence/` 是历史证据，`state/` 和 `logs/` 是本机生成物；前者不加载进运行时，后者不提交 Git。

优先在独立诊断中确认等待、节点计算、Host 存取各占多少，再优化对应函数。
P1/P2 公式、全库状态一致性、表授权、查询重建时序与恢复格式不能因代码精简而省略。
论文对应及现有未完成项见 [协议对应表](PROTOCOL_CODE_MAP.md)。

## 并发与本轮热点

Client 可以并发准备输入、写入加密 Lake 和构造请求；当前 P1/P2 与查询的协议操作由全库锁串行执行。
ct_DB 与 Enclave 的 cr 是全库配对状态，单纯换成每表锁不能保证一致性；查询也会消费并重建索引。
在保持协议的前提下，可优化独立准备工作和临界区内的计算成本，不能跳过旧快照检查或独立推进多个 P2。

2026-10-27 使用现有 multiuser_perf.py 的 diagnostic 模式，各做一次修改前后诊断：
同一批 4,096 条真实 Argo 观测，四个 Client 进程各 1,024 条，batch=128，Gramine Direct 加 PostgreSQL。
没有重跑 65,536 行基线。

| 测量位置 | 修改前（秒） | 修改后（秒） |
|---|---:|---:|
| P2 内节点状态派生 | 9.105 | 9.153 |
| P2 内索引条目生成 | 4.495 | 3.218 |
| Host 索引写入 RPC | 4.235 | 4.286 |
| P2 累计（包含上述子阶段） | 21.401 | 20.169 |
| 整批上传墙钟 | 27.239 | 23.753 |
| 四人共 16 次查询墙钟 | 0.687 | 0.655 |

最大的剩余热点是 node_state：两次均调用 87,258 次，每次 F2 求值需走当前 32 位域的 GGM 路径。
缩短树深会改变协议参数与旧密文兼容性，本轮未采用。等价 HMAC 调用方式的局部对照无稳定收益，未保留改动。

实际替换仅在 primitive/crypto.py 的 xor_bytes：把 Python 逐字节循环改为底层整数异或。
输入分别补公开前缀 01、02，得到的异或前缀为 03，输出时移除；这固定了操作数及结果的位宽，
包括全零和前导零输入。原有长度检查、输出字节长度和掩码值不变，无新增状态或依赖。
它仍是论文 Algorithm 2 第 35 行与 Algorithm 4 第 19、39 行的同一异或运算，不改变 Hash、密钥派生或提交顺序。

索引生成耗时降低约 28.4%，P2 累计降低约 5.8%。上传墙钟降低约 12.8%，
但提交尝试也从 84 次变为 76 次，包含竞争、重试与调度波动；单次诊断不能视为稳定性能结论。
诊断中的全表查询两次均返回每人 1,024 行；完整字段比对另由四图演示和定向测试完成。

复用现有测试文件，运行 6 项定向检查：异或字节等价、批次分组、独立索引地址、查询消费重建、
重建后继续更新及缺失索引页拒绝，全部通过。生产源码摘要对比仅 crypto.py 变化，AST 对比仅 xor_bytes 变化。
原始记录位于 logs/hotspot-20261027 的 before-diagnostic、after-diagnostic 和 protocol-focused.log；
这些是本机生成的诊断输出，不由正常运行时加载。
