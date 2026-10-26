# 四张真实票据图片 → Lake → 四张 DBShield 表

本次为流程演示，不是性能基准。生产代码未修改；只用临时观察入口采样，完成后删除该入口。
实际环境为 Gramine Direct 内的一个 Enclave worker、普通 Linux 的一个 Host，以及可信 Manager/Client。
Host 本次使用内存密文存储并保存检查点，没有使用 PostgreSQL。

## 原始数据和提取边界

来源：[NAVER CLOVA 的 CORD v2](https://huggingface.co/datasets/naver-clova-ix/cord-v2)，
[作者项目说明](https://github.com/clovaai/cord)，CC BY 4.0。
版本 `7f0115a4b758a71d6473b8d085751692da2fef98`，test split 的第 0、1、2、3 张图片。
原始下载响应保存在 [source-rows.json](source-rows.json)。图片保留数据集发布时已有的模糊/遮挡，未编辑、未生成。

**本次提取是助手逐张看图并与数据集标注核对；项目没有内置 OCR，也没有在 Enclave 中识别图片。**
将提取结果交给输入模块之后，才开始 Lake 和 DBShield 的运行流程。
`id`、`line_no` 是本次应用分配的行编号；`parent_line` 是按版面识别出的主项目/附加项目关系。
图片上的商品名称见下表和原图，不作为字符串索引写入 DBShield。
金额按图片显示值转为整数，本例中的点或逗号是千分位，不做汇率换算、舍入或账目修正。

| 数据集图片 | 本地原图 | DBShield 表 | 记录数 | 已核对的内容 |
|---|---|---|---:|---|
| test/0 | [cord-test-000.jpg](originals/cord-test-000.jpg) | ticket | 1 | 票号 901016；数量 2；行金额、总额、支付均为 60000；折扣 -60000；税 5455 |
| test/1 | [cord-test-001.jpg](originals/cord-test-001.jpg) | meals | 3 | J.STB PROMO 17500；Y.B.BAT 46000；Y.BASO PROM 27500；总额及现金 91000 |
| test/2 | [cord-test-002.jpg](originals/cord-test-002.jpg) | tea | 2 | JASMINE MT 24000；附加 COCONUT JELLY 4000；总额 28000；现金 100000；找零 72000 |
| test/3 | [cord-test-003.jpg](originals/cord-test-003.jpg) | donut | 1 | DONAT GULA；数量 1；单价、小计、总额及现金均为 11000 |

第一张的折扣、税、总额看起来不符合简单加减公式，本次按原图与标注保留这些独立字段，不把账面疑点自动改写。
第二张缺少数量，不填造一个数量。第三张的附加项目不另造一个数量。

## 四张表实际长什么样

完整输入见 [extracted-tables.json](extracted-tables.json)，公开结构及授权见 [template.json](template.json)。
每个表的业务主键为 uint32；本演示其他非负字段也明确配置为 uint32，折扣为有符号 32 位域。
`lake_row_id` 由现有输入层自动加入，采用既有的正 63 位随机行号。

### ticket

| id | ticket_code | quantity | line_total | discount | tax | total | paid |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 901016 | 2 | 60000 | -60000 | 5455 | 60000 | 60000 |

### meals

| id | line_no | amount | receipt_total | cash |
|---:|---:|---:|---:|---:|
| 1 | 1 | 17500 | 91000 | 91000 |
| 2 | 2 | 46000 | 91000 | 91000 |
| 3 | 3 | 27500 | 91000 | 91000 |

### tea

| id | parent_line | amount | receipt_total | cash | change |
|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 24000 | 28000 | 100000 | 72000 |
| 2 | 1 | 4000 | 28000 | 100000 | 72000 |

### donut

| id | quantity | unit_price | subtotal | total | cash |
|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 11000 | 11000 | 11000 | 11000 |

本次一张图片对应一张表，是因为现有文件密钥和对象存储路径绑定表 ID；没有为演示增加跨表共享原图机制。
同一张表中多条记录通过现有 `ObjectHandle` 重用一个已认证的图片对象。
因此 Lake 中是 **4 个原图密文对象 + 7 条引用行密文**，不是每条记录重新加密一份图片。
第一条通过 `ingest` 写入图片，其余明细通过 `batch_ingest` 引用它；因此本次共执行 6 次 P2。

## 各层协议的实际输入输出

[protocol-trace.json](protocol-trace.json) 保存本次执行的各层代表性样例。
`hex_prefix`/`prefix` 表示真实字节或字符串的截取，`bytes`/`characters` 表示完整长度；
`count` 和 `sample` 是观察程序的摘要包装，**不属于协议原始字段**。
不是全部消息逐字节转储；长列表仅保留前几个元素。下面的省略号均表示展示截断。
密钥 `k_eta` 仅记录长度及 SHA-256 指纹；没有导出长期主密钥。

### 1. Manager Setup：模板、权限 → 公开配置与受限会话

输入：上述四张表的结构、各字段值域，以及 `A → 全部四表，B → meals`。
输出：四个公开 SME 槽位、对应公钥，以及两个绑定权限的客户端会话。
例如 ticket 的公开表标识为 `540000000a000000067469636b6574`。

初始已提交计数为 `{ticket:0, meals:0, tea:0, donut:0}`。
当前实现第一批写入的轮次为 1，提交后计数从 0 变成 1；这说明的是本次实际代码语义。
`ct_DB` 在 Client/Host 侧是一组 33 字节压缩曲线点，而非明文计数整数。

### 2. Lake：原图、模板字段 → 图片密文、引用行号

第一张图的原始文件长 25639 字节，图片密文长 25694 字节。
对象标识为 `1a7b62328c296b692c3576d5b642230caf16b7c00c21938993222f9a85a55cf3`。
密文文件头部的真实十六进制前缀是：

```text
44424c4f4230310100000000000064270010000000000001...
```

前缀包含格式标记 `DBLOB01`、版本、长度、分块参数；文件并不是从第一个字节起全部不可读的随机数据。
后续原始图片字节受现有分块认证加密保护。

Lake 引用行在可信输入端解密后的结构为：

```json
{
  "format": "LakeRow2",
  "record": {
    "id": 1, "ticket_code": 901016, "quantity": 2,
    "line_total": 60000, "discount": -60000,
    "tax": 5455, "total": 60000, "paid": 60000
  },
  "objects": [{
    "object_id": "1a7b62328c296b692c3576d5b642230caf16b7c00c21938993222f9a85a55cf3",
    "version": 1,
    "plaintext_len": 25639,
    "source_sha256": "4e13b815b540420a4d68229494bd6259768c226a595114609970edae9a620aa9"
  }]
}
```

这段 JSON 在 Lake 正常存储中是密文；本报告为展示才输出解密后的诊断样例。
该行号为 `2964671785293127460`，随后进入 DBShield 的业务记录。
临时观察程序在调用 Client.insert 前实际读回、认证并核对了这条 Lake 行。

### 3. Client P1：业务记录及 ct_DB → 更新请求

第一条更新包含：

```text
seq_u      = 1
table_id   = 540000000a000000067469636b6574
op         = add
record     = 上述 8 个业务字段 + lake_row_id=2964671785293127460
record_id  = 24edd0d84605d18149fa769845296b5a5ebc34599763683154f54be88ebc9a99
rho        = 03f3e7e6439c0b2194c56335bf1f4d92321643983c8a511ae2ec1dc1adb008e79e
ct_shifted = 4 个 SME 槽位，每个值是 33 字节压缩曲线点
```

ticket 的 `ct_shifted` 槽位实际为：
`029ccbcac215b39d153d939351835f606aa1610b0062750e9e50de72c817153a9f`。
请求另携带构造时读取的公开计数快照，由现有并发边界检查是否过期。
业务 `id=1`、Lake 行号、随机协议 `record_id` 是三个不同标识。

### 4. Enclave P1：更新请求 → 恢复的 [f]、SCEMM 行 token、临时待更新项

第一条实际样例：

```text
恢复的 [f]：33 字节，前缀 03f353aabbe359928cc6e83f5022fe3f29fa569e2891ace5...
rid：       32 字节，前缀 bae2aa0c2301a8225800c72b2be0261bfa347e8565d7b809...
rtk：       16 字节，值   2d0463cfcf30a6cd36a529144cb127c7
pending：   1
```

这里的明文行、恢复的点和 token 属于可信侧当前操作的数据。它们没有作为正常 Host 的更新载荷发送。

### 5. Enclave P2：本批节点分组 → 索引密文、行密文及计数推进

观测到 ticket.id 的根节点区间为 `[0,4294967295]`，本次状态轮次 `c=1`。
对应 `k_eta` 长 32 字节，指纹为
`a6e1f4c3b248a36785dff4f44d3597bf3fd646db9ab1be5f26e24964a600d22d`；
`st_eta` 长 32 字节，真实前缀为 `f653bd39f5324a674bb4883632d4a03ae0aededa0b3b1c81...`。

第一批提交：1 条更新，写入 530 个索引键值项，已提交计数 `0 → 1`，待处理队列 `1 → 0`。
530 包含块头地址和条目地址，**不代表 530 条业务记录**。
最终计数为 `{ticket:1, meals:2, tea:2, donut:1}`；它们统计提交批次，不等于各表行数。
原始报告明确范围为 `op=add only`，不能据此声称已实现 DELETE 或完整 SQL UPDATE。

### 6. Enclave → Host：不透明地址和密文 → 保存确认

第一条 EMM 行更新实际为 `(u,e)`：

```text
u = d41444c5f7abb66bf533b551cdc648a3e444a374a8ff2f40bf7f9852fc658864
e = 9209e2116f1c4630b60bcf436daa40b79bf33556066e947ebc6a337befc1fb79...  （147 字节）
Host 返回：{"applied":1}
```

索引更新是另外的地址→密文映射，见 `Enclave_to_Host.apply_block_updates`。
SME 更新是另一次 `apply_shift`：输入 4 槽增量密文，返回新的 4 槽计数密文。
Host 的正式检查点见 [checkpoint/public.json](checkpoint/public.json)：EMM 有 7 条密文行，
最终有 2581 个索引键值项；遗留统计字段 `edb_rows=0` 不表示没有记录，实际行密文在 EMM 中。

### 7. 查询：客户端授权值 → 受限搜索能力 → 候选密文 → 明文结果

Client 对 Lake 行号发起的一次真实查询为：

```text
operation = query
seq_u     = 9
table_id  = ticket 的公开表标识
column    = lake_row_id
lo = hi   = 2964671785293127460
f         = 23404684779899632676690296867397072288571073241621042814424808097331997074276
```

Enclave 向 Host 的实际搜索消息只有 `token.capabilities`，能力包含 `ck`、`c`、`domain_size`；
本次采样能力的 `c=1`、计数域大小 `4294967296`。没有把列名、业务查询值或 BRC 业务节点标签附给 Host。
Host 搜索后返回 `(op,rid,rtk)` 候选和对应 EMM 密文，Enclave 认证解密、检查条件并返回业务行。
因此 Host 在授权搜索过程中会得到命中候选的 `rtk`，不能把“写入时不发送 rtk”夸大成“Host 永远看不到 rtk”。

还观测到 Host 查询后的索引重建实际改写了地址：第一条采样有 2 个地址变化，新块头 39 字节，
前缀 `454233414731c7f3b0376f17b01b4ff07943570b6e79e5f3...`。查询不是绕过重建的假查询。
这些观察时间点是包装函数完成时的时间，不将跨进程日志时间顺序当作同步协议证明。

### 8. Lake 取回：授权行号和对象 ID → 认证解密的原图

下载先通过真实 DBShield 查询定位授权行，再根据加密 Lake 行中的对象引用读取图片密文。
现有逻辑核验文件长度、认证加密和 SHA-256。四张取回图片保存在 [recovered](recovered)。

| 原图 | 原始字节数 | 图片密文字节数 | 原图/取回图 SHA-256（两者相同） |
|---|---:|---:|---|
| 000 | 25639 | 25694 | `4e13b815b540420a4d68229494bd6259768c226a595114609970edae9a620aa9` |
| 001 | 56652 | 56707 | `636284664cfc357e05f7b10d67ddb380f828a1be0a20809514f9e7fc0c611a9f` |
| 002 | 67501 | 67556 | `bcf0c175181bfc6b2352ab8f452704b8f18e27fa51f2278bc5c41f6765179edb` |
| 003 | 68697 | 68752 | `175fdc716afc51e67bcb79954c3dad4b54633299ec124780e5af04a8e8305333` |

## 实际结果与边界

- 7/7 条返回行与提取输入一致；每条行号都能关联到预期原图。
- 4/4 张原图解密取回后逐字节一致，Lake 仅保存 4 个不同图片对象。
- ticket_code=901016 等值查询返回 1 条，total=60000。
- meals.amount 在 [20000,50000] 的范围查询返回 27500、46000 两条。
- meals 聚合返回 `{"n":3,"total":91000}`。
- B 有 meals 权限，可以查到 3 条；B 下载 ticket 原图被拒绝。
- 额外绕过 SDK，直接向 B 的会话发送 ticket 查询，仍被 Enclave 的权限边界拒绝。
- 最终待处理队列为空，计数不变量无错误；Host 和 worker 退出码均为 0。
- 生产 `.py` 文件前后哈希相同，记录见 [source-hashes.json](source-hashes.json)。

完整结果见 [result.json](result.json)，成功运行摘要见 [run.log](run.log)。
本次只做以上少量业务核验，没有运行历史全量协议测试或大数据性能测试。
两次失败尝试保留日志：第一次为临时观察脚本的输出与 Direct 控制通道冲突；
第二次是脚本把正确返回的聚合字典误断言为列表。修正均限临时脚本，失败尝试的 Lake/运行数据已清理。

**关于数据可见性：**本报告和 trace 是用户要求的演示输出，特意含明文业务数据与少量中间值，
不是生产日志功能，也不参与协议计算或充当查询答案缓存。读取主流程时应以生产源文件为准。
普通 Host 的更新 RPC 只有地址和密文，但当前 Client→Enclave 是受信本机 OS 下的 JSON 通道，
未提供网络传输加密；Gramine Direct 也不提供硬件 TEE 隔离。本演示不能证明抵御恶意操作系统。

Lake 文件加密与 row_id 关联是应用层功能；本次没有增改 P1/P2、SME、SCEMM、节点派生或查询重建算法。
正常应用状态保存在加密检查点；本次公开数据演示口令为 `four-public-images-demo-only`，不用于真实业务。
`runtime/dbshield.manifest` 是临时观察入口当时的证据，入口删除后不应直接重放它；恢复可使用现有正常 DirectRuntime。
