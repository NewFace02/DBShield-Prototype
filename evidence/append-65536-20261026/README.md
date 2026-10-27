# 已有 65,536 行后追加 128 行（2026-10-26）

当前优化版本，一张表、一个活跃客户端、一个普通 Host、一个真实 Gramine Direct
Enclave，PostgreSQL 密文存储。先写入 65,536 条不同真实 Argo 观测，再追加另外
128 条。没有其他客户端排队。当前编号与计数为 32 位，批大小均为 128。

| 计时范围 | 本次单批耗时 | 摊销每行 |
|---|---:|---:|
| DBShield：Client.insert 到 P1/P2 提交回复 | 0.652374 秒 | 5.097 毫秒 |
| Lake 原始行加密保存＋上述 DBShield 提交 | 1.328792 秒 | 10.381 毫秒 |
| 论文 Table III：已有 2^16 行，B=128 完整更新 | 0.98056 秒 | 7.66 毫秒 |

DBShield 内层计时包含客户端请求构造、通信、P1/P2、索引写入与事务提交；没有拆分
P1/P2。外层从 Lake.batch_ingest 开始，包含认证加密的原始行与 lake_row_id；没有附加
图片或其他原始文件。本轮没有改变生产代码，只新增独立测试和放宽测试数据工具原来的
65,536 条上限，使其可选取额外 128 条不同观测，仍受 32 位编号容量与来源去重检查约束。

预装用时 673.778 秒，数据解析、进程启动、追加前后状态核对、查询验证和 checkpoint
均不计入上表。预装阶段未查询或重建索引；计时前核对存储行数和计数状态。
追加计时只在外部测试中用 perf_counter 包装一次现有 API 调用，不安装分阶段探针，
不改加密、授权、索引或锁。测试源码与生产源码摘要见 measured/source-hashes.json；
运行期间未改变。正式规模仅测一次，不报告中位数或稳定性；smoke 的 128+128 行不计入。

验证通过：

- 来源工具发现 358,973 条可用不同观测，选取 65,664 条，重复扩充数为 0。
- 追加前 EMM 为 65,536 行、表计数为 512；追加后为 65,664 行、计数为 513，
  待提交队列为空且计数不变量无错误。
- 计时外通过真实查询逐行核对全部 65,664 条，并认证读取新增 128 条的 Lake 原始行。
- 保存 checkpoint 后正常关闭，Host/Direct 退出码均为 0。本轮没有再次启动做恢复测试。

论文采用 TPC-H 派生数据和 gramine-sgx；这里使用按时间排序的 Argo 数据、不同索引字段
和值域、Gramine Direct。Lake 应用层开销也不等于论文的完整更新口径。因此 0.652 秒
虽数值小于论文 0.981 秒，不能据此宣称实现优于论文。也不能将本轮单用户预装耗时与
此前四用户并发上传的墙钟时间直接比较。

原始结果：[measured/result.json](measured/result.json)。来源记录：
[measured/dataset.json](measured/dataset.json)。测试文件：
[append_perf.py](../../tests/integration/append_perf.py)。运行示例（Linux，输出目录必须不存在）：

```bash
python -B tests/integration/append_perf.py \
  --data-dir evidence/scale-65536/source --output logs/append-65536 --initial 65536
```

这是当前版本的一次追加性能测量，不代替完整协议安全证明或硬件 SGX 验证。
