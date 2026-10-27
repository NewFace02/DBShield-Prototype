# P2 异常恢复与规模复测 · 2026-10-28

环境：WSL Ubuntu、Python 3.9.25、Gramine Direct、隔离 PostgreSQL 16。
本轮使用当前 32 位编号及计数配置。Direct 不提供硬件 TEE 或远程证明。

## 修改与协议边界

复现了一个 P2 后段异常：Host 已采纳新 ct_DB，再触发失败时，PostgreSQL 回滚了密文，
但原来的 PG 快照没有保存 Host 内存计数器。新增的真实 PG 用例在修复前失败，修复后通过。

- Host 的 PG 快照同时保存、恢复 ct_DB 和诊断移位次数；Enclave 恢复原有可信计数、cr 和待处理批次。
- 回滚后复核计数不变量。恢复或复核失败时，共享的停止标志拒绝后续请求及 checkpoint。
- SME 失败恢复使用原有 adopt 接口，兼容远程 Host 的只读属性。

改动限于五个运行文件：`split.py`、`p1p2.py`、`sme_counter.py`、`channel.py`、`lake/persist.py`。
没有增加历史密钥、记录或查询答案缓存。停止标志仅表示异常状态，不序列化为新存档格式。
这是工程异常处理，不是论文新增的密码协议。正常 P1/P2、每受更新表一次计数、全库 cr、
授权和查询重建逻辑不变；无法确认提交时禁止盲重试，不宣称解决掉电或跨存储原子恢复。

## 65,516 行，两轮

四个独立 Client 进程、每人一张表各 16,379 条不同真实 Argo 观测，batch=128。
每人 128 批，末批 123 条。一个普通 Host、一个 Gramine Direct Enclave，仍保留全库协议锁。
数据来源、去重规则及源码摘要见 [dataset.json](rows-65516/dataset.json)、[source-hashes.json](rows-65516/source-hashes.json)。

| 指标 | 第一轮 | 第二轮 | 中位数 |
|---|---:|---:|---:|
| 上传全部行（秒） | 383.931 | 375.075 | 379.503 |
| 总吞吐（行/秒） | 170.65 | 174.67 | 172.66 |
| 四人共 16 个查询的墙钟（秒） | 13.400 | 14.497 | 13.949 |

每个用户依次执行等值（1 行）、范围（25 行）、全表（16,379 行）、COUNT+SUM。
各用户查询包含排队与协议重建。两轮分别取四用户均值，再取中位数：
等值 0.174 秒，范围 0.323 秒，全表 5.146 秒，聚合 6.426 秒。
16 次查询墙钟表示最早开始到最后完成的时间，不是这些平均延迟之和。

两轮均在正式计时后重新查询并比对完整字段、范围和聚合，执行跨表权限检查，随后 checkpoint、
停止 Host/Enclave、重新启动并核对完整结果。每轮现有验收共 77 个断言全部通过；
预期答案仅在外部测试驱动，计时阶段不保存答案、不安装诊断观察器。
这些验证与停启不计入上表，未增加额外整库上传轮次。

原始结果：[第一轮](rows-65516/run1.json)、[第二轮](rows-65516/run2.json)、[汇总](rows-65516/summary.json)。
两轮源码摘要均未变化。数据下载耗时不计入上传或查询时间；本机在行测试期间有公开图片的后台下载。
结果属于这台机器的端到端实测，不是隔离硬件上的纯算法基准。
历史 65,536 行结果与本次行数、累计代码修改不同，不能把差值归因于此次异常恢复修复。

```bash
python -B tests/integration/multiuser_perf.py \
  --data-dir evidence/scale-65536/source --output logs/rows-65516 \
  --records 65516 --batch 128 --repeats 2 --mode timing --restart
```

## 4,096 张真实图片，一轮

来源：[Oxford Flowers 102](https://www.robots.ox.ac.uk/~vgg/data/flowers/102/)。
完整压缩包 SHA-256 为 `2d01ecc807db462958cfe3d92f57a8c252b4abd240eb955770201e45f783b246`；
MD5 为 `52808999861908f626f3c1f4e79d11fa`，与 [Torchvision 公布的校验值](https://docs.pytorch.org/vision/0.19/_modules/torchvision/datasets/flowers102.html)一致。
按压缩包内 JPEG 路径排序取前 4,096 张，逐张验证图片格式与 SHA-256 无重复；不改尺寸、转码或复制凑数。
[完整来源清单](images-manifest.json)包含文件名、尺寸、字节数及每张图片的摘要。

原始图片总计 172,635,419 字节（164.6 MiB）。A 拥有 photos 表，B 仅拥有另一张空表。
可定义模板使用 32 位 id 和 file_bytes；Lake 添加 lake_row_id。每张图片对应一条元数据，
batch=128，共 32 次 P2。调用正常 `Lake.batch_ingest`，先加密保存文件和引用，再提交 P1/P2。
文件原文不交给 Host/Enclave；本测试不执行 OCR。表模板、源图片及预期摘要都在外部测试驱动。

| 指标 | 秒 |
|---|---:|
| 图片及元数据端到端上传 | 113.047 |
| checkpoint | 0.150 |
| 重启后查询全部 4,096 条元数据 | 0.355 |
| 重启后逐张授权下载，4,096 次调用累计 | 37.525 |

上传约 36.23 张/秒，按原图字节计算约 1.46 MiB/秒；这包含 DBShield 提交，不是纯磁盘或纯 AES 吞吐。
输入下载、校验、复制到 Linux 文件系统、Setup 和进程启动均在计时之外。
下载时间包括实际授权查询、Lake 引用读取、文件解密和内部完整性验证；测试额外的 SHA-256 断言在每次计时之后。
这是本机文件系统与本机通道测试，不是远程网络上传速度，也不是清空操作系统缓存后的冷读测试。

10 个必要验收条件均通过：Gramine/Host 进程边界、独立 Lake 行号、文件摘要、未授权下载拒绝、
重启后全部元数据和引用、全部原图哈希、计数/待处理状态及正常退出。
重启的是 Host 和 Gramine Enclave；PostgreSQL 保持运行，不等同于整机关机或断电实验。
图片密文本身合计 172,860,699 字节，不含引用行和数据库索引。原始结果见 [images-result.json](images-result.json)。

测试文件为 `tests/integration/lake_images_perf.py`，复用现有 Lake、DirectRuntime 与隔离 PostgreSQL 支持，
没有把计时或预期答案加入运行时代码。完整图片与压缩包只保留在本地 logs，不提交 Git。

```bash
python -B tests/integration/lake_images_perf.py \
  --source logs/release-20261027/images-source --output logs/images-4096 \
  --images 4096 --batch 128
```

## 节点派生对照

用同一 32 层 GGM、相同 HMAC-SHA512 和域分离串，比较原来的 hashlib.sha512 参数
与 OpenSSL 名称接口。5 次交替测量，每次 10,000 个叶子求值，输出字节一致。
中位数 0.7838 秒与 0.7953 秒，后者没有优势，未修改生产实现。
这是普通 Python 微基准，不是 Gramine 或全链路性能；[原始结果](node-micro.json)。

## 相关回归

真实 PostgreSQL 6 个测试方法、批次/回滚/掩码/Lake 关联 15 个方法、会话与并发 8 个方法通过。
SME 提交/放弃仅执行原有一个定向函数，其中 17 个断言通过；没有运行全部历史套件。
未知结果的 checkpoint 检查特意清空测试中的待处理列表，单独确认停止标志仍阻止保存。
不同粒度不合并成“测试总数”。

测试位置：`tests/integration/test_batch_pg.py`、`tests/protocol/test_protocol_batch_20261023.py`、
`tests/protocol/test_protocol_sessions_20261023.py`。规模驱动与运行时代码分开。
