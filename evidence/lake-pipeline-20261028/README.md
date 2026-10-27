# Lake 批次流水线 · 2026-10-28

4096 张相同真实图片、172,635,419 字节（164.6 MiB）、batch=128；串行与流水线各测一次。
真实 Gramine Direct Enclave、普通 Host、隔离 PostgreSQL，图片加密保存在 Linux 本地文件系统。
源数据及逐图摘要复用 [原始清单](../release-20261028/images-manifest.json)，没有复制图片凑数或重新编码。

| 指标 | 本次串行对照 | 流水线 |
|---|---:|---:|
| 图片及元数据上传（秒） | 114.291 | 97.659 |
| 图片/秒 | 35.84 | 41.94 |
| 重启后全部元数据查询（秒） | 0.341 | 0.319 |
| 重启后逐张授权下载累计（秒） | 37.867 | 36.157 |
| checkpoint（秒） | 0.153 | 0.161 |

上传少用 16.63 秒，耗时减少 14.55%，吞吐提高 17.03%。这是单次对照，不是多轮中位数。
下载代码未改，下载耗时变化不归因于流水线。上次串行 113.047 秒保留在历史报告中，不替代本次对照。
数据准备、校验、复制到 Linux、Setup 和启动不计时；上传仍包含源文件读取、加密落盘、文件归属登记、
引用行写入与 Client P1/Enclave P2。检查点和额外验收独立计时，没有删除加密、认证、fsync 或权限检查。
两次完整图片性能运行先后执行，没有相互重叠；均不是远程网络传输或清空缓存后的冷读测试。

## 改法与协议约束

运行代码只修改 `lake/reference_flow.py` 与 `manage.py`，净增加 63 行；没有新建运行模块。
把原来的导入拆成共用的准备和提交步骤，原有 `ingest`、`batch_ingest` 也使用这两步，没有复制另一套插入协议。
新增 `ingest_batches` 用一个普通应用线程准备下一批；主线程按顺序提交当前批次。

```text
主线程：等待 Lake 第 1 批 → P1/P2 第 1 批 → P1/P2 第 2 批 → …
准备线程：Lake 第 1 批    → Lake 第 2 批   → Lake 第 3 批   → …
```

最多一个已提交过程中的批次和一个预备批次。预备批只加密文件、写 Lake 引用并取得行号，
不读取全库计数、不生成 P1。轮到提交时，Client 才执行原有公开快照读取、P1 构造与必要的过期快照重构。
本批全部 Lake 数据落为密文后才开始本批 P1/P2。DBShield 仍串行提交 32 个批次，各批一次 P2，
原有全库锁、SME/cr、受限能力、节点计算与查询重建没有修改。

复用对象在真正提交时重新认证，防止预处理后等待期间被有效 AEAD 密文替换。
提前关闭或前一批失败时，先等待预处理线程，再清理未提交批次的新文件和引用。
提交结果不明的当前批次保留文件、不自动重试；原有文件归属声明保守保留，避免放宽权限。
命令入口使用 closing 保证线程结束和清理发生在 checkpoint 之前。Python 调用者应完整消费或显式关闭迭代器。

这属于输入层调度，不是论文新增的密码协议。源码摘要核对表明 `project/dbshield`、`project/primitive`、
`deploy/gramine` 均与基线逐字节一致，未增加长期查询答案缓存。Direct 仍无硬件 TEE，未扩大为掉电恢复保证。

## 验证与复现

- 两次完整图片运行各 10 个必要条件全部通过：进程边界、4096 个行号与元数据、所有原图哈希、越权拒绝、
  正常退出、计数及重启恢复。重启对象是 Host 和 Enclave，PostgreSQL 保持运行。
- 原有批次测试增加 3 个方法（含关闭与未知提交两个子场景），相关测试共 18/18 通过。
  用事件同步证明预处理与提交重叠、只提前一批、提交顺序及最后小批正确；还覆盖取消清理和等待期间的文件替换。
- 实际 Gramine CLI 文件往返、SIGTERM/SIGINT 正常保存恢复、保存失败不虚报成功：2/2 方法通过。
  未运行全部历史协议套件，也未重跑与本次图片流水线无关的 65,516 行四用户测试。

串行对照冻结自 `07417de`，仅复制执行需要的源码到本地 logs；流水线使用当前工程入口。
原始结果：[serial.json](serial.json)、[pipeline.json](pipeline.json)；检查日志：[protocol.log](protocol.log)、[cli.log](cli.log)。
执行源码摘要：[修改前](source-before.json)、[修改后](source-after.json)。

图片测试仍在 `tests/integration/lake_images_perf.py`，运行时代码不加载测试观察器或预期答案。

```bash
# source 含 originals/ 与 manifest.json；输出目录必须不存在
python -B tests/integration/lake_images_perf.py --source <source> \
  --output logs/pipeline-images --images 4096 --batch 128
# 同一入口保留逐批对照选项
python -B tests/integration/lake_images_perf.py --source <source> \
  --output logs/serial-images --images 4096 --batch 128 --serial
```

日常 `manage.py import ... --batch 128` 已默认使用流水线，不需要新增命令。
