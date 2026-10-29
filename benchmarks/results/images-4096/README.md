# 4,096 张图片流水线对照

2026-10-28，4,096 张不同 Flowers 原图，172,635,419 字节，batch=128，实际 Gramine Direct + PostgreSQL + 本地加密 Lake。串行与流水线各一次。

| 指标 | 串行 | 流水线 |
|---|---:|---:|
| 上传（秒） | 114.291 | 97.659 |
| 图片/秒 | 35.84 | 41.94 |
| 重启后逐张授权下载累计（秒） | 37.867 | 36.157 |

上传耗时减少 14.55%，这是单次对照。下载代码未改，不将下载波动归因于流水线。
准备/来源核验、复制、Setup 和启动在计时外；上传包括 Lake 加密、引用行和 DBShield 提交；额外图片哈希断言在计时后。
每批先完成 Lake 写入，主线程才提交该批 P1/P2；只允许提前准备下一批，不并行推进共享计数。

[serial.json](serial.json)、[pipeline.json](pipeline.json) 保留原测量与完整性/权限/正常重启条件；source-before.json/source-after.json 是当时源码摘要。
图片来源与逐图摘要在 [manifest.json](../../data/images/manifest.json)。原图仅本机保留，当前入口为 tests/lake_images_perf.py。
这是历史结果，本次清理没有再次跑满 4,096 张。旧专用协议检查的日志和脚本按要求删除，不把它们计作本次验证。
