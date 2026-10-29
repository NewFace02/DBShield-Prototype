# 65,536 行历史结果

2026-10-24 的 32 位配置，四用户各一张独立表，每人 16,384 条不同真实观测，batch=128，两轮。保留原 JSON，未重新计时。

| 指标 | 第一轮 | 第二轮 | 中位数 |
|---|---:|---:|---:|
| 全部上传（秒） | 429.27 | 433.98 | 431.63 |
| 总吞吐（行/秒） | 152.67 | 151.01 | 151.84 |
| 四用户共 16 查询墙钟（秒） | 46.87 | 47.84 | 47.35 |

[timing/summary.json](timing/summary.json) 是正式计时；其 validation_passed 为 null，不能说当时计时内做了验收。
[audit/summary.json](audit/summary.json) 为另外运行的完整性、授权与恢复验收。diagnostic-single/ 与 diagnostic-concurrent/ 为独立诊断，不能混作正式性能结果。

measurements.json、source-hashes.json、dataset.json 保留当时口径、源码摘要和来源。旧路径是历史记录；当前真实来源位于 ../../data/argo，入口为 tests/multiuser_perf.py。
本次文件整理没有重测两轮 65,536 行；后续测量请用新输出目录。
