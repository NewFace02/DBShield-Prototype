# 验证记录

- [scale-65536/](scale-65536/README.md)：索引块多行 SQL 优化前后三次万条对照，上传中位数降低 19.8%；四用户共 65,536 条不同真实观测，独立验收 69/69。包含单活跃/四并发查询的等待及执行拆分；65,536 条正式计时仅一轮。

- baseline/regression.json 与 regression/*.log：整理后的来源工作区Windows全量35套件。22通过、13失败，1521项通过、129项失败，与整理前各套件结果相同。
- baseline/protocol-windows*、protocol-linux*：此前Windows/Linux协议专项各67项。
- baseline/visibility-postgresql.json 与 integration.json：此前真实PostgreSQL、独立Host和Argo验证。
- baseline/prior-source-manifest.json：此前验证时的部分源码摘要；交付全部文件以根目录MANIFEST.json为准。
- package/：复制后的独立交付目录实跑证据，具体命令和环境见 verification.json。
- gramine-direct/：早期3条记录的Direct部署烟测。
- [gramine-scale/](gramine-scale/README.md)：历史版本的重复扩充负载验证，1,473条真实观测扩充至10,000行，264个检查点通过；另有当时67项协议回归及运行时边界测试。不是10,000个不同真实观测。
- [gramine-real-10000/](gramine-real-10000/README.md)：重新从官方获取10,000个不同真实采样点的Direct + PostgreSQL + 加密Lake验证，214个集成检查点和5个数据核验测试通过。包含原始NetCDF、下载凭据、压缩的逐条来源清单、源码摘要及实际运行日志。
- [gramine-perf/](gramine-perf/README.md)：2026-10-23移除所有测试断言、观察器、对拍和逐批日志的两次纯计时运行，分别使用250/1000条批次。项目代码及持久化保持原样；这两次不作为重新通过正确性验证的证据。
- [gramine-b128/](gramine-b128/README.md)：同一真实万条数据的128条批次纯计时结果、论文实验口径校正和离线重复节点计数；按论文Φ分组等优化目前仅分析、未实施。

baseline文件保留原始内容，因此JSON中的log路径、堆栈中的绝对路径仍指向来源工作区；对应日志按原套件名收录在相邻目录。它们不是运行依赖。跳过的可选依赖测试不算验证通过。测试驱动中保存输入和预期结果用于对拍，不参与Client、Host或可信端的运行时求值。
