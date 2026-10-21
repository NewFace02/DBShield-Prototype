# Gramine Direct 验证记录（2026-10-22）

- `direct.json`：Direct成功运行的实际结果；Enclave执行映像为Gramine的direct/libpal.so，Host为普通Python，PID不同。
- `native.json`：相同部署适配器的原生对照。
- `dbshield.manifest`：该次测试生成的配置，仅作记录；其中端口和绝对路径属于测试环境，重跑时由脚本重新生成。
- `protocol-regression.json`、`protocol-*.log`：原有三套协议专项，67项通过、0失败，命令正常退出。
- `source-checks.json`：相对c33f695基线的87个既有Python文件逐字节未变，附源码摘要及实际环境。
- `startup-before-whitelist.stderr`：最小C程序因未配置文件许可而出现EACCES的日志。
- `startup-after.stdout`：补充明确白名单后的最小程序成功标记。

烟测执行了两轮共三条插入、范围查询、count/sum聚合、重建后追加，并确认未配置额外Host行表或关键词索引。Direct拒绝读取未纳入白名单的README文件，原生对照可读。使用真实coincurve 21.0.0及密码学实现，没有替身或回填答案。

67项是原生Linux下的既有协议回归，不是67项均在Gramine内运行；Direct内的覆盖范围以direct.json和部署脚本为准。本次没有重跑完整35套件，历史13个失败套件仍保留。

本次为Direct开发链路测试，使用单表、内存Host及可信OS下的Manager初始化管道。没有硬件SGX、远程证明或安全会话验收结论。详见 [部署说明](../../docs/GRAMINE_DIRECT.md)。
