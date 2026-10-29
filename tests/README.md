# 两项性能测试

仅保留两种负载。它们调用实际 Gramine Direct、普通 Host、临时 PostgreSQL 和加密 Lake，测试代码不参与生产求值。

| 文件 | 用途 |
|---|---|
| multiuser_perf.py | 四用户独立表，默认 65,536 行、每人 16,384 行、batch=128、两轮 |
| lake_images_perf.py | 默认 4,096 张不同真实图片，流水线/串行上传、授权下载和正常重启 |
| argo_real_data.py | 行测试必需的 NetCDF 解析、QC、真实来源/去重和定点编码；无独立 Argo 测试或导入命令 |
| benchmark_support.py | 两个入口共用的临时 PostgreSQL 和诊断计时支持 |
| profile_runtime.py | 行测试 diagnostic 模式的阶段耗时/锁等待探针，正式计时不加载 |
| host_observer.py | 行测试 audit 模式的 Host 可见操作观察器，正式计时不加载 |

在已安装 Gramine 的 Linux Python 环境中，安装 requirements-integration.txt 的依赖；PostgreSQL 的 pg_config、initdb、pg_ctl 需可用。输出目录必须是新目录。

```bash
# 默认：65536 行、4 用户、两轮；计时结束后检查完整记录、权限和恢复
python -B tests/multiuser_perf.py --output logs/rows-65536 --restart
# 默认：4096 张图片；额外的来源/哈希断言在性能计时外
python -B tests/lake_images_perf.py --output logs/images-4096
# 图片串行对照
python -B tests/lake_images_perf.py --output logs/images-serial --serial
```

行输入默认 benchmarks/data/argo，可用 --data-dir 指定其他实际 NetCDF 来源；图片默认 benchmarks/data/images，需含 originals/ 和 manifest.json，可用 --source 指定。
不得重复扩充观测或图片。原图和原始 NetCDF 在本次清理中保留；准备输入、校验、复制到 Linux、Setup/启动不计入上传时间。

行测试 --mode diagnostic --repeats 1 可记录阶段计时，--query-concurrency 1 可对照单活跃用户查询；诊断与正式计时分开。--mode audit 使用独立验收观察器。它们仍属于同一行测试，不是另外保留的协议套件。

需要快速检查入口时可将行数改为 --records 64 --repeats 1，图片数改为 --images 4；小规模通过不代表完成全量性能复测。

图片结果中的上传含 Lake 读取、认证加密/落盘及 DBShield 提交，下载含授权查询和认证解密；不是纯 AES、纯磁盘或公网吞吐。Direct 没有硬件 SGX 隔离。
旧协议、原语、四图演示和独立 Argo 测试已按要求移除；主要完整性/授权/正常恢复核对仍在这两个入口中。
