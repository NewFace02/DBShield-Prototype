# 性能输入、模板与结果

原 examples 与 evidence 的保留内容统一在此，运行代码不导入此目录。

- templates/：日常 CLI 可用的表模板、CSV 和文件业务字段示例。
- data/argo/：65,536 行测试需要的 9 个真实 NetCDF 文件及下载/摘要凭据。
- data/images/：4,096 张不同 Flowers JPEG 的 manifest.json 和本机 originals/。原图不提交 Git；原始下载包已不作为运行依赖。
- results/rows-65536/：最新两轮 65,536 行基线、独立热点诊断及注明日期的历史记录。
- results/images-4096/：权限表批量保存前后结果、失败边界核对及历史流水线对照。

测试入口位于 tests/，新运行输出到 logs/ 或显式 --output 目录。四图 CORD 演示和其他旧实验不再保留。
历史结果中的原始绝对路径和源码摘要不改写，防止误认为它们是清理后新测的数据。当前命令见 tests/README.md。
