# 清理后验证

演示脚本：`examples/demo_images.py`；输入仍来自 `evidence/images-four-20261025`。
这次使用新的输出目录和新生成的密钥/随机 ID，未覆盖之前的演示。

| 文件 | 用途 |
|---|---|
| `images-demo/result.json` | 七条记录、四张原图、权限拒绝、运行进程与退出状态 |
| `images-demo/protocol-trace.json` | 36 条有界样例，覆盖 Setup、Lake、Client、Enclave P1/P2、Host 搜索与重建 |
| `images-demo/recovered/` | 解密取回的四张原图 |
| `protocol-results.json` / `regression/` | 5 组关键协议检查，88 通过、0 失败 |
| `table-input.log` | 现有 5 项输入集成测试全部通过；首次发现未关闭文件的 ResourceWarning |
| `restart-resource-check.log` | 修正文件句柄后，受影响的 Direct 重启恢复用例通过，未再报告 ResourceWarning |
| `scalar-results.json` / `scalar/` | 清理后旧标量测试：136 通过、7 失败 |
| `scalar-before-results.json` / `scalar-before/` | 清理前快照同环境对照：同样的 7 项失败 |
| `source-audit.json` | 生产代码行数变化、删除符号与未改动协议文件/方法 |

这些输出是公开样例的演示诊断，含明文和令牌片段；正常运行不会生成它们。
Host 为内存密文后端，Enclave 使用 Gramine Direct，不是硬件 SGX。
完整删减与暂留理由见 `docs/CLEANUP_REVIEW_20261025.md`。
