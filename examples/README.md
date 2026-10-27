# 四张真实图片的协议演示

在 Linux Python 3.9 环境安装项目依赖与 Gramine 后，从项目根目录运行：

```bash
python -B examples/demo_images.py
```

可用 `--output 新目录` 指定输出位置；已存在的目录会被拒绝，避免覆盖证据。
默认输入是 `evidence/images-four-20261025` 中的四张 CORD 原图、模板和人工核对过的七条记录。
原始来源、许可、字段含义见该目录的 README；脚本不进行 OCR，也不重新下载数据。

脚本使用真实 Gramine Direct Enclave 和普通 Host，依次执行 Lake 加密、P1/P2、查询、聚合、权限拒绝和图片取回，
随后保存 checkpoint、停止并重新启动两个进程，核对恢复后的七条记录、四张图片和下载权限。
Host 使用内存密文后端；Direct 不提供硬件 TEE。输出包含 `result.json`、`protocol-trace.json`、
`recovered/`、加密 Lake 数据和 checkpoint。演示口令固定为公开的 `four-public-images-demo-only`。

观察包装只存在于这个演示进程，临时副本和输出包含公开样例的明文、令牌及状态片段；它们不是生产日志或查询缓存。
长字节串只展示长度、前缀和哈希，节点密钥只记录长度和指纹。不要用此脚本处理私密数据或测性能。
正常入口不会加载此脚本。本轮含重启的复跑结果见 `logs/hotspot-20261027/images-demo-final/result.json`；
历史结果保留在 `evidence/cleanup-20261025/images-demo/result.json`。
