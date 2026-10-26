# 32 位测试对齐、旧模拟入口清理与 Gramine 恢复验收

本轮保留 checkpoint，并保留当前数据库的密文格式、授权恢复、Lake 数据和 Gramine 启动方式。
删除的主要是未接入正式 P1/P2 的模拟 Setup 分支、`PendingBatch` 壳类、恒为空的 `pending_batch`、
未使用的 `stage_write` 和重复写入转发。数据库入口只接受真实 SME；旧模拟模式在 Setup 即明确拒绝。
当前 checkpoint 格式没有升级，已有 32 位存档仍可直接使用。

## 测试调整

- 正常计数域预期改为 `2^32`，上限为 `2^32-1`；当前标量/计数版本预期为 3。
- 旧版本 1/2 继续用于识别与拒绝测试；没有把旧 16 位存档视为可运行的新库。
- 用 78,125 的计数值覆盖旧 65,535 上限，32 位最大值仍有拒绝溢出检查。
- 删除 5 个只有 `pass` 的空测试和一个恒真的说明性断言；旧批次检查改为读取真实 `pending_updates`。
- 修正旧测试里“默认使用模拟模式”的描述，实际检查默认 SME、P1/P2 与旧模拟入口拒绝。
- `65535/65536` 在跨越旧边界的用例中仍有意义；业务字段也允许自行声明 16 位值域。
  因此没有把项目里出现的所有数字 16 机械替换成 32，例如 SCEMM 的 16 字节令牌保持原样。

## 实际恢复链路

现有 `tests/integration/test_domains32.py::test_direct_32bit_query_and_restart` 扩充为三次完整启动：

1. 插入编号 **4,294,967,295**，保存 checkpoint，停止 Host 和 Enclave。
2. 从磁盘恢复，查询旧记录，追加编号 **65,536**，保存并再次停止。
3. 再次恢复，查询两条完整记录，确认计数、客户端序号和表权限都延续。

三次均检查 `/proc`：Enclave 加载 Gramine Direct `libpal.so`，Host 为普通 Python。
每次离开上下文后检查两个进程均已退出且退出码为 0。每次都验证 SDK 越权拒绝、
绕过 SDK 的直接越权请求也由 worker 拒绝。过程的 PID、计数和序号见 `domains32.log` 中的 `DIRECT_RESTART`。

此外，CLI 文件用例会为每条命令启动新的 Manager、Host 和 Enclave，验证独立命令退出后的继续导入、
查询、文件解密取回和越权拒绝。它不是在同一个 Manager 内保留数据库对象的测试。

已有 `evidence/images-four-20261025/checkpoint` 也在新代码下恢复成功：meals 的 COUNT=3、SUM=91,000，
四表计数为 1/2/2/1；原存档文件哈希前后一致。详见 `existing-checkpoint.json`。

## 结果与原始证据

| 检查 | 最终结果 | 原始记录 |
|---|---|---|
| 标量域/版本 | 145 通过，0 失败，原来的 7 项失败已解决 | `phase4/phase42-scalar.log` |
| SME 计数器 | 202 通过，0 失败 | `phase43-final/phase43-sme-counter.log` |
| 默认 SME / P1/P2 | 27 通过，0 失败 | `phase4/phase44-p1p2.log` |
| 主要协议回归 | 88 通过，0 失败 | `protocol-results.json` |
| 真实待处理队列/放弃/提交 | 24 通过，0 失败 | `pending-queue.log` |
| 32 位、配置认证、Gramine 停启与续写 | 5 个测试通过 | `domains32.log` |
| CLI 独立进程重启及原文件取回 | 1 个测试通过 | `cli-restart.log` |
| 清理前已存在的当前格式存档 | 恢复查询通过、原文件未修改 | `existing-checkpoint.json` |

`phase4-results.json` 是首轮原始结果：当时 SME 测试还暴露一处 `bit_length()==16` 残留。
修正后只重跑该组，结果在 `phase43-final-results.json`；没有覆盖首轮失败证据。
`change-audit.json` 汇集各组最后一次实测结果，并记录未改动的密码协议/运行时文件与方法。
恢复测试首次报告的文件句柄 ResourceWarning 已通过 `with open(...)` 修正，最终复测未再出现。

生产源码本轮净减少 132 行（含注释和空行）；测试修改单独统计，没有把恢复测试加进业务代码。
清理前源码 ZIP 位于外层 `review/checkpoint32-20261025/source-before.zip`。

## 关机与恢复的使用边界

- 使用输入 CLI 时，等待命令成功结束（退出码 0）再正常关机；命令退出前会保存 checkpoint。
- 使用 `DirectRuntime` API 时，在请求全部完成后显式 `runtime.checkpoint(path)`，然后正常关闭进程。
  `close()` 负责退出进程，并不自动决定存档位置。
- 保留整个数据库目录：`checkpoint/`、`template.bin`、Lake 加密文件及其密钥文件都需要保留。
  PostgreSQL 模式还需要保留原数据库，并在恢复时连接同一数据库和命名空间。
- 下一次 CLI 使用同一个 `--root` 和原口令，会恢复已有库并重新启动 Gramine Enclave；不要重新执行 `init`。
- 本次验证的是完整进程退出和磁盘恢复，没有实际重启用户电脑。Gramine Direct 也不是硬件 SGX。
  checkpoint 的各文件采用既有原子落盘方法，但整组文件不等同于数据库 WAL；保存途中突然断电的事务恢复仍未实现。
