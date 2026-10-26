# Gramine Direct 最小部署验证

本页记录早期3条记录的烟测。后续可复用运行入口、PostgreSQL/Lake和规模测试见 [GRAMINE_RUNTIME.md](GRAMINE_RUNTIME.md)；两者的验证范围需分别理解。

## 论文与进程模型

主论文第5页（IV-A、IV-B）区分Host与TEE职责，要求TEE保护秘密状态、Host保存密文并交换数据，没有规定两个业务角色必须属于同一个操作系统进程。第11页（VII-B）明确使用Gramine部署TEE组件，并用gramine-sgx进行SGX测量。

SGX SDK允许在同一进程中划分可信与不可信组件，并通过业务ECALL/OCALL调用。Gramine则把可信Linux应用及运行库放进受保护程序；其底层ECALL/OCALL由PAL/LibOS负责。将Host和Enclave两个Python对象直接合并，不会自动得到SDK式的隔离。

因此，本次保留业务Host在普通Linux进程中，将现有Enclave及协议会话处理放入Gramine Direct。Gramine自身的非可信PAL与受保护应用属于运行时内部边界，不能与论文中保存密文数据库的业务Host角色混为一谈。论文没有公开的同PID实现证据，本次没有将IPC改名为业务ECALL，也没有合并业务角色。

依据：[主论文](../references/DBShield.pdf)、[Gramine运行模型](https://gramine.readthedocs.io/en/v1.9/devel/features.html)、[Gramine的ECALL/OCALL](https://gramine.readthedocs.io/en/v1.9/performance.html)、[Intel SGX接口说明](https://www.intel.com/content/www/us/en/developer/videos/introduction-to-the-enclave-definition-language-intel-sgx.html)。

## 修改范围

只新增 `deploy/gramine/direct.manifest.template` 与 `direct_smoke.py`，复用现有：

- `Enclave`、P1/P2和查询执行代码。
- ClientChannel的消息格式与服务端处理函数。
- RemoteHost已有的可插拔transport接口、HostService及其帧编解码。

没有修改 `project/`、`lake/`、原测试、通过下限或默认运行入口，没有新增行映射、答案缓存或版本账本。新增脚本是可选的启动烟测入口，使用单表、内存Host和合成测试数据。

此前启动失败的原因是：挂载文件后仍未将可执行文件及运行库纳入Gramine文件许可。manifest现明确列出可信文件，保持严格策略；Python使用显式依赖路径及 `-S`，避免执行环境中无关的.pth启动钩子。禁止可信程序创建子进程，Host由外部启动器预先启动。

## 运行

已验证：WSL2、Gramine 1.9、Python 3.9.25、coincurve 21.0.0。先在Linux环境安装本项目依赖及Gramine，再从仓库根目录执行：

```bash
python -B deploy/gramine/direct_smoke.py --output logs/gramine-direct
```

同一适配器的原生对照：

```bash
python -B deploy/gramine/direct_smoke.py --native --output logs/gramine-native
```

脚本按本机Python路径生成manifest，在临时目录运行，结果写入指定输出目录。Manager初始化状态仅通过进程管道传递，不写入manifest、命令参数、报告或磁盘；预期答案只属于外部测试驱动。

## 实测结果与边界

见 [原始记录](../evidence/gramine-direct/README.md)。Direct内实际执行了三条记录的两轮插入、范围查询、count/sum聚合，以及查询重建后追加插入。通过实际进程执行文件确认Enclave使用Gramine PAL，Host使用普通Python。未列入白名单的README文件读取被拒绝，原生对照可以读取。

**Direct不是硬件TEE。** 本次沿用可信OS下的开发管道及本机连接，没有实现远程证明、SGX密钥部署或新的认证加密会话。论文要求的硬件隔离和证明后安全会话仍未验收；也未验证Gramine下的PostgreSQL、Lake、多表或重启恢复。这里的成功仅指上述运行链路与功能烟测。
