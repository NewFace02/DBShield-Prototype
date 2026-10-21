# DBShield Prototype：加密数据库与数据湖

本仓库是用 Python 实现的 DBShield 研究原型，提供加密记录插入、查询、索引重建，以及数据湖原始文件的加密存取与正常重启恢复。依据论文实现核心协议，并将明确采用的实现约定记录在 [STATUS](docs/STATUS.md) 中。

**交付定位：核心框架与阶段性原型。不是完整论文复现或生产系统验收版。** DELETE/相关 UPDATE、真实 TEE/远程证明暂缓；历史全量回归仍有13个失败套件、129项失败，记录和测试源码均保留。

## 架构与存储

| 组件 | 作用 | 存储方式 |
|---|---|---|
| Client | 持有客户端凭据，生成插入请求和查询请求 | 不保存查询答案或业务主键到协议记录ID的长期映射 |
| Manager / 可信端 | 初始化密钥和权限，执行可信协议运算、解密及过滤 | 开发环境中的可信进程；尚未部署真实TEE |
| DBShield Host | 保存密文记录、加密索引和公开协议状态 | 默认内存；显式配置后使用PostgreSQL |
| Lake | 加密保存Argo等原始文件及文件引用行 | 默认本地文件系统；另有可选S3适配器 |

数据湖不是另一套关系数据库。PostgreSQL作为DBShield可选的密文存储后端，不直接执行明文业务条件来代替加密查询协议。S3是对象存储接口，当前交付运行不依赖它。

一次典型操作的流程：

1. Lake先加密保存原始文件和引用行，返回 `lake_row_id`。
2. Client生成独立的随机记录标识，把业务字段与 `lake_row_id` 一起提交给DBShield。
3. P1/P2完成协议运算、密文写入和索引更新；插入不额外查询Lake。
4. 查询通过加密索引定位候选，在可信端解密、验证、过滤和聚合。
5. 需要原始文件时，凭查询结果中的Lake引用取回文件并认证解密。

支持整数等值、范围与AND条件，以及受限SQL子集中的投影、DISTINCT、等值连接、GROUP BY和Count/Sum/Avg/Min/Max。重复主键更新、删除和崩溃后自动重试未获得完整保证。

## 先运行一个完整例子

先克隆仓库并进入仓库根目录。已验证环境为Python 3.9的Windows和WSL/Linux，建议使用独立虚拟环境。Windows PowerShell：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -X utf8 examples/demo_prototype.py
```

Linux/macOS：

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -X utf8 examples/demo_prototype.py
```

演示使用临时目录和合成数据，实际完成：初始化 → Lake加密文件 → 两条记录P1/P2 → 范围查询 → 聚合 → 文件解密比对 → 保存并重新打开。输出应包含 `inserted: 2`、`aggregate: {n: 2, total: 97}` 和 `restart_query_matches: true`。需要安装真实 coincurve 原生库；不会用测试替身代替。

## 验证命令

以下以已激活虚拟环境的 `python` 为例：

```bash
python -X utf8 scripts/env_check.py
python -X utf8 scripts/run_tests.py --filter protocol- --log-dir logs/protocol --json logs/protocol.json
python -X utf8 scripts/verify_protocol_visibility.py
```

当前三个协议专项共67项，已在Windows和Linux通过。可见性探针使用独立Host进程，检查消息、实际密文存储、主键枚举和重启结果；不输出真实秘密密钥。

这份独立目录也已在WSL/Linux实际运行：演示、67项协议专项、可见性探针及真实Argo对拍通过。完整35套件仍为22通过、13失败；实跑记录位于 `evidence/package/`，不能据此声称完整验收通过。

运行包含历史测试的完整清单：

```bash
python -X utf8 scripts/run_tests.py --log-dir logs/full --json logs/full.json
```

**完整测试目前预期非零退出。** 请查看具体失败，不能把67项专项通过写成全量通过。历史PG分支仅在显式设置 `DBSHIELD_TEST_PG_DSN` 后运行；这些旧分支会清理固定测试命名空间，只能连接专用临时测试库。没有设置时会明确报告跳过，跳过不算PG验证通过。

## 可选：真实 Argo 数据和 PostgreSQL

```bash
python -m pip install -r requirements-integration.txt
python -X utf8 scripts/verify_protocol_insert.py --argo
```

包内提供14个小型Argo样例和摘要清单，验证脚本取 `D13857_001.nc` 的32条观测进行查询、聚合、文件内容及重启对拍。业务字段 `depth_cm` 在该适配器中实际表示 **PRES(dbar)×100**，不应在汇报中当作米。

如需真实PG验证，请通过本机环境变量设置自己的 `DBSHIELD_PG_DSN`，再执行：

```bash
python -X utf8 scripts/verify_protocol_visibility.py --pg
python -X utf8 scripts/verify_protocol_insert.py --pg --argo
```

这两个脚本创建随机命名空间，不清空原数据库。包内不附带本机数据库账号配置或既有密钥、checkpoint。S3为可选适配器，不属于这份交付的必需运行环境。

## 目录怎么读

| 目录 | 用途 |
|---|---|
| `project/dbshield/` | 协议角色、P1/P2、查询、索引、计数、独立Host与随机记录标识 |
| `project/primitive/` | 实际密码学原语及编码 |
| `lake/` | 文件认证加密、加密引用行、权限状态及保存恢复 |
| `examples/demo_prototype.py` | 可以直接运行的最小端到端例子 |
| `scripts/` | 环境检测、完整测试入口、协议可见性及真实集成验证 |
| `project/tests/`、`tests/` | 当前专项和完整历史测试，不以删除失败测试换取通过 |
| `archive/maintenance-scripts/` | 两个仍被恢复测试调用的子进程助手，其余历史脚本未收录 |
| `data/argo/` | 小型公开观测样例 |
| `paper/` | 主论文、参考文献23和来源说明 |
| `docs/` | 当前实现约定、未完成项和整理说明 |
| `evidence/` | 来源版本的验证记录及交付目录独立运行的结果 |
| `MANIFEST.json` | 打包文件清单、SHA-256及来源对应 |

默认入口是 `dbshield.multiclient.setup_database`。部分老模块为历史测试保留，不代表当前默认协议使用了它们；具体见 [实现与限制](docs/STATUS.md)。

交付目录中没有原工作区路径依赖、虚拟环境或本机原生库副本。安装依赖后可移动整个目录继续开发。若验收要求完整删除协议、真实TEE或全量测试通过，应先完成这些条件再作为最终版提交。

## 已记录的验证结果

| 验证 | 结果与范围 |
|---|---|
| 三套协议专项 | 67项通过，包含插入、Lake引用/查询流程和随机记录标识 |
| 独立目录全量回归 | WSL/Linux：35套件中22通过、13失败；1539项通过、129项失败 |
| 真实Argo | 32条观测的加密查询、聚合、文件SHA-256及重启对拍通过 |
| PostgreSQL | 历史真实PG集成验证通过；交付目录整理时未重新连接PG |
| 可见性探针 | 检查了指定Host/磁盘视图中的明文、密钥及主键枚举路径；不等于整体零泄漏证明 |

完整失败日志也收录于 [evidence](evidence/README.md)。`verification.json` 中的 `ok` 只表示交付可移动性和指定检查符合预期，不表示全量测试通过。当前版本没有在协议整改后完成正式性能重测，请勿把早期版本速度当作当前版本结果。

## 协议约定和开发边界

- 轮次 `c` 初始为0，首批使用 `c+1=1`，提交后 `c=1`，查询覆盖 `1..c`；这是经确认采用的原文下标歧义处理约定。
- 协议 `r.id` 使用独立256位随机标识，与业务主键分离；保持 `rid=H3(T.id || r.id)`，不新增主键到随机ID的长期映射。
- Lake文件权限属于应用层扩展，文件权限状态不作为DBShield查询答案来源。
- 真实TEE、跨轮DELETE/相关UPDATE、恶意Host结果完整性、防回滚和完整崩溃恢复仍是待办。
- 密文长度、访问模式和Lake物理地址仍可能被观察。

论文文件和来源说明见 [paper/README.md](paper/README.md)。本仓库尚未指定开源许可证；仓库中的论文与样例数据按其原有权利归属处理。
