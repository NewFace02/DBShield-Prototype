# 建库值域与 32 位计数

新库默认业务 record_id 范围为 0～4,294,967,295。F2 计数域 L=2^32，每表 c_T 最大为 4,294,967,295；计数按成功的更新批次增加，不按业务行增加。B=128 时，一张表新增一千万条需要 78,125 批，已经超过旧版 65,535 批上限。

## 配置新库

值域是建库参数，按字段独立设置。下面示例扩大编号、时间和站点范围，温度、压力仍使用原配置：

```python
from lake import Lake
from lake.schema import ocean_domains
from dbshield.domain import AttributeDomain

domains = ocean_domains(ts_origin=0, record_id_bits=32)
domains['timestamp_s'] = AttributeDomain('timestamp_s', 0, (1 << 32) - 1)
domains['station_id'] = AttributeDomain('station_id', 0, (1 << 16) - 1)

app = Lake('/tmp/new-ocean-database', b'your-private-passphrase')
dataset = app.create_dataset('argo', domains=domains)
app.close()
```

`create_dataset(domains=...)` 接收完整业务列映射，自动加入既有 Lake 行号列；未传入时使用 32 位编号的默认海洋配置。需要其他表结构时，继续使用 `setup_database(schemas, clients=..., domains=...)`，每列通过 AttributeDomain 声明。当前 BRC 实现要求域大小为 2 的幂；允许指定非零下界。

温度、压力的位数表示字段取值范围，与行数无关。随机协议记录标识仍为 256 位，Lake 行号仍为正 63 位整数，不改为 32 位。不要把全部字段机械扩大；BRC 路径越深，索引条目和密码计算越多。

## 保存与恢复

Lake 注册表保存完整值域，并与认证加密检查点中的配置核对；不再按启动时默认值重建。多表检查点也核对公开配置与认证副本。Direct 的值域位于既有加密检查点内；恢复时禁止同时传入新的 schemas、clients 或 domains。

计数常量统一来自 `project/dbshield/protocol_parameters.py`，F2、可信计数器和 SME 使用同一上限，F_SAFE 同步为群阶减 2^32。计数上限拒绝、正常 P2 推进、全库锁、授权和 SQL 提交/回滚规则保留。计数位数是新版固定参数，不能通过环境变量在已有数据库上临时切换。

## 旧库为什么不能直接改

旧库的索引地址由旧值域下的 BRC 节点和 F2 批次状态派生。改变树大小后，即使记录内容没有变，派生路径和索引地址也可能改变。只换配置而沿用旧密文，会造成查询缺行。

本次将标量/计数参数版本升级为 3，检查点格式为 5，Lake 注册表为 3；PostgreSQL 也通过既有 protocol_format 检查区分旧库。新版明确拒绝旧检查点和旧 PG 协议命名空间，不自动覆盖或改写。仍使用 DS4 行密文编码，行编码布局没有改变。

已有数据需要先保留旧代码和备份，用旧版读取，经授权导入新库并重新正常加密、构建索引，核对完整性后再切换。本次没有实现或执行自动迁移，也没有删除旧数据。新配置应使用新目录和新的 PG namespace。

## 验证范围

5 项新增测试通过：32 位计数及防回绕边界、Lake 自定义配置恢复和篡改拒绝、大编号的插入查询及多表保存恢复、旧格式/旧计数域拒绝和大计数序列化，以及真实 Gramine Direct 内 4,294,967,295 编号的查询和重启恢复。

另有批处理 13 项、并发授权 8 项、真实 PostgreSQL 回滚等 4 项通过，共 30 项。测试在 `tests/integration/test_domains32.py`，原始日志见 `evidence/domains32/`。大计数序列化使用独立边界构造，不代表实际执行了数十亿批；本次没有进行千万条摄入或重新测量性能。

之前 65,536 条报告是升级前的计数域和业务值域条件下的历史结果。32 位树更深，不能直接沿用旧耗时预测新版性能。扩大可表示范围也不解决全库锁排队、索引存储膨胀或历史批次扫描的成本。

补充验收：Gramine Direct 下四用户分别向独立表上传 32 条真实观测（合计 128 条），69 项完整性与访问控制检查全部通过，包括拒绝跨用户访问。该验收贯通 Lake、Enclave 和 PostgreSQL，仅用于确认正确性。
