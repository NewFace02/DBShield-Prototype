# 架构与阅读顺序

```text
manage.py                     可信 Manager：建库、恢复、导入、查询、下载
  lake/tabular.py             模板和输入校验
  lake/reference_flow.py      先写加密 Lake、取得 row_id，再提交批次；最多提前准备下一批
  deploy/gramine/runtime.py   普通 Host + Gramine Enclave，绑定客户端会话，保存/恢复
    dbshield/multiclient.py   每用户受限能力、序号和请求构造
    dbshield/channel.py      会话授权、公开快照检查与全库协议锁
    dbshield/p1p2.py          P1/P2、临时 Phi 分组、SME 计数推进
    dbshield/query.py         受限 SQL 计划、过滤与计算
    dbshield/roles.py         角色状态、行加密、受限搜索和索引重建
    dbshield/split.py         Host RPC 服务与代理
    dbshield/pg_backend.py    不透明密文的 PostgreSQL 存储
    primitive/               BRC、CPRF、SME、SCEMM 与密码工具
```

project/ 是实际导入的源码目录。lake/ 负责原始数据及应用层关联；它不保存查询答案。persist.py/multi_persist.py 和 Gramine runtime 分别保存对应角色的认证状态，不能作为冗余模块删除。

## RPC 编码

RPC 是跨进程调用。例如 Enclave 请求 Host 的 apply_updates 操作，split.py 将操作名和不透明密文载荷编码为 JSON 消息。bytes、密文槽位和受限能力转换成可传输的字段，帧头给出格式标记/长度；接收方检查、还原类型，再调用白名单允许的处理函数。

查询时 Host 将候选标识 E 和对应的行密文 R 一起分页交付。Enclave 请求下一页时只发送操作名，Host 在最后一页交付后执行本次所需的重建。

## 状态与并发

Client 可以并发准备请求。Enclave 在全库锁内依次执行 P1/P2、查询和重建。旧公开快照在接收第一条 P1 前拒绝；批次失败后清除本批待处理记录，保留已消耗的序号。提交结果未知时停止服务并拒绝自动重试。

正常停机先等待操作和 Lake 预取结束，再保存 checkpoint。保存失败必须报错；多文件和 PostgreSQL 之间尚无掉电原子恢复保证。P2 无法确认回滚时停止服务，拒绝写出新 checkpoint。

## 测试与资料

- tests/ 有 Q6 和图片两个性能入口，以及输入编码、临时 PostgreSQL 和分阶段计时三个辅助模块。
- benchmarks/ 统一放输入模板、真实来源和这两项的最新结果。
- references/ 保存论文，docs/ 保留架构、输入和 Gramine 说明。
- state/ 是实际数据库；logs/ 是本机运行输出。两者不提交 Git，不可把运行状态当成普通日志自动清除。
