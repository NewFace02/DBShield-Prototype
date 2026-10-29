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

编码不等于加密，也不会自动提供远程证明。实际行与索引已按协议加密；受限能力按协议发送。RPC 不能把 Enclave 私钥或完整能力放入 Host 请求。Host 的 search_blocks 等方法仍由字符串 RPC 分发使用，不能仅凭普通函数引用为零删除。

## 状态与并发

四个 Client 可以并发准备和提交请求；Enclave 在全库锁内顺序执行涉及 ct_DB/cr、可信计数及重建的操作。旧公开快照只在任何 P1 被接受前拒绝并重构，提交结果未知不自动重试。

正常停机先等待操作和 Lake 预取结束，再保存 checkpoint。保存失败必须报错；多文件和 PostgreSQL 之间尚无掉电原子恢复保证。P2 无法确认回滚时停止服务，拒绝写出新 checkpoint。

## 测试与资料

- tests/ 只保留行、图片两个性能入口和四个必要辅助模块。
- benchmarks/ 统一放输入模板、真实来源和这两项的历史结果。
- references/ 保存论文，docs/ 保留架构、输入、Gramine 和协议对应说明。
- state/ 是实际数据库；logs/ 是本机运行输出。两者不提交 Git，不可把运行状态当成普通日志自动清除。

本次 roles.py 仅删除确认没有现用调用的诊断接口、兼容别名和旧测试用方法；保留的方法 AST 不变，协议公式与 checkpoint 格式不改。
