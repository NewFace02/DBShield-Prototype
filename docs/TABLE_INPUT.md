# 自定义模板、文件与 CSV 输入

`manage.py` 是可信 Manager 的命令行入口，使用已有 Gramine Direct worker 和普通 Host 进程。
`--client` 选择 Manager 已持有的客户端能力，不是面向不可信用户的登录认证接口。
不要把 Manager 口令、整个状态目录或本命令的执行权限分发给普通用户。

## 模板

参考 `benchmarks/templates/template.json`：`tables` 声明表名、主键、各列的整数值域，
`clients` 声明用户可访问的表。不同表可有不同列，同名列也可有不同值域。
A 可以拥有 people 和 orders，B 只拥有 orders；同一表的授权用户可访问该表全部记录。

模板描述的是 **DBShield 可查询的元数据**，不是原始文件格式。例如图片可以声明
`id`、`category`、`captured_at`，文档可以声明 `id`、`department`、`year`；各列值域由模板明确指定。
Lake 接收原始字节，不限制扩展名，不解析或转换图片、PDF、压缩包等文件。
一个元数据记录可以关联零个、一个或多个文件，系统自动加入 `lake_row_id`。

当前元数据支持：

- 主键为整数，值域固定 `0..4294967295`；业务主键不替代协议随机 ID。
- 列类型为 `integer`。可用 `"index": "range"` 支持范围和等值查询，或用 `"index": "equality"` 只建等值索引。省略 `index` 时默认 `range`。小数应先按明确单位转换为整数，例如金额分。
- 无筛选条件的查询需要至少一列范围索引。优先使用主键的根节点；主键只做等值时，使用模板中第一列范围索引的根节点。
- `max-min+1` 必须为 2 的幂，这是现有 BRC 实现约束，不是新增论文要求。
- 表名、列名和用户标识使用以字母开头的 ASCII 字母、数字、下划线；`lake_row_id` 为内部保留字段。
- CSV 适配器使用 UTF-8（允许 BOM），首行为列名，顺序可不同，但不能缺列、多列、重复列。
  不接受小数文本、空值、字符串、隐式舍入。所有输入方式的主键须由调用方保证整表唯一；本入口不是去重器，
  不自动查询已有记录或将重复导入解释成安全重试。同一批主键重复由现有摄入接口拒绝。

表结构与授权在初始化时声明，模板加密认证保存，恢复时复用原有配置。
此版本不支持对已有库动态新增表、改列、改值域或新增授权。
LINEITEM 测试也使用这个解析入口，示例见 [lineitem.json](../benchmarks/templates/lineitem.json)。

## Linux 使用

使用已安装项目依赖和 Gramine 的 Python 3.9 环境，在项目目录执行：

```bash
python manage.py init benchmarks/templates/template.json
python manage.py import people --client A --csv benchmarks/templates/people.csv
python manage.py import orders --client A --csv benchmarks/templates/orders.csv
python manage.py query 'SELECT * FROM people' --client A
python manage.py query 'SELECT * FROM people' --client B
```

最后一条应拒绝。默认数据目录是项目的 `state/`，不随当前工作目录改变。
也可先设置 `export DBSHIELD_HOME="$HOME/my-db"`；临时指定其他库时，在子命令前加 `--root 路径`。
旧命令入口已合并到 `manage.py`，原有库使用原数据目录与口令即可恢复，不需要重新建库。

每次输入同一个 Manager 口令；自动化可通过 `DBSHIELD_INPUT_PASSWORD` 环境变量提供，
口令不放在命令行参数。默认 Host 使用内存存储并在命令结束保存已有加密检查点。
PostgreSQL 模式在初始化指定 `--pg-namespace`，并在每次操作设置 `DBSHIELD_PG_DSN`。
Direct 不提供硬件 SGX 隔离；这个入口没有改变此限制。

## 用户端加密上传与解密

新附件可在用户设备上加密。Lake 保存文件密文与收件人的密钥包，DBShield 仍使用 `lake_row_id`
检查用户能否访问关联记录。表权限和文件解密权限分别检查。同一张表里的用户只有被上传者选为收件人，
并持有对应的文件私钥，才能解密原件。文件私钥与 DBShield 的 `k_C` 各自独立。

在用户设备上用 Python 3.10 或更新版本安装 `python -m pip install pyhpke==0.6.5`。
A 和 B 各自在自己的设备执行 `python lake/sealed_file.py keygen A.key > A.pub`
或 `python lake/sealed_file.py keygen B.key > B.pub`，为私钥设独立口令。使用 Windows PowerShell 时可用
`python lake/sealed_file.py keygen A.key | Set-Content -Encoding ascii A.pub` 保存公钥。只交换 `.pub` 公钥，
通过已认证的渠道用 `python lake/sealed_file.py fingerprint B.pub` 等命令核验公钥指纹和身份的绑定。
私钥、私钥口令和原件保留在用户设备。

A 在自己的设备上封装文件。示例使用项目模板中 A 和 B 都有权限的 `orders` 表，记录主键为 `3`。

```bash
python lake/sealed_file.py seal photo.png photo.sealed --private A.key \
  --table orders --record-id 3 --to A=A.pub --to B=B.pub
```

Manager 收到 `photo.sealed` 和符合表模板的 `metadata.json`（示例为 `{"id":3,"amount_cents":1200}`），将密文导入 Lake。

```bash
python manage.py import orders --client A --metadata metadata.json --sealed-file photo.sealed
python manage.py query 'SELECT * FROM orders WHERE id = 3' --client B
python manage.py download orders --client B --sealed --lake-row-id "$LAKE_ROW_ID" \
  --object-id "$OBJECT_ID" --output photo-for-b.sealed
```

`LAKE_ROW_ID` 取自 B 的授权查询结果。`OBJECT_ID` 来自 A 的封装回执，可用导入回执核对。
Manager 只为 B 导出文件密文和 B 的密钥包。B 在自己的设备上使用独立核验过的 A 公钥解密。

```bash
python lake/sealed_file.py open photo-for-b.sealed restored.png --private B.key --user B \
  --sender-public A.pub --table orders --record-id 3 --object-id "$OBJECT_ID"
```

每个文件版本使用随机文件密钥和 AES-256-GCM 分块加密，HPKE 认证模式为每位收件人封装文件密钥。
客户端核验上传者、表、业务记录 ID、对象 ID、版本和密文摘要。包的公开信息包括表名、对象标识、版本、
文件长度、上传公钥指纹和所含密钥包的收件人标识。用于查询的业务列仍由 DBShield 处理。
目前封装从版本 1 开始，适用于单表记录的新附件。旧附件仍按原方式读取，需要在可信设备上另行迁移。
新格式按对象发放密钥，跨表同内容的权限联动和撤权后的换钥尚未实现。已经取得的明文由收件人保管。

## 旧版文件输入与取回

单条元数据存为 JSON，例如 `benchmarks/templates/file-metadata.json` 的 `{"id":3,"age":22}`。
它可以关联一张图片、文档或任意二进制文件；`--file` 可重复：

```bash
python manage.py import people --client A \
  --metadata benchmarks/templates/file-metadata.json --file /data/photo.png --file /data/report.pdf
```

`--file` 的相对路径以运行命令的当前目录为基准。元数据必须符合该表模板，不能手填 `lake_row_id`。
文件扩展名不限，不需要把文件内容转换成 CSV；原始文件名不写入 DBShield 或加密对象路径。

批量输入用 `--records /data/uploads.jsonl`，每行一条记录，例如：

```jsonl
{"metadata":{"id":4,"age":30},"files":["photo.png"]}
{"metadata":{"id":5,"age":25},"files":["report.pdf","raw.custom"]}
```

清单中的相对文件路径以清单所在目录为基准，`files` 可以省略或为空。
JSONL 仅用于描述元数据和路径，不限制被引用文件的内容：

```bash
python manage.py import people --client A \
  --records /data/uploads.jsonl --batch 128
```

这两种文件入口返回每批已完成数量及 `items`：其中 `lake_row_id` 是加密 Lake 引用行号，
`objects[].object_id` 是文件对象标识。按返回值下载（替换下方占位符）：

```bash
python manage.py download people --client A \
  --lake-row-id <行号> --object-id <对象标识> --output /data/recovered.png
```

命令行和 Python 接口都需要 `lake_row_id` 和对象标识。DBShield 按 `lake_row_id` 等值查询，
确认授权行及文件引用后再认证解密并校验摘要，输出文件不覆盖已有文件。
当前下载调用返回完整字节，因此占用与文件大小相应的内存；上传沿用分块文件加密。
Python 接口可直接调用 `Lake.ingest(table, metadata, files, ...)` 或 `batch_ingest`，
`files` 支持路径、字节或可定位的二进制流，不要求使用 JSON/CSV 适配器。
这两个方法通过同一上传入口处理一个批次。

连续批次使用 `Lake.ingest_batches(table, batches, client=client, commit=False)`。
它按顺序返回已提交批次的回执；用 `with contextlib.closing(...) as reports` 消费迭代器，
保证提前退出时先结束预处理线程、清理未提交文件，再执行运行时 checkpoint。

旧入口由可信 Manager 加密和解密文件，复用原有分块认证加密。
如果传入的文件本身已经被外部工具加密，它会作为不透明字节再次用 Lake 加密，下载还原的是原始外部密文，
不会代替外部工具解密。当前存储后端仍是本地加密文件，本次没有新增 S3 或网络上传服务。

## 数据与协议流程

CSV/JSONL 先完整扫描校验（不积累全文件内存），文件路径也先检查存在，再重新读取、默认每 128 条提交一次。
输入元数据和附件在导入期间应保持不变。Lake 先保存附件密文，再把元数据与文件引用存入加密行（`LakeRow2`），
取得行号后才调用现有 Client P1/P2。DBShield 的业务列之外增加 `lake_row_id`，与该原始行对应。
Lake 将本批行密文写入 `blobs/rows.sqlite3`，用一个 SQLite 事务持久化。表标识和行号用于定位，业务列和文件引用保存在认证密文中。
已有的独立行密文文件仍可读取，附件沿用各自的文件加密格式。
命令行导入使用两阶段流水线：一个线程最多提前准备下一批 Lake 文件和引用，主线程顺序提交当前批次。
预处理线程不读取全库计数、不构造 P1；Client 在轮到该批提交时才按现有协议取得公开状态。
每批的 Lake 写入仍先于本批 P1/P2；DBShield 的全库锁、计数更新与每批一次 P2 保持不变。
异常或停止时，等待预处理结束并删除尚未提交批次的新文件；提交结果不确定的当前批次保留文件，不自动重试。
文件归属声明仍保守保留，避免删除权限约束后放宽已有文件的访问；没有增加长期批次缓存或恢复队列。
CSV 适配器保存的是解析后的记录内容，不保留逗号、引号或换行符等文本排版，也不额外保存整份 CSV 附件；
需要逐字节保留整份 CSV 时，可将其作为文件上传并另行提供元数据。
Lake 按表存储，同一表的授权会话可查询其他上传者写入的记录。Lake 查询会校验原始行与 DBShield 返回的业务列一致。
旧 `LakeRow1` 引用行仍可读取，但其历史数据中没有原始记录，不会伪造补出原始行。
查询保留现有结果处理与索引重建，正常退出时保存协议状态和客户端序号。

整份批量输入不是一个原子事务：后续批次失败不会撤销已成功的批次，进度输出中的 `completed` 是本次运行内 P2 已确认数量，尚不代表 checkpoint 已落盘。
通信结果不明时不自动重试。命令使用目录级 Manager 文件锁，避免两个进程同时恢复旧检查点并覆盖状态。
沿用项目已有正常关闭检查点能力，不声称支持掉电事务恢复。

正常完成时，命令在保存并停止成功后向 stderr 输出 `Checkpoint saved; runtime stopped.`；查询、创建和下载的结果在此后输出，导入仍逐批输出进度。保存失败返回非零退出码，不输出该成功提示。
Ctrl+C 或发给 Manager 的 SIGTERM 会等待当前操作/导入批次完成，结束下一批预处理并清理未提交文件，保存后退出（退出码分别为 130/143，表示任务被中断，不代表整份文件已导入）。下一次不会自动重传整份输入，调用者须根据已完成记录安排后续导入。

正常关机前等待保存和停止完成；下次使用相同 `--root` 和原口令，命令会恢复 checkpoint 并启动新的 Gramine Enclave。
应保留整个数据库目录（含 `checkpoint`、`template.bin` 和 Lake 文件），PostgreSQL 模式还要保留原数据库。
API 推荐使用 `DirectRuntime.open(checkpoint=path, ...)`：退出 `with` 或调用 `stop()` 会等待在途 SDK 操作、保存并停止。显式 `stop()` 保存失败会保留进程供修复后重试；`with` 退出保存失败会报错并清理进程。底层 `DirectRuntime(...)` 保留原语义，须使用 `stop(path)` 或显式 `checkpoint(path)` 后再关闭。

## 建库值域

业务主键为 32 位无符号整数；其他列按模板单独声明值域。计数域 L=2^32，每表 c_T 上限为 4,294,967,295，按成功批次递增，不按行数递增。lake_row_id 仍为既有正 63 位随机定位号，协议 r.id 为独立 256 位随机身份，三者用途不同。
修改模板不会迁移已存在库；恢复使用原认证配置。旧版本或不兼容计数域不能靠修改常量直接加载。

保留的两项规模测试见[性能结果](../benchmarks/results/README.md)。
