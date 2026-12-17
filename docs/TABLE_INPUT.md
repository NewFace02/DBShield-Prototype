# 自定义模板、文件与 CSV 输入

建库、导入和查询的命令见[项目 README](../README.md#三种启动方式)。

## 模板与 CSV

`tables` 声明表名、主键、列和索引，`clients` 声明各用户可访问的表。表名、列名和用户标识以 ASCII 字母开头，可含数字和下划线。主键值域从 `0` 开始，上限为 `2^n-1`，至多 32 位。例如 `0..65535` 可覆盖 16 位编号。`lake_row_id` 由系统生成。调整结构、值域、索引或表权限时，使用新目录建库。[完整模板与 CSV 示例](../README.md#3-用自定义模板和数据)

| 列类型 | 自定义字段与查询 |
| --- | --- |
| `integer` | 声明 `min`、`max`，且 `max-min+1` 为 2 的幂。 |
| `decimal` | 声明原单位的 `min`、`max` 和 `scale`（1–18）。直接输入 `18.625`，系统按精度校验并精确编码。CLI 用 JSON 字符串返回小数结果。 |
| `text` | 声明 `max_bytes`（1–255 个 UTF-8 字节）。按大小写敏感的等值匹配查询，例如 `station_name = '青岛站'`。字符串里的单引号写成两个单引号。 |

数值列默认使用 `"index": "range"`，支持等值和范围筛选。仅按编号等值定位时可用 `"index": "equality"`。用于返回或聚合的列可用 `"index": "none"`，只随加密行保存。无筛选条件的查询要求表中至少有一列范围索引。

CSV 使用 UTF-8，首行须恰好包含模板中的每个业务列一次。主键须在整表唯一。每批提交后输出 `completed`，整份文件的导入可能分多批完成。遇到结果不明的中断，先核对已提交记录，再续传剩余数据。

## 附件输入与取回

单条记录用 `--metadata metadata.json --file /path/to/file`，可重复指定 `--file`。批量输入用 `--records records.jsonl`，每行的格式如下。清单内的相对路径以清单所在目录为准，`files` 可省略。

```jsonl
{"metadata":{"id":4,"age":30},"files":["photo.png"]}
```

上述入口由可信 Manager 处理文件加解密。下载时提供授权记录的 `lake_row_id` 与导入回执中的 `objects[].object_id`：

```bash
python -B manage.py download people --client A \
  --lake-row-id "$LAKE_ROW_ID" --object-id "$OBJECT_ID" --output recovered.png
```

## 用户端加密附件

用户端使用 Python 3.10+ 并安装 `requirements-client.txt`（`pyhpke==0.6.5`，不要装进服务端的 Python 3.9 环境）。上传者 A 和收件人 B 各自在自己的设备上用 `python lake/sealed_file.py keygen A.key > A.pub` 生成各自的密钥（B 用 `B.key` 和 `B.pub`）。交换公钥并核对指纹，私钥留在各自设备。

以样例 `orders` 表和 `metadata.json` 为例，元数据为 `{"id":3,"amount_cents":1200}`：

```bash
# A 在本地加密
python lake/sealed_file.py seal photo.png photo.sealed --private A.key \
  --table orders --record-id 3 --to A=A.pub --to B=B.pub

# Manager 导入和导出密文
python -B manage.py import orders --client A --metadata metadata.json --sealed-file photo.sealed
python -B manage.py query 'SELECT lake_row_id FROM orders WHERE id = 3' --client B
python -B manage.py download orders --client B --sealed --lake-row-id "$LAKE_ROW_ID" \
  --object-id "$OBJECT_ID" --output photo-for-b.sealed

# B 在本地使用自己的文件私钥解密
python lake/sealed_file.py open photo-for-b.sealed restored.png --private B.key --user B \
  --sender-public A.pub --table orders --record-id 3 --object-id "$OBJECT_ID"
```

`LAKE_ROW_ID` 取自查询，`OBJECT_ID` 取自封装或导入回执。下载同时要求记录授权及对应收件人密钥包。当前客户端封装适用于单表的新附件。
