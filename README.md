# 录像环形缓存服务 (recorder ring buffer)

单路录像的片段环形缓存。录像机按连续编号上传等大的片段；值班员可以从已录编号起
**保留**一段区间，区间终点可以还没录到。保留期间，区间内的片段不会被新录像覆盖；
片段到齐后凭保留编号取回原始字节。

## 运行

```bash
docker compose up --build
```

服务监听 `http://localhost:8000`，录像数据保存在命名卷 `recorder-data` 上，
容器重建后已存片段和未撤销的保留依然有效。

可配置项（compose 环境变量，或本地直接运行时用环境变量）：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SLOT_COUNT` | `12` | 本地槽位数，即最多同时保存多少个片段 |
| `MAX_SEGMENT_BYTES` | `0` | 单片段大小上限（字节），`0` 表示不限制 |
| `DATA_DIR` | `/data` | 数据目录（片段文件 + 目录库） |
| `PORT` | `8000` | 宿主机/容器监听端口 |

本地不用容器：

```bash
python -m pip install -r requirements.txt
DATA_DIR=./data SLOT_COUNT=12 python -m app
```

## 核心规则

* **槽位即容量。** 一个槽位保存一个片段。缓存满后，新片段只能覆盖“最早的未保留
  片段”；若所有槽位都被保留，上传返回 `507 buffer_full`。
* **保留区间按编号闭区间 `[start, end]` 计。** `start` 必须是**当前仍在缓存中**的
  片段编号（已录编号）；`end` 可以大于已录编号——这些尚未到达的编号同样占用容量。
* **拒绝条件**（受理申请时）：
  * `start` 尚未录到 → `409 start_not_recorded`；
  * `start` 或区间内某个编号已被覆盖 → `409 start_overwritten` /
    `409 range_overwritten`（在请求里返回 `missing` 列表）；
  * 计入本次申请后，所有生效保留所覆盖的**不同片段编号**（含尚未到达的）超过槽位数
    → `409 capacity_exceeded`。重叠的保留共享片段，只算一次。
* **受理不会提前删除任何片段。** 只有新片段到达且缓存已满时，才会覆盖最早的未保留
  片段。
* **撤销（删除）一笔保留**只移除这一笔；被多笔保留共用的片段继续受其它保留保护。
* **并发安全。** 写入、申请和撤销都在同一把 SQLite 写事务锁内完成，任何时刻的
  状态都是自洽的。
* **重启有效。** 片段文件与保留记录（SQLite，WAL）都在数据卷上；重启后自动对账——
  中断的上传被丢弃，孤立文件被清除，缺失/长度不符的片段从目录中剔除。数据库损坏时
  移到 `recovery/` 保留，不会删除。

## HTTP API

片段为不透明字节，服务不解释其内容。

### 上传片段（录像机）

```http
PUT /segments/{number}?sha256={hex}
```

请求体即片段原始字节。可选 `sha256` 查询参数用于校验。
同一编号、相同内容重复上传是幂等的（`200`，`duplicate: true`）；内容不同则
`409 segment_conflict`。编号早于当前窗口（已被覆盖）→ `409 segment_already_overwritten`。

成功响应：

```json
{
  "number": 42,
  "size": 1048576,
  "sha256": "…",
  "duplicate": false,
  "evicted": [37],
  "first_segment": 38,
  "last_segment": 42,
  "used_slots": 12,
  "slot_count": 12
}
```

### 查看缓存

```http
GET /segments
GET /status
```

### 申请保留

```http
POST /holds
{"start": 40, "end": 47}
```

`201` 时返回保留编号及进度：

```json
{
  "id": "h_…",
  "start": 40,
  "end": 47,
  "size": 8,
  "retained": 3,
  "pending": 5,
  "missing": [],
  "complete": false,
  "required_segments": 8,
  "retained_ranges": [[40, 47]],
  "slot_count": 12
}
```

`retained` 是已到达的片段数，`pending` 是还未录到的数量，`missing` 只会在区间内
已有片段被覆盖时非空（正常情况下受理时为空）。`Location` 头指向
`/holds/{id}`。

### 其它保留操作

```http
GET    /holds             # 列出所有生效保留
GET    /holds/{id}        # 查询单个保留及进度
DELETE /holds/{id}        # 撤销保留（204）；未知编号 404
```

### 取回片段

```http
GET /holds/{id}/segments            # 列出该保留中已到达的片段编号
GET /holds/{id}/segments/{number}   # 取回原始字节
```

只有编号落在该保留区间内才可取回：
* 片段尚未到达 → `404 segment_not_found`；
* 编号不在本保留区间内 → `403 not_in_hold`；
* 保留不存在 → `404 hold_not_found`。

响应体为原始片段字节，附带 `X-Segment-Sha256` 与 `X-Segment-Number` 头，
可用 `sha256` 校验。片段到齐（`complete: true`）后逐段取回即可。

### 错误格式

所有错误均为 JSON，含稳定机器码：

```json
{"error": "capacity_exceeded", "message": "…", "required_segments": 13, "slot_count": 12}
```

| HTTP | `error` | 含义 |
| --- | --- | --- |
| 409 | `start_not_recorded` | 起点尚未录到 |
| 409 | `start_overwritten` | 起点已被覆盖 |
| 409 | `range_overwritten` | 区间内有编号已被覆盖（附 `missing`） |
| 409 | `capacity_exceeded` | 保留所需不同片段数超槽位 |
| 409 | `segment_conflict` | 同编号已存在不同内容 |
| 409 | `segment_already_overwritten` | 录像机回退到窗口之前的编号 |
| 507 | `buffer_full` | 所有槽位都被保留，新片段无处存放 |
| 422 | `invalid_range` / `checksum_mismatch` / `empty_segment` / `segment_too_large` | 请求本身有问题 |

## 数据布局

```
$DATA_DIR/
  segments/<number>.seg     每个片段一个文件，编号即文件名
  tmp/                      上传中的临时文件，启动时清空
  ringbuf.sqlite3           片段目录 + 保留记录（WAL）
  recovery/                 损坏的数据库被移到这里，便于人工找回
```

上传先完整写入临时文件并 fsync，再重命名进 `segments/`、提交目录事务；被淘汰的文件
在事务提交后才删除。因此异常断电最多留下一个孤儿文件（启动时清除），不会出现指向
半截数据的目录记录。

## 测试

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

`tests/` 覆盖上传/覆盖/满槽拒收、保留受理与各类拒绝、撤销后共用片段继续受保护、
到齐后取回、重启恢复，以及多线程下写入与申请/撤销的并发不变量。
