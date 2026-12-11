# M3-F：`/api/v1/events` 网络与 DNS 查询验证

日期：2026-12-11
代码：`backend/crates/app-api/src/events.rs`、`app-api/src/event_detail.rs`、
`storage/src/repositories/event_repo.rs`（`NetworkEventFilter`、`page_with_network`）

---

## 1. 新增筛选参数（复用既有端点，不新增 API）

| 参数 | 映射的载荷键 | SQL 形态 | 说明 |
| --- | --- | --- | --- |
| `protocol` | `$.protocol` | `LOWER(JSON_UNQUOTE(...)) = LOWER(?)` | 大小写不敏感 |
| `local_address` | `$.local_addr` | 同上 | 参数名对齐接口口径，JSON 键保持存储原名 |
| `remote_address` | `$.remote_addr` | 同上 | 同上 |
| `remote_port` | `$.remote_port` | `JSON_UNQUOTE(...) = ?` | 精确匹配（数值文本） |
| `pid` | `$.pid` | `= ?`（既有实现 `payload_pid`） | 网络/DNS 载荷已补 `pid` 字段 |
| `process_instance_id` | 列 `process_instance_id` | `= ?`（既有） | 归因成功时才有 |
| `dns_query_name` | `$.query_name` | `LOWER(...) = LOWER(?)` **或** `LIKE LOWER('%.'||?)` | 等值 + 后缀，**禁止 `%x%`** |
| `dns_query_type` | `$.query_type` | `LOWER(...) = LOWER(?)` | `A`/`AAAA`/… |
| `query_status` | `$.query_status` | `LOWER(...) = LOWER(?)` | 四态之一 |
| `start` / `end` | 列 `event_time` | 既有窗口过滤 | 复用，不重复定义 |

参数校验（`NetworkEventFilter::validate`）：

- 地址 ≤ 64 字节、DNS 名 ≤ 254 字节（超长直接 `InvalidInput`，不进入 SQL）；
- **网络维度与 DNS 维度不能混用**（同时给出 → `InvalidInput`）；
- 未给 `event_type` 时按维度**自动收窄**（网络参数 → `event_type='network'`；
  DNS 参数 → `event_type='dns'`）；给出冲突类型 → `InvalidInput`。

---

## 2. 为什么只做后缀匹配

`dns_query_name` 若用 `LIKE '%example%'` 会导致：

1. 无法使用任何索引，强制全表扫描；
2. 用户输入 `%`/`_` 时产生不可控的通配（即使转义，语义也是"任意包含"）。

因此只支持**等值**与**后缀**（`a.example.com` 能被 `example.com` 命中），
这正是"按域名查子域"的实际需求。`escape_like` 对 `%`、`_`、`\` 做转义，
单测用含下划线的域名验证不会被当通配符。

---

## 3. 防护措施（复用既有能力）

| 措施 | 实现 |
| --- | --- |
| 分页上限 | `limit ∈ 1..=100`，超出直接 `InvalidInput` |
| 查询窗口上限 | `start < end` 且跨度 ≤ 7 天 |
| 语句级超时 | `SELECT /*+ MAX_EXECUTION_TIME(750) */`（750 ms，由 MySQL 强制中断） |
| 权限 | 复用既有 RBAC 中间件，未新增角色 |
| 错误码 | 复用 `InvalidInput`，未新增枚举值 |
| 追踪 | `request_id` 贯穿，日志与响应一致 |

---

## 4. 索引评估（结论：本期不迁移）

`0002_event_query_indexes.sql` 已有 `(event_time, event_id)`、`(device_id, event_time, event_id)`、
`(event_type, event_time)`。网络/DNS 查询都先收窄到 `event_type + event_time` 窗口，再对 JSON
字段做等值/后缀过滤，因此**主索引可用**，JSON 过滤只作用于窗口内的少量行。

实测 EXPLAIN（`usp-storage` 测试断言，真连 `127.0.0.1:3306/usp`）：

- `type` ≠ `ALL`（未全表扫描）；
- `key = idx_type_time`（走事件类型+时间索引）。

未新增 `remote_address`/`dns_query_name` 的表达式索引：本期数据量不足以证明收益，
且任务书要求不得擅自迁移。是否加 `((CAST(payload->>'$.remote_addr' AS CHAR)))` 类函数索引，
留待真实数据量评估后单独提案（记录在此，避免以后重复论证）。

---

## 5. 详情白名单与脱敏

`event_detail.rs` 对 `network`/`dns` 事件放行：地址、端口、协议、方向、状态、
`query_name`、`query_type`、`query_status`、`answer_ips`（**最多 16 条**）、
`attribution`、`completeness`。

**不放行**：`collector` 内部字段全量（只按白名单逐项取）、任何原始字节/负载字段
（实现中不存在此类字段）。注意 `query_type` 白名单区分大小写，采集侧写入的是大写助记符
（`A`/`AAAA`），未识别类型写十进制文本。

---

## 6. 验证结果

| 项 | 结果 |
| --- | --- |
| `cargo test -p usp-storage -p usp-app-api` | **90 通过 / 0 失败**（app-api 28 项、storage 62 项；单测耗时 0.05–0.74 s） |
| 网络 `remote_address`+`protocol` 命中 | 通过（真连 MySQL） |
| `dns_query_name` 后缀命中子域 | 通过 |
| 下划线/百分号转义 | 通过（不被当通配符） |
| 只传网络参数 → 自动 `event_type='network'` | 通过（不返回 dns 行） |
| 网络+DNS 混传 → `InvalidInput` | 通过 |
| EXPLAIN 断言 | 通过（`key=idx_type_time`、`type≠ALL`） |

**未验证**：真实大规模数据下的响应时间（当期表内数据量小）、`pid` 过滤对无 `pid` 的历史
网络行（M3 之前写入的行没有该字段，会落空，属预期）。
