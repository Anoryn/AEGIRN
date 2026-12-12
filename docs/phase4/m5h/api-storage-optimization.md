# 风险事件过滤条件下推存储层（M5-H-A）

日期：2026-12-12  
范围：阶段 4 / M5-H-A。将 `GET /api/v1/risk-events` 的 `rule_id` / `ip` / `domain` 过滤从 API 应用层下推到 `usp-storage` 的参数化 SQL，同时保持返回结果、分页、排序与时间窗语义不变。

---

## 1. 现状审计

下推前（M5-E）的列表路径：

1. `app-api/src/risk_events.rs::build_window` 构造 `EventWindow`（`event_type=alert`、时间窗、`severity`、`process_instance_id`、keyset、`limit+1`）；
2. `EventRepository::page` 只按上述列条件取回**候选行摘要**；
3. 对每个候选行再按复合主键调用 `EventRepository::detail`，重复读取 payload；
4. 反序列化 `RiskEventPayload` 后由 `matches_payload` / `json_contains` 在应用层过滤 `rule_id` / `ip` / `domain`；
5. 过滤后截断到 `limit`，再生成 `next_cursor`。

问题：

- 每个候选行一次额外 `detail` 查询（N+1），且 `rule_id` / `ip` / `domain` 在应用层逐条判断；
- 时间窗上限 7 天时可能加载大量候选行后才被过滤掉；
- 分页结果可能因应用层过滤而“变稀”，游标需额外回退逻辑。

约束：只用既有 `security_event` 表与既有索引（`0001_init.sql` / `0002_event_query_indexes.sql`），不新增索引、不迁移、不改 schema、不改依赖方向、不触碰 `collector-windows`。

---

## 2. 下推方案

新增只读仓储 `backend/crates/storage/src/repositories/risk_repo.rs`：

- `RiskEventFilter`：`start/end`、`rule_id`、`severity`、`process_instance_id`、`ip`、`domain`、`order`、`limit`、`after`；
- `RiskEventRepository::page(db, filter) -> Vec<RiskEventRow>`：返回 `limit+1` 行，行内含摘要列与受 65KB 上限保护的 payload；
- 新建 `RiskEventRow`（`event_id/device_id/event_time/source/process_instance_id/severity/payload`），通过 `payload_json()` 暴露 JSON，避免把 `sqlx` 类型泄漏到 API 层。

`app-api/src/risk_events.rs` 改为：

1. `build_filter` 生成 `RiskEventFilter`；
2. 一次下推查询取回 `limit+1` 行；
3. 反序列化 `RiskEventPayload`；
4. 仅对 `ip` / `domain` 做一次精确校验（见 §3），其余维度不再逐条判断；
5. `has_more = rows.len() > limit`，截断后取最后一条实际返回行生成 `next_cursor`；若整页 payload 均不可用则回退到最后一条候选行，保持旧行为不会游标停滞。

SQL 形态（示意，全部 `?` 为绑定参数）：

```sql
SELECT /*+ MAX_EXECUTION_TIME(750) */ <summary columns>, <capped payload>
FROM security_event
WHERE event_type = ? AND event_time >= ? AND event_time < ?
  [AND severity = ?]
  [AND process_instance_id = ?]
  [AND CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS BINARY) = CAST(? AS BINARY)]
  [AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', ?) IS NOT NULL]
  [AND ... domain ...]
  [AND (event_time < ? OR (event_time = ? AND event_id < ?))]
ORDER BY event_time DESC, event_id DESC
LIMIT ?   -- limit + 1
```

---

## 3. 字段可下推性

| 条件 | 下推情况 | 实现与理由 |
| --- | --- | --- |
| `event_type='alert'` | 完全下推 | 固定绑定 `'alert'`，命中 `idx_type_time` |
| `from` / `to` | 完全下推 | `event_time >= ? AND event_time < ?`，限定在既有分区/索引范围内 |
| `level` | 完全下推 | 映射 `Severity` 1..4，`severity = ?`；`severity` 是模型契约中 `risk_level` 的写库投影 |
| `process_instance_id` | 完全下推 | `process_instance_id = ?`（`idx_process` 可用） |
| `rule_id` | 完全下推 | `CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.rule_id')) AS BINARY) = CAST(? AS BINARY)`；二进制比较保留旧的区分大小写精确语义，避免 `utf8mb4_0900_ai_ci` 折叠大小写 |
| `ip` | **粗筛下推 + 精确复核** | SQL 用 `JSON_SEARCH(LOWER(CAST(payload AS CHAR)), 'one', '%escaped%')` 在 payload 全部字符串叶子上做大小写不敏感的包含搜索；反序列化后仍按旧 `json_contains` 做等值精确判定 |
| `domain` | **粗筛下推 + 精确复核** | 同上；精确判定为等值或 `.<suffix>` 子域后缀，忽略大小写与末尾点 |
| `limit` / `after` | 完全下推 | `LIMIT ? = limit+1`；`(event_time,event_id)` keyset 与排序方向一致 |

### 为什么 ip/domain 保留一次应用层精确复核

实测 MySQL `JSON_SEARCH` **区分大小写**（探针：原样搜索 `ABC.Example.COM.` 对 `%abc.example.com%` 返回 `NULL`，`LOWER(...)` 后返回 `$[0]`），且旧 `json_contains` 的语义包含：

- 递归遍历 payload 全部字符串叶子（`target_ips`、`sample_domains`、`domain`、`answer_ip` 等真实规则键都覆盖）；
- 忽略 ASCII 大小写；
- 去除末尾点后比较；
- 域名额外做子域后缀匹配。

MySQL 无法在不新增函数索引/不改 schema 的前提下用一条可索引谓词精确表达上述规则。因此 SQL 只做**必然覆盖旧匹配集合的粗筛**（大小写折叠 + 转义通配符 + 包含匹配），由应用层在**已被索引用 SQL 收窄后的少量行**上做一次精确判定。这样：

- 不再出现“先加载大量候选行、再逐条应用层过滤”；
- 返回结果与旧 `matches_payload` 完全一致；
- 不新增 JSON 索引，符合“只读、不加索引”的硬约束。

`rule_id` / `severity` / 时间窗 / 进程实例没有保留任何应用层过滤。

---

## 4. SQL 注入防护

1. 所有用户输入、时间、游标、limit 均通过 `QueryBuilder::push_bind` 绑定；SQL 文本只由静态片段与 `?` 组成。
2. SQL 侧 `LIKE` / `JSON_SEARCH` 模式中的 `%`、`_`、`\` 先经 `escape_like` 转义，避免用户输入成为通配符。
3. `domain` 在 API 与仓储两层都拒绝 `%` / `\`、空 label、前导点与超长值；`rule_id` / `ip` 限制为可打印 ASCII 且 ≤256 字节。
4. 单元测试断言生成的 SQL 含 `event_type = ?`、`JSON_SEARCH`、`$.rule_id`，且**不包含**输入字面量（`'OR'1'='1`、`OR 1=1`），`?` 数量 ≥10。
5. 集成测试插入一条 `rule_id` 恰为 `'OR'1'='1` 的 fixture：查询该字符串只返回这一条，不会放大为全部行；带空格的 `' OR 1=1--` 在参数校验阶段返回 400，绝不进入 SQL。

---

## 5. 索引与查询计划证据

未新增索引、未执行迁移；依赖 `0001_init.sql` 的 `idx_type_time(event_type,event_time)`、`idx_severity_time(severity,event_time)`、`idx_event_time_id(event_time,event_id)`。

真实 MySQL `EXPLAIN`（`app-api/tests/risk_events_filter.rs::mysql_pushdown_plan_uses_type_time_index`）：

| 查询形态 | `type` | `key` | 结论 |
| --- | --- | --- | --- |
| alert + 时间窗 + rule_id + ip + domain（无 severity） | `range` | `idx_type_time` | 命中类型/时间索引，无 `ALL` |
| 同上 + `severity = 3` | `range` | `idx_severity_time` | 优化器选择等价的 severity 时间索引，仍为范围扫描，无 `ALL` |

测试断言 `type != 'ALL'`，且 `key` 必须属于 `idx_type_time / idx_severity_time / idx_event_time_id`；无 severity 场景进一步断言必须为 `idx_type_time`。

---

## 6. 结果一致性验证

`backend/crates/app-api/tests/risk_events_filter.rs` 内置了一份**逐字复刻旧 `json_contains` / `matches_payload` 的参考实现**，用同一批 fixture 对比 API 返回的 `event_id` 序列（降序）：

- 无过滤、`rule_id`、`level`（high/low）、`process_instance_id`（两个进程）、`ip`（两组）、`domain`（`example.com` / `EXAMPLE.com.` / `a.example.com`）、四条件组合，共 12 组，全部与参考实现一致；
- keyset `limit=2` 连续三页覆盖全部 5 条风险 alert，无重复、无遗漏，噪声 `network` 行与旧版非风险 payload 的 alert 均不出现；
- fixture 覆盖 `target_ips`、`domains`、`sample_domains` 三类 evidence 键，验证真实规则证据结构可用；
- 测试结束按精确 `event_id` 删除全部 fixture 并断言归零；同时启动时按本测试专属 `source` + 最近 15 分钟窗口清理中断运行遗留行（命中 `event_time` 索引，不触碰其它数据）。

---

## 7. 真实 MySQL 与 15 秒合规

环境：`USP_M9_DATABASE_URL` 指向本机已验证的 MySQL（与 `USP_DATABASE_URL` 相同）。编译单独完成，执行命令均用 `timeout 15s` 包裹：

| 命令 | 结果 | 耗时 |
| --- | --- | --- |
| `timeout 15s cargo test -p usp-app-api --test risk_events_filter` | 2 passed, 0 failed（真实 MySQL，非 SKIP） | 0.09s |
| `timeout 15s cargo test -p usp-app-api --test risk_events_api` | 5 passed, 0 failed（含真实 MySQL） | 0.06s |
| `timeout 15s cargo test -p usp-app-api --lib` | 36 passed, 0 failed | 0.01s |
| `timeout 15s cargo test -p usp-storage --lib risk_repo` | 4 passed, 0 failed（含 JSON_SEARCH 探针） | 0.01s |

未设置 `USP_M9_DATABASE_URL` 时，两个 MySQL 用例打印 `SKIP` 并立即返回，不伪造通过。

---

## 8. 限制与说明

1. `severity` 列是 `risk_level` 的写库投影（low=1/medium=2/high=3/critical=4）。若存在历史 alert 的 `severity` 与 payload `risk_level` 不一致，列表按 `severity` 过滤；风险事件由统一检测路径写入，该假设与模型契约一致。
2. `ip` / `domain` 的 SQL 粗筛无法使用 JSON 索引（本期禁止新增索引），成本与时间窗内 alert 行数成正比；但数据不再整行回传应用层逐条过滤，且索引已把范围收窄到 `event_type='alert'` + ≤7 天。
3. `JSON_SEARCH` 采用 `LOWER(CAST(payload AS CHAR))` 折叠大小写，只对 ASCII 过滤值有意义；`ip` / `domain` 校验已限制为可打印 ASCII。
4. 超过 65KB 的 payload 仍按“载荷不可用”跳过，与详情端点 `MAX_EXECUTION_TIME(750)` + 65KB 上限一致。
5. 查询仍受 API 层并发闸门与 2 秒 deadline、SQL `MAX_EXECUTION_TIME(750)` 约束。

---

## 9. 允许提交的文件清单

- `backend/crates/storage/src/repositories/risk_repo.rs`（新增）
- `backend/crates/storage/src/repositories/mod.rs`（新增模块与导出）
- `backend/crates/app-api/src/risk_events.rs`（列表改为下推查询；移除 `matches_payload`，保留 ip/domain 精确复核）
- `backend/crates/app-api/tests/risk_events_filter.rs`（新增：下推正确性、等价性、注入、keyset、EXPLAIN、真实 MySQL、自清理）
- `docs/phase4/m5h/api-storage-optimization.md`（本报告）

未修改：`Cargo.toml` / 迁移 / schema / 索引 / `collector-windows` / detection / auth / frontend / 其它 docs；未执行任何 git 写操作。
