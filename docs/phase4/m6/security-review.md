# M6 安全审查

范围：M6-A ~ M6-F 全部改动。
基线要求：`security-review` 对照 M6 §14 的 13 条安全要求与 §13 数据库变更限制。

---

## 1. 逐条对照

| # | 要求 | 落实 | 证据 |
| --- | --- | --- | --- |
| 1 | 关联数据只能来自用户拥有/授权的设备 | 数据仅来自本机 `security_event`；无外部数据源 | 无网络出站代码；`correlation_repo` 只读本地表 |
| 2 | 所有关联查询必须经过认证 | 全部注册在 `protected` 路由组 | `routes.rs` 中 `authenticate` 中间件；实测无令牌 401 |
| 3 | 所有 API 保持 loopback | 未改变监听配置 | `config.server.bind` 校验限定 loopback；M6 未触碰 |
| 4 | 不泄露 Token / 密码 / 敏感配置 | 错误体仅 `code`+`message`；日志器只打 `error.code()` | `ApiFailure` 不含 SQL/连接串；实测错误响应无令牌 |
| 5 | 日志必须脱敏 | 关联层不打印 payload | `correlation.rs` 仅 `tracing::warn!(code=...)` |
| 6 | 所有查询参数绑定 | 无字符串拼接用户输入 | 模板中的 `?` 由 `push_bind`/`bind` 提供；单测断言模板不含 `?`/`{}` |
| 7 | 关联分析必须保留原始证据 | 每条关联带 `basis` + `algorithm_version`；时间线条目带 `event_id` | `CorrelationReason`；时间线每项含 `event_id` |
| 8 | 不得将弱关联描述为确定事实 | 等级由依据自动推导；`Weak`/`Unconfirmed` 标注"推测"；前端 `conclusive=false` 强制降级 | `evidence.rs` 单测 + 前端 `evidenceMeta` 单测 |
| 9 | 不得自动执行高风险操作 | 全部端点只读 GET | `required_permission` 仅对 GET 映射；POST/DELETE 返回 None |
| 10 | 不得开发自动网络阻断 | 无相关代码 | `network_block_enabled` 恒 false（未改） |
| 11 | 不得删除原始安全事件 | 无删除 API | 仅测试内以主键清理"测试自建行" |
| 12 | 不得因关联失败改变事件严重程度 | 关联层不写事件 | 只读 SELECT |
| 13 | 不得推断未经验证的攻击者身份 | 无身份/归属字段 | 响应中无 actor/attacker 类字段 |

---

## 2. 权限模型

新增 `Permission::ReadCorrelation`：

- `is_high_risk() == false`（只读）；
- 授予 `Administrator` / `Observer`；**不授予 `Auditor`**；
- 单测 `existing_roles_keep_their_capabilities` 已更新为显式登记（13→14 / 6→7），
  并新增"Auditor 无该权限"的断言，防止能力静默扩张。

路由映射：`("GET", p) if p.starts_with("/api/v1/correlation")`。未列出路径仍默认拒绝。

---

## 3. 输入校验与注入防护

| 输入 | 校验 |
| --- | --- |
| `start` / `end` | RFC3339、微秒对齐、有限年份、`start < end`、跨度 ≤7 天 |
| `after` | `<RFC3339>\|<uuid>`、≤160 字节、必须落在窗口内 |
| `limit` | 1..=100 |
| `pid` | 拒绝 0 与 `u32::MAX` |
| `address`（IP） | 可打印 ASCII、≤64 字节；前端另做 IPv4/IPv6 形态校验 |
| `domain` | 长度 ≤254、非空 label、无前导点、禁止 `%` `\` 与控制字符 |
| `event_time`（事件） | 必填、微秒对齐 |
| 未知 query 字段 | `deny_unknown_fields` → 400 |

DFS/LIKE 转义：域名后缀匹配使用 `escape_like`（转义 `%` `_` `\`），
避免用户输入变成模式匹配。

---

## 4. 数据暴露面

响应中**不包含**：

- 命令行明文（`command_line` 从不出现在关联响应中）；
- 令牌、连接串、SQL、堆栈；
- 网络字节数、流量、地理位置（不虚构）；
- 攻击者身份推断。

响应中包含的敏感度较高字段：

| 字段 | 风险 | 处置 |
| --- | --- | --- |
| `image_path` | 暴露本机安装路径 | 属既有 M5 契约字段，本地只读接口 |
| `process_name` | 进程名 | 同上 |
| `remote_addr` / `query_name` | 用户网络行为 | 本地只读，需 `ReadCorrelation` |
| `reason`（告警） | 可能含域名/IP | 来自检测规则生成，无额外敏感信息 |

---

## 5. 已知安全风险（需用户知悉）

### 5.1 `device_id` 默认不过滤

实体类查询（IP / 域名 / 告警 / 统一时间线）在未显式传 `device_id` 时**不按设备过滤**。

- 理由：本机单机部署下 `device_id` 是安装标识，实测 `device_registry` 为空，
  强制"最近设备"会让真实实体查不到（验证时已踩到）。
- 风险：**多设备部署**下若不传 `device_id`，不同设备的事实会被合并，可能产生跨设备误关联。
- 缓解：多设备场景必须显式传 `device_id`；`api-contracts.md` §7.1 已明确记录。
- 建议：后续若引入多设备，应在 API 层强制 `device_id` 必填。

### 5.2 `conn_id` 未做启动周期隔离

`payload.collector.conn_id` 是内核连接标识，只在同一启动周期内唯一。
未采集 boot id，因此跨重启的相同 `conn_id` 理论上可能被误认为同一连接。
当前实现只在同一查询窗口内使用该依据，降低了误判概率，但**未根治**。

### 5.3 DNS 关联的不可证性

`DNS → 连接` 的等级被硬编码上限为 `Strong`，即使进程实例完全相同。
这是**有意的安全设计**（避免把"IP 相同"误报为"该进程访问了该域名"），
但也意味着该链路永远不能作为独立定案证据。

### 5.4 关联查询对数据库的压力

高负载下（1,560 事件/秒）部分查询会达到 `MAX_EXECUTION_TIME` 并由 API 返回 504/503。
这是**可用性**风险而非安全风险：不会返回错误数据，只会返回超时错误。

---

## 6. 数据库变更限制

**本阶段未执行任何 DDL / 迁移。**

- 未新增表、索引、生成列、分区；
- `migrations/` 目录无变更；
- 未使用 `ALTER TABLE`（审计与验证过程全部只读）。

性能优化全部通过**查询改写**（`FORCE INDEX`、两阶段、类型限定）实现。
若未来需要功能性索引，必须走 §13 技术决策流程（含写放大、在线 DDL、分区兼容性评估）。

---

## 7. 测试数据与真实数据的隔离

- 所有测试写入行都有唯一标记（`dedup_key` 以 `m6:` 开头，或 `source` 为测试专用字符串）；
- 清理按 **主键** 删除并复核归零，不使用宽泛条件；
- 验证用 API 实例为**只读**（采集器关闭），不产生业务数据；
- 清理记录见 `test-artifact-cleanup.md`。

---

## 8. 结论

未发现安全失效。两条需要在部署层面注意的限制（`device_id` 默认不过滤、`conn_id` 无启动周期隔离）
已明确记录，均不影响单机单设备场景的正确性。
