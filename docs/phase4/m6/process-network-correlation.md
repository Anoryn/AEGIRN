# M6-C 进程与网络连接关联

提交：`98913ea`（归因逻辑）、`ebeb63f`（数据访问）、`47308fd`（索引修正）、`9eb58aa`（API）

---

## 1. 先看数据现实（决定了整个模块的形态）

真实库实测（`data-model-audit.md` §3.3）：

| 指标 | 实测 | 含义 |
| --- | --- | --- |
| `network` 事件总数 | 66,082 | 样本充足 |
| `process_instance_id IS NOT NULL` | **46（0.07%）** | InstanceId 精确关联几乎不可用 |
| `payload.pid IS NOT NULL` | 66,013（99.9%） | PID 是唯一可用的进程线索 |
| `collector.conn_id IS NOT NULL` | 66,012（99.9%） | 同一连接实例的强依据 |
| `collector.attribution = unmatched` | 66,012 | 采集器在事件发生时**未匹配到**存活实例 |

**结论**：M6-C 不能用 InstanceId 建立关联——不是查询写法问题，是**没有数据**。
因此本模块的核心不是"如何关联"，而是"如何在不充足的数据上诚实表达关联强度"。

---

## 2. 功能目标（全部已实现）

1. 哪个进程实例产生了网络事件；
2. 展示本地地址、远端地址、端口、协议；
3. 连接时间与对应原始事件；
4. 进程详情中展示网络连接（`links` 中的 `network_remote_ip`）；
5. 网络事件详情中展示关联进程（`GET /correlation/events/{id}`）；
6. 支持从进程跳转到网络事件（时间线中 `event_id` 直达原始事件详情）；
7. 支持按远端 IP 搜索（`GET /correlation/ip/{address}`）；
8. 支持按端口与协议筛选（`summary.remote_ports` / `summary.protocols` + 既有 `network/events` 过滤）；
9. 展示关联证据等级。

---

## 3. 关联优先级（严格按 M6 规范）

| 优先级 | 依据 | 实现 | 最高等级 |
| --- | --- | --- | --- |
| 1 | `process_instance_id` 精确匹配 | `attribute_by_instance_id` | **Exact** |
| 2 | `device_id` + `pid` + 存活时间窗 | `attribute_by_pid` | **Strong**（三依据） |
| 3 | 同设备同 PID 但存在时间重叠实例 | `Attribution::Ambiguous` | **Weak**（不选定） |
| 4 | 无法确认 | `Attribution::Unattributable` | **Unconfirmed**（不入结果） |

`attribution` 枚举直接暴露给 API：`exact` / `attributed` / `ambiguous` / `unattributable`。

### 3.1 为什么 PID + 时间窗能到 Strong，而不是 Weak

`attribute_by_pid` 要求同时成立三个**独立**事实：

1. `same_device`（事件与实例同设备）
2. `same_pid`（PID 相同）
3. `within_process_lifetime`（事件时间落在实例存活窗口内）

依据组合规则：≥2 个依据且含 Strong 级 → `Strong`。三者缺一即降级。
PID 单独匹配（`same_pid` only）在类型层面被限制为 `Weak`，与实测 PID 复用
（单 PID 48h 内 26 个实例）直接对应。

### 3.2 `unmatched` 是负证据

`CollectorAttribution::Unmatched` 不提供任何提升等级的依据（`basis()` 返回 `None`），
但会在 API 的 `gaps` 中显式呈现 `collector_unmatched`：
"采集器在该时刻未匹配到存活进程实例"。这比显示"未知进程"更准确。

---

## 4. 重要限制的落地方式

| 规范要求 | 实现 |
| --- | --- |
| UDP 数据报不得解释为完整连接 | 不做连接生命周期推断；`state` 原样透传，不合成 `end_time` |
| 同一五元组不得永久视为同一连接 | `same_tuple` 依据上限 `Weak`；真正的连接身份用 `conn_id`（`same_connection_id` → Strong） |
| 必须考虑连接 ID 与时间 | `conn_id` + 事件时间双重约束 |
| 不得将 PID 单独作为依据 | 类型层面：`SamePid.max_level_alone() == Weak` |
| 不得虚构字节数/流量/地理位置 | 接口不返回任何字节数、流量、地理位置字段 |
| 不得解密 TLS | 不实现，无相关代码路径 |
| 不得开发主动阻断 | 不实现，`network_block_enabled` 恒为 false |

---

## 5. 数据字段

| 字段 | 来源 | 备注 |
| --- | --- | --- |
| `protocol` | `payload.protocol` | 原样，不归一化大小写以外的内容 |
| `local_addr` / `local_port` | `payload.*` | IPv6 原样保留 |
| `remote_addr` / `remote_port` | `payload.*` | 关联 IP 的唯一来源 |
| `direction` / `state` | `payload.*` | 原样透传 |
| `pid` | `payload.pid` | 仅辅助 |
| `conn_id` | `payload.collector.conn_id` | 十六进制字符串，仅在同一启动周期有意义 |
| `collector.attribution` | `payload.collector.attribution` | `live_instance` / `recent_exit` / `unmatched` |

`TimelineRow` 额外携带 `pid` / `remote_port` / `protocol`，使实体调查包**一次查询**
即可拿到关联要素，避免为统计再发一次 SQL。

---

## 6. 测试

```bash
cargo test -p usp-correlation --lib     # attribution::* 用例
cargo test -p usp-storage --lib         # 真实 MySQL 用例
```

| 用例 | 断言 |
| --- | --- |
| 实例标识匹配 | `Exact`，`conclusive=true` |
| PID + 设备 + 时间窗 | `Strong`，`conclusive=true` |
| 同 PID 实例时间重叠 | `Weak` + `Ambiguous`，不建立正式归属 |
| 事件时间在存活窗之外 | `Unconfirmed` |
| 缺 PID / 设备不符 / PID 不符 | `Unconfirmed` |
| 实例缺创建时间 | `Unconfirmed`（无时间窗即无判定） |
| `unmatched` 归因 | `is_attributed() == false`，不提升等级 |
| TCP 事件按 PID 收窄 | 真实库返回 1 条，`pid`/`remote_addr` 精确匹配 |
| `without_instance` 过滤 | 只返回未携带实例标识的事件，避免与精确关联重复 |

真实 MySQL 用例（`m6_mysql_tests.rs`）：插入带 `pid=9002`、`conn_id=0x1234`、
`attribution=unmatched`、**无实例标识**的网络事件，验证
`event_facts` 取回 `pid/conn_id/attribution` 且 `process_instance_id` 为 NULL——
即"与真实数据一致的形态"。

---

## 7. 性能

| 查询 | 实测 |
| --- | --- |
| 实例 + 类型过滤（`idx_process`） | 0 ms |
| 按 `remote_addr` 反查（15 分钟窗） | 3–4 ms |
| 按 `remote_addr` 反查（1 小时窗，高负载） | 3–6 s（受库写入压力影响，见下） |

**环境事实**：验证期间主服务以 ≈1,560 事件/秒持续写入（累计 470 万条持久化），
库处于高 I/O 压力。同一查询在低负载时为毫秒级。API 层以并发 + 查询截止时间兜底，
超时返回 `E_QUERY_TIMEOUT`（504），不会挂起请求。

---

## 8. 已知问题

1. 网络事件无实例归因（0.07%），绝大多数关联只能到 `Strong`/`Weak`，
   前端必须逐条标注，不能统一显示"已关联进程"。
2. `conn_id` 只在同一启动周期唯一；跨重启的 `conn_id` 相同不代表同一连接。
   当前实现未做启动周期隔离（无 boot id 采集），因此 `same_connection_id` 只在
   同一查询窗口内使用。**这是一条需要后续补采 boot id 才能根治的限制。**
3. 按远端 IP 反查在 1 小时以上窗口、高写入压力下会明显变慢（无索引）。
