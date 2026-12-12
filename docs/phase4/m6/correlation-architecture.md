# 阶段 4 / M6 关联架构总览

日期：2026-12-12
范围：M6-A ~ M6-F 的架构决策、分层职责与证据模型落地方式。

---

## 1. 一句话架构

> **关联是在查询时计算的，不在采集时产生的。**

`security_event` 是唯一事实来源；关联关系由 `usp-correlation`（纯逻辑）+ `usp-storage`（只读 SQL）
在每次请求内即时推导，**不落库、不缓存、不写采集热路径**。

---

## 2. 分层与职责

| 层 | 位置 | 职责 | 明确不做 |
| --- | --- | --- | --- |
| 证据语义 | `crates/correlation` | 证据等级、关联类型、关联依据、时间窗策略、谱系与归因判定 | 不做 IO、不依赖 storage、不缓存 |
| 数据访问 | `crates/storage::repositories::correlation_repo` | 只读 SQL、结构化投影、keyset 分页 | 不做证据判定、不返回"是否相关"的结论 |
| 协议 | `crates/app-api::correlation` | 参数校验、RBAC、错误码、DTO 组装、缺口呈现 | 不直接访问 SQLx、不提升证据等级 |
| 展示 | `frontend/src/features/investigation` | 状态机、证据标签、关系图、时间线 | 不补全关系、不生成模拟数据 |

依赖方向严格单向：`app-api → correlation + storage`，`storage` 不依赖 `correlation`（SQL 只认列）。
证据判定只在 `correlation` 内发生一次，下游只读结果。

---

## 3. 关联路径（全部有数据依据）

```
                    ┌──────────────┐
                    │   Alert      │  ← 仅通过 payload.source_event_ids 显式引用
                    └──────┬───────┘
                           │ event_id (Exact)
                           ▼
  Process Instance ──────► Event (process/network/dns)
     ▲   ▲                        │
     │   │ parent_pid + 时间窗     │ remote_addr
     │   └────────────► Process    ▼
     │                    Instance  IP ──◄── DNS answer_ips
     │                                 │        ▲
     └──── device+pid+存活窗 ──────────┘        │
            (network/dns 事件无实例标识)     Domain
```

| 关联 | 依据 | 最高等级 | 实测可用性 |
| --- | --- | --- | --- |
| Event → Instance | `process_instance_id` | Exact | process 99.9%；network 0.07%；dns 39.1% |
| Instance → Parent | `parent_pid` + 设备 + 存活覆盖 | Strong | `parent_pid` 覆盖 99.95% |
| Instance → Children | 反向同依据 | Strong | 同上 |
| Instance → Network/DNS | 设备 + PID + 存活窗（+ conn_id） | Strong | PID 覆盖 99.9% |
| DNS → Domain | 规范化 query_name | Exact（定义性） | 100% |
| DNS → IP | `answer_ips` 包含 | Exact（定义性） | 37.6% 查询有应答 |
| DNS → Connection | 应答含目标 IP + 查询在前 + 同进程 | **Strong（上限）** | 需同设备 + 时间窗 |
| Alert → Event | `source_event_ids` 显式引用 | Exact | 依检测规则 |

**关键约束**：DNS→连接 的等级上限被硬编码为 `Strong`，即使进程实例完全相同也不升为
`Exact`——DNS 缓存、CDN、共享 IP 使"该进程使用了该域名"不可证。

---

## 4. 证据模型（唯一的判定入口）

`crates/correlation/src/evidence.rs`

- 等级：`Exact > Strong > Probable > Weak > Unconfirmed`（枚举值越小越强）。
- 依据：15 种枚举化 `CorrelationBasis`，每种声明"单独成立时的最高等级"。
- 推导：`CorrelationReason::new(kind, basis)` 由依据集合**自动推导**等级与中文摘要；
  调用方无法写入等级。
- 收紧：`CorrelationReason::new_capped(kind, basis, cap)` 只能**降低**等级（取较弱者），
  用于领域规则比通用推导更保守的场景。
- 未确认：`Unconfirmed` 的关联不入结果集，`is_established()` 为 false。

`same_pid` / `same_tuple` / `same_device` 单独匹配的最高等级被**类型层面**限制为 `Weak`，
直接对应实测的 PID 复用事实（单一 PID 48 小时内对应 26 个实例）。

---

## 5. 时间窗策略

`crates/correlation/src/temporal.rs`

| 参数 | 值 | 理由 |
| --- | --- | --- |
| 查询跨度上限 | 7 天 | 与既有 API 契约一致，限制分区扫描范围 |
| DNS→连接前向窗 | 5 分钟 | 未采集 TTL，保守固定上界；超出即不建立关联 |
| 进程退出容忍窗 | 5 秒 | 与 `collector-core::RECENT_EXIT_TTL_SEC` 对齐 |

进程存活上界：`exit_time + slack`；无退出事件时取**最后观测时间**，
绝不使用 `now()`——否则"未观测到退出"会被误读为"仍在运行"。

---

## 6. 性能架构（与审计结论绑定）

实测结论（见 `data-model-audit.md` §7）：

1. `event_type` 限定可把可选行数从 4.5M 压到 13 万 → 所有查询强制带类型。
2. 给定 `device_id` 时优化器会选 `idx_device_event_time`（不含 `event_type`）→ 强制
   `FORCE INDEX (idx_type_time)`。
3. 12 字段 JSON 聚合不能对全部候选行做 → 改为**两阶段**：先取实例 ID（单字段提取），
   再按实例聚合（`idx_process`）。
4. 实例维度查询（`idx_process` 前缀）为 0–4 ms，是全部关联的主路径。

---

## 7. 为什么不需要数据库变更

- 谱系由 `parent_pid` + 时间窗推导，缺 `parent_instance_id` 列只**降低等级**（Exact→Strong），
  不阻断功能；
- 网络事件即使加 `payload` 索引也无数据可用（0.07% 有实例标识），真正的缺口在采集侧；
- 新增 JSON 生成列索引会带来写放大（当前 1,560 事件/秒）且需在线 DDL，属过早优化。

若未来单类型数据量超过百万行，优先方案是**采集侧结构化落列**（`network_connection` /
`network_dns_event` 两表已存在但从未写入），而非在 JSON 上建索引——该选择需单独技术决策。

---

## 8. 提交对应关系

| 提交 | 内容 |
| --- | --- |
| `7fbad33` | M6-A 审计报告 + 只读审计探针 |
| `6bbe870` | 证据等级 / 关联类型 / 时间窗策略 |
| `4eedd06` | 进程实例事实与谱系推导（M6-B 逻辑） |
| `98913ea` | 事件归因与 DNS→连接 判定（M6-C/D 逻辑） |
| `ebeb63f` | 关联只读仓储（M6-B..E 数据访问） |
| `47308fd` | 索引强制与两阶段查询修正（性能） |
| `9eb58aa` | 统一关联 API（M6-E） |
| `f316ab6` | 前端关联调查视图（M6-F） |
