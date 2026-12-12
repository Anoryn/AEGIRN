# 阶段 4 / M6 最终验收报告

日期：2026-12-12
完成状态：**部分完成**（功能与 API 全部可用；两项数据前提受采集侧限制，见 §6）

---

## 1. 验收标准逐条核对

### 1.1 数据

| 标准 | 结论 | 证据 |
| --- | --- | --- |
| 进程实例能够正确区分 PID 复用 | ✅ | 谱系/归因逻辑以 `InstanceId` 为键；同 PID 时间重叠返回 `Ambiguous`；实测单 PID 48h 内 26 个实例被正确区分 |
| 进程谱系关联有可靠依据 | ✅（上限 `Strong`） | `parent_pid` 99.95% 覆盖 + 设备 + 存活覆盖；缺 `parent_instance_id` 列故无法达 `Exact` |
| 网络连接能够关联到可靠的进程实例 | ⚠️ 部分 | 仅 0.07% 网络事件携带实例标识，66,012 条为 `unmatched`；可用路径为设备+PID+存活窗（`Strong`）或 `Weak`，逐条标注 |
| DNS 查询能够关联到可靠的进程实例 | ✅ | 39.1% 可达 `Exact`（实例标识），89.6% 可走 PID + 时间窗 |
| 域名与 IP 关联有真实 DNS 证据 | ⚠️ 部分 | 仅 37.6% 查询有真实应答 IP；无应答时返回"无法建立关联"而非猜测 |
| 无法确认的关系不会被强行建立 | ✅ | `Unconfirmed` 不入结果集；`Ambiguous` 不选定候选；前端对 `conclusive=false` 强制降级 |

### 1.2 API

| 标准 | 结论 | 证据 |
| --- | --- | --- |
| 统一关联查询接口正常 | ✅ | 7 个端点，真实库端到端验证通过 |
| 认证和 RBAC 正常 | ✅ | 无令牌 401；`ReadCorrelation` 新权限；`Auditor` 无该权限 |
| 分页稳定 | ✅ | `limit=2` 两页共 4 条，含同时间戳事件，无重复无遗漏 |
| 时间线排序稳定 | ✅ | `event_time DESC, event_id DESC` |
| SQL 使用绑定参数 | ✅ | 全部 `bind`/`push_bind`；单测断言模板不含 `?`/`{}` |
| 查询性能可接受 | ⚠️ 部分 | 实例维度 0–4 ms；PID 反查在 >24h 窗口、高写入压力下可达 20 s（无 `payload.pid` 索引），由查询截止时间兜底 |
| 无未授权数据库结构变更 | ✅ | 未执行任何 DDL / 迁移 |

### 1.3 前端

| 标准 | 结论 |
| --- | --- |
| 进程详情可查看关联网络与 DNS | ✅ 进程详情抽屉 → "关联分析"；调查页展示 `network_remote_ip` / `domain_dns_history` 边 |
| 网络详情可查看关联进程 | ✅ `GET /correlation/events/{id}` + 网络监控页"关联分析"入口 |
| DNS 详情可查看关联 IP 和连接 | ✅ 域名包 `ips[]` + `ip` 包的 `dns_evidence[]` |
| 统一时间线展示真实事件 | ✅ 四类实体时间线，keyset 分页 |
| 关联证据等级清晰 | ✅ 五档标签 + 依据 tooltip + 算法版本 |
| 弱关联和不确定关系明确标注 | ✅ 虚线 + "推测"标签；`conclusive=false` 强制降级 |
| 不使用模拟数据冒充真实关联 | ✅ 无 mock；无关联时显示空状态 |

### 1.4 稳定性

| 标准 | 结论 |
| --- | --- |
| 不影响现有 ETW 采集 | ✅ `collector-*` 零改动 |
| 不破坏事件流水线 | ✅ `event-pipeline` 零改动 |
| 不破坏 WAL 顺序与恢复 | ✅ `storage/wal` 零改动；既有 WAL 测试全通过 |
| 不丢失原始事件 | ✅ 无删除路径 |
| 不引入无界队列与缓存 | ✅ 无缓存、无队列 |
| 不引入未批准的数据库迁移 | ✅ 无迁移 |

### 1.5 测试

| 标准 | 结论 |
| --- | --- |
| 编译通过 | ✅ `cargo build -p usp-app`、`tsc --noEmit` |
| 对应测试通过 | ✅ 后端 219 项通过；前端 M6 新增 28 项通过（全量 3 项既有失败，见 §5） |
| 每条测试命令不超过 15 秒 | ✅ 全部命令热构建 ≤7.6 s；超限命令已拆分（详见 `testing-report.md` §2） |
| 真实 MySQL 测试通过 | ✅ `m6_mysql_tests` 通过（0.32 s） |
| 前后端集成测试通过 | ✅ 隔离只读实例端到端 12 个场景 |
| 测试产物清理完成 | ✅ 见 `docs/testing/test-artifact-cleanup.md` |
| 用户已有文件得到保护 | ✅ `network_collector.rs` 未提交修改完整保留 |

---

## 2. 交付物

### 2.1 代码

| 位置 | 内容 |
| --- | --- |
| `crates/correlation/src/{evidence,temporal,instance,lineage,attribution}.rs` | 证据模型、时间窗、实例事实、谱系、归因（纯逻辑，51 单测） |
| `crates/storage/src/repositories/correlation_repo.rs` | 只读关联仓储（两阶段查询、keyset 分页、强制索引） |
| `crates/storage/src/m6_mysql_tests.rs` | 真实 MySQL 集成测试 |
| `crates/storage/src/audit_m6.rs` | 审计探针（`#[cfg(test)]`，`#[ignore]`，只读） |
| `crates/app-api/src/correlation.rs` | 7 个只读端点 |
| `crates/auth/src/permissions.rs` | 新增 `ReadCorrelation` |
| `frontend/src/features/investigation/**` | 调查页、关联面板、关系图、查询层 |

### 2.2 文档（`docs/phase4/m6/`）

`data-model-audit.md`、`correlation-architecture.md`、`process-lineage.md`、
`process-network-correlation.md`、`dns-ip-domain-correlation.md`、`api-contracts.md`、
`frontend-investigation.md`、`performance-report.md`、`testing-report.md`、
`security-review.md`、`final-acceptance-report.md`，
以及 `docs/testing/test-artifact-cleanup.md`（清理记录）。

---

## 3. 提交记录

| Hash | Message | 测试 |
| --- | --- | --- |
| `7fbad33` | `docs(correlation): audit M6 correlation data model on real MySQL` | 探针只读执行，107–143 s（非回归） |
| `6bbe870` | `feat(correlation): add correlation evidence model` | `usp-correlation` 18 passed |
| `4eedd06` | `feat(correlation): add process instance facts and lineage derivation` | 36 passed |
| `98913ea` | `feat(correlation): add event attribution and dns-to-connection linking` | 51 passed |
| `ebeb63f` | `feat(storage): add read-only correlation repository for M6-B..E` | `usp-storage --lib` 84 passed（含真实 MySQL） |
| `47308fd` | `fix(correlation): force idx_type_time and split instance lookup in two phases` | 84 passed；实测 6 s→689 ms、20 s→21 ms |
| `9eb58aa` | `feat(api): add security correlation endpoints` | `usp-app-api` 73 passed |
| `f316ab6` | `feat(ui): add correlation investigation entry points and panel` | 28 new passed；tsc 通过 |

**均未 Push。**

---

## 4. 与任务书建议提交拆分的差异（如实说明）

任务书建议 M6-B / M6-C / M6-D 各自独立提交。实际按**代码层次**拆分：

- 单个 crate 的纯逻辑层（`instance` / `lineage` / `attribution`）与
- 单一数据访问模块（`correlation_repo`）

原因：三者共享同一份 `InstanceFacts` 与 `CorrelationReason` 类型，
若强行按 B/C/D 拆文件，会产生"中间提交无法编译"的状态。已通过
`4eedd06`（B 逻辑）+ `98913ea`（C/D 逻辑）+ `ebeb63f`（共用数据访问）
保留可独立回滚的边界，并在本文档与各模块文档中标注归属。

---

## 5. 未解决问题

1. **网络事件进程归因缺失（采集侧）**：66,082 条网络事件中仅 46 条有实例标识，
   66,012 条 `attribution=unmatched`。这是 M6-C 无法达到 `Exact` 的根本原因，
   需采集侧补齐（例如在 `Kernel-Network` 事件处理时同步解析 PID→实例，或在
   `network_connection` 表落库时写入 `process_instance_id`）。
2. **DNS 无 TTL、应答覆盖仅 37.6%**：DNS→IP 链路只对 37.6% 的查询可用；
   前向时间窗为固定 5 分钟经验值。
3. **`payload.pid` / `remote_addr` / `query_name` 无索引**：>24 h 窗口下相关反查显著变慢
   （实测 18–21 s）。根治需功能性索引或采集侧结构化落列，均需技术决策批准。
4. **`conn_id` 无启动周期隔离**：未采集 boot id，跨重启的同 `conn_id` 理论上可能误判为同一连接。
5. **前端全量测试 3 项既有失败**（`SystemHealth` ×2、`RiskEventLink` ×1）：
   单文件通过、基线上同样失败，属既有测试隔离问题，本阶段未修复。
6. **`device_registry` 为空**：默认设备解析退化为"最近一条事件的 `device_id`"；
   多设备部署必须显式传 `device_id`，否则会合并跨设备事实。

---

## 6. 需要用户决策

1. **是否批准数据库变更**以解决性能问题：
   - 方案 A：为 `payload.pid` 增加功能性索引（MySQL 8.4 支持），代价是写放大与在线 DDL；
   - 方案 B：采集侧把 `network`/`dns` 结构化写入已有的 `network_connection` /
     `network_dns_event` 表（两表已存在但从未写入），从根本上解决归因与索引问题；
   - 方案 C：维持现状，把调查窗口限制在 24 h 内。
   当前实现选择 C，未做任何结构变更。
2. **是否推进采集侧进程归因增强**（网络/DNS 事件写入 `process_instance_id`）。
   这是让 M6-C 达到 `Exact` 的唯一路径，但属于阶段 3 采集模块的改动范围。
3. **是否要求多设备部署必填 `device_id`**（当前为可选，存在跨设备合并风险）。

---

## 7. 下一步建议

1. 先做**采集侧归因增强**（网络/DNS 事件携带实例标识），收益最大且不需要数据库迁移。
2. 归因补齐后，再评估是否仍需要功能性索引——很可能不再需要。
3. 补采 DNS TTL 与 boot id，使 DNS 时间窗与 `conn_id` 语义可证。
4. 修复前端 3 个既有失败用例的隔离问题（独立于 M6）。
