# 阶段 4 / M5-D：风险事件模型与持久化

日期：2026-12-12  
范围：规则命中 → 标准化风险事件 → 既有 pipeline/WAL/MySQL 持久化与幂等。

---

## 1. 结论摘要

**不新增数据库表、不执行数据库迁移。** 风险事件是标准 `UnifiedEvent`（`EventType::Alert`，`payload` 为 `RiskEventPayload`），经既有流水线 → 持久化调度器 → WAL → MySQL `security_event` 表。该设计直接复用 M4 已验证的 WAL sequence/Ack 连续前缀语义与批量幂等写，不改变数据库结构、不绕过 WAL、不改变 storage 依赖方向。

## 2. 现有数据库模型承载评估

`backend/migrations/0001_init.sql` 的 `security_event` 表已具备承载风险事件的全部条件：

| 需求 | 现有能力 | 证据 |
| --- | --- | --- |
| 风险事件 ID | `event_id` 主键（UUID） | `0001_init.sql` |
| 关联原始事件 | `correlation_id` 字段 + payload 内 `source_event_ids` | `model.rs:76`、`payloads.rs` RiskEventPayload |
| 规则 ID/版本 | payload JSON（`rule_id`/`rule_version`） | JSON payload 列 |
| 命中原因/证据 | payload JSON（`reason`/`evidence`） | JSON payload 列 |
| 风险等级/置信度 | `severity` 列 + payload `risk_level`/`confidence` | `0001_init.sql`、payload |
| 幂等 | `dedup_key` 列 + `INSERT IGNORE` | `batch_writer.rs:229` |
| 检测时间/原始时间 | payload `detected_at`/`source_event_time` + `event_time`/`ingest_time` | payload + 表字段 |
| 查询索引 | `idx_type_time(event_type,event_time)`、`idx_severity_time`、`idx_device_event_time` | `0002_event_query_indexes.sql` |

结论：无需迁移。`event_type='alert'` 已有先例（`AlertPayload` 与 `UnifiedEvent::alert()`，`model.rs:122-133`），风险事件只是 Alert 的一个专用 payload 变体。

## 3. 风险事件载荷（`event-model/src/payloads.rs`）

```rust
pub struct RiskEventPayload {
    pub rule_id: String,          // 稳定规则 ID
    pub rule_version: String,     // 命中时规则版本（可追踪）
    pub risk_level: String,       // low/medium/high/critical
    pub reason: String,           // 命中原因
    pub confidence: f64,          // 0.0..=1.0，低置信度显式标注
    pub evidence: serde_json::Value, // 时间窗/计数/阈值/样本
    pub source_event_ids: Vec<String>, // 触发的原始事件 ID
    pub detected_at: DateTime<Utc>,    // 检测时间
    pub source_event_time: DateTime<Utc>, // 原始事件时间
}
```

`RiskEventPayload` 已在 `event-model` 中新增并导出（`cargo check -p usp-event-model` 通过）。旧 Alert 数据（仅 `AlertPayload`）反序列化保持兼容——两者是同一 `event_type=alert` 下不同 payload 结构，由 `rule_id` 字段是否存在区分，不影响既有查询。

## 4. 风险事件构造

```rust
UnifiedEvent {
    event_id: 确定性 UUID,           // 由 rule_id+version+source_event_ids+bucket 派生
    event_type: EventType::Alert,
    source: "detection.engine",
    severity: risk_level → Severity 映射(low→Low, medium→Medium, high→High, critical→Critical),
    payload: serde_json::to_value(RiskEventPayload),
    correlation_id: 原始事件的 correlation_id（若存在），
    process_instance_id: 命中的进程实例（若归因成功；失败则 None，不作为恶意证据）,
    dedup_key: Some("m5-risk:<确定性摘要>"),  // ASCII，≤128（storage 列约束）
    event_time: source_event_time,
    ingest_time: Utc::now(),
}
```

## 5. 幂等语义

- **确定性 event_id / dedup_key**：由 `rule_id + rule_version + 排序后的 source_event_ids + 时间窗桶` 派生（detection 模块用 sha2 生成固定长度摘要）。同一批事件重复处理得到同一 ID。
- **落库幂等**：`BatchWriter` 用 `INSERT IGNORE ...`（`batch_writer.rs:229`）；重复 event_id 记为 duplicates 而非新增行。
- **乱序**：窗口按 `event_time` 排序后评估；迟到事件若落入已处理 bucket，dedup_key 相同 → 被幂等拦截，不产生第二条。
- **重复事件**：不丢失原始事件（原始网络/DNS 事件照常入库）；风险事件是附加的标准 Alert，重复命中不重复落库。

## 6. WAL 与 sequence/Ack 语义

风险事件作为普通 `UnifiedEvent` 进入既有持久化调度器：`stage()` 写 WAL 分配连续 sequence，`commit()` 成功后 `ack_prefix` 推进连续前缀。与 M4/M7 语义完全一致，本阶段未改动 `persistence.rs` 的 sequence/Ack 逻辑（M4-H-F 的 shutdown 修复不涉及此语义）。

## 7. 真实验证（单项 <15 秒）

`backend/crates/storage/tests/m5_risk_event_idempotency.rs`：

| 步骤 | 断言 | 结果 |
| --- | --- | --- |
| 编译（环境准备，单独计） | — | 通过（约 7s，不计入测试上限） |
| 确定性派生（乱序 source_ids） | dedup_key 相同且 ≤128/ASCII | 通过 |
| 首次写入 Alert | `inserted=1, duplicates=0` | 通过（真实 MySQL） |
| 重复写入同一风险事件 | `inserted=0, duplicates=1` | 通过（真实 MySQL） |
| 测试执行耗时 | <15 秒 | **0.06 秒** |

命令：`timeout 15s cargo test -p usp-storage --test m5_risk_event_idempotency`（`USP_DATABASE_URL` 已设置，真实执行，未 SKIP）。

## 8. 数据库迁移风险

**无迁移。** 未修改 `backend/migrations/` 任何文件；未新增表/列/索引；回滚方案不适用。这是本设计相对"新建 risk_event 表"方案的主要优势：零迁移风险、零 schema 兼容问题。

## 9. 限制

- 风险事件查询的 IP/域名过滤依赖 payload JSON 提取（已有 `NetworkEventFilter` 下推模式），需限定时间窗以走索引；未新增 JSON 函数索引。
- `RiskEventPayload` 与旧 `AlertPayload` 共用 `event_type=alert`，API 解析时按 `rule_id` 字段区分；纯旧 Alert 不会误判为风险事件。
- 置信度为低频信号打分，非统计校准概率；低置信度命中须人工研判。
