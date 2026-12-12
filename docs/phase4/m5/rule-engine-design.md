# 阶段 4 / M5-B 独立检测规则引擎设计

日期：2026-12-12
范围：`backend/crates/detection`（`src/lib.rs`、`src/model.rs`、`src/context.rs`、`src/rules.rs`、`src/thresholds.rs`）
依据：`docs/phase4/m5/module-contract.md` 第 3 节、`data-model-audit.md`

---

## 1. 定位与依赖边界

检测引擎只接收 `&UnifiedEvent`，输出 `Vec<RuleHit>`。它：

- **不依赖** `usp-storage`，不持有 SQLx 连接池，不读写数据库，不碰 WAL；
- 不执行系统命令、动态脚本、网络阻断、规则外动作；
- 不引入中间件、新 DB、无界队列；
- 依赖仅 `usp-event-model`、`usp-app-common`、`serde/serde_json`、`chrono`、`sha2`、`tracing`、`uuid`。

命中结果由上层调用 `RuleHit::into_alert_event()` 转成 `UnifiedEvent::Alert`（`source = "detection.engine"`），经既有流水线回流。数据库结构不变。

## 2. 公共 API（与契约一一对应）

| 类型 / 方法 | 位置 | 说明 |
| --- | --- | --- |
| `RiskLevel` / `as_str()` / `to_severity()` | `src/model.rs` | low/medium/high/critical，映射到既有 `Severity` |
| `RuleMeta` | `src/model.rs` | id/name/version/risk_level/enabled/event_types，可反序列化供 API 暴露 |
| `Evidence` | `src/model.rs` | 单条证据键值对，最终合入 `serde_json::Value` |
| `RuleHit` | `src/model.rs` | 命中结果，含 `confidence` 与 `source_event_ids` |
| `DetectionRule` trait | `src/model.rs` | `meta()` + `evaluate(&UnifiedEvent, &DetectionContext)` |
| `DetectorConfig` | `src/model.rs` | max_subjects/window_events/window_secs/max_rules_per_event |
| `DetectionContext::new(config)` | `src/context.rs` | 默认 7 条规则 |
| `DetectionContext::with_rules(config, rules)` | `src/context.rs` | 自定义规则集（灰度/测试/版本验证） |
| `observe_and_evaluate(&mut self, &UnifiedEvent)` | `src/context.rs` | 观测 + 评估 + 去重，顺序无关 |
| `rule_metas()` / `metrics()` / `config()` | `src/context.rs` | 只读元数据与指标 |
| `RuleHit::dedup_key(window_secs)` / `risk_payload()` / `into_alert_event(...)` | `src/model.rs` | 幂等键、风险载荷、告警事件构造 |

## 3. 有界状态结构

主体键 = `(DeviceId, Option<InstanceId>::Some)`。`process_instance_id = None`、`collector.attribution ∈ {unmatched, mismatch}`、`completeness` 含 `process_instance` 的事件**不进入窗口**，从源头避免把缺失归因变成证据。

每个主体一个 `SubjectWindow`：

- `events: VecDeque<Observation>`，容量 = `config.window_events`，满则 `pop_front()`（最旧事件出窗）；
- `strings: Vec<(hash, 原文截断)>`，最多 16 条，满则移除第 0 条；单条最多 96 字符；
- `seq: u64`，每次活动递增。主体数达到 `config.max_subjects` 时，淘汰 `seq` 最小的主体（最不活跃），`HashMap` 条目随即释放。

引擎还持有 `seen: VecDeque<String>`（默认上限 4096），保存已接受的 `dedup_key`，满则淘汰最旧记录。无任何其他随事件数增长的容器。

`DetectorConfig::sanitized()` 把配置钳制到硬上限：

- `max_subjects ≤ 4096`
- `window_events ≤ 1024`
- `window_secs ∈ [1, 86400]`
- `max_rules_per_event ≤ 64`

### 最高内存上界估算

`Observation` 实际布局约 56 字节（Uuid 16 + DateTime 8 + kind 1 + 三个 u64 24 + status 1 + port 2 + 对齐）。

默认配置（max_subjects=4096，window_events=512）：

- 事件窗口：4096 × 512 × 56 B ≈ **117,440,512 B ≈ 112 MiB**
- 字符串样本：4096 × 16 × (8 + 24 + 96×4 B UTF-8 最坏) ≈ 4096 × 6.6 KiB ≈ **26 MiB**
- HashMap/VecDeque/Vec 元数据与主体键：约 **2 MiB**
- 去重环形缓冲：4096 × ≈96 B ≈ **0.4 MiB**
- 规则对象与配置：**< 0.1 MiB**

**默认最高上界 ≈ 141 MiB（UTF-8 最坏），典型 ASCII 场景 ≈ 120 MiB。**
即使调用方传入超大配置，`sanitized()` 后硬上限为 max_subjects=4096、window_events=1024，上界约 **264 MiB**，仍是常数级，不随事件流无限增长。

## 4. 执行语义

1. **观测**：`observe()` 校验归因与必需字段，构造紧凑观测（哈希 + 时间 + 四态 + 端口），写入有界窗口。重复 `event_id` 直接跳过，保证幂等。
2. **规则执行**：按 `meta.event_types` 过滤，`take(config.max_rules_per_event)` 限制单事件规则数。每条规则用 `catch_unwind(AssertUnwindSafe(...))` 包裹；panic 被隔离，计入 `metrics.rule_errors`，并写 `tracing::error!`，其余规则继续执行，服务存活。
3. **乱序**：`observations_for_event()` 只返回 `[event_time - window_secs, event_time]` 内的记录，并按 `(event_time, event_id)` 升序排序；迟到事件按自身 `event_time` 评估，`source_event_time` 取窗口内最早时间。
4. **去重**：`dedup_key = SHA256(rule_id ‖ rule_version ‖ sorted(source_event_ids) ‖ event_time/window_secs)`。`detected_at` 不参与，因此重复处理同一批事件结果一致；规则版本变化会产生新键，不会被旧版本吞掉。
5. **结果**：`RuleHit` 只含事实与置信度；`RiskEventPayload` 由 `From<RuleHit>` 生成，`into_alert_event()` 同时写入 `dedup_key` 与 `severity`。

## 5. 阈值治理与可解释性

所有阈值集中在 `src/thresholds.rs`，逐条附依据并标注"初始默认值、可调"。规则代码不出现魔法数字。低置信度规则 `confidence < 0.7` 且 `reason` 明确写"低置信度，需人工研判"；组合规则置信度 0.72，仍标注需人工研判。

红线（与契约/审计一致）：

- 不凭单个 IP/域名定性；DNS 失败、`timeout`、`no_records` 不单独定罪；
- 归因失败、字段缺失、DoH 不可见均不得推导为异常或攻击；
- 网络规则只处理元数据事实，不代表完整内容检测；
- 输出是线索，不是处置动作；引擎不主动阻断。

## 6. 测试覆盖（`tests/engine.rs`）

17 个集成测试 + 2 个单元测试全部使用 `Utc.timestamp_opt(固定基准) + 偏移` 构造事件，无 sleep、无 IO：

正常匹配、阈值边界（阈值-1/阈值/+1）、窗口内外边界、缺失字段与归因失败跳过、乱序事件、重复事件幂等与 dedup_key 稳定、规则版本变化、panic 隔离、主体超限淘汰与窗口有界、单事件规则数上限、规则元数据可读、RiskHit→RiskEventPayload/Alert 转换，以及 7 条规则各自的匹配与不匹配场景。

实测：`cargo test -p usp-detection` 全套 ≈ 2 秒（含编译）／测试执行 0.09 秒；单项 `timeout 15s cargo test -p usp-detection --test engine panicking_rule_is_isolated -- --exact` ≈ 1.7 秒，满足 <15 秒硬上限。

## 7. 与上层集成约定

上层只需：

```rust
let mut ctx = DetectionContext::new(DetectorConfig::default());
let hits = ctx.observe_and_evaluate(&event);
for hit in hits {
    let alert = hit.into_alert_event(event.device_id, event.correlation_id, ctx.config().window_secs);
    // 交给既有 pipeline / WAL 路径，禁止直连 storage
}
```

`GET /api/v1/detection/rules` 可直接消费 `ctx.rule_metas()`（只读，无需暴露引擎内部状态）。
