# M5 模块间共享契约（内部实现约定）

日期：2026-12-12  
用途：固定 M5-B/C/D/E/F 各模块的类型与依赖方向，避免并行实现产生接口冲突。本文件是内部约定，不替代各模块正式文档。

---

## 1. 依赖方向（强制）

```
usp-detection  ──依赖──>  usp-event-model, usp-app-common, serde, chrono, tokio, tracing
                          （禁止依赖 usp-storage；禁止持有 SQLx 连接池）
usp-app-api    ──依赖──>  usp-storage, usp-auth, usp-detection(仅只读规则元数据), ...
frontend       ──HTTP──>  /api/v1/...（只读，认证）
```

- 检测模块只接收 `UnifiedEvent` 引用/切片，输出命中结果；**不写库、不读库、不直接送 WAL**。
- 风险事件由检测模块产出为 `UnifiedEvent::Alert`，由上层（service/pipeline 合规路径）回流既有流水线；storage 仍唯一持有连接池。
- 旧 `PipelineManager` 保持现状，不删除、不重构。

## 2. 风险事件载荷（已落地：`event-model/src/payloads.rs`）

```rust
pub struct RiskEventPayload {
    pub rule_id: String,          // 如 "net.high_conn_rate.v1"
    pub rule_version: String,     // 如 "1.0.0"
    pub risk_level: String,       // low/medium/high/critical
    pub reason: String,
    pub confidence: f64,          // 0.0..=1.0
    pub evidence: serde_json::Value,
    pub source_event_ids: Vec<String>,
    pub detected_at: DateTime<Utc>,
    pub source_event_time: DateTime<Utc>,
}
```

承载方式：`UnifiedEvent { event_type: Alert, source: "detection.engine", payload: RiskEventPayload(JSON), correlation_id: Some(原始事件关联ID), severity: 由 risk_level 映射, dedup_key: 确定性 }`。
数据库不迁移：`security_event` 已有 `alert` 类型、JSON payload、`severity/process_instance_id/event_type/event_time` 索引。

## 3. detection crate 公共 API（M5-B 负责实现，M5-C 在此之上加规则）

```rust
// 规则元数据与结果（全部 serde 可序列化，便于 API 暴露规则版本）
pub enum RiskLevel { Low, Medium, High, Critical }        // as_str: low/medium/high/critical
pub struct RuleMeta {
    pub id: String,
    pub name: String,
    pub version: String,
    pub risk_level: RiskLevel,
    pub enabled: bool,
    pub event_types: &'static [EventType],   // 适用事件类型（静态）
}
pub struct Evidence { pub key: String, pub value: serde_json::Value } // 证据字段
pub struct RuleHit {
    pub rule_id: String,
    pub rule_version: String,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub confidence: f64,
    pub evidence: serde_json::Value,
    pub source_event_ids: Vec<Uuid>,
    pub detected_at: DateTime<Utc>,
    pub source_event_time: DateTime<Utc>,
}

// 规则 trait：有界、无副作用、不抛panic到调用方
pub trait DetectionRule: Send + Sync {
    fn meta(&self) -> &RuleMeta;
    /// 接收当前事件与有界窗口状态，返回 0..N 个命中。
    fn evaluate(&self, event: &UnifiedEvent, ctx: &DetectionContext) -> Vec<RuleHit>;
}

// 有界状态：每个"主体(进程实例或设备)"一个固定容量的时间窗口环形缓冲；
// 容量与最大主体数均有上限，超限淘汰最旧主体，绝不无界增长。
pub struct DetectionContext { /* 内部持有 BoundedWindows */ }
impl DetectionContext {
    pub fn new(config: DetectorConfig) -> Self;
    pub fn observe_and_evaluate(&mut self, event: &UnifiedEvent) -> Vec<RuleHit>; // 顺序无关
}

pub struct DetectorConfig {
    pub max_subjects: usize,        // 最大跟踪主体数（默认 4096）
    pub window_events: usize,       // 每主体每规则窗口事件上限（默认 512）
    pub window_secs: u64,           // 时间窗口秒（默认 60）
    pub max_rules_per_event: usize, // 单事件最多规则数，防规则风暴（默认 32）
}
```

- `RiskHit → RiskEventPayload` 的转换在 detection 提供 `impl From<RuleHit> for RiskEventPayload` 或 `RuleHit::into_risk_payload()`；上层据此构造 `UnifiedEvent::Alert`。
- 规则错误：单条规则 panic/异常必须被 `catch_unwind` 或 Result 边界隔离，记 `rule_errors` 指标，不影响其他规则与服务存活。
- 幂等：`RiskEventPayload` 的 `dedup_key` 由 (rule_id, rule_version, source_event_ids 排序, window_bucket) 确定性生成，重复处理同一事件不产生第二条。
- 乱序：窗口按 `event_time` 排序后评估，`source_event_time` 取窗口内最早时间；迟到的旧事件若落入已处理 bucket 被 dedup 拦截。

## 4. API 契约（M5-E）

只读、全部在 `protected` 路由组（沿用现有 Bearer + RBAC + 超时 + 审计）：

| 端点 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/v1/risk-events` | `ReadAlerts` | 分页列表；query: `level, rule_id, process_instance_id, ip, domain, from, to, limit, after` |
| `GET /api/v1/risk-events/:event_id` | `ReadAlerts` | 详情（按 event_id + event_time） |
| `GET /api/v1/risk-events/:event_id/evidence` | `ReadAlerts` | 命中证据（payload.evidence） |
| `GET /api/v1/detection/rules` | `ReadAlerts` | 规则清单（id/name/version/risk_level/enabled/event_types） |

实现走 `EventRepository` 的 `event_type='alert'` + 既有索引 + JSON 提取（复用 `NetworkEventFilter` 的 IP/域名过滤思路）；**不新增本机未认证接口**，不新增数据库表。

查询响应 `RiskEventSummary` 至少含：event_id, rule_id, rule_version, risk_level, reason, confidence, source_event_time, detected_at, process_instance_id。

## 5. 前端契约（M5-F）

- 路由并入现有 SOC 导航；组件放 `frontend/src/features/detection/`。
- API 客户端走 `frontend/src/services/http.ts` 的认证封装；类型定义放 `frontend/src/types/api.ts`。
- 风险事件列表字段与 API `RiskEventSummary` 一一对应；证据详情展示 `payload.evidence`；原始事件关联展示 `source_event_ids`。
- **严禁模拟数据**：无真实数据时显示空状态/“未实现”标记，使用 `NotImplemented` 组件风格；保留现有 UI 设计规范。
- 测试使用短时确定性 fixture，单项 <15 秒。

## 6. 阈值与置信度（强制）

- 所有阈值集中定义并附理由（配置默认值 + 文档说明依据），禁止硬编码随意数字。
- 不得仅凭 IP/域名定罪；DNS 失败不单独认定攻击；进程归因失败不作为恶意证据；DoH 不可见不误报为 DNS 异常；网络元数据检测不得描述为内容检测。
- 低置信度命中必须 `confidence < 0.7` 且 `reason` 显式标注“低置信度/需人工研判”。
