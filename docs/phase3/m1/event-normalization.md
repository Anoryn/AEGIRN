# 阶段 3 / M1-C：事件标准化与 Pipeline 接入

日期：2026-12-10
范围：`usp-collector-core::{normalize, pipeline_sink}`、`usp-event-model::ProcessPayload`（可选字段扩展）
目标：把真实采集到的进程事件映射为既有 `UnifiedEvent`，**只经既有 Pipeline** 完成持久化。

## 1. 映射关系

`ResolvedEvent`（采集层）→ `UnifiedEvent`（统一模型）：

| UnifiedEvent 字段 | 取值 | 说明 |
| --- | --- | --- |
| `event_id` | `UUIDv5(固定命名空间, "usp/process-event/{device}/{source}/{instance_id}/{action}/{event_time_us}")` | 确定性，重复投递/Z 重放得到同一 ID |
| `device_id` | 启动时解析的持久化设备标识 | 同一主机重启后保持不变 |
| `event_type` | `process` | 复用既有类型 |
| `event_time` | 创建事件 = 进程创建时间；退出事件 = 进程退出时间（缺失时回落 ETW 记录时间） | 截断到微秒 |
| `ingest_time` | 标准化时刻（`Utc::now()`） | 采集时间语义 |
| `source` | `etw.kernel_process` | 固定来源，≤ 64 字符 |
| `process_instance_id` | 实例追踪给出的 `InstanceId` | 进程实例唯一标识（非 PID） |
| `parent_instance_id` | 父实例（父进程在追踪表中时才存在） | 缺失时保持 `None` |
| `severity` | `info` | 进程生命周期不预设风险等级 |
| `correlation_id` | 进程谱系标识（父链共享） | 见 §3 |
| `schema_version` | 1（由 `UnifiedEvent::new` 填充） | 未变更 |
| `payload` | `ProcessPayload`（复用） | 见 §2 |
| `dedup_key` | `None` | 去重由既有 DedupEngine 的指纹完成，避免重复维护两套去重键 |

## 2. ProcessPayload 字段（复用 + 可选扩展）

既有字段保持原义：`action`、`pid`、`parent_pid`、`image_path`、`command_line`、`user_name`、
`signature_status`、`signer`、`sha256`。

新增**可选**字段（`#[serde(default)]`，旧数据与新查询双向兼容）：

| 字段 | 来源 | 缺失时 |
| --- | --- | --- |
| `process_name` | 实例缓存 / 路径末段 | `None` + 标记 |
| `user_sid` | ETW 载荷或进程令牌只读查询 | `None` + 标记 |
| `session_id` | `SessionID` 或实例缓存 | `None` + 标记 |
| `exit_status` | `ExitCode` | `None` + 标记 |
| `completeness` | 缺失字段稳定标识（已排序去重） | 空数组 = 字段齐全 |
| `collector` | 提供程序名、事件 ID/版本、ETW 记录时间、原始映像名 | `None` |

`signature_status` 固定为 `0`，语义为"本模块未校验签名"（不是"未签名"），已在文档与
payload 注释中写明；`signer`/`sha256` 恒为 `None`。

`image_path` 沿用既有**必填字符串**语义：无法取得可信绝对路径时写 `""` 并标记
`image_path` 缺失，不构造伪路径。

## 3. 标识语义

| 标识 | 规则 |
| --- | --- |
| `InstanceId` | `UUIDv5(ns, "usp/process-instance/{device}/{pid}/{create_us}")`，与 PID 复用天然区分 |
| `parent_instance_id` | 创建时若父进程在追踪表中则取父实例，否则 `None` |
| `CorrelationId` | 进程谱系标识：链根由其实例标识派生，子进程继承父进程的关联标识 |

`CorrelationId` 的设计取舍：**不做**跨谱系（进程→文件→网络）的推测性关联——那属于检测/调查模块
的职责。当前实现保证"同一进程树的事件可归并为同一关联链"，且完全确定性、可验证；
未追踪到父进程时 `correlation_id` 为 `None`（退出事件未命中实例时也如此），不做猜测。

## 4. 时间语义

| 场景 | `event_time` | 依据 |
| --- | --- | --- |
| 创建事件 | 进程创建时间（`CreateTime`） | 与进程真实诞生时刻一致；会话启动时的 rundown 事件因此显示为历史时间 |
| 退出事件 | 进程退出时间（`ExitTime`，与记录时间偏差 > 120 秒视为不可信） | 真实退出时刻 |
| 时间不可信/缺失 | ETW 记录时间 | 并标记 `create_time` / `exit_time` 缺失 |

`ingest_time` 为标准化时刻，`payload.collector.recorded_at` 保留 ETW 记录时间，
三者不混淆。所有时间截断到微秒，满足 `DATETIME(6)` 与查询接口的微秒对齐校验。

## 5. completeness 计算规则

1. 采集阶段按"提供程序是否给出"写入初始标记；
2. 标准化阶段尝试用实例缓存补齐（路径、进程名、父 PID、父实例、用户、会话）；
3. **补齐成功即移除标记**；退出事件未命中创建事件时追加 `instance_match`；
4. 结果排序去重后写入 `completeness`。

因此 `completeness` 表达的是"最终事件里确实不可用的字段"，而不是"提供程序没给的字段"，
查询端可以直接据此判断证据完整性。

## 6. 幂等、重复与乱序

| 场景 | 机制 | 结果 |
| --- | --- | --- |
| 同一事件重复投递（重试/重放） | `event_id` 确定性 + `INSERT IGNORE (event_id, event_time)` | 数据库层忽略重复行；`dedup_key=None` 不引入第二套去重口径 |
| WAL 崩溃恢复重放 | 同上 | 幂等，不产生重复事件 |
| 去重引擎 | 既有 `DedupEngine`：`process` 使用默认策略（60s 窗口、整 payload 指纹） | 指纹包含 `process_instance_id`，PID 复用不会误去重；创建与退出 `action` 不同，不会互相吞并 |
| 乱序退出（退出先于创建到达极端情形） | 退出按 PID + 创建时间校验；未命中即生成独立实例并标记 | 不把退出错绑到新实例 |
| 迟到事件（事件时间早于队列内其它事件） | 时间戳按事件时间写入，查询按 `event_time` 排序 | 排序正确，不依赖到达顺序 |

## 7. 存储列约束预检

`source`（≤64）、`dedup_key`（ASCII ≤128）、时间范围与微秒精度由标准化阶段保证：
来源为固定 17 字符常量、`dedup_key` 为 `None`、时间已截断到微秒。
字段级不可存储的事件由 `BatchWriter` 的既有校验拒绝并进入既有错误路径（不会整批静默丢失）。

## 8. 修改文件

| 文件 | 变更 |
| --- | --- |
| `crates/event-model/src/payloads.rs` | `ProcessPayload` 追加可选字段 + `ProcessCollectorMetadata` + 兼容性测试 |
| `crates/event-model/src/lib.rs` | 导出 `ProcessAction`、`ProcessCollectorMetadata` |
| `crates/collector-core/src/normalize.rs` | 新增标准化实现与 8 项单测 |
| `crates/collector-core/src/pipeline_sink.rs` | 新增流水线接收器与 4 项单测 |
| `crates/collector-core/src/instance.rs` | `LiveInstance` 增加用户/会话缓存与 `correlation` |
| `crates/collector-core/Cargo.toml` | 依赖 `usp-event-model`、`usp-event-pipeline` |

## 9. 测试

```
cargo test -p usp-event-model -p usp-collector-core
```

结果：`usp-event-model` 7 通过 / 0 失败；`usp-collector-core` 32 通过 / 0 失败。

覆盖要点：载荷映射、退出码与 `instance_match` 标记、重复投递同 ID、缓存补齐后清除缺失标记、
未知路径为空串 + 标记、动作不匹配拒绝、旧版载荷反序列化兼容、事件进入既有 Pipeline、
流水线关闭时明确返回 `Closed`、`SendOutcome` 与 `SubmitOutcome` 一一对应。
