# AEGIRN 整改状态追踪（依据《AEGIRN_实施前最终技术复核》）

- 代码基线：`9446d59`（`perf(collector): bound path cache memory and absorb file event bursts`；前序基线 `ef19d58`，本轮新增 `4865ad0`/`70d83e0`/`9446d59` 三个提交；**2026-12-16 第二轮容量/证据/告警可靠性修复尚未提交，见十-N9..N12**）。
- 工作区备注：`backend/config.json` 当前有未提交修改（`maintenance.enabled=false` 停止自动 Retention；新增 `capacity_interval_sec=30` 独立容量观测间隔；file_collector `bridge_capacity=32768`、`path_cache_capacity=65536`、`path_cache_ttl_sec=300`），需下次服务启动生效。
- 状态取值限定：**已修复/已完成** / **部分修复** / **不适用-拟议设计** / **待现场验证** / **未处理**（本轮验收项按用户要求直接标注「已完成」）。
- 验收基准更新（2026-12-16 15:0x）：服务 RUNNING（PID 21544），运行二进制 SHA256 `71E9BF9E…2A0090`，迁移 1–8，capacity-monitor 观测正常运行（maintenance.enabled=false 下 used_bytes 持续刷新）。

## 一、§2 容量与增长口径（B1–B4）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| B1 时间窗不闭合、缺少同口径行数闭合对账 | 部分修复 | `0bf4b48`、`8b785b5`；`backend/crates/storage/src/retention.rs`（`run_cycle` 每轮计数）、`batch_writer.rs`（`record_drop_tx` 同事务落 `drop_record`）、`migrations-sqlite/0008_evidence_lifecycle_audit_drop.sql`；测试：`storage` 单测 125 通过、`retention::tests`、`batch_writer::tests::protect_drop_is_durably_recorded`。尚无 `期初+新增-删除=期末` 的独立闭合对账测试。 |
| B2 “物理上不可能”与 1.49× 下界 | 不适用-拟议设计 | 复核对象为决策书的算术/推理口径；当前实现使用实际文件字节（`database.rs::sqlite_file_bytes`、`retention.rs` 的 `capacity_bytes`/`other_storage_bytes`），未在代码中承诺 1.49× 下界。 |
| B3 `500×200/300s` 预算作用域与跨类型共享 | 已修复 | `backend/crates/storage/src/retention.rs`：`delete_batches` 单目标每轮最多 `max_batches_per_cycle` 批，且有 `cleanup_time_budget_ms` 截止；`4865ad0` 新增 `MAX_ROWS_PER_CYCLE=100_000` **跨清理目标周期总行数硬预算**（`delete_batches` 接受 `row_budget`，单批行数受剩余预算约束），`run_manual_retention` 人工触发最多 3 轮（`MANUAL_RETENTION_MAX_ROUNDS`），任何配置组合与补跑均不可绕过；`backend/crates/config/src/model.rs` 配置校验；生产 `backend/config.json` 为 `interval_sec=300 / delete_batch_size=500 / max_batches_per_cycle=200`。测试：`run_cycle_respects_global_row_budget`（250 行事件、预算 100 行截断在 100）、`manual_retention_runs_at_most_three_rounds`（3 轮上限、空轮提前停止、>3 轮请求收敛到 3）、`manual_retention_preserves_protected_alerts_and_evidence`、`manual_retention_stops_on_cycle_error`；**本轮收紧人工入口**：只清理过期普通事件/进程/统计，跳过受保护数据（告警/高风险/审计）删除与证据字典 GC，任一轮出错（锁冲突/磁盘不足/证据不一致）立即停止后续轮次；`storage` lib 单测 140 项全通过。 |
| B4 字节差分不是独立行速率证据；差分/多窗统计 | 部分修复 | `backend/crates/app/src/monitoring.rs`（采样快照含 queue/wal/batch/capacity/isolation）、`storage/src/wal/manager.rs`（WAL 空间/段指标）、`batch_writer.rs`（持久化/去重/丢弃计数）；测试：`app/tests/real_pipeline_wal.rs`、`storage/tests/*`。缺少 1s/60s/5min 多窗分位、有效页/空闲页与唯一事件 ID 的统一报告。 |

## 二、R1 证据过滤与路径白名单（R1-1–R1-3）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R1-1 35% 收益条件与摘要口径验证 | 待现场验证 | `0bf4b48`；`collector-windows/src/file_collector.rs`（`OpenTracker`、`open_summary`、`persist_open_summary_only`）、`collector-core/src/config.rs`；测试：`app/tests/real_file_events.rs`（默认只落 `create/rename/delete`，单次 Open 抑制）、`real_file_paths.rs`（Read 经文件对象/键关联）。无同一输入双跑与 35% 字节收益验收。 |
| R1-2 批准根目录、卷/路径组件、重解析与大小写规则 | 部分修复 | `0bf4b48`；`collector-core/src/config.rs::default_excluded_paths`（17 条子串清单）、`collector-windows/src/file_collector.rs::should_filter_excluded_path`（仅 Open、`to_lowercase().contains` 子串匹配）。缺少卷/路径组件解析、重解析点、动态目录展开与批准清单机制。 |
| R1-3 只抑制纯 Open、保留对象→路径关联，不误丢 Write/Create/Delete | 部分修复 | `collector-windows/src/file_collector.rs`：分发循环先 `resolve` 更新 `FilePathCache` 再过滤，仅 Open 进入 `should_filter_excluded_path`；Write 不逐条落库而进入 `WriteTracker` 聚合。测试：`real_file_events.rs`、`real_file_paths.rs`、`file_collector::tests`。缺少 provider/disposition/完成状态分类。 |

## 三、R2 准入、ACK 与耐久性（R2-1–R2-5）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R2-1 AdmissionGate 顺序、序号与连续前缀 ACK | 部分修复 | `0bf4b48`；`event-pipeline/src/persistence.rs`（stage/replay/批量提交）、`storage/src/wal/*`（段/游标/恢复）、`storage/src/batch_writer.rs`（容量保护丢弃）。测试：`app/tests/real_pipeline_wal.rs`、`storage/src/wal/*` 单测。代码中无独立 `AdmissionGate` 与 `(stream_epoch,lane,seq)` 前缀确认协议。 |
| R2-2 Drop 批次序号归属与 `drop_record` 恢复语义 | 部分修复 | `0bf4b48`、`0008` 迁移新增 `drop_record(id, recorded_at, source, reason, count, detail)`；`batch_writer.rs::record_drop_durable` 同事务写入，测试 `protect_drop_is_durably_recorded`、`protect_drop_record_failure_returns_error_and_rolls_back_batch`。未实现序号区间/空洞/ACK 语义。 |
| R2-3 commit/ACK 掉电模型与 `synchronous` | 部分修复 | `c000698`（`BEGIN IMMEDIATE`、写事务化）；`storage/src/database.rs:86` 仍为 `synchronous=NORMAL`，启动执行 `wal_checkpoint(TRUNCATE)`；WAL 重放/隔离测试见 `storage/src/wal/wal_sink.rs`、`app/tests/real_pipeline_wal.rs`。未提供 `FULL` 或系统掉电等价性验证记录。 |
| R2-4 满盘/Critical 优先级、预留、预占与健康通道 | 部分修复 | `0bf4b48`；`storage/src/retention.rs::CapacityGuard`、`batch_writer.rs::screen` 仅保护性丢弃普通事件并记 `drop_record`；测试：`guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`、`protect_drop_is_durably_recorded`。无 Critical 独立预留、预占、满盘元数据/健康事件独立通道。 |
| R2-5 128→192 MiB 配额与现场核验 | 部分修复 | `storage/src/wal/config.rs`（`max_segment_size`/`total_quota_bytes` 校验与单测）、`app/src/monitoring.rs`（运行配置 16 MiB 段/128 MiB 总配额）；未实现/未批准 192 MiB 方案，缺工作集峰值与卷余量现场核算。 |

## 四、R3 证据字典、版本与恢复（R3-1–R3-15）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R3-1 单写者、字典化存储、差量维护与 0009 延后 | 部分修复 | `0bf4b48`；`migrations-sqlite/0007_alert_evidence_store.sql`、`0008_evidence_lifecycle_audit_drop.sql`；`alert_evidence_store.rs::persist_alert_references/refresh_pin_states`。测试：`dictionary_store_keeps_both_directions_and_cascade`、`gc_does_not_delete_pin_that_gained_new_reference`。未新增 0009，旧版本晚到由版本门部分覆盖。 |
| R3-2 SQLite 参数绑定、分块与 `alert_id`/`event_id` 绑定 | 已修复 | `alert_evidence_store.rs`、`storage/src/alert_evidence.rs`（`chunks(400)` + 逐值占位符/逐值 `bind`）；测试：`storage` lib 125 项全通过；`sqlite_backend_end_to_end_without_mysql`、`m5_risk_event_idempotency` 通过。 |
| R3-3 `rows_affected`/解码错误强制校验、事务回滚 | 部分修复 | `alert_evidence_store.rs` 解码失败返回 `AEGIRNError`、引用刷新与字典写入在事务内；测试：`alert_evidence_store` 2 项、`batch_writer` 相关测试。未对所有更新路径逐一断言 `rows_affected()` 与期望计数一致。 |
| R3-4 告警删除单事务、重复删除幂等与墓碑 | 部分修复 | `0bf4b48`；`retention.rs` 删除告警行时同事务 `alert_version::tombstone_alert_tx` 并 `reconcile_pin_states_tx`；`alert_version.rs` 墓碑逻辑；测试：`alert_versions_reject_stale_replay_and_isolate_same_version_conflict`、retention 相关单测。无独立手动删除告警 API 的完整回归。 |
| R3-5 版本比较、同版本冲突隔离与删除后回放 | 已修复 | `0bf4b48`、`c000698`；`storage/src/alert_version.rs`（`screen_alert_versions`、`alert_version_state`、`alert_version_conflict`、`tombstone_alert_tx`）；测试：`alert_versions_reject_stale_replay_and_isolate_same_version_conflict`，`0008` 迁移已应用。 |
| R3-6 源事件存在/保留核验与删除语句内重验 | 已完成 | `8b785b5`、`0bf4b48`；`retention.rs::delete_one_batch__impl_sqlite` 在删除条件内联 `evidence_id_map/evidence_pin_state` 安全窗与 `retention_evidence_pin` 双重保护；上一轮删除语句改用 LEFT JOIN 且反向索引 `alert_evidence_index` 存在即保护、pin_state 缺失视为受保护（测试 `retention_protects_referenced_evidence_despite_stale_refcount`）；**本轮补齐**：`alert_evidence_store.rs::reconcile_evidence_integrity` 解码引用束，将每个证据 ID 回查 `security_event` 源事件存在性（`missing_source_events`），缺失即结构性阻断；Retention 与 GC 在结构性异常时一律跳过，且不静默刷新派生状态/不删除/不忽略，测试 `reconcile_detects_missing_source_events_and_blocks_deletion`、`retention_blocks_deletion_when_referenced_source_event_is_missing`、`retention_preserves_durable_pins_without_materialized_refs`、`retention_preserves_persisted_evidence_outside_the_memory_snapshot`。 |
| R3-7 保护截止取全部存续引用所需最大值 | 部分修复 | `alert_evidence_store.rs`（`zero_since` + 24h `EVIDENCE_PIN_SAFETY_WINDOW_SECS`）、`retention.rs`（证据豁免与安全窗）；测试：`evidence_is_protected_while_alert_exists_then_reclaimed_after_safety_window`。采用安全窗保守延期，未实现逐源最大保护截止重算。 |
| R3-8 `pin_id` 高水位/分配原子性与范围校验 | 已修复 | 新增迁移 `backend/migrations-sqlite/0009_evidence_pin_allocator.sql`（高水位 `evidence_pin_allocator`，不回改既有迁移；仅新增表/初始化，回滚风险低）+ `database.rs` 幂等建表；`alert_evidence_store.rs::allocate_pin_id` 在同一 `BEGIN IMMEDIATE` 事务内原子分配 `u32` pin_id，GC/清空后不复用，分配完 `u32::MAX` 置 `exhausted=1` 并返回明确错误、整批回滚；测试：`pin_id_allocator_is_persistent_and_never_reuses_ids`、`pin_id_exhaustion_fails_without_wrapping_or_partial_write`（storage lib 140 项全通过）。 |
| R3-9 GC 候选与删除同语句、重验引用 | 已修复 | `storage/src/alert_evidence_store.rs::gc_unreferenced_pins` 使用单条 `DELETE ... WHERE pin_id IN (SELECT ... ref_count=0 AND zero_since<=? AND NOT EXISTS ...)`；测试：`gc_does_not_delete_pin_that_gained_new_reference`。 |
| R3-10 GC 安全窗 `zero_since` 单调起点与调度 | 部分修复 | `alert_evidence_store.rs`：`zero_since` 在引用清零时 `COALESCE(zero_since, now)`、重新引用置 NULL；`retention.rs` 每轮调用 `gc_unreferenced_pins`；测试：`alert_evidence_store::tests`（2 项）、retention GC 测试。未有重放安全水位/两周期 SLA 验证。 |
| R3-11 0008 历史回填计数/期限/缺失清单与恢复次序 | 部分修复 | `0bf4b48`、`8b785b5`、`c000698`；`0008` 迁移初始化 `evidence_pin_state`/`alert_version_state`/`alert_evidence_backfill_state`；`storage/src/alert_evidence.rs` 分批回填、断点续跑、对账；测试：`backfill_resumes_from_cursor_and_is_idempotent`。历史缺失 7,457 条已记入 `alert_evidence_missing`（未修改/不恢复，沿用既有登记）。 |
| R3-12 DROP 旧表/旧读者兼容/0009 独立审批 | 部分修复 | `0007` 迁移已 `DROP TABLE alert_evidence_ref/alert_evidence_backfill` 并重建新表；`0008` 保留字典与反向索引；迁移在 `storage` 集成测试中跑通（`tests/sqlite_backend.rs` 等）。无旧读者兼容期、reverse rebuild 与 0009 审批/演练记录。 |
| R3-13 独立对账判据（五项全量对账） | 已完成 | `storage/src/evidence_integrity.rs` 提供按告警的证据完整性 `complete/partial/missing/unknown`（上限 200 告警/64 引用、分块 400），并有边界测试；`alert_evidence_store.rs::reconcile_evidence_integrity` 只读检测缺失引用目标、孤儿索引/引用束、索引与引用 blob 不一致、状态计数不一致、不可恢复缺失登记及分配器高水位异常，返回 `blocks_deletion()`；**本轮补齐**：告警版本一致性（`alert_missing_version_state`/`version_state_without_alert`/`tombstone_with_live_alert`/`alert_version_mismatches`，含 content_hash 与 accepted_version 重算）、证据快照一致性（`bundle_alert_time_mismatches`/`alerts_missing_evidence_bundle`/`alert_payload_ref_mismatches`）、源事件存在性（`missing_source_events`）；`retention.rs` 在删除前调用，结构性异常时阻止事件删除与证据 GC，且跳过 `reconcile_pin_states` 不静默修正；测试 `reconcile_detects_missing_reverse_and_dangling_and_missing_records`、`reconcile_detects_orphan_index_and_ref_bundle_rows`、`reconcile_detects_missing_source_events_and_blocks_deletion`、`reconcile_detects_alert_version_mismatch_and_tombstone_with_live_alert`、`reconcile_detects_evidence_snapshot_mismatches`、`retention_blocks_deletion_when_evidence_integrity_is_inconsistent`、`retention_blocks_evidence_gc_when_integrity_is_inconsistent`；storage lib 145 项全通过。 |
| R3-14 恢复演练、一致边界增量重放与旧快照覆盖 | 未处理 | 仓库无面向 §6 的隔离恢复/增量重放/游标匹配验证脚本或测试；现网仅有备份文件（`aegirn.db.pre-vacuum-20261216`）与 `scripts/isolated-instance.ps1` 隔离启动能力，未接入恢复对账流程。 |
| R3-15 分阶段磁盘收益测量 | 部分修复 | `retention.rs` 记录 `reclaimed_bytes`、`capacity_bytes`，`database.rs` 提供文件字节；`storage/src/wal/manager.rs` 提供 WAL 空间指标。未按 0007/0008/0009 分阶段测有效页/重复页/每告警 WAL 字节。 |

## 五、R4 身份、授权与审计（R4-1–R4-6）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R4-1 只读与处置分离、最小权限代理与 IPC 边界 | 不适用-拟议设计 | 当前实现未采用决策书的命名管道/独立代理方案，而是本机 127.0.0.1 HTTP API + 角色权限；`auth/src/permissions.rs`、`app-api/src/routes.rs`、`app-api/src/middleware.rs` 已分离 `ReadEvents/ReadAlerts/ReadCorrelation` 与处置权限；测试：`middleware` 角色解析、`permissions` 单测。 |
| R4-2 命名管道客户端进程令牌/模拟安全上下文校验 | 不适用-拟议设计 | 无命名管道实现（未检索到 `GetNamedPipeClientProcessId`/模拟/线程令牌代码）；当前以 Bearer 令牌解析 `Role::Administrator`/`Role::DesktopOperator`（`auth/src/token.rs`、`app-api/src/state.rs`、`middleware.rs`），无 PID 令牌校验路径。 |
| R4-3 `service.env` 秘密与普通配置分离、最小 ACL | 已修复 | `8b785b5`；`app/src/service_env.rs` 白名单；`scripts/configure-service-env.ps1`、`install-service.ps1`：`service.env` 仅 SYSTEM/Administrators，`service.public.env` Users RX，`desktop.token` 仅桌面用户 SID，并含 ACL 校验；本会话现网核验服务以 `LocalSystem` 运行、配置文件与 ACL 生效。 |
| R4-4 旧全权凭据退役、`legacy_token_accepted` 与回滚安全 | 部分修复 | `auth/src/permissions.rs`（`Administrator` 全权、`DesktopOperator` 受限权限）、`app-api/src/middleware.rs::resolve_role` 测试 `resolves_admin_and_desktop_tokens_to_distinct_roles`；已移除 `Users:R` 秘密读取与决定书中的 `legacy_token_accepted` 开关（无该配置）。静态管理员令牌仍在 `service.env`，未有轮换/吊销时效验收。 |
| R4-5 服务/桌面/代理账户与有效权限现场取证 | 待现场验证 | `scripts/install-service.ps1`/`configure-service-env.ps1` 做 SID/ACL 校验；本会话确认服务 `StartName=LocalSystem`。未见覆盖所有账户/服务 SID/完整性级别与 IPC 清单的完整签署记录。 |
| R4-6 高权操作 intent/result/unknown 持久审计与失败拒绝 | 已修复 | `8b785b5`、`0bf4b48`；`app-api/src/audit.rs`（`begin/finish/finish_failure`，审计不可用即拒绝，结果写失败保留 `unknown`）、`audit/src/lib.rs`、`0008` 审计列；测试：`audit_unavailable_refuses_high_risk_action`、`intent_and_result_are_persisted_per_request`、`result_audit_failure_preserves_unknown_record`。本会话现网实测 `firewall.block`/`firewall.unblock` 均生成 intent+result 两行，对象/调用者/结果/时间正确。 |

## 六、R5 告警状态机与冷却（R5-1–R5-7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R5-1 单次敏感事件/阈值首报/持续摘要/周期风险分层与升级 | 部分修复 | `12cda03`、`0bf4b48`；`event-pipeline/src/alert_aggregator.rs`（确定性时间网格 bucket、首条立即输出、后续累积汇总、冷却抑制）、`detection_stage.rs`、`batch_writer.rs::apply_alert_cooldown`；测试：`storm_is_bounded_by_cooldown`、`deferred_window_merges_hits_within_window`、`cooldown_suppresses_then_reopens_with_accumulated_evidence`、`critical_first_reports_bypass_cooldown`。未覆盖完整升级/独立信号链路。 |
| R5-2 `hit_count`/`episode_count`/`digest_seq` 精确口径 | 部分修复 | `alert_aggregator.rs`：`Bucket.triggers/evidence_total/suppressed`、`AlertAggregationMetrics{raw_triggers,aggregated_triggers,cooldown_suppressed,dedup_suppressed}`；测试见上。未拆成独立 `hit_count`/`episode_count`/`digest_seq` 验收字段与精确回放断言。 |
| R5-3 `Recovering`/恢复计时、TTL、静默与定时器推进 | 部分修复 | `alert_aggregator.rs::flush_due` 与 `due_at` 网格驱动；测试：`deferred_window_merges_hits_within_window`、`cooldown_suppresses_then_reopens_with_accumulated_evidence`。无显式 `Recovering` 状态机、短会话尾摘要/关闭记录与重启恢复验证。 |
| R5-4 迟到/乱序/水位与窗口边界修正 | 部分修复 | `alert_aggregator.rs` 以事件时间 `cycle_of` 固定周期并支持已到期周期立即输出（`late` 分支）；`behavior_stage.rs` 有 `late_skipped` 计数。无迟到水位、乱序更正与缺流验收测试。 |
| R5-5 批量上限与关键首报保留、分页/耐久排队 | 已完成 | `detection_stage.rs` 先保留 Critical 再截断普通告警；上一轮修正 Critical 优先占用配额、普通告警仅用剩余配额（`select_alerts_within_limit`，`critical_alerts_are_never_dropped_and_use_quota_first`）；行为阶段普通告警满队列丢弃写耐久 `drop_record`（`pending_overflow_produces_durable_drop_notice`）；`70d83e0` 检测截断耐久记录与 `alerts_last_truncation_at_ms` 保持；**本轮补齐 Critical 超单批上限跨批耐久**：`persistence.rs::persist_batch` 将超过批次硬上限的事件按序拆分为多个不超过硬上限的批次，并在任何 `commit` 之前把所有批次全部 `stage` 进 WAL（崩溃/重启后可从 WAL 重放恢复；确定性 `event_id` + 主键幂等保证重复重放不新增），Critical 先于普通告警占用配额、后续批次只承载超量 Critical，普通告警不挤占 Critical 专用容量；测试 `critical_overflow_spills_into_staged_batches_without_dropping_critical`、`critical_overflow_when_queue_full_still_drains_and_never_drops`、`critical_overflow_is_durable_before_commit_and_recovers_idempotently_after_restart`；event-pipeline lib 100 项全通过。 |
| R5-6 流量范围收敛/方向与端点排除规则 | 未处理 | `detection/src/rules.rs` 当前仅有网络/DNS/进程阈值与组合规则（默认 10 条），未见按方向/端点/连接实例的排除条件与影子标签配置；无对应验收测试。 |
| R5-7 切换前后同窗告警集合映射与无解释消失 | 待现场验证 | 仅单元测试覆盖聚合/冷却行为（`alert_aggregator` 单测、`behavior_stage` 单测）；无同流双跑、旧多条→新 episode 映射及零未解释消失的现场验收记录。 |

## 七、R6/R7 检测规则与证据固化（F1–F7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| F1 四条 R6 文件行为规则及输入契约 | 未处理 | `detection/src/rules.rs::default_rules` 仅含 `HighConnRate/ManyUniqueIps/ManyUniqueDomains/HighFailureRatio/HighQueryRate/QueryThenConnect/SuspiciousCombo/ProcParentChild/ProcBurst/ProcAbnormalExitCluster`；未实现 `file.mass_open.v1`、`file.encrypt_sequence.v1`、`file.sensitive_access.v1`、`file.usb_mass_copy.v1`。 |
| F2 Open 事件消费者、摘要可回放性与取证声明 | 部分修复 | `0bf4b48`；`collector-core`/`file_collector.rs` 的 `open_summary`/`persist_open_summary_only`、`app/tests/real_file_events.rs`、`real_file_paths.rs`、`storage/src/evidence_integrity.rs`。无 provider 字段清单、消费者清单、采样计划与摘要回放等价验证。 |
| F3 R7 行速率与 tier 字节分解 | 部分修复 | `app-api/src/monitoring.rs` 输出事件速率/队列/批量/容量/丢弃指标；`storage/src/batch_writer.rs` 输出 `dropped_by_capacity` 与告警截断字段；`app/tests/real_pipeline_wal.rs`。无 28 分钟同窗 `非Open+T1+T2+固化+其他` 分解与 tier 字节实测。 |
| F4 T1/T2/T4 分层顺序、检测状态优先于淘汰 | 部分修复 | `storage/src/retention.rs::CapacityGuard::admit` 仅丢弃普通事件并保留 pinned 证据（测试 `guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`）；`file_collector` 有 `OpenTracker` 与 `WriteTracker` 界限。未实现完整 T1 优先级与跨阈值 T2 补齐契约。 |
| F5 采样/上下文/主体的全局有界内存与 PID 复用隔离 | 部分修复 | `detection/src/context.rs`（`MAX_STORED_STRINGS_PER_SUBJECT`/`MAX_STORED_STRING_BYTES`）、`event-pipeline/src/behavior_stage.rs`（`max_subjects`/容量）、`file_collector.rs`（`OPEN_CAPACITY`/`WRITE_TRACKER_CAPACITY` 淘汰计数）。未见每进程 256 环、全局字节与并发复制峰值测试。 |
| F6 告警整体写入与引用上限/截断诚实记账 | 部分修复 | `0bf4b48`、`c000698`；`batch_writer.rs`：`MAX_PERSISTED_ALERT_REFERENCES=64`、`source_event_ids_total/truncated`，测试 `oversized_alert_payload_keeps_full_references_in_index`、`alert_evidence_store` 全量引用测试；仅保证有界尽力回看，非“整体无限成功”。 |
| F7 快照冻结、幂等边界与证据/告警事务联动 | 部分修复 | `alert_evidence_store.rs` 与 `alert_version.rs` 在同一批事务中持久化引用/版本/墓碑；`batch_writer.rs` 测试覆盖批次/丢弃回滚。未有 `(alert_id,version,快照边界)` 冻结、异步落库前清空/重试恢复的专项测试。 |

## 八、全局门禁与验收（G1–G7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| G1 构建前磁盘/target 门禁与 Windows 路径策略 | 已完成 | `scripts/check-rust.ps1`：`Get-DirBytes`、`Get-Volume` 检查 10GB target 上限与 15GB 剩余空间，禁止清理 target；**本轮修复**：cargo 调用期间临时将 `$ErrorActionPreference` 切为 `Continue` 并把原生 stderr 按文本转发，避免 Windows PowerShell 5.1 非交互模式因 `ErrorActionPreference=Stop` 把 cargo 进度 stderr 当终止错误提前退出，保留 `$LASTEXITCODE` 判定与 finally 恢复；**实测** `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File scripts\check-rust.ps1 -Package aegirn-app` 退出码 0，`Finished dev profile`、target 3.29GB 门禁输出正常。 |
| G2 固定负载长稳、混合与预置年龄分布验收 | 部分修复 | `event-pipeline/examples/m4h_soak_probe.rs`、`m4_isolation_probe.rs`、`m4_shared_queue_probe.rs` 与 `storage/tests/*` 存在；无 4h/72h/7–10 天同负载稳态与增长斜率验收记录。 |
| G3 `D ≥ 1.2×A_peak` 净排空能力验收 | 待现场验证 | `retention.rs` 支持每轮分批删除与 `reclaimed_bytes`；本会话观察到 7 轮实际删除（100000/100000/100000/34898/961/5831/52337，耗时见运行日志），但仓库/现场尚无同窗 A_peak 与 D 的 1.2× 对比验收。 |
| G4 故障注入（Windows 强杀/掉电/满盘/损坏）验收 | 部分修复 | `storage/tests/m4_batch_crash_recovery.rs`、`storage/src/wal/wal_sink.rs`（部分写入/损坏隔离/重放）、`app/tests/real_pipeline_wal.rs`、`storage/tests/sqlite_backend.rs`；无 Windows 强杀+系统掉电矩阵、32 MiB 正常负载 1h 连续运行记录。 |
| G5 单 run_id 可复算指标与独立核对口径 | 部分修复 | `app-api/src/monitoring.rs`（队列/批处理/容量/丢指标）、`event-pipeline/src/persistence.rs`、`storage/src/evidence_integrity.rs`；测试：`monitoring`/`monitoring_queries` 单测。未见 `run_id` 期初期末唯一 ID 恒等式、ETW EventsLost 与 `drop_record` 失败/GC 暂停的统一指标。 |
| G6 50 例/72h/7 天/10 天独立验证集与标注 | 待现场验证 | 仅有 `detection/src/rules.rs` 与 `correlation` 单测（65 项）、ETW 真机用例（`real_dns_events` 通过；2026-12-16 复测 `real_file_events`/`real_file_paths`/`real_network_events` 在当前用户会话下 `decoded=0` 失败，独立探针 `etw_file_probe` 直证 Kernel-File ETW 会话零事件，判定为环境问题待复验，见九-N6）；无独立验证集、逐规则阳性/阴性数、误报率与 7–10 天长稳记录。 |
| G7 R1/R7/R6 联合发布、依赖顺序与回滚不变量 | 未处理 | 当前仅有 `config.json`/配置模型中的采集器/维护开关，未见 R1/R7/R6 联动放量、先撤 R1/R7 依赖、未发送状态保留与恢复点核对的门禁实现或测试。 |

## 九、本轮新增发现与整改（2026-12-16 容量观测/Retention/告警可观测性专项）

> 背景：`maintenance.enabled=false` 期间发现容量监控完全失效（`used_bytes` 仅由 Retention 周期 `observe()` 刷新，冻结为 0，Protect 失去触发条件）；同时 `alerts_dropped` 静默截断、`path_cache` 整表轮换等问题在本轮一并处理。新增条目编号 N1–N8，不改动既有编号。

| 新增条目 | 当前状态 | 对应 commit/文件/测试/现场证据 |
|---|---|---|
| N1 容量观测与 Retention 删除彻底解耦（maintenance=false 时容量监控与 Protect 仍有效） | 已修复 | `4865ad0`；`storage/src/retention.rs`：`CapacityGuard` 新增 `last_observed_at`/`observation_failures`/`observation_stale`，`observe_capacity()` 只读测量（与 `run_cycle` 同一套口径：`sqlite_file_bytes` + WAL/日志/隔离区目录 + 卷余量），**不删除、不 VACUUM、不 checkpoint、不建事务**；`app/src/monitoring.rs`：`spawn_capacity_observer_task` 无条件启动（`capacity_interval_sec` 默认 30s，校验 5..=3600，启动延迟 10s，失败按间隔自恢复）；`app-api/src/routes.rs` health 注入 `capacity-monitor` 模块并在观测失联时整体降级。**真机验收**：maintenance.enabled=false 下 30s 间隔连续观测（07:08:44→07:09:14→07:10:44Z），`used_bytes` 持续刷新（79.37%）、`observation_stale=false`、`protecting=false`、`dropped_by_capacity=0`，health=healthy 且含 capacity-monitor: healthy。测试：`observe_capacity_refreshes_guard_without_deleting`（观测触碰 0 行数据）、`capacity_states_follow_budget`。 |
| N2 容量观测失败不得重置 used_bytes 或伪报 Normal | 已修复 | `4865ad0`；`retention.rs::observe_failed()` 只累计失败并标记失联，不改 used_bytes/state/Protect 判定；测试：`observe_failure_keeps_last_values_and_marks_stale`（失败后 used_bytes 不变、状态保持 Warning、恢复后清除失联态）。 |
| N3 Retention 全入口收敛：人工触发最多 3 轮、每轮最多 100,000 行 | 已修复 | `4865ad0`；入口审计：全库 `run_cycle` 仅 1 个生产调用方（周期任务，受 `enabled` 门控）+ 测试，无其他定时器/重试/补跑路径；`run_manual_retention()`（`MANUAL_RETENTION_MAX_ROUNDS=3`，空轮提前停止，>3 轮请求收敛到 3）；`MAX_ROWS_PER_CYCLE=100_000` 周期硬预算贯穿全部清理目标；新增 API `POST /api/v1/maintenance/retention/run`（`app-api/src/maintenance.rs`，Administrator 权限、`compare_exchange` 串行互斥、异步 202 + Drop 守卫复位、无排队/无重试）与 `GET /api/v1/maintenance/retention/status`（真机验证返回 `{"running":false,"max_rounds_per_trigger":3,"max_rows_per_round":100000}`）。测试：`manual_retention_runs_at_most_three_rounds`、`run_cycle_respects_global_row_budget`。本轮未实际触发 Retention（遵守红线）。 |
| N4 alerts_dropped 普通告警截断耐久可观测（Critical 无条件保留） | 已修复 | `70d83e0`；`event-pipeline/src/detection_stage.rs`：截断产出 `TruncationNotice`（`take_truncation_notice` 一次性取走）；`persistence.rs` 经 `record_drop("detection.batch_limit","ordinary_truncated",...)` 写耐久 `drop_record` 表；新增 `SchedulerMetrics.alerts_last_truncation_at_ms`。**真机证据**：`drop_record` 表 1016 行，含 `dropped=211, critical_kept=0, ordinary_kept=64, limit=64`（2026-12-16 15:09Z）。单测：`truncation_produces_observable_notice_and_keeps_critical`（Critical 不计入 dropped、保留集=配额内普通+全部 Critical）。generated/deduplicated/aggregated/alerts_dropped/capacity_dropped 五类口径在指标中独立呈现（`dropped_by_capacity` 与 `alerts_dropped` 分列）。 |
| N5 文件事件 bridge 缓冲与 path_cache 有界优化 | 部分修复 | `9446d59`；`collector-core/src/file_resolver.rs`：`MAX_CACHED_PATH_BYTES=1024`（超长路径不入缓存）、`cached_path_bytes`/`memory_bound_bytes` 实测指标（插入/覆盖/淘汰/过期/释放全路径字节记账），最坏 ≈75MiB、常态 ≈17MiB；`config.rs` 默认 file bridge 16384→32768、path cache 16384/120s→65536/300s（旧配置在 ~6K 事件/秒下约 3 秒整表轮换、命中率 ~25%，是 `path_unresolved` 偏高主因）。测试：`oversized_paths_are_not_cached_memory_bound_holds`、`eviction_and_expiry_reclaim_path_bytes`（collector-core 10 项全通过）。**剩余工作**：命中率/淘汰率改善需新默认运行一段时间后用真实数据复核（当前窗口 bridge_dropped=0、path_cache 新参数已生效）；bridge 突发丢弃的可观测性已有计数，无分通道速率指标。 |
| N6 【新发现问题】真机 ETW 文件/网络捕获测试在当前用户会话下不可用 | 待现场验证 | 现象：`real_file_events`/`real_file_paths`/`real_network_events` 失败（`decoded=0`）；独立探针 `etw_file_probe` 直证 Kernel-File ETW 会话零事件（keywords=0x1fb0，事件直方图为空），而 `real_dns_events` 通过、服务进程（SYSTEM）此前文件采集正常（decoded 1800 万+/51min）——判定为用户会话/环境级问题，与代码无关（本轮修改不触及 ETW 会话/解码路径）。待办：在 SYSTEM/服务上下文或具备内核 ETW 权限的环境复验三个测试；已如实改写 G6 的过时证据。 |
| N7 【新发现问题】服务异常终止时泄漏 ETW 实时会话 | 部分修复 | 2026-12-16 14:34 服务被外部终止后，`AEGIRN-ProcessCollector` 实时会话残留（`logman query -ets` 证实），会导致下次服务启动时同名会话冲突；本会话已 `logman stop "AEGIRN-ProcessCollector" -ets` 清理并确认恢复。**剩余工作**：代码层启动前检测/复用同名残留会话（或停止时保证 `StopTrace`）尚未实现，建议在 `collector-windows` 启动路径增加残留会话处理。 |
| N8 【运行风险提示】无自动 Retention 期间容量逼近预警线 | 待现场验证 | 2026-12-16 15:10 实测 `used_bytes=1,278,337,639`（79.37%），接近 `db_warning_pct=80`；`maintenance.enabled=false` 期间无自动清理，只有 N1 的观测与 Protect 准入（Protect 触发后仅保护性丢弃普通事件、不回收空间）。建议：尽快人工触发 `POST /api/v1/maintenance/retention/run`（3 轮上限内）或修正保留期参数（当前 `event_retention_hours=1` 过激）后恢复自动调度。 |

## 十、2026-12-16 第二轮：容量安全闭环、证据与告警可靠性集中修复

| 新增条目 | 当前状态 | 对应文件/测试/验证证据 |
|---|---|---|
| N9 【新发现问题并修复】Protect 判定在批量写入 screen 中漏掉磁盘压力/binlog 压力 | 已修复 | 缺陷：`batch_writer.rs::screen` 以 `guard.state() == Protect` 作为唯一准入条件，物理磁盘低于保护线（`disk_pressure`）或 binlog 超线（`binlog_pressure`）时普通事件未被保护；修复为统一使用 `guard.protecting()`，Protect 触发/解除与 `CapacityGuard` 同口径；测试 `disk_pressure_triggers_batch_writer_protection_of_ordinary_events`（普通事件丢弃并记录 `capacity_protect` drop_record，告警保留）。 |
| N10 【新发现问题并修复】人工 Retention 会清理受保护告警/高风险数据并可能 GC 证据字典；失败后仍继续下一轮 | 已修复 | `retention.rs::run_cycle_inner` 增加 `allow_protected_deletion`/`allow_evidence_gc` 开关，`run_manual_retention` 固定关闭二者（只回收过期普通事件/进程/统计，证据固定集合与反向索引保护不变）；任一轮 `errors` 非空立即停止剩余轮次（单批事务回滚、已提交批次保留、仍受 3 轮/10 万行/全局行预算上限）；测试 `manual_retention_preserves_protected_alerts_and_evidence`、`manual_retention_stops_on_cycle_error`。未在实际生产库触发人工 Retention（遵守红线）。 |
| N11 【新发现问题并修复】容量统计在目录重叠/与 SQLite 同目录时重复计算；磁盘探测失败未标记 stale | 已修复 | `app/src/monitoring.rs::other_storage_bytes` 统一 WAL/日志/隔离区口径：根目录规范化去重（含嵌套）、排除 SQLite 主库与 `-wal`/`-shm` 侧车文件（由 `sqlite_file_bytes` 单独计入）；`bootstrap.rs`/容量观测/Retention 共用该口径；观测任务卷剩余空间探测失败时保留已测 `used_bytes` 并调用 `observe_failed()` 标记 stale（不伪报 Normal）；测试 `other_storage_bytes_excludes_sqlite_and_deduplicates_overlapping_roots`、`sqlite_file_bytes_counts_main_wal_and_shm_once`。 |
| N12 【新发现问题并修复】普通告警截断配额计算与行为阶段丢弃不可观测；Critical 重复重放 | 已修复 | `detection_stage.rs::select_alerts_within_limit`：Critical 占用 `limit` 配额优先保留，普通告警仅用 `limit - critical` 剩余配额（测试 `critical_alerts_are_never_dropped_and_use_quota_first`）；`behavior_stage.rs` 新增 `BehaviorDropNotice`（普通告警待发队列溢出/构建失败计数）并由 `persistence.rs` 写耐久 `drop_record("behavior.batch_limit","ordinary_truncated",...)`（测试 `pending_overflow_produces_durable_drop_notice`）；`alert_aggregator.rs` Critical 按 event_id 幂等去重（避免同一异常重复输出）；`SchedulerMetrics` 增加 `alerts_deduplicated` 显式口径。 |


