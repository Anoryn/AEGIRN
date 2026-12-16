# AEGIRN 整改状态追踪（依据《AEGIRN_实施前最终技术复核》）

- 代码基线：`9446d59`（前序基线 `ef19d58`，新增 `4865ad0`/`70d83e0`/`9446d59`；2026-12-16 第二轮修复及后续收尾项已完成并清理，见顶部清理记录）。
- 已完成清理（原编号）：B3、B4、R1-1、R1-2、R3-2、R3-3、R3-4、R3-5、R3-6、R3-8、R3-9、R3-10、R3-13、R3-15、R4-3、R4-6、R5-2、R5-5、F3、F5、F6、G1、N1、N2、N3、N4、N9、N10、N11、N12。这些条目已彻底完成并通过测试/验收，按要求从本追踪文档移除；原有未完成、部分修复、待现场验证与不适用条目保留。
- 工作区备注：`backend/config.json` 当前有未提交修改（`maintenance.enabled=false` 停止自动 Retention；新增 `capacity_interval_sec=30` 独立容量观测间隔；file_collector `bridge_capacity=32768`、`path_cache_capacity=65536`、`path_cache_ttl_sec=300`），需下次服务启动生效。
- 状态取值限定：**部分修复** / **不适用-拟议设计** / **待现场验证** / **未处理**（彻底完成的「已修复/已完成」条目已从本文档清理）。
- 验收基准更新（2026-12-16 15:0x）：服务 RUNNING（PID 21544），运行二进制 SHA256 `71E9BF9E…2A0090`，迁移 1–8，capacity-monitor 观测正常运行（maintenance.enabled=false 下 used_bytes 持续刷新）。

## 一、§2 容量与增长口径（B1–B4）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| B1 时间窗不闭合、缺少同口径行数闭合对账 | 部分修复 | `0bf4b48`、`8b785b5`；`backend/crates/storage/src/retention.rs`（`run_cycle` 每轮计数）、`batch_writer.rs`（`record_drop_tx` 同事务落 `drop_record`）、`migrations-sqlite/0008_evidence_lifecycle_audit_drop.sql`；测试：`storage` 单测 125 通过、`retention::tests`、`batch_writer::tests::protect_drop_is_durably_recorded`。尚无 `期初+新增-删除=期末` 的独立闭合对账测试。 |
| B2 “物理上不可能”与 1.49× 下界 | 不适用-拟议设计 | 复核对象为决策书的算术/推理口径；当前实现使用实际文件字节（`database.rs::sqlite_file_bytes`、`retention.rs` 的 `capacity_bytes`/`other_storage_bytes`），未在代码中承诺 1.49× 下界。 |

## 二、R1 证据过滤与路径白名单（R1-1–R1-3）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R1-3 只抑制纯 Open、保留对象→路径关联，不误丢 Write/Create/Delete | 部分修复 | `collector-windows/src/file_collector.rs`：分发循环先 `resolve` 更新 `FilePathCache` 再过滤，仅 Open 进入 `should_filter_excluded_path`；Write 不逐条落库而进入 `WriteTracker` 聚合。测试：`real_file_events.rs`、`real_file_paths.rs`、`file_collector::tests`。缺少 provider/disposition/完成状态分类。 |

## 三、R2 准入、ACK 与耐久性（R2-1–R2-5）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R2-1 AdmissionGate 顺序、序号与连续前缀 ACK | 部分修复 | `0bf4b48`；`event-pipeline/src/persistence.rs`（stage/replay/批量提交）、`storage/src/wal/*`（段/游标/恢复）、`storage/src/batch_writer.rs`（容量保护丢弃）。测试：`app/tests/real_pipeline_wal.rs`、`storage/src/wal/*` 单测。代码中无独立 `AdmissionGate` 与 `(stream_epoch,lane,seq)` 前缀确认协议。 |
| R2-2 Drop 批次序号归属与 `drop_record` 恢复语义 | 部分修复 | `0bf4b48`、`0008` 迁移新增 `drop_record(id, recorded_at, source, reason, count, detail)`；`batch_writer.rs::record_drop_durable` 同事务写入，测试 `protect_drop_is_durably_recorded`、`protect_drop_record_failure_returns_error_and_rolls_back_batch`。未实现序号区间/空洞/ACK 语义。 |
| R2-3 commit/ACK 掉电模型与 `synchronous` | 部分修复 | `c000698`（`BEGIN IMMEDIATE`、写事务化）；`storage/src/database.rs:86` 仍为 `synchronous=NORMAL`，启动执行 `wal_checkpoint(TRUNCATE)`；WAL 重放/隔离测试见 `storage/src/wal/wal_sink.rs`、`app/tests/real_pipeline_wal.rs`。未提供 `FULL` 或系统掉电等价性验证记录。 |
| R2-4 满盘/Critical 优先级、预留、预占与健康通道 | 部分修复 | `0bf4b48`；`storage/src/retention.rs::CapacityGuard`、`batch_writer.rs::screen` 仅保护性丢弃普通事件并记 `drop_record`；测试：`guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`、`protect_drop_is_durably_recorded`。无 Critical 独立预留、预占、满盘元数据/健康事件独立通道。 |
| R2-5 128→192 MiB 配额与现场核验 | 部分修复 | **本轮补齐可复算报告与指标**：`storage/src/wal/manager.rs` 增加实测 `peak_wal_bytes` 与 `segment_limit_bytes`；新增 `WalQuotaReport`/`StorageMeasurement`（`storage/src/measurement.rs`）及 `docs/measurement/r2-5-wal-quota.md`，核实实际生效配置 16 MiB 段 / 128 MiB 配额 / EveryRecord / min_free 512 MiB / journal_size_limit 64 MiB 仅为软截断；未修改 config.json、未提高配额。测试 `peak_wal_bytes_is_measured_from_directory_scans_and_reports_segment_limit`、`wal_quota_report` 相关测试通过。**未完成现场核验**：仓库内无部署机运行中的数据库/WAL 段文件，无法在不触碰生产数据与服务的前提下读取现场实际峰值、主库/-wal/-shm、卷余量；需部署机读取 `metrics.wal_quota`/`metrics.storage`，故保留部分修复不销项。 |

## 四、R3 证据字典、版本与恢复（R3-1–R3-15）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R3-1 单写者、字典化存储、差量维护与 0009 延后 | 部分修复 | `0bf4b48`；`migrations-sqlite/0007_alert_evidence_store.sql`、`0008_evidence_lifecycle_audit_drop.sql`；`alert_evidence_store.rs::persist_alert_references/refresh_pin_states`。测试：`dictionary_store_keeps_both_directions_and_cascade`、`gc_does_not_delete_pin_that_gained_new_reference`。未新增 0009，旧版本晚到由版本门部分覆盖。 |
| R3-7 保护截止取全部存续引用所需最大值 | 部分修复 | `alert_evidence_store.rs`（`zero_since` + 24h `EVIDENCE_PIN_SAFETY_WINDOW_SECS`）、`retention.rs`（证据豁免与安全窗）；测试：`evidence_is_protected_while_alert_exists_then_reclaimed_after_safety_window`。采用安全窗保守延期，未实现逐源最大保护截止重算。 |
| R3-11 0008 历史回填计数/期限/缺失清单与恢复次序 | 部分修复 | `0bf4b48`、`8b785b5`、`c000698`；`0008` 迁移初始化 `evidence_pin_state`/`alert_version_state`/`alert_evidence_backfill_state`；`storage/src/alert_evidence.rs` 分批回填、断点续跑、对账；测试：`backfill_resumes_from_cursor_and_is_idempotent`。历史缺失 7,457 条已记入 `alert_evidence_missing`（未修改/不恢复，沿用既有登记）。 |
| R3-12 DROP 旧表/旧读者兼容/0009 独立审批 | 部分修复 | `0007` 迁移已 `DROP TABLE alert_evidence_ref/alert_evidence_backfill` 并重建新表；`0008` 保留字典与反向索引；迁移在 `storage` 集成测试中跑通（`tests/sqlite_backend.rs` 等）。无旧读者兼容期、reverse rebuild 与 0009 审批/演练记录。 |
| R3-14 恢复演练、一致边界增量重放与旧快照覆盖 | 未处理 | 仓库无面向 §6 的隔离恢复/增量重放/游标匹配验证脚本或测试；现网仅有备份文件（`aegirn.db.pre-vacuum-20261216`）与 `scripts/isolated-instance.ps1` 隔离启动能力，未接入恢复对账流程。 |

## 五、R4 身份、授权与审计（R4-1–R4-6）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R4-1 只读与处置分离、最小权限代理与 IPC 边界 | 不适用-拟议设计 | 当前实现未采用决策书的命名管道/独立代理方案，而是本机 127.0.0.1 HTTP API + 角色权限；`auth/src/permissions.rs`、`app-api/src/routes.rs`、`app-api/src/middleware.rs` 已分离 `ReadEvents/ReadAlerts/ReadCorrelation` 与处置权限；测试：`middleware` 角色解析、`permissions` 单测。 |
| R4-2 命名管道客户端进程令牌/模拟安全上下文校验 | 不适用-拟议设计 | 无命名管道实现（未检索到 `GetNamedPipeClientProcessId`/模拟/线程令牌代码）；当前以 Bearer 令牌解析 `Role::Administrator`/`Role::DesktopOperator`（`auth/src/token.rs`、`app-api/src/state.rs`、`middleware.rs`），无 PID 令牌校验路径。 |
| R4-4 旧全权凭据退役、`legacy_token_accepted` 与回滚安全 | 部分修复 | `auth/src/permissions.rs`（`Administrator` 全权、`DesktopOperator` 受限权限）、`app-api/src/middleware.rs::resolve_role` 测试 `resolves_admin_and_desktop_tokens_to_distinct_roles`；已移除 `Users:R` 秘密读取与决定书中的 `legacy_token_accepted` 开关（无该配置）。静态管理员令牌仍在 `service.env`，未有轮换/吊销时效验收。 |
| R4-5 服务/桌面/代理账户与有效权限现场取证 | 待现场验证 | `scripts/install-service.ps1`/`configure-service-env.ps1` 做 SID/ACL 校验；本会话确认服务 `StartName=LocalSystem`。未见覆盖所有账户/服务 SID/完整性级别与 IPC 清单的完整签署记录。 |

## 六、R5 告警状态机与冷却（R5-1–R5-7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R5-1 单次敏感事件/阈值首报/持续摘要/周期风险分层与升级 | 部分修复 | `12cda03`、`0bf4b48`；`event-pipeline/src/alert_aggregator.rs`（确定性时间网格 bucket、首条立即输出、后续累积汇总、冷却抑制）、`detection_stage.rs`、`batch_writer.rs::apply_alert_cooldown`；测试：`storm_is_bounded_by_cooldown`、`deferred_window_merges_hits_within_window`、`cooldown_suppresses_then_reopens_with_accumulated_evidence`、`critical_first_reports_bypass_cooldown`。未覆盖完整升级/独立信号链路。 |
| R5-3 `Recovering`/恢复计时、TTL、静默与定时器推进 | 部分修复 | `alert_aggregator.rs::flush_due` 与 `due_at` 网格驱动；测试：`deferred_window_merges_hits_within_window`、`cooldown_suppresses_then_reopens_with_accumulated_evidence`。无显式 `Recovering` 状态机、短会话尾摘要/关闭记录与重启恢复验证。 |
| R5-4 迟到/乱序/水位与窗口边界修正 | 部分修复 | `alert_aggregator.rs` 以事件时间 `cycle_of` 固定周期并支持已到期周期立即输出（`late` 分支）；`behavior_stage.rs` 有 `late_skipped` 计数。无迟到水位、乱序更正与缺流验收测试。 |
| R5-6 流量范围收敛/方向与端点排除规则 | 未处理 | `detection/src/rules.rs` 当前仅有网络/DNS/进程阈值与组合规则（默认 10 条），未见按方向/端点/连接实例的排除条件与影子标签配置；无对应验收测试。 |
| R5-7 切换前后同窗告警集合映射与无解释消失 | 待现场验证 | 仅单元测试覆盖聚合/冷却行为（`alert_aggregator` 单测、`behavior_stage` 单测）；无同流双跑、旧多条→新 episode 映射及零未解释消失的现场验收记录。 |

## 七、R6/R7 检测规则与证据固化（F1–F7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| F1 四条 R6 文件行为规则及输入契约 | 未处理 | `detection/src/rules.rs::default_rules` 仅含 `HighConnRate/ManyUniqueIps/ManyUniqueDomains/HighFailureRatio/HighQueryRate/QueryThenConnect/SuspiciousCombo/ProcParentChild/ProcBurst/ProcAbnormalExitCluster`；未实现 `file.mass_open.v1`、`file.encrypt_sequence.v1`、`file.sensitive_access.v1`、`file.usb_mass_copy.v1`。 |
| F2 Open 事件消费者、摘要可回放性与取证声明 | 部分修复 | `0bf4b48`；`collector-core`/`file_collector.rs` 的 `open_summary`/`persist_open_summary_only`、`app/tests/real_file_events.rs`、`real_file_paths.rs`、`storage/src/evidence_integrity.rs`。无 provider 字段清单、消费者清单、采样计划与摘要回放等价验证。 |
| F4 T1/T2/T4 分层顺序、检测状态优先于淘汰 | 部分修复 | `storage/src/retention.rs::CapacityGuard::admit` 仅丢弃普通事件并保留 pinned 证据（测试 `guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`）；`file_collector` 有 `OpenTracker` 与 `WriteTracker` 界限。未实现完整 T1 优先级与跨阈值 T2 补齐契约。 |
| F7 快照冻结、幂等边界与证据/告警事务联动 | 部分修复 | `alert_evidence_store.rs` 与 `alert_version.rs` 在同一批事务中持久化引用/版本/墓碑；`batch_writer.rs` 测试覆盖批次/丢弃回滚。未有 `(alert_id,version,快照边界)` 冻结、异步落库前清空/重试恢复的专项测试。 |

## 八、全局门禁与验收（G1–G7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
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
| N5 文件事件 bridge 缓冲与 path_cache 有界优化 | 部分修复 | `9446d59`；`collector-core/src/file_resolver.rs`：`MAX_CACHED_PATH_BYTES=1024`（超长路径不入缓存）、`cached_path_bytes`/`memory_bound_bytes` 实测指标（插入/覆盖/淘汰/过期/释放全路径字节记账），最坏 ≈75MiB、常态 ≈17MiB；`config.rs` 默认 file bridge 16384→32768、path cache 16384/120s→65536/300s（旧配置在 ~6K 事件/秒下约 3 秒整表轮换、命中率 ~25%，是 `path_unresolved` 偏高主因）。测试：`oversized_paths_are_not_cached_memory_bound_holds`、`eviction_and_expiry_reclaim_path_bytes`（collector-core 10 项全通过）。**剩余工作**：命中率/淘汰率改善需新默认运行一段时间后用真实数据复核（当前窗口 bridge_dropped=0、path_cache 新参数已生效）；bridge 突发丢弃的可观测性已有计数，无分通道速率指标。 |
| N6 【新发现问题】真机 ETW 文件/网络捕获测试在当前用户会话下不可用 | 待现场验证 | 现象：`real_file_events`/`real_file_paths`/`real_network_events` 失败（`decoded=0`）；独立探针 `etw_file_probe` 直证 Kernel-File ETW 会话零事件（keywords=0x1fb0，事件直方图为空），而 `real_dns_events` 通过、服务进程（SYSTEM）此前文件采集正常（decoded 1800 万+/51min）——判定为用户会话/环境级问题，与代码无关（本轮修改不触及 ETW 会话/解码路径）。待办：在 SYSTEM/服务上下文或具备内核 ETW 权限的环境复验三个测试；已如实改写 G6 的过时证据。 |
| N7 【新发现问题】服务异常终止时泄漏 ETW 实时会话 | 部分修复 | 2026-12-16 14:34 服务被外部终止后，`AEGIRN-ProcessCollector` 实时会话残留（`logman query -ets` 证实），会导致下次服务启动时同名会话冲突；本会话已 `logman stop "AEGIRN-ProcessCollector" -ets` 清理并确认恢复。**剩余工作**：代码层启动前检测/复用同名残留会话（或停止时保证 `StopTrace`）尚未实现，建议在 `collector-windows` 启动路径增加残留会话处理。 |
| N8 【运行风险提示】无自动 Retention 期间容量逼近预警线 | 待现场验证 | 2026-12-16 15:10 实测 `used_bytes=1,278,337,639`（79.37%），接近 `db_warning_pct=80`；`maintenance.enabled=false` 期间无自动清理，只有 N1 的观测与 Protect 准入（Protect 触发后仅保护性丢弃普通事件、不回收空间）。建议：尽快人工触发 `POST /api/v1/maintenance/retention/run`（3 轮上限内）或修正保留期参数（当前 `event_retention_hours=1` 过激）后恢复自动调度。 |
