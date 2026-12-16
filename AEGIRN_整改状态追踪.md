# AEGIRN 整改状态追踪（依据《AEGIRN_实施前最终技术复核》）

- 代码基线：`43c8cfd`（2026-12-16 整改基线。下午批次：遗留 F7/G5/N5 提交 `7a90ee9`；R3-7 `3b511de`、R3-12 `61b56ce`、G2 `df9c2f9`；R5-6 `72bdee0`、F2 `c44c157`、G7 `964ce91`；R5-6 稳定连接 ID 增强 `f7cfb8b`。晚间批次：G7 门禁边界自测 `a77fcb3`、R2-5 WAL 测量补强 `120a577`、G5 运行账本核实 `01f9537`、N5 路径缓存指标 `663063e`。前序基线 `9446d59`/`ef19d58` 等，见顶部清理记录）。
- 已完成清理（原编号）：B3、B4、R1-1、R1-2、R3-2、R3-3、R3-4、R3-5、R3-6、R3-8、R3-9、R3-10、R3-13、R3-15、R4-3、R4-6、R5-2、R5-5、F3、F5、F6、G1、N1、N2、N3、N4、N9、N10、N11、N12、F7、G5、N5、R3-7、R3-12、R5-6、F2、G7。这些条目已彻底完成并通过测试/验收，按要求从本追踪文档移除；原有未完成、部分修复、待现场验证与不适用条目保留。
- 工作区备注（2026-12-16 20:05 更新）：Git 工作区干净，无未提交修改。`backend/config.json` 的容量/采集参数（`maintenance.enabled=false`、`capacity_interval_sec=30`、file_collector `bridge_capacity=32768`/`path_cache_capacity=65536`/`path_cache_ttl_sec=300`）已随 `73eebec` 提交，但需下次服务重启方可实际生效。
- 状态取值限定：**部分修复** / **不适用-拟议设计** / **待现场验证** / **未处理**（彻底完成的「已修复/已完成」条目已从本文档清理）。
- 验收基准更新（2026-12-16 15:0x）：服务 RUNNING（PID 21544），运行二进制 SHA256 `71E9BF9E…2A0090`，迁移 1–8，capacity-monitor 观测正常运行（maintenance.enabled=false 下 used_bytes 持续刷新）。
- 仓库现状（2026-12-16 20:30）：**生产库（`D:\AEGIRN-data\runtime\var\aegirn.db`）已应用迁移 1–9**（20:25 只读副本核对：`_sqlx_migrations` 1–9 全部 success=1，`evidence_pin_allocator` 高水位与字典 MAX(pin_id) 严格一致，见 `docs/measurement/r3-12-0009-migration-review.md` §8；AegirnService 当前 Stopped，注册二进制已随 target 清理消失）。证据文档：`docs/measurement/g2-longrun-stability.md`、`docs/measurement/r2-5-wal-quota.md`（§4–§6 边界语义）、发布门禁 `scripts/release-gate.ps1` + `docs/release-gate.md`（selftest 18 用例全过；20:22 现场 DryRun：GATE-01 因二进制缺失正确 FAIL 阻断，GATE-04/05/07–14 PASS）。R5-6 排除策略与稳定 `conn_id` 已入库，内核 connid 复用行为待真机观察。G5 运行账本恒等式已核实闭合；**接线缺口已闭合（commit `f4e1275`，2026-12-16 20:4x）**：ETW EventsLost（四 lane 句柄合计，累计差值口径防重复）与 CapacityGuard 保护丢弃（独立 RunStatKind，不与 Dropped 混口径）已接入 RunLedger，真实链路测试通过；**实机观测需服务重启部署新二进制后验证**（当前服务 Stopped，本轮未启停）；平衡恒等式（received=persisted+…）仍未实现，属既有登记。N5 已修复两缺陷，真实 ETW 负载命中率基线待现场采集。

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
| R2-5 128→192 MiB 配额与现场核验 | 部分修复 | **本轮补齐可复算报告与指标**：`storage/src/wal/manager.rs` 增加实测 `peak_wal_bytes` 与 `segment_limit_bytes`；新增 `WalQuotaReport`/`StorageMeasurement`（`storage/src/measurement.rs`）及 `docs/measurement/r2-5-wal-quota.md`，核实实际生效配置 16 MiB 段 / 128 MiB 配额 / EveryRecord / min_free 512 MiB / journal_size_limit 64 MiB 仅为软截断；未修改 config.json、未提高配额。测试 `peak_wal_bytes_is_measured_from_directory_scans_and_reports_segment_limit`、`wal_quota_report` 相关测试通过。**2026-12-16 20:0x 测量能力补强（commit `120a577`）**：澄清配额/单段限制/实测峰值三值口径；核实 `SqliteFileBytes` main/-wal/-shm 三件套与两处卷余量探测（fs2 只读）；峰值 `fetch_max` 单调不回退、重启从 0 重建、扫描间隔内截断可能低估瞬时峰值等边界语义已测试并写入文档 §4–§6。**未完成现场核验**：2026-12-16 20:22 已完成静态现场快照（主库 1,569,173,504 / `-wal` 18,766,632 / `-shm` 65,536 字节，应用 WAL 段目录 21MB，卷余量 181GB，配额 `db_capacity_bytes=1.5GiB`）；**仍缺**：运行实例下 `metrics.wal_quota`/`metrics.storage` 的动态峰值采样与采样间隔观测（服务停止+注册二进制不存在，本轮无法执行），故保留部分修复不销项。 |

## 四、R3 证据字典、版本与恢复（R3-1–R3-15）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| R3-1 单写者、字典化存储、差量维护与 0009 延后 | 部分修复 | `0bf4b48`；`migrations-sqlite/0007_alert_evidence_store.sql`、`0008_evidence_lifecycle_audit_drop.sql`；`alert_evidence_store.rs::persist_alert_references/refresh_pin_states`。测试：`dictionary_store_keeps_both_directions_and_cascade`、`gc_does_not_delete_pin_that_gained_new_reference`。未新增 0009，旧版本晚到由版本门部分覆盖。 |
| R3-11 0008 历史回填计数/期限/缺失清单与恢复次序 | 部分修复 | `0bf4b48`、`8b785b5`、`c000698`；`0008` 迁移初始化 `evidence_pin_state`/`alert_version_state`/`alert_evidence_backfill_state`；`storage/src/alert_evidence.rs` 分批回填、断点续跑、对账；测试：`backfill_resumes_from_cursor_and_is_idempotent`。历史缺失 7,457 条已记入 `alert_evidence_missing`（未修改/不恢复，沿用既有登记）。 |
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
| R5-7 切换前后同窗告警集合映射与无解释消失 | 待现场验证 | 仅单元测试覆盖聚合/冷却行为（`alert_aggregator` 单测、`behavior_stage` 单测）；无同流双跑、旧多条→新 episode 映射及零未解释消失的现场验收记录。 |

## 七、R6/R7 检测规则与证据固化（F1–F7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| F1 四条 R6 文件行为规则及输入契约 | 未处理 | `detection/src/rules.rs::default_rules` 仅含 `HighConnRate/ManyUniqueIps/ManyUniqueDomains/HighFailureRatio/HighQueryRate/QueryThenConnect/SuspiciousCombo/ProcParentChild/ProcBurst/ProcAbnormalExitCluster`；未实现 `file.mass_open.v1`、`file.encrypt_sequence.v1`、`file.sensitive_access.v1`、`file.usb_mass_copy.v1`。 |
| F4 T1/T2/T4 分层顺序、检测状态优先于淘汰 | 部分修复 | `storage/src/retention.rs::CapacityGuard::admit` 仅丢弃普通事件并保留 pinned 证据（测试 `guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`）；`file_collector` 有 `OpenTracker` 与 `WriteTracker` 界限。未实现完整 T1 优先级与跨阈值 T2 补齐契约。 |

## 八、全局门禁与验收（G1–G7）

| 复核条目 | 当前状态 | 对应 commit/文件/测试证据 |
|---|---|---|
| G2 固定负载长稳、混合与预置年龄分布验收 | 待现场验证 | 探针与崩溃恢复测试能力矩阵、已有证据清单及现场验收缺口已整理至 `docs/measurement/g2-longrun-stability.md`（commit `df9c2f9`）：`m4h_soak_probe.rs` 等支持参数化浸泡，`m4_batch_crash_recovery.rs` 覆盖 WAL 崩溃恢复子集；仓库内无 4h/72h/7–10 天长稳记录、增长斜率与资源曲线，需部署机现场按文档 §5–§6 执行验收。**2026-12-16 20:22 现场短观察（非长稳结论，如实记录）**：服务日志窗口 2026-12-15 20:37 → 12-16 15:59（约 19.4h，跨多次会话，末次会话 15:38–15:59 约 21min 后停止）；事件序号累计 3,596,374；主库由备份 1.60GB（12-16 12:53）至 15:59 为 1.57GB；15:56–15:58 容量保护激活并分钟级丢弃 2.5–3.8 万条（见 N8）。4h/72h/7–10 天受控负载长稳仍未执行。 |
| G3 `D ≥ 1.2×A_peak` 净排空能力验收 | 待现场验证 | `retention.rs` 支持每轮分批删除与 `reclaimed_bytes`；本会话观察到 7 轮实际删除（100000/100000/100000/34898/961/5831/52337，耗时见运行日志），但仓库/现场尚无同窗 A_peak 与 D 的 1.2× 对比验收。 |
| G4 故障注入（Windows 强杀/掉电/满盘/损坏）验收 | 部分修复 | `storage/tests/m4_batch_crash_recovery.rs`、`storage/src/wal/wal_sink.rs`（部分写入/损坏隔离/重放）、`app/tests/real_pipeline_wal.rs`、`storage/tests/sqlite_backend.rs`；无 Windows 强杀+系统掉电矩阵、32 MiB 正常负载 1h 连续运行记录。 |
| G6 50 例/72h/7 天/10 天独立验证集与标注 | 待现场验证 | 仅有 `detection/src/rules.rs` 与 `correlation` 单测（65 项）、ETW 真机用例（`real_dns_events` 通过；2026-12-16 复测 `real_file_events`/`real_file_paths`/`real_network_events` 在当前用户会话下 `decoded=0` 失败，独立探针 `etw_file_probe` 直证 Kernel-File ETW 会话零事件，判定为环境问题待复验，见九-N6）；无独立验证集、逐规则阳性/阴性数、误报率与 7–10 天长稳记录。 |

## 九、本轮新增发现与整改（2026-12-16 容量观测/Retention/告警可观测性专项）

> 背景：`maintenance.enabled=false` 期间发现容量监控完全失效（`used_bytes` 仅由 Retention 周期 `observe()` 刷新，冻结为 0，Protect 失去触发条件）；同时 `alerts_dropped` 静默截断、`path_cache` 整表轮换等问题在本轮一并处理。新增条目编号 N1–N8，不改动既有编号。

| 新增条目 | 当前状态 | 对应 commit/文件/测试/现场证据 |
|---|---|---|
| N6 【新发现问题】真机 ETW 文件/网络捕获测试在当前用户会话下不可用 | 待现场验证 | 现象：`real_file_events`/`real_file_paths`/`real_network_events` 失败（`decoded=0`）；独立探针 `etw_file_probe` 直证 Kernel-File ETW 会话零事件（keywords=0x1fb0，事件直方图为空），而 `real_dns_events` 通过、服务进程（SYSTEM）此前文件采集正常（decoded 1800 万+/51min）——判定为用户会话/环境级问题，与代码无关（本轮修改不触及 ETW 会话/解码路径）。待办：在 SYSTEM/服务上下文或具备内核 ETW 权限的环境复验三个测试；已如实改写 G6 的过时证据。 |
| N7 【新发现问题】服务异常终止时泄漏 ETW 实时会话 | 部分修复 | 2026-12-16 14:34 与 15:59 服务两次停止后 `AEGIRN-ProcessCollector` 会话均残留（可复现）。**根因已定位并修复（commit `abb2147`，2026-12-16 20:4x）**：`etw.rs::stop()` 原实现先置 `stopped=true` 再 StopTrace，单次瞬态失败后 Drop 兜底被标志短路即永久泄漏；修复为"确认会话消失才置位 + 3 次短退避重试 + Drop 可续试"，并新增启动前同名精确 QUERY 归属标记（PID+进程创建时间临时文件：本服务遗留→接管重建，存活归属→拒绝启动不触碰）、enable/OpenTrace 失败回滚、非 `AEGIRN-` 前缀绝不触碰、重复启停幂等（4201 静默）。测试：collector-windows **96 passed**（新增 9 项：停止重试幂等/4201 静默/回滚无残留/有界失败不 panic/存活归属拒触/死归属接管/非 AEGIRN 拒触/标记往返）。**剩余现场验证**：真实服务重启后 `logman` 确认会话退出、强杀后重启确认接管重建；现存残留会话可由下次部署启动时自动接管验证。 |
| N8 【运行风险提示】无自动 Retention 期间容量逼近预警线 | 待现场验证 | 15:10 实测 `used_bytes=1,278,337,639`（79.37%）。**2026-12-16 20:22 复核：容量上限已被突破**——`db_capacity_bytes=1,610,612,736`（1.5GiB），`used_bytes` 末段 1,629,622,620（≈100.8%），容量保护激活，分钟级丢弃 25,281→27,190→37,872 条。**完整盘点与对账已完成（commit `50cd083`，`docs/measurement/n8-capacity-inventory.md` 42 条限制项）**：`used_bytes` 口径为存储总预算（四目录递归、去重、排除 SQLite 侧车），逐字节闭合：三件套 1,588,005,672 + WAL 段 21,612,198 + 日志/隔离区残差 20,004,750 = 1,629,622,620；**未发现预算口径真实缺陷**（双算/遗漏/准入错位/无界增长/预留挤占逐项排除）；记录运维风险：`maintenance.enabled=false` 时 Protect 无自动回落路径。**2GiB 评估结论**：`db_capacity_bytes` 实为存储总预算口径；推荐调整为 **2GiB（2,147,483,648）**，主库余量约 390MiB，按现场增速 1–3MB/min 预计满负荷 2–6.5h，未改任何生产配置（调整需用户授权）。**剩余**：日志/隔离区残差未逐文件核对、增速未按主库/WAL 分解、运行实例下 `metrics.storage` 动态观测。**2026-12-16 21:xx 存储治理实施（提交 `d414d64`/`c4ac379`，记录见 `docs/measurement/storage-governance-implementation-20261216.md`）**：四级水位 70/85/95/100（`pressure_pct`/`strict_pct`/`auto_cleanup_on_pressure`/`suppress_low_value_on_pressure`/`db_critical_reserve_pct` 配置化，默认兼容现网）、高危预留 5%、加压边沿有界清理、低价值摘要抑制、分级清理顺序、指标全量接线（`protect_no_auto_recovery` 可观测）、服务模式日志按 `log_retention_days` 有界清理；占比实证：severity=0 占 99.35%、清理上界 1.39GB、freelist=0（释放需删除+auto_vacuum incremental）；50 万行端到端实证按用户指令跳过（harness 已删），行为验证以已提交测试套件为准（config 28/storage 170/event-pipeline 107/app 13/app-api 14 全绿）。生产配置未改，2GiB 调整待授权。 |
