# AEGIRN 全项目 Bug 排查与修复报告

排查基线：Git HEAD `7f19efe` 之后的本轮工作树；排查范围为整个 Cargo workspace、前端/Tauri、脚本、配置与项目 Markdown/TXT 文档。以当前代码、配置、迁移和实际调用链为准，过时文档描述不作为实现证据。

构建前检查：`backend/target` 5.1GB（<10GB），D 盘剩余 211GB（>15GB）。未执行 `cargo clean`，未删除 `backend/target`，未修改生产数据库与生产配置，未部署/启停服务，未执行 Git reset/restore/checkout/stash/clean/push。

---

## 1. 发现的 Bug、严重程度及根因

| 编号 | 严重程度 | 问题 | 根因 | 状态 |
|---|---|---|---|---|
| B-01 | High | 防火墙处置可删除/覆盖任意系统或第三方规则 | `app-api/src/firewall.rs` 的 block/unblock 接受任意 `rule_name`；imp 中 block 先 Remove 同名规则再 Add，unblock 直接 Remove；持有 `ModifyNetworkAccess` 的桌面令牌可绕过防御 | 已修复 |
| B-02 | High | ETW `ERROR_ALREADY_EXISTS` 时可能误停并发启动的同名会话 | `collector-windows/src/etw.rs` 竞争分支只做有界 STOP，未复核 owner/归属 | 已修复 |
| B-03 | High | ETW stop 可能挂死 | `stop()` 忽略 `CloseTrace` 返回值，且 `thread.join()` 无超时；CloseTrace 失败时 ProcessTrace 不返回 | 已修复（纯逻辑与有界 join 助手已测，真实 ETW 故障注入无法本地验证） |
| B-04 | High | 历史/迟到告警重复输出 | `event-pipeline/src/alert_aggregator.rs` 用 `event_time` 计算周期，但迟到判定用 `Utc::now()`；`window_secs=0` 下每条同周期历史命中都以原始 `event_id` 立即输出，`emitted_ids` 无法收敛 | 已修复 |
| B-05 | High | 服务模式日志运行中无界增长 | `diagnostics/src/logging.rs` 使用 `rolling::never`，轮转只在初始化调用一次；`cleanup_logs` 跳过当前文件与 `.1`，`log_max_total_bytes` 对运行中日志失效 | 已修复 |
| B-06 | Medium | dedup 乱序事件误判重复、跨类型窗口互相污染 | `event-pipeline/src/dedup.rs` 用 `event_time.timestamp()` 作窗口基准，迟到事件 `now-first_seen` 为负恒 < window；同时用当前事件时间对全 cache retain，按单类型窗口清掉其他类型在途条目 | 已修复 |
| B-07 | Medium | 告警冷却在写失败/丢弃时仍占位 | `storage/src/batch_writer.rs` 的 `apply_alert_cooldown` 在 `write_once` 提交前写 `last_seen`，失败或被容量丢弃不回滚，导致 180s 内同 rule+subject 告警被误抑制 | 已修复 |
| B-08 | Medium | 磁盘压力翻转会误触发 85% 加压清理 | `storage/src/retention.rs` 磁盘边沿向 `result.transitions` 推入伪自迁移 `(state,state)`，`entered_pressure` 只看 `to` | 已修复 |
| B-09 | Medium | 队列关闭后到途事件破坏计数恒等式 | `event-pipeline/src/queue.rs` 在 `tx.is_closed()` 之前 `received.fetch_add`，关闭后仍计数，破坏 `received=accepted+dropped+protection_failures` | 已修复 |
| B-10 | Medium | commit 永久失败阻塞 shutdown，stage 失败 pending 记账不完整 | `event-pipeline/src/persistence.rs` commit 重试无上限且不检查 close；跨批 stage 中途放弃时已 stage 未 commit 批次未计入 pending | 已修复 |
| B-11 | Low | `protected_retention_days=0` 时仍删除 process_instance | `storage/src/retention.rs` 进程实例清理无条件使用 `process_retention_days`，可能留下悬空 `process_instance_id` | 已修复 |
| B-12 | High | WorkPage 响应状态跨告警串扰 | `frontend/src/features/shell/WorkPage.tsx` 用组件级 `blocked/terminated` 单布尔，切换告警不重置，导致 B 显示 A 的状态并可能把未阻断目标当作 unblock | 未解决：代码尝试已撤回，见第 6 节 |
| B-13 | Medium | AlertStatsPanel 断网按钮 loading 提前复位 | `frontend/src/features/dashboard/AlertStatsPanel.tsx` 在 `Modal.confirm()` 后同步 `setBlocking(false)`，真实 `mutateAsync` 在异步 `onOk` 中 | 未解决：代码尝试已撤回，见第 6 节 |
| B-14 | Medium | 桌面令牌操作审计 actor 恒为 administrator | `audit/src/lib.rs` 固定 actor，无法溯源桌面令牌执行 KillProcess/隔离/删除；信任名单与手动 Retention 也无审计调用 | 未修复，测试预算内未验证 |
| B-15 | Medium | 聚合告警先占满告警预算导致 detection 首报被截断 | `persistence.rs` 的 `collect_aggregated_alerts` 以 `hard_limit` 先填充且不分阶段，先于 detection scan | 未修复 |
| B-16 | Medium | DNS 查询仅匹配前两个应答 IP | `detection/src/context.rs` 使用 `answer_ips.take(2)`，规则层只比 `aux_hash/aux_hash2`，第 3 个应答 IP 连接漏报 | 未修复 |
| B-17 | Medium | 文件采集哈希任务脱手并发 | `collector-windows/src/file_collector.rs` 每事件 `tokio::spawn` 计算 SHA-256，不保存 JoinHandle、无并发闸门，stop 不 abort | 未修复 |
| B-18 | Medium | release gate 回滚兼容检查方向错误 | `release-gate-core.ps1` GATE-06 以 serde 忽略未知字段为前提判 WARN，但 `config/src/model.rs` 为 `deny_unknown_fields`；新 config 回滚到旧二进制会启动失败却被放行 | 未修复 |
| B-19 | Medium | 旧库升级后 auto_vacuum 不生效 | `database.rs` 连接期设置 `auto_vacuum=Incremental` 对已存在库无效，`reclaim_free_pages` 静默返回 0 | 未修复；生产库实测已为 2，属兼容缺口 |
| B-20 | Medium | 卸载残留凭据文件 | `scripts/uninstall-service.ps1` 只删除服务，不清 `%ProgramData%\AEGIRN Security` 下 service.env/desktop.token/service.public.env | 未修复 |
| B-21 | Low | CORS 预检未允许 DELETE | `routes.rs` allow_methods 仅 GET/POST，DELETE 路由预检失败 | 未修复 |
| B-22 | Low | 首报 `source_event_ids` 无上限 | `detection_stage.rs` 全量拷贝，仅聚合摘要截断到 32，异常 payload 可放大证据体积 | 未修复 |

疑似问题（证据不足，未修复）：`dns_collector.rs` Closed 分支绕过 drain；`tdh.rs` 偏移无边界校验；`services/queries.ts` 瞬时 503 后永久停轮询；`EvidenceGraph.tsx` 无 resize 重排。

---

## 2. 已修复的问题

| 模块 | 修改文件 | 修复内容 | 验收结果 |
|---|---|---|---|
| API/安全 | `backend/crates/app-api/src/firewall.rs` | 新增 `validate_rule_name`，handler 与 Windows imp 双层校验 `AEGIRN block ` 前缀且拒绝纯前缀；非法请求 400 | 5 项定向测试全通过 |
| ETW/服务 | `backend/crates/collector-windows/src/etw.rs` | 竞争分支复核 owner，拒绝接管外部同名会话；CloseTrace 返回必检且每句柄至多一次；join 2s 超时兜底；保留有界重试与幂等语义 | 10 项定向测试全通过；真实故障注入未验证 |
| 检测引擎 | `backend/crates/event-pipeline/src/alert_aggregator.rs`、`dedup.rs` | 历史/迟到周期使用聚合身份与周期起点；dedup 改用单调插入时钟并按条目自身窗口清理 | 8 项定向测试全通过 |
| 日志/长跑 | `backend/crates/diagnostics/src/logging.rs`、`backend/crates/app/src/monitoring.rs` | 当前服务日志纳入上限治理，按保留期与总字节上限删旧/裁剪，启动独立日志维护任务，不依赖 `maintenance.enabled` | 6 项定向测试全通过 |
| 存储 | `backend/crates/storage/src/batch_writer.rs`、`retention.rs` | 告警冷却仅在提交成功后登记；磁盘边沿不再伪造成容量迁移；`protected_retention_days=0` 时保留 process_instance | 8 项定向测试全通过 |
| 流水线 | `backend/crates/event-pipeline/src/queue.rs`、`persistence.rs` | 关闭后到途事件不计数/竞态回滚；commit 最多 8 次并响应 close；stage 放弃时已 stage 批次计入 pending | 8 项定向测试全通过 |
| 文档 | `docs/measurement/n8-capacity-inventory.md`、`storage-governance-implementation-20261216.md`、`r3-12-0009-migration-review.md` | 校正水位默认值与生产覆盖关系、0009 生产迁移状态 | 文本差异复核通过 |

未提交内容：前端两项缺陷的代码修复尝试及新增测试文件、`.vite/` 临时目录已按测试限制撤回/清理；`.workbuddy/memory/2026-12-16.md` 为本会话工作日志，含历史与本轮追加，按“不混入历史未提交修改”要求未暂存、未提交。

---

## 3. 测试结果

- 累计测试耗时：**218 秒**（约 3 分 38 秒，未超过 10 分钟）。
- Rust 定向测试：**45 项通过，0 项失败**，在累计 121 秒时完成；覆盖 app-api 5、collector-windows 10、diagnostics 6、event-pipeline 16、storage 8。
- 前端组件测试：`responseActions.test.tsx` 2 次运行均失败（`No test suite found` 后修正 API 前缀断言，再运行仍因组件夹具与真实数据路径不匹配失败），按“最多修复复测 2 次”停止，不计为通过；临时产物已删除。
- 超时/跳过：无 Rust 超时；前端测试在 2 次失败后停止，未继续复测；未运行完整 workspace 测试、长时间压力测试或 50 万行灌入。
- 失败修复记录：1 次编译错误（`chrono::Datelike` 未导入）已修复；1 次持久化测试夹具未触发跨批 stage 已修复；两者均在累计时限内复测通过。

主要测试名称（按模块）：

- API：`firewall::tests::validate_rule_name_accepts_default_name`、`validate_rule_name_accepts_custom_name`、`validate_rule_name_rejects_third_party_name`、`validate_rule_name_rejects_empty_and_prefix_only`、`default_rule_name_uses_file_name_and_prefix`。
- ETW：`etw::tests::race_decision_keeps_live_foreign_owner_marker`、`race_decision_drops_own_or_unreliable_marker`、`already_exists_during_start_refuses_takeover_and_never_stops_peer`、`close_trace_is_attempted_at_most_once`、`consumer_shutdown_decision_requires_fallback_on_close_failure`、`join_thread_bounded_returns_for_finished_thread`、`join_thread_bounded_detects_panic_without_hanging`、`join_thread_bounded_times_out_instead_of_hanging`、`stop_failure_is_bounded_and_remains_retryable`、`live_foreign_owner_session_is_never_touched`。
- 日志：`logging::tests::cleanup_trims_active_service_log_when_it_exceeds_total_cap`、`cleanup_preserves_recent_audit_and_error_records_when_trimming`、`cleanup_deletes_numeric_archives_and_bounds_total_usage`、`cleanup_keeps_total_usage_bounded_across_repeated_cycles`、`cleanup_deletes_expired_and_keeps_current`、`cleanup_enforces_total_cap_but_never_deletes_current`。
- 检测/去重/流水线：`alert_aggregator::tests::late_historical_alerts_converge_to_one_aggregate_per_cycle`、`single_trigger_keeps_original_event_id`、`replay_from_a_different_clock_keeps_the_same_summary`、`storm_is_bounded_by_cooldown`；`dedup::tests::out_of_order_event_time_does_not_cause_false_duplicate`、`cross_type_windows_do_not_pollute_each_other`、`detects_duplicate_in_window`、`protects_high_severity_events`；`queue::tests::closed_channel_events_do_not_break_received_identity`、`multiple_producers_mixed_severity_totals_consistent`、`queue_full_drops_unprotected_and_reports_protection_failure`；`persistence::tests::commit_retries_are_bounded_and_record_pending_on_exhaustion`、`commit_stops_retrying_on_shutdown_signal`、`aborted_cross_batch_stage_counts_staged_batches_as_pending`、`shutdown_drains_every_queued_event`、`stage_failure_is_retried_without_losing_events`。
- 存储：`batch_writer::tests::alert_cooldown_registers_after_successful_persistence`、`alert_cooldown_suppresses_same_rule_subject_within_one_batch`、`failed_write_does_not_occupy_alert_cooldown`、`disk_pressure_triggers_batch_writer_protection_of_ordinary_events`；`retention::tests::disk_pressure_edge_does_not_trigger_pressure_cleanup`、`process_instances_survive_when_protected_retention_disabled`、`pressure_entry_triggers_one_bounded_ordinary_cleanup`、`four_level_water_marks_transition_at_exact_thresholds_with_hysteresis`。

---

## 4. Git 提交

每个模块独立 commit，均未 push：

| 短哈希 | 完整哈希 | 说明 |
|---|---|---|
| `3b12a21` | `3b12a211ea3f298b9cfebbd89f4f98a5a24244b2` | 修复：限制防火墙处置规则名前缀 |
| `68434db` | `68434db3566e15d7fbee5f8fd479a08dc010ebf1` | 修复：ETW 会话竞争接管与停止挂死 |
| `e7fe55f` | `e7fe55f6eb08a7c0eb0b75a85d71e0ab5ca60468` | 修复：历史告警重复与乱序去重污染 |
| `88a6f2c` | `88a6f2ca4adc09d1ca8d55a8b1387bd23de9791b` | 修复：服务日志运行中无界增长 |
| `824e58e` | `824e58e77a5647d80cff056976fb3f9b17d97314` | 修复：告警冷却误抑制与磁盘边沿误清理 |
| `43aeeec` | `43aeeec463700f5263ea69f159dd50ce4161c663` | 修复：流水线关闭计数与提交重试记账 |
| `078abfd` | `078abfda1974f170b3492e65624a807e79787670` | 文档：校正容量水位默认值与 0009 迁移状态 |

---

## 5. 文档检查

### 已过时

- `AEGIRN-CARGO-TOMLS.md`：仍含 MySQL/sqlx 依赖口径；当前 `backend/Cargo.toml` 为 SQLite-only，windows-sys 依赖也已变化。建议归档保留，不删除。
- `AEGIRN-REBRAND-REPORT.md`：旧服务名/数据库名与不存在的 `rename-database.ps1` 描述；当前服务为 `AegirnService`，数据库为 SQLite。作为迁移记录保留。

### 部分过时

- `docs/audit/ui-api-inventory.md`：行号基准为旧提交，但 API 可达性结论大体仍成立；保留并标注基准。
- `AEGIRN_全项目深度架构与资源治理盘点.md`：MySQL 方言层、audit 落库状态与容量快照均变化；历史盘点保留。
- `AEGIRN_实施前最终技术复核.md`：多数条目已有整改证据，决策书原文不在仓库；作为整改依据保留。
- `docs/measurement/n8-capacity-inventory.md`、`docs/measurement/storage-governance-implementation-20261216.md`、`docs/measurement/r3-12-0009-migration-review.md`：发现过时点后已更新，见“已更新文档”。

### 建议归档或删除的文档

- 建议归档但**不删除**：`AEGIRN-CARGO-TOMLS.md`、`AEGIRN-REBRAND-REPORT.md`、`AEGIRN_全项目深度架构与资源治理盘点.md`、`AEGIRN_实施前最终技术复核.md`。
- 未建议删除任何 README、安全规范、迁移记录、整改追踪或必要运维文档；本轮未删除项目原有文档。

### 已更新文档

- `docs/measurement/n8-capacity-inventory.md`：`db_warning_pct` 改为“代码默认 70、生产显式 80”。
- `docs/measurement/storage-governance-implementation-20261216.md`：四级水位说明改为“Warning 70% 代码默认 / 生产显式 80%”。
- `docs/measurement/r3-12-0009-migration-review.md`：顶部状态改为“生产迁移 1–9 已确认应用”，消除与附录 §8 矛盾。

### 无法确认

- 无。所有列出的过时/有效判断均以当前代码、配置、迁移、脚本和调用链核对；未凭文件日期判断。

---

## 6. 未解决问题

| 问题 | 原因 | 所需现场验证/后续条件 |
|---|---|---|
| B-12 WorkPage 响应状态串扰、B-13 AlertStatsPanel loading | 代码修复已完成，但 jsdom 组件测试 2 次失败：首次 API 前缀断言不匹配，第二次组件夹具与真实数据路径/响应形状不匹配；按测试上限停止，代码修复与测试文件已撤回，未提交 | 修正测试夹具以匹配 `http.ts` 的完整 `API_BASE` 与 `normalizeRiskEventPage` 形状，再运行 `npm run test -- src/test/responseActions.test.tsx` |
| B-14 审计 actor 错记、信任名单/手动 Retention 无审计 | 涉及审计语义与角色透传，未在剩余预算内完成定向测试 | 需为桌面令牌高权操作补 actor 透传与审计落库测试 |
| B-15 聚合告警侵占 detection 预算 | 需调整分阶段填充策略，避免改变现有告警预算语义 | 需补 due 告警与 detection 首报并发注入测试 |
| B-16 DNS 第 3 应答 IP 漏报 | 需扩展 aux 槽位或改查行为层完整 `answer_ips` | 需补 3 IP 应答连接第 3 IP 的规则测试 |
| B-17 哈希任务无界 | 需引入 semaphore 与 JoinHandle 生命周期管理 | 需补高频文件写入下并发上界与 stop 后归零测试 |
| B-18 release gate 回滚检查错误 | PowerShell 门禁与 selftest 需同步修改 | 需运行 `release-gate.selftest.ps1` 并构造回滚二进制+新 config 阻断用例 |
| B-19 旧库 auto_vacuum 兼容 | 生产库已为 2，属升级兼容缺口 | 需隔离副本建 auto_vacuum=0 库后跑迁移并断言 mode=2 |
| B-20 卸载残留凭据 | 需设计显式 `-RemoveConfig` 语义，避免默认删数据 | 需脚本测试验证凭据文件按预期清除 |
| B-21 CORS DELETE、B-22 source_event_ids 无上限 | 低优先级，未进入本轮修复窗口 | 分别补预检与证据体积边界测试 |
| ETW 真实 CloseTrace 失败/ProcessTrace 卡死 | 纯逻辑与有界 join 助手已测，真实 ETW 故障无法在无新依赖下注入 | 需 Windows 现场故障注入或部分 mock 验证 |
| 生产现场治理项（70/85/95、Strict、实时 API、保护恢复、增长速率） | 注册二进制不存在、服务 Stopped、未获授权部署/启停或访问生产库 | 需先授权部署/启动并记录二进制 SHA256，再授权生产库只读/受控写入验证 |

本轮所有修复均未 push；用户需自行清理 `backend/target`。
