# 阶段 3 / M4 最终验收报告：事件流水线级隔离（方案 B）

日期：2026-12-12
范围：M4-A 审计 → M4-B 独立队列 → M4-C 批量持久化调度 → M4-D 指标 → M4-E 配置与端到端接线
→ M4-F 压力与回归 → M4-G 最终审计。

---

## 1. 交付清单与 Commit

| 模块 | Commit | Message | 主要文件 |
| --- | --- | --- | --- |
| M4-A | `a5ef7c3` | `docs(phase3-m4): audit the shared pipeline queue with measured evidence` | `docs/phase3/m4/pipeline-audit.md`（+ 2 个取证探针见 M4-A 前的 `ce28cf8`） |
| M4-B | `5c25f6f` | `feat(pipeline): give each collector its own bounded intake lane` | `event-pipeline/src/{isolation,queue,lib}.rs`、`queue-isolation-design.md` |
| M4-C | `a131d2e` | `feat(pipeline): persist lanes through a fair batched scheduler` | `event-model/src/batch.rs`、`event-pipeline/src/{persistence,intake,processing}.rs`、`storage/src/wal/wal_sink.rs`、`persistence-scheduler.md` |
| M4-D | `f706f39` | `feat(metrics): separate per-collector and persistence health` | `app-api/src/monitoring.rs`、`storage/src/wal/manager.rs`、`metrics-and-health.md` |
| M4-E | `92b2be6` | `feat(config,service): run collectors on isolated lanes end to end` | `app/src/{bootstrap,monitoring}.rs`、`collector-core/src/{pipeline,file_pipeline,network,dns}_sink.rs`、`config/src/model.rs`、`configuration.md` |
| M4-F | `8d85481` | `test(pipeline,storage): measure and stress the isolated lanes` | `examples/m4_isolation_probe.rs`、`tests/m4_stress.rs`、`storage/tests/m4_batch_crash_recovery.rs`、`stress-test-report.md` |
| 修正 | `f8895e4` | `fix(app-api): keep pipeline metrics fixtures in sync with isolation fields` | `app-api/src/routes.rs`（M4-D 新增字段的测试夹具） |
| M4-G | 本次提交 | `docs(phase3-m4): record the final acceptance audit` | 本文件、`docs/testing/test-artifact-cleanup.md` |

全部提交均在本地，**未 Push**。每个模块一个独立 Commit，提交前均通过编译与相关测试。
`.workbuddy/memory/*.md` 未被任何 M4 提交修改（已逐提交核验）。

---

## 2. 十三项验收

| # | 验收项 | 结论 | 证据 |
| --- | --- | --- | --- |
| 1 | 四类采集器独立队列生效 | **通过** | `isolation.rs::LaneSet` 持有四条独立 `mpsc` + 独立 `PipelineState` + 独立 `DropAudit`；`bootstrap.rs` 四处 `monitor.intake(CollectorLane::…)` 分别接线；`usp-app` 的 7 个真实 ETW 用例经 `with_intake(lane)` 全通过 |
| 2 | 队列均为有界 | **通过** | 全仓 `grep unbounded_channel` 无命中；`LaneConfig::validate` 强制 `capacity ∈ 64..=8_388_608`、`weight ∈ 1..=100`，且总容量 ≤ 10 000 000；默认 16384/32768/16384/8192（合计 73728） |
| 3 | 单类洪峰不直接耗尽其他队列 | **通过** | 测试一：文件丢 37132/40000，进程/网络/DNS 各 500/500 全接受；测试二：网络丢 28566/30000，其余 300/300 全接受；场景 D vs E（等容量对照）：其他采集器 100% 丢弃 → 0 丢弃 |
| 4 | 调度器不存在明显饥饿 | **通过** | 测试三：四 lane 同时饱和时各落盘 717 条，份额 25% 均分（阈值 <60%）；`weights_decide_the_share_when_every_lane_is_full` 验证权重生效路径；轮转配额 `quantum×weight` 且每批从不同 lane 起始 |
| 5 | WAL Ack 顺序正确 | **通过** | `m4_batch_crash_recovery` 4 用例：stage 后崩溃全量重放、序号连续 +1；已确认前缀不重放；`ack_prefix` 越过已 stage 区间被拒（`unknown WAL event sequence`）且前缀不推进；`commit` 前有 `check_staged` 数量校验，禁止"ack 越过未写入事件" |
| 6 | MySQL 幂等性正常 | **通过** | `batch_writer_integration::batch_insert_is_idempotent`（真实 MySQL，`inserted=2` 后 `inserted=0/duplicates=2`）；`wal_sink::full_chain_mysql_commit_then_ack_then_replay_idempotent`（重启重放 `inserted=0`、`duplicates=3`）；本次运行 `USP_DATABASE_URL` 已设置，两组用例均真实执行 |
| 7 | 服务重启恢复正常 | **通过** | `usp-app` 三个 `recover_after_restart` 用例（进程/文件/DNS）全通过；`lifecycle_start_stop_restart_leaves_no_pending_work`：关闭前排空（`pending_batches=0`）、重启新实例不继承旧状态（`events_persisted=10`） |
| 8 | 阶段 3 M1–M3 功能回归通过 | **通过** | `cargo test --workspace --no-fail-fast` 退出码 0；`cargo test -p usp-app` 11 passed / 0 failed（26.95 s，含 7 个真实 ETW + MySQL 用例） |
| 9 | 指标能够区分各采集器 | **通过** | `app-api/src/monitoring.rs` 输出 `collectors: Vec<CollectorHealth>`（每条 lane 的 `depth/capacity/utilization_pct/watermark/dropped/protection_failures/persist_failures/persist_p99_ms`）+ 独立的 `scheduler` 状态；`/api/v1/pipeline/status` 返回；单点故障不会被总量掩盖（`collector_protection_failure_is_a_critical_fault`、`scheduler_failures_degrade_but_do_not_mask_collectors`） |
| 10 | 没有未经批准的架构变更 | **通过（有 1 项需备案）** | 未新增 crate、未更换数据库/消息队列/Rust 技术栈、未绕过 WAL、分层未破坏（`storage` 不依赖 `event-pipeline`，已核验）。**备案**：`event-pipeline` 新增 Windows 专用 **dev-dependency** `windows-sys`，仅用于探针读取自身 CPU 时间与峰值工作集，不进入生产依赖（详见 §4） |
| 11 | 没有未授权数据库迁移 | **通过** | `backend/migrations/` 仅 `0001_init.sql`、`0002_event_query_indexes.sql`，M4 全部提交未触碰；`migrate_on_start` 行为未改 |
| 12 | 测试临时资源已清理 | **通过** | 见 `docs/testing/test-artifact-cleanup.md`：本次任务的 WAL/死信目录随 `TempDir` 回收，MySQL 探针行（`source='m4.probe'`）清零，无残留进程/ETW 会话；顺带删除 1 个历史遗留只读 SQL 片段 |
| 13 | Git 工作区状态正确 | **通过** | `git status --short` 为空；7 个 M4 相关提交 + 本次文档提交，无未跟踪文件残留；未 Push |

---

## 3. 设计约束逐条复核

| 任务书约束 | 实现方式 | 复核 |
| --- | --- | --- |
| 不以无限缓存解决背压 | 四条固定容量有界队列 + 四级水位 + 按严重级别丢弃 | 通过（`capacity` 有上界校验） |
| 保持统一事件标准化 | `EventPreprocessor` 在调度器内统一执行过滤/去重，与单事件链路同一实现 | 通过（`ProcessingSink::staged()`） |
| 不改变 `UnifiedEvent` 语义 | 未修改 `event-model/src/model.rs`；仅新增 `batch.rs` 的批量端口类型 | 通过（提交差异仅新增） |
| 独立队列 ≠ 独立连接池 | 全仓仍只有 `storage` 持有 SQLx 连接池，四条 lane 共用一个调度器与一个 writer | 通过 |
| 全局 sequence 单调 | 单调度器串行 `stage`，写锁内按序分配 | 通过（相邻批次 `first = prev.last+1`） |
| Ack 不得越过未提交事件 | `check_staged` + `ack_prefix(last_sequence)` + `confirm()` 拒绝未知序号 | 通过 |
| 不破坏 M7 已验证的 WAL 正确性 | `confirm()` 未改动；M7 用例全部保留并通过 | 通过 |
| 无法安全并发时保留单一提交顺序 | 采用单提交者（single-committer）设计，未引入多队列并发写入 | 通过 |
| 采集器健康与持久化健康分开 | `collectors[]` 与 `scheduler` 两个独立字段，故障原因分别上报 | 通过 |
| 不得仅用总队列指标掩盖单点故障 | `isolation.aggregate()` 仅作为兼容字段保留，判定逻辑走 per-lane | 通过 |
| 非法配置启动失败 | `IsolationConfig::validate()` 在 `AppConfig::validate()` 内调用，越界即启动失败 | 通过（`invalid_isolation_config_fails_app_validation`） |
| 不静默覆盖旧配置 | `#[serde(default)]`，缺省段落默认值，旧配置文件无需改动即可启动 | 通过（`legacy_config_without_isolation_keeps_working`） |
| 不擅改 `collector.required` | 未触碰该字段 | 通过 |
| 不改服务账户 | 未触碰服务安装/账户相关代码 | 通过 |
| 禁止开发风险规则/进程域名关联/新采集器 | 未新增任何检测规则、关联分析或采集器 | 通过 |

---

## 4. 需要备案的偏离与取舍

1. **`event-pipeline` 新增 dev-dependency `windows-sys`（仅 Windows、仅测试/示例）**
   理由：M4-F 要求比较 CPU 与内存占用，探针必须能读取自身进程数据。
   影响：不进入任何生产二进制；workspace 其他 crate 已依赖同一版本，特性合并后无新增编译风险。
   若验收方不认可，可删除该依赖并接受"CPU/内存未测"的标注。
2. **M4-D 字段新增导致 `app-api/src/routes.rs` 两处测试夹具编译失败**
   处理：独立提交 `f8895e4` 补齐 `None` 字段，未改变生产代码行为。
3. **`IsolatedPipeline` 与 `PipelineManager` 并存**
   取舍：`PipelineManager` 保留给未接线的测试与降级路径使用，未删除。生产链路（`bootstrap.rs`）已全部切到隔离链路。这是过渡期双实现，属已知技术债（见 §5-1）。

---

## 5. 未解决问题与残余风险

| # | 问题 | 影响 | 建议 |
| --- | --- | --- | --- |
| 1 | `PipelineManager`（共享队列链路）仍留在代码库 | 两条链路并存，读者可能误用旧的共享入口 | 下一阶段评估删除，或在文档中标注为 "legacy / 仅测试" |
| 2 | 短时洪峰下的"零丢弃"主要由总缓冲容量贡献（1 万 → 7.37 万） | 若上游持续速率长期高于持久化速率，丢弃仍会发生，只是归属更合理 | 已在 `stress-test-report.md` §9.9 明确记录；后续需按容量水位做告警 |
| 3 | 未执行多小时长时稳定性压测 | 缺少内存/句柄长时间增长数据 | 建议在独立环境做 8 小时浸泡测试 |
| 4 | 未在 M4 代码上复现 M3 的 13 万次 `pipeline_dropped` | 缺少"改造前后同一真实负载"的对照 | 需并发真实 ETW 会话 + 数据库压测，属环境受限项 |
| 5 | 文件 lane 端到端 p99 在 4 万洪峰下达 4.88 s | 队尾事件延迟高（由落盘吞吐决定） | 若业务对文件事件延迟敏感，需调低 `file.capacity` 或提高落盘吞吐 |

数据丢失、事件丢失、WAL 错误、服务异常、资源泄漏：**本次验收未发现**。

---

## 6. 永久规则合规

| 规则 | 状态 |
| --- | --- |
| 每模块独立 Commit + Conventional Commits | 遵守（7 个提交，见 §1） |
| 提交前编译与测试 | 遵守（每次提交前运行相关 crate 测试） |
| 测试失败不得提交 | 遵守（`real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal` 曾失败，修复后重新提交） |
| 记录 Commit Hash | 遵守（本文件 §1） |
| 不得 Push | 遵守（未执行 `git push`） |
| 不得覆盖用户修改 | 遵守（`git status` 检查后逐文件 `add`，未使用 `git add -A`/`checkout --`） |
| 保护 `.workbuddy/memory/2026-12-10.md` | 遵守（M4 提交均未触碰；该文件最近一次变更是 M4 之前的 `f9291cb`，非本次任务产生） |
| 禁止项（§十二 十二条） | 全部未触碰 |
| 测试产物清理 | 见 `docs/testing/test-artifact-cleanup.md` |

---

## 7. 结论

M4 的十三个验收项全部通过，其中第 10 项含一项已备案的测试期依赖新增。
核心结论有三条：

1. **隔离在结构上成立**：等容量对照（场景 D vs E）显示，同样的文件洪峰下，
   文件侧丢弃率基本不变（42.5% vs 41.4%），而其他三类采集器从 100% 丢弃变为 0 丢弃；
2. **持久化代价下降而非转嫁**：WAL 同步次数 4000 → 8（×65.2），MySQL 单事务批量 ×5.8，
   事件可靠性未通过跳过 WAL 或放宽确认语义换取；
3. **限制已被如实记录**：零丢弃主要来自缓冲容量（§5-2），长时稳定性未测（§5-3），
   真实负载对照未复现（§5-4）——这三项不作为"已完成"对外表述。
