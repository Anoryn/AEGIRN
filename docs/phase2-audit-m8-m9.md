# 阶段 2 · M8 与 M9 完整性审计报告

审计日期：2026-12-10
审计基线：`main` @ `23cac8e`
审计性质：只读核查，未修改任何业务代码、数据库结构或 Windows 服务

## 1. 审计方法与隔离措施

| 项目 | 做法 |
| --- | --- |
| 代码与配置 | 逐文件阅读 `backend/crates/*` 与 `frontend/src/*`，核对提交内容 |
| 数据库 | 未使用现有 `usp` 开发库。另起临时 MySQL 8.4.11 实例（端口 3307、独立 datadir），建库 `usp_audit`、`usp_audit2`、`usp_live`，审计结束已 shutdown 并删除 |
| 服务 | 未触碰已安装的 `usp-service.exe`（PID 4564，`phase1-m4`）。独立实例使用 `USP_CONSOLE_MODE=1`、端口 8792、独立 WAL 与日志目录、独立 `CARGO_TARGET_DIR` |
| Git | 只读命令；未执行 reset/clean/checkout，未 push |
| 判据 | 只有代码、运行输出或产物可证实的结论才记为“通过”；无法执行的项记为“未验证” |

隔离实例实测：`/api/v1/version` 返回 `build: phase2-m9`；`/api/v1/pipeline/status` 返回 `healthy`、`consumers.alive=4/configured=4`；`/api/v1/events` 返回 3 条由真实流水线写入的问题事件，`summary` 分别为镜像路径、文件路径、`203.0.113.9:443`；无令牌返回 401。

## 2. Git 审计

### 2.1 状态

- 分支 `main`，HEAD `23cac8e`，无 stash、无 tag。
- 工作区仅 1 处未提交修改：`.workbuddy/memory/2026-12-10.md`（上一轮交付追加的记忆条目，非业务代码，已保护未改动）。
- M9 报告的 9 个提交全部存在，顺序与报告一致。

### 2.2 M8 提交（13 个 + 1 个 M7 前置修复）

| Hash | Message | 变更规模 | 独立性 |
| --- | --- | --- | --- |
| `f9b775c` | fix(wal): confirm only the committed event prefix | 未逐项展开 | 单一目的 |
| `d1e02b4` | feat(metrics): add bounded latency and sampling primitives | 2 文件 176+ | 独立 |
| `44ec31f` | feat(metrics): instrument event processing stages | 3 文件 154+ | 独立 |
| `4934d31` | feat(metrics): track queue and backpressure statistics | 5 文件 298+/87- | 独立 |
| `0e6645d` | feat(metrics): expose WAL operations and disk gauges | 2 文件 239+/39- | 独立 |
| `7d41de6` | feat(metrics): track database pool and batch writes | 4 文件 164+/15- | 独立 |
| `8778625` | feat(metrics): measure replay and end-to-end persistence | 2 文件 112+/3- | 独立 |
| `f2b111b` | feat(health): model pipeline metrics and health snapshots | 4 文件 263+ | 独立 |
| `42f4fca` | feat(health): publish authenticated runtime snapshots | 10 文件 570+/30- | 独立（含接线与测试） |
| `030e1c2` | test(bench): add WAL and pipeline Criterion benchmarks | 5 文件 655+/17- | 独立 |
| `017b001` | fix(wal): protect directory ownership and new segment headers | 2 文件 45+/6- | 独立 |
| `06ab420` | fix(storage): validate batch values before counting commits | 1 文件 95+/14- | 独立 |
| `1cf3e1a` | test(metrics): verify runtime fault and persistence signals | 8 文件 209+/17- | 独立 |
| `0c4eb26` | docs(metrics): record M8 verification and benchmark results | 1 文件 388+ | 独立 |

M8 主体为“能力建设 + 对应测试”交替推进，未见跨模块混装；3 个 fix 提交对应实际缺陷（WAL 段头、批写字段校验、确认前缀），未用于掩盖问题。

### 2.3 M9 提交（9 个）

| Hash | Message | 变更规模 | 独立性 |
| --- | --- | --- | --- |
| `89fc1c4` | feat(api): add stable event query endpoint | 11 文件 583+/11- | 含设计文档与迁移，单一目的 |
| `f4b0cdc` | feat(api): add composite-key event detail endpoint | 6 文件 227+/2- | 独立 |
| `796d886` | feat(api): add pipeline status and metrics endpoints | 4 文件 217+/7- | 独立 |
| `ae9c192` | feat(storage): add bounded event summary to list projection | 2 文件 503+/422- | **含全文件换行转换**，见 F3 |
| `da1574b` | feat(ui): add pipeline monitoring dashboard | 15 文件 5265+/880- | 含依赖锁定与共享基础设施，可接受；**含 App.tsx 全文件换行转换** |
| `2c12873` | feat(ui): add event list and detail views | 5 文件 644+ | 独立 |
| `12e292d` | fix(api): accept numeric severity filter values | 1 文件 43+ | 独立 |
| `92b7726` | test(m9): add end-to-end pipeline query tests | 3 文件 673+/336- | **含 event_repo.rs 全文件换行转换**；且引入前端构建失败（F1） |
| `23cac8e` | docs(m9): record implementation and verification results | 1 文件 229+ | 独立 |

结论：模块划分与提交顺序合理，无重复提交、无遗漏模块；但 3 个提交混入了与主题无关的全文件换行变更，违反“一个模块一个 Commit、不混入不相关修改”的要求。历史未被修改。

## 3. M8 审计结论

| 审计项 | 证据 | 结论 |
| --- | --- | --- |
| 统一 `PipelineMetrics` 模型 | `app-api/src/monitoring.rs`：`PipelineMetrics` 聚合 sampled_at、接收速率、队列、丢弃、处理、WAL、数据库、批写器、重放 | 通过 |
| 接收/处理/丢弃/持久化统计 | `event-pipeline/src/health.rs`（received/enqueued/consumed/dropped/protection_failures）、`backpressure.rs`（按原因与严重度分布）、`batch_writer.rs`（persisted/failed/retry/duplicate） | 通过 |
| 队列水位与背压 | `backpressure.rs` 滞回状态、各水位累计时长与 triggers/recoveries；`health.rs` utilization/watermark | 通过 |
| WAL 写入/确认/恢复/错误统计 | `wal/manager.rs` `metrics()`：status、recovery、space、unacked/acked、write/sync attempts+failures、append/sync 延迟 | 通过 |
| MySQL 持久化成功/失败/延迟 | `database.rs` 限时 `SELECT 1` 探测；`batch_writer.rs` 事务提交后计数与 `write_latency` | 通过 |
| 延迟直方图 | `app-common/src/metrics.rs` 固定 65 桶、快照含 p50/p95/p99；样本为 0 时返回 null | 通过 |
| `PipelineHealthSnapshot` | `monitoring.rs` `evaluate()`：Stopping > Failed > Recovering > Degraded > Healthy 优先级，固定原因码 | 通过 |
| `/api/v1/health`、`/api/v1/metrics` | `routes.rs`：均需 `ReadHealth`，`/metrics` 在快照缺失或过期时 503 | 通过 |
| Criterion 基准 | `app/benches/{wal,pipeline}.rs`；`target/criterion` 66 个 `estimates.json`，时间戳 16:20–16:21 | 通过（已真实执行） |
| 线程安全与生命周期 | 计数器为原子量；快照经 `tokio::sync::watch` 发布；`RuntimeMonitor::shutdown` 先停采样任务再发布 Stopping 快照 | 通过 |

基准抽样复核（`estimates.json` 与 M8 报告对照）：`wal/confirm/1` 494.82 µs（报告 494.817）、`wal/append/synced/1` 1.2155 ms（报告 1.216）、`pipeline/queue/round_trip` 2.028 µs（报告 2.028）。数值一致，说明报告表格来自本机实测而非估算。

M8 结论：**完成**。未验证项与文档披露一致——硬件断电、设备写缓存、`sync_binlog` 未核验；Windows 采集端持续负载未实测。

## 4. M7 遗留可靠性风险核查

| 问题 | 证据 | 判定 |
| --- | --- | --- |
| 多消费者并发确认是否会让高水位越过未提交事件 | `wal/manager.rs` `confirm()`：`pending: BTreeMap<seq, bool>`，先标记自己的序号，再 `take_while(done).last()` 取**连续前缀**末位写 Ack；整个过程在同一 `Mutex` 内 | 不会。越位确认已由 `f9b775c` 修复，现协议只推进连续已提交前缀 |
| PipelineManager 是否强制单消费者 | `PipelineConfig::consumer_count` 默认 4，`start()` 启动 N 个消费者共享 `Arc<Mutex<Receiver>>` | 不强制。并发消费是有意设计，顺序性由 WAL 序号而非处理顺序保证 |
| 并发下是否有可靠连续前缀确认 | 同上，配合 `ack_prefix` 与 `replay` 的 `partition_point` 跳过已确认区间 | 有 |
| MySQL 提交成功但 Ack 丢失能否安全重放 | `batch_writer.rs` 使用 `INSERT IGNORE` + 主键 `(event_id, event_time)`；`wal_sink.rs` 注释与实现一致（提交后 ack，失败仅记日志，重放幂等）；测试 `full_chain_mysql_commit_then_ack_then_replay_idempotent` | 可以，幂等 |
| 恢复时同毫秒事件排序是否确定 | `wal/recovery.rs`：段按 id 排序（`entries.sort()`），未确认记录 `sort_by_key(sequence)` | 确定，与时间戳无关 |
| WAL 性能基线是否真实执行并保存 | 见 3.9；`target/criterion` 产物 + 报告数值一致 | 是 |
| 断电持久化边界是否验证 | 代码支持 `FlushPolicy::EveryRecord` 并由服务默认启用；无掉电测试、无设备缓存核验 | **未验证**，与 M8 文档一致，不得视为已满足 |

补充风险（本次新发现，见 F4）：单个永久非法事件会阻塞确认前缀并让重放任务每 5 秒无限重试。

## 5. M9 审计结论

| 接口 | 存在 | 认证 | 实测 |
| --- | --- | --- | --- |
| `GET /api/v1/events` | 是（`events::list`） | `ReadEvents` | 200 / 无令牌 401 / 非法参数 400 |
| `GET /api/v1/events/{event_id}?event_time=` | 是（`event_detail::detail`） | `ReadEvents` | 200 / 缺 `event_time` 400 / 未命中 404 |
| `GET /api/v1/pipeline/status` | 是 | `ReadHealth` | 200；快照过期 503 `E_MONITOR_UNAVAILABLE` |
| `GET /api/v1/pipeline/metrics` | 是 | `ReadHealth` | 200，直读 M8 快照 |

逐项核查：

1. 过滤条件：`event_type`（枚举）、`severity`（0–4 或名称，`12e292d` 修复）、`device_id`、`process_instance_id`、`event_id`、`start/end`。均参与 SQL 绑定，实测 `event_type=file` 命中 1 条、`severity=1` 命中 0 条。
2. 分页与排序：键集游标 `start|end|event_time|event_id|order`，`ORDER BY event_time, event_id` 同向，取 `page_size+1` 判续页；游标与窗口/排序绑定，跨窗口复用返回 400。双向排序由测试覆盖。
3. 参数化 SQL：`QueryBuilder::push_bind`，无字符串拼接；`deny_unknown_fields` 使 `keyword` 直接 400，注入型输入返回 400 而非 500。
4. 复合主键：`event_repo::detail` 同时绑定 `event_id` 与 `event_time`；`page` 的游标条件同样使用二元组比较。
5. 歧义：同一 `event_id` 不同 `event_time` 视为两条记录，各自可定位（`mysql_detail_uses_composite_key_and_limits_payload` 覆盖同 id 双行、64 KiB 载荷截断）。
6. 认证与 RBAC：Bearer 校验 + `required_permission` 默认拒绝 + `Role::has`；审计日志记录路由与状态码（不含查询串、不含令牌）。
7. 超时与限额：全局 `TimeoutLayer` 10 s（408）；查询截止 `min(2 s, timeout/2)`（504）；SQL `MAX_EXECUTION_TIME(750)`；`page_size ≤ 100`、窗口 ≤ 7 天；查询并发许可 1，忙时 503 `E_QUERY_BUSY`。
8. 真实运行数据：`pipeline` 两个接口只读 `watch` 快照，不重算累计量；隔离实例实测 `consumers 4/4`、`queue_len` 等与真实任务一致。
9. 前端真实 API：`services/http.ts` 统一 `fetch`，业务页面无 mock（全仓仅 `RiskTrendChart` 文案提到 Mock）。联调实测页面从真实 API 取到 3 条事件并打开详情。
10. 状态处理：加载（Card loading / Table loading）、空（Empty）、错误（Alert + 保留上次结果并标注）、服务不可用（503 文案）均实现，并有对应测试。
11. 自动刷新堆积：每次 `load()` 先 `abort()` 上一个请求再发新请求，间隔 5 s / 15 s；暂停与卸载清理定时器。不会堆积。
12. 敏感信息：列表不含 `payload`；详情按事件类型白名单重建载荷（命令行、脱敏参数、证据不返回），`payload_status` 区分 `redacted/withheld/unavailable`；错误体不泄漏 DSN 或 SQL。

M9 结论：**功能层面完成，交付层面部分完成**——HEAD 上前端 `npm run build` 失败（F1）。

## 6. 测试与运行验证结果

| 项目 | 环境 | 结果 |
| --- | --- | --- |
| `cargo check --workspace --all-targets` | 本机 | 通过 |
| `cargo test --workspace` | 隔离 MySQL（已有表结构） | **163 通过 / 0 失败** |
| `cargo test --workspace --no-fail-fast` | 隔离 MySQL（**全新空库**，首次运行） | **162 通过 / 1 失败**（F2） |
| 同一命令第二次运行（表结构已建） | 同上 | 163 通过 / 0 失败 |
| 迁移 0001/0002 | 全新 MySQL 8.4.11 | `success=1`，12 张表，索引列序与文档一致 |
| `cargo test -p usp-app-api --test m9_pipeline_query` | 隔离库 | 通过（流水线→WAL→MySQL→API） |
| `npm test` | 本机 | 28 通过 / 2 跳过（联调用例按环境变量跳过） |
| `npm run build` | 本机 | **失败**：TS2591 ×3（F1） |
| 前后端联调 | 隔离实例 8792 + 隔离库 | 2 通过 / 0 失败 |
| Criterion 复算 | 未重新测量 | 产物与报告数值一致，视为已执行 |

## 7. 发现清单

### F1（阻断交付判定）前端构建在 HEAD 失败

- 现象：`npm run build` → `tsc --noEmit` 报 3 处 `TS2591: Cannot find name 'process'`，均在 `src/test/live.integration.test.tsx`（第 13、23、46 行）。
- 根因：`tsconfig.json` 的 `types` 仅含 `vite/client`，未引入 Node 类型；该文件由 `92b7726` 引入。
- 影响：不满足 M9“全工作区编译通过”。`npm test` 仍通过（vitest 不做类型检查），故 M9 报告的“构建通过”结论在当前 HEAD 上不成立（报告测量点早于该提交）。
- 建议：二选一——(a) 增加 `@types/node` 并在 `tsconfig.types` 加入 `node`；(b) 该文件改用 `import.meta.env` 读取 `USP_M9_LIVE_API` 等开关，避免 Node 全局。
- 未修复（按审计规则等待授权）。

### F2（中）测试对环境不封闭：空库首跑失败

- 现象：全新空库首次执行 `cargo test --workspace --no-fail-fast` → `usp-app::monitoring::tests::real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal` 失败，`monitoring.rs:349` `Result::unwrap()` on `Elapsed(())`；建表后复跑通过。
- 根因：该测试直接用 `Database::connect` + `RuntimeMonitor::start`，不执行迁移，依赖库中已存在表结构；同一二进制内并行测试还会竞争建表。
- 次要现象：空库并行时另见一次 `committed_identifier_columns_match_the_event` 断言 `event_retry` 1≠0 的瞬时失败，表结构就绪后不复现。
- 影响：CI 或新机器上“一次跑绿”不可复现；会掩盖真实回归。
- 建议：测试内显式 `run_migrations`（或统一由 test fixture 建库），并对建库过程加一次性串行保护。

### F3（中）提交换行混合与仓缺失换行规范

- 现象：仓库无 `.gitattributes`，历史文件为 LF；以下提交把整文件转为 CRLF，导致整文件重写：
  - `ae9c192`：`app-api/src/events.rs` 483+/422-（真实语义改动约 43 行）
  - `92b7726`：`storage/src/repositories/event_repo.rs` 424+/336-（真实新增约 87 行）
  - `da1574b`：`frontend/src/app/App.tsx` 171+/169-（真实改动 4 行）
- 现状：工作区有 8 个文件为 CRLF（含 4 个新建测试/文档）。
- 影响：review 与 git blame 失真，后续 rebase/merge 易冲突；无功能影响。
- 建议：新增 `.gitattributes`（`* text=auto eol=lf`）并单独提交一次“仅换行规范化”，业务提交不再夹带。

### F4（中）单个永久非法事件可长期阻塞 WAL 确认与重放

- 现象：`batch_writer.rs::validate_event_columns` 对超长 `source`、非 ASCII `dedup_key` 等返回不可重试错误；消费者仅计数并丢弃该事件（`manager.rs`），WAL 中该序号永不确认。
- 后果：确认前缀停在该序号之前；启动重放 `BatchSink::replay` 每 5 秒重试同一批并失败（`app/src/monitoring.rs`），`recovering` 长期为真、健康停留在 Recovering，已确认段无法回收，WAL 持续增长直至配额预警。
- 影响：不是数据丢失（后续事件仍会写入 MySQL 并可查询），而是可用性与磁盘风险；采集器上线后毒事件概率上升。
- 建议（阶段 3 前）：引入隔离/死信策略——校验失败事件写入独立审计并跳过确认，或提供“跳过指定序号”的运维命令；同时为 `event_replay_failed` 增加告警阈值。

### F5（低）`/api/v1/health` 的 `database_ok` 依赖监控快照

- 现象：`routes.rs` 以 `pipeline.mysql == Healthy` 推导 `database_ok`；监控快照缺失时即使数据库可达也返回 false。
- 建议：优先使用 `state.database` 的探测结果，快照仅作补充。

### F6（低）文档与实现的错误码/响应体不一致

- 现象：实现返回 `E_AUTH`、`E_PERMISSION`；`docs/phase2-m9-implementation.md` 写作 `E_UNAUTHORIZED`、`E_FORBIDDEN`。`/api/v1/metrics` 的 503 响应为 `{"status":"unavailable"}`，与统一 `{code,message}` 结构不同。
- 建议：统一错误码命名并同步文档。

### F7（低）遗留未使用查询接口

- 现象：`EventRepository::insert_batch/list/count` 已无调用方（仅测试注释引用），其中 `insert_batch` 使用普通 `INSERT`（非幂等），与 `BatchWriter` 的 `INSERT IGNORE` 语义相反。
- 建议：删除或标注 `#[deprecated]`，避免后续误用。

### F8（提示）数据库相关测试在缺少环境变量时静默跳过

- 现象：Gated 测试以 `let Ok(url) = ... else { return }` 方式跳过，计为 passed；`cargo test` 的 163 项在有无数据库两种环境下数字相同，无法从结果区分。
- 建议：改用 `#[ignore]` 或专门的 feature，使跳过可见。

### F9（提示）测试覆盖率边界

- 现有两个角色均具备 `ReadEvents`/`ReadHealth`，403 分支无法用真实角色触发，仅有单元级“默认拒绝”断言。
- 断电、设备写缓存、`sync_binlog` 未验证（M8 文档已披露，本次未改变）。

### F10（低）残留的 M9 验证用 MySQL 实例仍在运行

- 现象：`mysqld.exe` PID 30388 / 16476（Session 1，创建于 16:53，非 Windows 服务）仍在监听 `127.0.0.1:9583`，datadir 为 `backend/target/m9-verification/mysql/data`，同目录保留 `pid.txt`、`url.txt`、`runtime.log`。
- 来源：为 M9 联调搭建的一次性实例，未在收尾时关闭；不属于已安装的 MySQL 服务（Session 0 的 PID 5860/6996 未被触碰）。
- 影响：占用端口与 InnoDB 文件句柄；若在运行中清理 `target/` 会得到难以解释的错误；后续审计容易误连到这份旧数据。
- 本次处置：**未终止、未删除**（遵守只读审计规则），仅记录。建议由用户确认后执行：
  ```powershell
  & "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqladmin.exe" -h 127.0.0.1 -P 9583 -u root shutdown
  ```
  确认进程退出后再删除 `backend/target/m9-verification`。
- 建议：后续把“验证实例必须成对启动/关闭”写入验证脚本的 finally 段，避免遗留。

## 8. 结论

| 判定项 | 结论 |
| --- | --- |
| M8 | 完成（未验证项已披露，不构成本阶段阻断） |
| M9 | 部分完成（功能与后端/联调通过；HEAD 前端构建失败，提交卫生不达标） |
| 阶段 2 整体 | **未达验收条件**，需修复 F1，并建议同时处理 F2/F3；F4 应在阶段 3 采集上线前处理 |
| 数据丢失风险 | 未发现已证实的静默丢失；存在已文档化的边界（内存队列未落盘、断电未验证）与 F4 引起的容量风险 |
| 安全问题 | 未发现注入、越权或载荷泄漏；存在令牌静态共享、错误结构不统一等改进项 |
| 阻断阶段 3 | F1 阻断“编译通过”验收；F4 为阶段 3 上线前的建议修复项 |
| 需要用户决策 | 是否授权修复 F1、F2、F3 与 F4；是否重启已安装服务以启用 M9 接口 |
