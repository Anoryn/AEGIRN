# 阶段 2 · M9 审计发现修复记录（F1–F4）

修复日期：2026-12-10
依据：`docs/phase2-audit-m8-m9.md` 的原始缺陷描述（F1–F4）
基线：`main` @ `2bf84fe`

## 1. 模块 A：清理 M9 遗留 MySQL 验证实例

### 1.1 识别（清理前）

| 项目 | 观察值 |
| --- | --- |
| 监听 | `127.0.0.1:9583`（`Get-NetTCPConnection` 确认） |
| 进程 | `mysqld.exe` PID 16476（持有端口）；引导进程 PID 30388（`pid.txt` 记录） |
| 会话 | Session 1（控制台进程，非 Windows 服务） |
| 可执行文件 | `C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe` |
| 启动参数 | `--no-defaults --datadir=D:\Unified Security Platform\backend\target\m9-verification\mysql\data --log-error=…\runtime.log --bind-address=127.0.0.1 --port=9583 --mysqlx=0 --innodb-buffer-pool-size=128M` |
| datadir | `backend/target/m9-verification/mysql/data`（与授权清理目标一致） |
| 目录内容 | 仅 `mysql/`，188 个文件，192.4 MiB；含 `data`、`initialization.log`、`pid.txt`、`runtime.log`、`url.txt` |
| 其它 MySQL | 服务型 `mysqld.exe` PID 5860/6996（Session 0）仍在运行，未触碰 |

身份核对结论：该实例端口、datadir、启动参数与本任务授权的验证实例完全一致，且以 `--no-defaults` 独立启动，不属于任何已安装服务。

### 1.2 关闭（正常流程）

1. 首次尝试 `mysqladmin -u root shutdown`（无密码）→ `Access denied`，按规则不猜测密码，转为使用实例自身记录在 `mysql/url.txt` 的 root 凭据。
2. 凭据写入 `%TEMP%\usp-m9-shutdown.cnf`（权限 600，含 `[client] host/port/user/password`），通过 `mysqladmin --defaults-extra-file=… shutdown` 关闭，**密码未出现在命令行、日志或仓库**。
3. 关闭后立即删除该临时凭据文件。

### 1.3 关闭后验证

| 验证项 | 结果 |
| --- | --- |
| `127.0.0.1:9583` 连接 | `ECONNREFUSED`（无监听） |
| `mysqld.exe` 命令行含 `m9-verification` 的进程 | 无 |
| 服务型 MySQL（5860/6996） | 仍在运行，未受影响 |
| datadir 文件占用 | 无进程持有；删除成功 |

### 1.4 目录删除

- 删除范围严格限定为 `backend/target/m9-verification`（脚本内断言父目录为 `backend/target`，未使用通配符）。
- 删除后确认：该目录不存在，`backend/target` 仍存在且保留 `debug`、`release`、`criterion`、`m8-verification` 等其它内容。
- 未删除 `backend/target` 整体，未触碰 `m8-verification` 等与本任务无关的目录。

结论：模块 A 完成。该操作仅涉及运行环境与 gitignore 范围，未产生仓库变更，故未单独提交空 Commit，记录于本文档。

## 2. F1（阻断项）：前端构建失败

### 2.1 原始问题

`npm run build` 时 `tsc --noEmit` 报 3 处 `TS2591: Cannot find name 'process'`，位于 `src/test/live.integration.test.tsx`。

### 2.2 根因

`frontend/tsconfig.json` 的 `compilerOptions.types` 仅含 `vite/client`，未声明 Node 类型；而该联调测试在模块顶层读取 `process.env.USP_M9_LIVE_API` 与 `process.env.USP_M9_API_TOKEN`。vitest 不做类型检查，因此测试可通过，但构建门槛失败。

### 2.3 修复

| 文件 | 变更 |
| --- | --- |
| `frontend/package.json` | 增加开发依赖 `@types/node`（^22） |
| `frontend/package-lock.json` | 锁定新增依赖 |
| `frontend/tsconfig.json` | `types` 由 `["vite/client"]` 改为 `["vite/client", "node"]` |

未降低严格度：`strict`、`noUnusedLocals`、`noUnusedParameters` 保持不变；未添加 `// @ts-ignore`、未排除该文件、未关闭 `skipLibCheck` 之外的类型检查。

### 2.4 验收

- `npm run build`（`tsc --noEmit` + `vite build`）通过；主 chunk 体积告警为既有项。
- `npm test` 28 通过 / 2 跳过（联调用例按环境变量跳过），与修复前一致。
- Commit：`be64f33` `fix(ui): resolve M9 frontend build failure`

## 3. F2（中）：测试对环境不封闭

### 3.1 原始问题

全新空库首次执行 `cargo test --workspace --no-fail-fast` 时，`usp-app::monitoring::tests::real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal` 失败（`monitoring.rs` 等待快照 `Elapsed`）；建表后复跑通过。另有 `committed_identifier_columns_match_the_event` 断言 `event_retry` 1≠0 的瞬时失败。

### 3.2 根因

- 该运行时监控用例直接 `Database::connect` + `RuntimeMonitor::start`，不经过 `bootstrap`，因此从不建表，依赖库中已存在表结构。
- 存储层各测试模块各自 `Database::connect` 并调用 `run_migrations`；并行用例在建表期间插入，可能出现“插入与 DDL 竞争”，表现为重试计数偏差或等待超时。

### 3.3 修复

| 文件 | 变更 |
| --- | --- |
| `backend/crates/storage/src/lib.rs` | 新增 `#[cfg(test)] mod test_support`：`OnceCell` 保证同一测试进程内迁移只执行一次，并提供 `connect(url, max)` 组合连接 |
| `backend/crates/storage/src/repositories/event_repo.rs` | 测试 `mysql()` 改用 `test_support::connect` |
| `backend/crates/storage/src/batch_writer.rs` | 测试改用 `test_support::connect` |
| `backend/crates/storage/src/wal/wal_sink.rs` | 3 处测试连接改用 `test_support::connect`，移除随之无用的 `Duration` 导入 |
| `backend/crates/app/src/monitoring.rs` | 该用例连接后显式 `usp_storage::run_migrations` |

只改测试与测试辅助代码，生产路径未变（生产仍由 `bootstrap` 在启动时迁移）。

### 3.4 验收

| 场景 | 结果 |
| --- | --- |
| 全新空库（`usp_f2`，MySQL 8.4.11）首次 `cargo test --workspace` | **163 通过 / 0 失败** |
| 同库第二次运行 | 163 通过 / 0 失败 |

修复前同一场景为 162 通过 / 1 失败。

### 3.5 提交

`5e4406c` `fix(m9): resolve F2 audit finding`

## 4. F3（中）：提交换行混合与仓缺失换行规范

### 4.1 原始问题

仓库无 `.gitattributes`；`ae9c192`、`92b7726`、`da1574b` 三个提交把整文件从 LF 转为 CRLF，导致整文件重写（例如 `App.tsx` 实际改动 4 行却显示 171+/169-）。

### 4.2 根因

- 仓库从未声明换行策略，`core.autocrlf=false`，历史文件为 LF。
- 修改脚本以文本模式重写文件，在 Windows 上把 `\n` 扩张为 `\r\n`，于是“改几行”变成“整文件变更”。
- 该问题在 F2 修复过程中再次发生：`5e4406c` 中 `monitoring.rs`、`batch_writer.rs`、`wal_sink.rs` 亦被整文件转为 CRLF（修复脚本所致）。按“不得改写历史”的规则，该提交保持原样，由本次规范化一并归正。

### 4.3 修复

| 文件 | 变更 |
| --- | --- |
| `.gitattributes` | 新增：`* text=auto eol=lf`，常见二进制扩展名标记为 binary |
| 12 个受控文件 | 由 CRLF 归正为 LF（仅换行字节，无内容改动） |

归正清单：`app-api/src/events.rs`、`app-api/tests/m9_pipeline_query.rs`、`app/src/monitoring.rs`、`storage/src/batch_writer.rs`、`storage/src/repositories/event_repo.rs`、`storage/src/wal/wal_sink.rs`、`docs/phase2-acceptance.md`、`docs/phase2-m9-implementation.md`、`frontend/src/app/App.tsx`、`features/events/EventExplorer.test.tsx`、`features/pipeline/PipelineDashboard.test.tsx`、`services/http.test.ts`。

### 4.4 验收

| 检查 | 结果 |
| --- | --- |
| 受控文本文件残留 CRLF | 0（脚本扫描 `.rs/.ts/.tsx/.css/.html/.json/.sql/.md/.toml`） |
| `git diff --check` | 无空白错误 |
| `cargo check --workspace --all-targets` | 通过 |
| `npm run build` | 通过 |
| 内容差异 | 逐字节比较仅换行不同（`\r\n`→`\n`），无逻辑改动 |

后续提交要求：编辑脚本必须以二进制或 `newline='\n'` 方式写文件；新增文件提交前用同一脚本复核。

### 4.5 提交

`796c53c` `fix(m9): resolve F3 audit finding`

## 5. F4（中）：单个永久非法事件阻塞确认与重放

### 5.1 原始问题

`validate_event_columns` 对超长 `source`、非 ASCII `dedup_key` 等返回不可重试错误；消费者只计数不确认，WAL 中该序号永不确认，确认前缀停住；启动重放每 5 s 重试同一批并失败，健康长期 Recovering，段无法回收。

### 5.2 根因

- 写入失败被一律视为“暂时失败”处理：`commit_received` 直接 `?` 返回错误，未确认序号；
- `replay` 对批次失败一律整批返回错误，没有把永久非法事件与可重试故障区分开。

### 5.3 修复方案（死信隔离，最小改动）

| 文件 | 变更 |
| --- | --- |
| `storage/src/dead_letter.rs`（新增） | 追加式 JSONL 死信写入器：记录 `quarantined_at/sequence/event_id/event_time/device_id/event_type/severity/source/code/reason/payload`，单文件 64 MiB 轮转，写入串行化 |
| `storage/src/lib.rs` | 导出 `dead_letter` 模块与 `DeadLetter` |
| `storage/src/wal/manager.rs` | 新增 `dead_letter()`，目录为 `<wal_dir>/dead_letter`（与段文件隔离，不被回收逻辑删除） |
| `storage/src/wal/wal_sink.rs` | `BatchSink` 持有死信写入器与 `event_quarantined` 计数；`commit_received` 对不可重试错误先隔离再确认；`replay` 遇不可重试批次逐条降级、隔离失败项后仍推进前缀；`PersistenceMetrics` 增加 `event_quarantined` |
| `frontend/src/types/api.ts`、`features/pipeline/PipelineDashboard.tsx`、`test/fixtures.ts` | 展示“隔离事件（死信）”指标 |

关键语义：

- **只隔离不可重试错误**（`USPError::InvalidInput`）。数据库/超时/IO 仍按原设计重试与重放，不改变可靠性前提。
- **死信写入失败时不确认**，返回错误让事件留在 WAL，避免以“隔离”之名静默丢数据。
- 隔离后仍返回 `ConsumeOutcome::Failure`，因此 `consumer_errors` 与会话错误时间上升，健康状态可见异常，不会伪装成功。
- 重放路径：批次失败且不可重试 → 逐条提交，成功者入库、失败者隔离 → `ack_prefix` 推进到批末，重放不再无限重试。

### 5.4 测试

| 用例 | 位置 | 断言 |
| --- | --- | --- |
| `poison_event_is_quarantined_and_prefix_advances` | `storage/src/wal/wal_sink.rs` | 非法事件返回 `Failure`、`event_quarantined=1`、`unacked_events=0`、仅合法事件入库、死信记录含 `event_id` 与 `E_INVALID_INPUT` |
| `replay_quarantines_unwritable_events` | 同上 | 重放返回 Ok、隔离 1 条、`event_replay=1`、`unacked_events=0`；再次重放为空操作且死信只有 1 行 |
| `appends_jsonl_records` | `storage/src/dead_letter.rs` | JSONL 落盘与字段完整性、追加语义 |
| `db_unavailable_keeps_events_in_wal`（既有） | 同上 | 无数据库时仍不确认、事件保留可重放 |

### 5.5 残留风险

- 死信文件含明文载荷（含可能的命令行），需按保留策略清理；当前无自动清理任务，仅 64 MiB 轮转。
- 数据库类错误达到重试上限后仍按“可重试”处理，持续不可用的数据库不会触发隔离——这是有意的：数据库恢复后应继续重放。
- 隔离事件不会自动补写回数据库，需要人工复核（后续可加运维命令）。

### 5.6 提交

`5c404d1` `fix(m9): resolve F4 audit finding`

## 6. 回归结果

| 项目 | 命令 | 结果 |
| --- | --- | --- |
| 后端编译 | `cargo check --workspace --all-targets` | 通过 |
| 后端测试（全新空库 `usp_f4`，MySQL 8.4.11） | `cargo test --workspace` | **166 通过 / 0 失败** |
| 前端构建 | `npm run build` | 通过 |
| 前端测试 | `npm test` | 28 通过 / 2 跳过 |
| 前后端联调 | 隔离实例 + 隔离库 | 见验收报告 |

修复前后对比：空库首跑 162/1 → 166/0；`npm run build` 失败 → 通过；确认前缀可越过毒事件。
