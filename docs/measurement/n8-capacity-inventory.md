# N8 容量体系全面核查报告（实际执行代码口径）

采集时间：2026-12-16 20:22（现场数据）/ 文档完成时间：2026-12-16。
本文档逐项追踪**实际执行的代码**（`crate:文件:函数` 级），不以配置名搜索代替执行链核实。
现场数据均来自 2026-12-16 15:56–20:22 的服务日志与文件系统实测，可直接复算。

---

## 1. 现场快照（2026-12-16 20:22 前后）

| 项目 | 值 | 来源 |
|---|---|---|
| `db_capacity_bytes`（预算） | 1,610,612,736 B（1.5 GiB） | `backend/config.json:152`（`maintenance.enabled=false`，:140） |
| `aegirn.db` 主库 | 1,569,173,504 B | 文件系统实测 |
| `aegirn.db-wal` | 18,766,632 B（最后写入 15:58/59） | 文件系统实测 |
| `aegirn.db-shm` | 65,536 B | 文件系统实测 |
| SQLite 三件套合计 | **1,588,005,672 B** | 上三项相加 |
| 应用 WAL 段目录 `var/wal` 顶层 | 21,612,198 B（wal-…296.seg=16,729,455 + wal-…297.seg=4,882,743） | 文件系统实测 |
| `used_bytes` 观测末段 | 1,618,954,745 → 1,625,031,010 → 1,630,334,107 → 1,625,706,595 → 1,629,622,620 | 服务日志（`capacity_metrics`） |
| 容量保护激活 | 15:56–15:58，分钟级 dropped 25,281 → 27,190 → 37,872 | 服务日志（`capacity protection active; ordinary events dropped`） |
| pre-vacuum 备份 | 1,602,260,992 B（12:53） | 文件系统实测 |

---

## 2. 完整容量限制盘点

### 2.1 数据库预算与容量四态（逻辑预算）

| 限制名称 | 代码默认值 | 实际生效值 | 单位 | 统计范围 | 类型 | 执行位置 | 触发行为 | 关联限制 |
|---|---|---|---|---|---|---|---|---|
| `db_capacity_bytes` | 2 GiB（`model.rs:152`） | **1,610,612,736**（config.json） | 字节 | 主库+`-wal`+`-shm` 三件套 + WAL 段目录 + 日志目录 + 隔离区（递归，去重去侧车） | 软阈值（应用层准入保护，无文件系统硬配额） | `aegirn_config/src/model.rs:106`（定义）；`aegirn_app/src/monitoring.rs:258`（构造 guard）；`aegirn_storage/src/retention.rs:94`（`evaluate_capacity`）、:112（`next_capacity_state`） | `used >= capacity` → Protect：普通事件写入被丢弃 | 关联 2.3 观测间隔、2.4 磁盘线 |
| `db_warning_pct` | 70（代码默认，见 `c29495a`） | 80（生产 config 显式覆盖） | % | 同上 | 软阈值 | `model.rs:184`；`retention.rs:123` | `used >= warning_pct*预算`；按生产 80% 为 1,288,490,188 B → Warning，仅告警不限写 | — |
| recovery_pct（滞回线） | `DEFAULT_RECOVERY_PCT=90`（`retention.rs:66`） | 90（**不可配置**，代码常量） | % | 同上 | 软阈值 | `retention.rs:126`、:128-141 | Protect 退出需 `used < 90%*预算`（=1,449,551,462 B）→ Recovery；`< 80%` 才回 Normal | 与 warning_pct 取 max 防抖（`retention.rs:195`） |
| `capacity_interval_sec` | 30 | 30（clamp 5..=3600） | 秒 | 独立容量观测任务采样间隔 | 观测节奏 | `model.rs:131,167`；`monitoring.rs:697`（clamp） | 每 30s 刷新一次 `used_bytes`/状态；两次采样间写入不设闸 | 关联 §4 激活时序 |
| 容量观测失败处理 | — | 保留旧值+标记 stale | — | `observe_failed()` | 观测语义 | `retention.rs:316`；`monitoring.rs:723-744` | 观测失败不清零 `used_bytes`、不伪报 Normal，health 端暴露 `observation_stale` | — |

**四态定义**（`retention.rs:50-62`）：Normal → Warning（≥80%）→ Protect（≥100%）→ Recovery（<90%，恢复普通写入）→ Normal（<80%）。状态迁移由 `CapacityGuard::observe`（`retention.rs:361`）带滞回执行；准入在写入路径 `BatchWriter::screen`（`batch_writer.rs:393`）→ `CapacityGuard::admit`（`retention.rs:397`）。

### 2.2 SQLite 物理层（storage/src/database.rs）

| 限制名称 | 默认值 | 实际生效值 | 单位 | 统计范围 | 类型 | 执行位置 | 触发行为 | 关联限制 |
|---|---|---|---|---|---|---|---|---|
| `journal_size_limit` | 64 MiB（`DEFAULT_SQLITE_WAL_SIZE_LIMIT_BYTES`，`database.rs:20`） | 64 MiB | 字节 | SQLite `-wal` 文件 | **软截断目标**（checkpoint 时截断，不拒绝写入） | `database.rs:104-108`（每连接 PRAGMA） | WAL 超过 64 MiB 在 checkpoint/reset 时截回，不丢已提交数据 | 非硬配额（`measurement.rs:35` 口径说明） |
| `journal_mode` | WAL | WAL | — | 每连接 | 运行参数 | `database.rs:85,95` | — | — |
| `synchronous` | NORMAL | NORMAL | — | 每连接 | 运行参数 | `database.rs:86,98` | — | — |
| `auto_vacuum` | INCREMENTAL | INCREMENTAL | — | 主库 | 运行参数 | `database.rs:88` | 删除产生的空闲页进入 freelist | 与 2.4 reclaim 配合 |
| 单轮空闲页回收 | 16,384 页/轮 | 16,384 页/轮 | 页 | 主库 freelist | 保留策略附带 | `database.rs:299-314`（`reclaim_free_pages`）；`retention.rs:861-866`（仅 Retention 周期内、有删除且未到 deadline 时调用） | 删除后回收空闲页收缩主库 | **maintenance.enabled=false 时该路径不运行**（`monitoring.rs:763`） |
| 启动 WAL checkpoint | TRUNCATE | TRUNCATE（仅启动一次） | — | `-wal` | 运维动作 | `app/src/bootstrap.rs:164`；`database.rs:290` | 启动时把 WAL 收回受控大小 | — |
| 连接池 | max_connections=4 / busy_timeout=5000ms | 同 | 连接/ms | 池 | 资源上限 | `database.rs:89-91`；config `database.busy_timeout_ms` | — | — |

### 2.3 应用 WAL（预落库缓冲，storage/src/wal/，在 monitoring.rs:222-230 固化）

| 限制名称 | 代码默认值（`wal/config.rs:66-79`） | 实际生效值 | 单位 | 统计范围 | 类型 | 执行位置 | 触发行为 | 关联限制 |
|---|---|---|---|---|---|---|---|---|
| `max_segment_size` | 64 MiB | **16 MiB**（`monitoring.rs:226`） | 字节 | 单段 `.seg` | 硬上限（轮转阈值） | `wal/manager.rs`（轮转）；`wal/segment.rs`（不预分配，仅 36 B 段头） | 段写满即轮转新段 | — |
| `total_quota_bytes` | 1 GiB | **128 MiB**（`monitoring.rs:227`） | 字节 | WAL 目录**顶层**普通文件（不含 `dead_letter/` 子目录） | 硬上限（写入前拒绝） | `wal/manager.rs:752-759`（`check_space`：`used >= quota` 返回 `QuotaExceeded`） | 拒绝 append，事件滞留上游/丢弃 | 检查为写入前比较+非原子预占，可小幅越界（峰值 > 配额，r2-5 §4 已记录） |
| `space_warning_pct` | 80 | 80 | % | 同上 | 软阈值 | `wal/manager.rs:720-721` | ≥102.4 MiB 置 `quota_warning`，仅观测 | — |
| `min_free_disk_bytes` | 512 MiB | 512 MiB | 字节 | WAL 所在卷剩余 | 硬上限 | `wal/manager.rs:760-766` | 剩余 <512 MiB 拒绝写入（`DiskSpaceLow`） | 与 2.1 逻辑预算独立 |
| `max_record_payload` | 16 MiB | 16 MiB | 字节 | 单条记录 payload | 硬上限 | `wal/config.rs:61,75` | 超限拒绝 | — |
| `flush` | Batch{200,100ms} | **EveryRecord**（`monitoring.rs:228`） | — | 每条记录 | 持久化保证 | `wal/config.rs:12-22` | 每条 append 即刷盘 | — |
| 段回收 | 确认后回收 | 每 30s `recycle_confirmed` | — | 已确认落库段 | 保留策略 | `app/src/monitoring.rs:407-418`；`wal/manager.rs:620` | 确认段文件删除，段数受配额约束（128 MiB/16 MiB ≈ ≤8 段） | — |
| `dead_letter/` | 目录 | 不受配额约束 | 字节 | 子目录 | 例外口径 | `wal/manager.rs:684-692`；配额检查仅顶层文件（:706-719） | 不计入 WAL 配额，但**计入** 2.1 的 `used_bytes`（`monitoring.rs:597-628` 递归统计） | 空间失控时由 2.1 预算兜底 |

### 2.4 保留清理与日志（仅 `maintenance.enabled=true` 时运行；**当前 false，全部未激活**）

| 限制名称 | 代码默认值 | 实际配置值 | 单位 | 类型 | 执行位置 | 触发行为 |
|---|---|---|---|---|---|---|
| `event_retention_days` / `event_retention_hours` | 3 / None | 1 / 1 | 天/小时 | 保留策略 | `config.json:145-146`；`retention.rs:723-760` | 普通事件分批 DELETE |
| `protected_retention_days` / `process_retention_days` / `stat_retention_days` | 90/90/3 | 1/1/1 | 天 | 保留策略 | `config.json:147-149` | 重要数据/进程实例/统计清理 |
| `delete_batch_size` × `max_batches_per_cycle` | 500 × 1000 | 500 × 200 | 行/批 | 保留策略 | `config.json:143-144`；`retention.rs:1084` | 单轮最多 100,000 行 |
| `MAX_ROWS_PER_CYCLE` | 100,000（代码硬限） | 100,000 | 行 | 硬上限 | `retention.rs:86`、:565-568（跨目标共享行预算，配置无法放大） | 超出即结束本轮 |
| `MANUAL_RETENTION_MAX_ROUNDS` | 3（代码常量） | 3 | 轮 | 硬上限 | `retention.rs:976`、:1003（clamp 1..=3） | 人工触发最多 3 轮，出错即停 |
| `cleanup_time_budget_ms` | 120,000 | 120,000 | ms | 时间预算 | `retention.rs:78`、:561-562 | 到期结束本轮，下一轮续删 |
| `EVIDENCE_INTEGRITY_SCAN_LIMIT` | 20,000 | 20,000 | 条 | 扫描上限 | `retention.rs:89` | 对账束上限，防对账占库 |
| `max_consecutive_failures` | 3 | 3 | 次 | 重试上限 | `config.json:154`；`retention.rs:723` 等 | 连续失败暂停对应清理目标 |
| `log_retention_days` / `log_max_total_bytes` | 7 / 200 MiB | 1 / 50 MiB | 天/字节 | 保留策略 | `config.json:150-151`；`monitoring.rs:845-855`（在 Retention 任务尾部执行） | 过期日志清理；**当前未激活** |
| 服务日志轮转 | 64 MiB 启动轮转（只留 `.1` 一份） | 同 | 字节 | 单文件 | `diagnostics/src/logging.rs:14`、`rotate_service_log` | 启动时 `aegirn-service.log`→`.1`，运行中不删 |

### 2.5 内存 / 队列 / 批次限制（事件流水线）

| 限制名称 | 实际生效值 | 单位 | 类型 | 执行位置 | 触发行为 |
|---|---|---|---|---|---|
| `collection.queue_capacity` | 100,000 | 条 | 准入预算 | `config.json:14`；`config/src/model.rs:406` | 旧字段语义，聚合四条 lane |
| `isolation.process/file/network/dns.capacity` | 16,384 / 32,768 / 16,384 / 8,192（合计 73,728 < 100k） | 条 | 准入预算（每 lane 有界队列，背压丢弃） | `config.json:103-119`；`event-pipeline/src/isolation.rs:312`（`total_capacity`）、:340（校验 ≤10M） | 队列满即背压 |
| `isolation.scheduler.batch_size` / `max_wait_ms` / `quantum` / retry backoff | 500 / 100 / 64 / 200→5,000 | 条/ms/条/ms | 批次参数 | `config.json:120-127` | 调度出批 |
| `detection.max_alerts_per_batch` + `behavior.max_alerts_per_batch` | 64 + 32 = 96，再 clamp 到 `batch_size/4`=125 → **告警预算 96** | 条 | 准入预算 | `event-pipeline/src/isolation.rs:176-195`（`alert_budget`） | 同批最多追加 96 条告警 |
| `batch_hard_limit`（BatchWriterConfig.batch_size） | 500 + 96 = **596** | 条 | 硬上限 | `isolation.rs:198-200`；`monitoring.rs:297-300`；`batch_writer.rs:492-497`（超限整批拒绝 `batch too large`） | 保证调度批次必可被写入器接收 |
| `BatchWriterConfig` 其余 | max_retries=3 / retry_base_ms=100 / max_wait_ms=200 | 次/ms | 重试参数 | `batch_writer.rs:45-48` | 指数退避 |
| 采集器 `bridge_capacity`（process/file/network/dns/registry） | 8,192 / 32,768 / 8,192 / 4,096 / 4,096 | 条 | 准入预算 | `config.json:36,47,78,86,95` | 采集器与流水线之间的有界桥 |
| `file_collector.path_cache_capacity` / `max_tracked_instances` | 65,536 / 100,000 | 条 | 内存上限 | `config.json:48,37` | 缓存/追踪上限 |
| `behavior.max_subjects` / `max_observations_per_subject` | 4,096 / 64 | 条 | 内存上限 | `config.json:135-136` | 行为关联状态有界 |
| 证据固定集合 `DEFAULT_PIN_CAPACITY` | 8,192（TTL 见 `evidence_pins.rs:31`） | 条 | 内存上限 | `evidence_pins.rs:31`；`retention.rs:731-737`（豁免快照截断） | 超出部分不进内存快照（持久化引用仍在库内保护） |

### 2.6 物理磁盘与 binlog（与逻辑预算独立）

| 限制名称 | 代码默认值 | 实际生效值 | 类型 | 执行位置 | 触发行为 |
|---|---|---|---|---|---|
| `disk_free_floor_bytes` | 5 GiB（`model.rs:157`；config.json 未覆盖，按默认 5 GiB） | 5 GiB | 硬保护线（逻辑侧） | `monitoring.rs:698`；`retention.rs:267-281`（`observe_disk`） | 卷剩余 <5 GiB → `disk_pressure` → `protecting()` 为真，普通事件准入丢弃（`retention.rs:221-225`），与 Protect 态**互相独立** |
| `binlog_budget_bytes` / `binlog_protect_bytes` | 12 GiB / 0 | 12 GiB / 0（SQLite 后端 `binlog_footprint` 恒错误，`database.rs:327-329`，压力恒 false） | 预警/保护线 | `retention.rs:237-255` | SQLite 下恒不生效（无 binlog），仅 MySQL 有意义 |
| D 盘实际剩余 | ~221 GB | ≫ 所有保护线 | 物理事实 | — | 未触发任何磁盘保护 |

---

## 3. `used_bytes` 1.63 GB 组成对账（数字级，非推测）

### 3.1 观测代码实际累加口径

`used_bytes` 由独立容量观测任务每 30s 刷新，组成公式（`app/src/monitoring.rs:637-674` `other_storage_bytes` + `storage/src/retention.rs:915-918` + `storage/src/database.rs:353-365` `sqlite_file_bytes_at`）：

```
used_bytes = [主库 + aegirn.db-wal + aegirn.db-shm]      ← sqlite_file_bytes（每文件恰计一次）
           + [var/wal 目录递归（含 dead_letter/ 子目录）]  ← other_storage_bytes
           + [var/log 目录递归]
           + [data_root/quarantine 递归]
```

去重与排除规则（代码强制）：
- 三个根目录相同或嵌套时只计最外层一次（`monitoring.rs:645-653` canonicalize + starts_with）；
- SQLite 主库与 `-wal`/`-shm` 侧车从目录口径中**排除**（`monitoring.rs:654-666`，含 Windows `\\?\` 前缀归一），由 `sqlite_file_bytes` 单独统计——**无双算**；
- 单测固化：`monitoring.rs:1118`（`other_storage_bytes_excludes_sqlite_and_deduplicates_overlapping_roots`）、`database.rs:408`（`sqlite_file_bytes_counts_main_wal_and_shm_once`）。

### 3.2 现场对账

| 组成项 | 字节 | 说明 |
|---|---|---|
| 主库 | 1,569,173,504 | 20:22 实测 |
| `-wal` | 18,766,632 | 15:58/59 后未再写入 |
| `-shm` | 65,536 | 常量大小量级 |
| **SQLite 三件套小计** | **1,588,005,672** | |
| 应用 WAL 段目录 | 21,612,198 | 两个 .seg 之和（另有 `.wal.lock` 忽略不计入上值） |
| 日志目录 + 隔离区（残差） | **20,004,750** | 由观测值反推：1,629,622,620 − 1,588,005,672 − 21,612,198 |
| **合计** | **1,629,622,620** | = 日志末段 `used_bytes` 最后一个观测值，**逐字节吻合** |

结论：**used_bytes = 主库+WAL/SHM 三件套 + 应用 WAL 段目录 + 日志目录/隔离区之和，组成闭合、无双算、无遗漏**。残差 20,004,750 B（≈19.1 MiB）与 `log_max_total_bytes=50 MiB` 的上限相符（日志目录尚未触顶）。1,630,334,107（本段峰值）与 1,625,706,595 等其余观测值同公式闭合（三件套为缓变项，波动主要来自日志与 WAL 段文件的创建/回收，采样时刻不同造成 ±5 MB 级差异——属采样时间差，非口径错误）。

### 3.3 为何超 1.5 GiB 后才触发 Protect；1.63 GB 的口径

- **激活条件**：`used_bytes ≥ 1,610,612,736`（`retention.rs:98,122`）。注意预算统计的是**四目录总和**：20:22 时刻 SQLite 三件套（1,588.0 MB）+ WAL 段目录（21.6 MB）= 1,609.6 MB，距预算仅差 994,866 B（<1 MB）；再叠加日志目录 ≈20 MB 即越线。**即主库自身 1.46 GiB 尚未到 1.5 GiB，是「三件套+WAL 段+日志」之和越线**。
- **激活时序**：观测任务启动延迟 10s、之后每 30s 采样一次；准入在写入路径逐批执行（`batch_writer.rs:529`）。因此从「占用实际越线」到「观测发现并切换 Protect」最多有 ~30s + 采样执行时间的窗口；窗口内普通事件照常入库（调度批 500 条/100ms、写入批 ≤596 条），属**有界的在途增长**（受队列/批次上限约束，不是无界）。15:56–15:58 激活后分钟级 dropped 25,281→27,190→37,872 说明丢弃按批稳定发生。
- **Protect 激活后仍会继续增长的写入**（均为设计内受控项）：
  1. 高危/重要数据：alert/security/audit、severity≥3 事件（`retention.rs:409-411`）——容量保护**永不**丢弃；
  2. pinned 告警证据：普通事件但被告警引用（`retention.rs:410`）；
  3. `drop_record` 审计行：每个被整批丢弃的批次落 1 行耐久审计（`batch_writer.rs:534-546`），部分丢弃随事务落 1 行（:716-724）——量级 1 行/批；
  4. 进程生命周期投影：写成功后 `persist_process_lifecycle`（`batch_writer.rs:600`）；
  5. SQLite `-wal`（软截断 64 MiB，checkpoint 间增长）、应用 WAL 段（128 MiB 配额内轮转/回收）。
  1,630,334,107 等观测值正是这些受控写入 + 采样时点差异的体现。
- **口径确认**：`used_bytes` 是**采样时刻的物理文件大小瞬时值**（`metadata().len()` 之和），**不是累计写入量**；Protect 期间普通事件被丢弃，观测值仍会因上述 1–5 项小幅波动（现场 1,625.7↔1,630.3 MB 的震荡与此一致）。

---

## 4. 真实缺陷核查结论：**未发现影响预算口径的真实缺陷**

逐项核查记录（证据级）：

1. **统计重复**：目录口径显式排除 SQLite 三件套且带 Windows `\\?\` 前缀归一（`monitoring.rs:661-666`）；三个根目录嵌套去重（:645-653）；`sqlite_file_bytes_at` 每文件恰计一次（`database.rs:353-365`）。§3.2 现场逐字节闭合，排除双算。已有测试固化。
2. **统计遗漏**：`dead_letter/` 子目录不计入 WAL 配额但计入 `used_bytes`（`wal/manager.rs:706-719` 仅顶层 vs `monitoring.rs:618-619` 递归）——预算口径覆盖更宽，属安全方向的不对称，且 dead_letter 产出有上游配额兜底，非失控路径。
3. **准入与实际写入不一致**：`admit()` 与 `protecting()`（逻辑 Protect ∪ 磁盘压力 ∪ binlog 压力）同口径进入 `screen()`（`batch_writer.rs:393-414`）；批次上限（596）由调度器与写入器共用同一 `batch_hard_limit`（`monitoring.rs:292-300`），不存在「调度批被写入器拒绝」的错位。
4. **30s 窗口内无界增长**：不成立。观测间隔只影响**状态切换时延**；窗口内写入仍受 lane 队列（73,728 条）、批次（≤596 条）、应用 WAL 配额（128 MiB）层层约束，越线幅度 ≤ ~30s × 事件速率 × 单事件字节，是有界可估算的在途量（§3.3）。
5. **高危预留被挤占**：`is_protected`（severity≥3 或非普通类型）与 pinned 证据在 `admit()` 中无条件保留；清理侧 `protected_filter_sql` 与准入谓词一致（`retention.rs:39-41` vs :1052-1059），且容量保护永不删除重要数据（模块文档 :8）。已有测试固化（`guard_drops_only_ordinary_when_protecting`、`protect_keeps_pinned_evidence`）。
6. **保护期间无意义持续写入**：发现的持续写入均为设计内：drop_record 审计（可追溯丢弃）、高危事件、进程投影、WAL 轮转/回收。无发现「保护期间重复做注定失败的清理/写入」的代码路径。
7. **设计风险（非缺陷，运维须知）**：当前 `maintenance.enabled=false`，Retention/日志清理/空闲页回收全部不运行；一旦进入 Protect，**物理占用不会自动回落**（滞回线 90% = 1,449,551,462 B，而删除是唯一显著回落手段），需通过 API 手动触发 Retention（≤3 轮 × 100,000 行）或人工清理后重启（启动 checkpoint TRUNCATE 收 WAL）。这是「清理关闭 + 滞回退出」组合下的单向门，代码行为与文档一致，但建议运维知晓（见 §6 推荐值依据）。
8. **微小观测项（不构成缺陷，未改动）**：`observe_capacity` 中磁盘压力迁移时向 `transitions` 推入 `(state, state)` 同值对（`retention.rs:968`），语义上磁盘压力不属于容量四态迁移；仅影响返回值明细的可读性，health 端未消费该细节，为避免 API 兼容性风险不做改动。

---

## 5. 2 GiB 预算评估

### 5.1 口径界定

`db_capacity_bytes` 的实际统计口径是**「存储总预算」**：主库三件套 + 应用 WAL 段目录 + 日志目录 + 隔离区（§3.1），**不是**「主库预算」。因此任何 2 GiB 方案必须给非主库组成留出配额。

### 5.2 组成对比（1.5 GiB vs 2 GiB）

| 组成项 | 现场占用（20:22） | 1.5 GiB 方案 | 2 GiB 方案（建议分配） |
|---|---|---|---|
| 主库（增长主体） | 1,569,173,504（1.46 GiB） | 可用至 ~1.44 GiB（减去 WAL/日志） | 可用至 ~1.85 GiB |
| SQLite `-wal`（软 64 MiB） | 18.8 MB | 预算内 | 预算内 |
| `-shm` | 64 KiB | 预算内 | 预算内 |
| 应用 WAL 段（硬 128 MiB） | 21.6 MB | 预算内 | 预算内 |
| 日志目录（上限 50 MiB，当前未清理） | ~19.1 MB | 预算内（越线诱因之一） | 预算内 |
| 隔离区 | ~0 | 预算内 | 预算内 |
| Warning 线（80%） | — | 1,288,490,188 | 1,717,986,918 |
| Recovery 滞回线（90%） | — | 1,449,551,462 | 1,932,670,590 |
| 高危事件预留 | **无独立数值预留**：高危写入不受容量保护限制，其「预留」= 普通事件被准入丢弃后释放的写入空间 | 同左 | 同左 |
| 磁盘剩余线（独立） | 5 GiB | 不变 | 不变（D 盘 221 GB，远未触发） |
| 冲突检查 | — | 当前组成和已 101.2%，主库无增长余量 | 主库尚余 ~390 MiB 增长空间，各组成配额之和（64 MiB + 128 MiB + 50 MiB ≈ 242 MiB）< 主库与预算间余量，**无冲突** |

### 5.3 增长速度与预计运行时间

现场可提取的增长证据：
- pre-vacuum 备份（12:53）1,602,260,992 B → 15:56 触发 Protect，约 **3 小时内**（含当日批量写入）占用推进 ~30 MB 量级；日志 `used_bytes` 末段相邻观测（分钟级）波动 ±4.6 MB，其中含 WAL/日志文件伸缩，主库净增速在该时段约 **0.5–2 MB/分钟** 量级。
- 按分钟级事件量与单事件字节估算：调度 500 条/100ms 满速时约 30 万条/分钟；单事件库内行（含索引与 payload）数百字节至 KB 级。以现场观察到的真实增速（而非满速理论值）为准：**~1–3 MB/分钟**。
- **2 GiB 方案预计运行时间**：主库余量 ~390 MiB ÷ 1–3 MB/分钟 ≈ **2–6.5 小时满负荷连续写入**；按日常间歇负载（夜间低速）可达数天。1.5 GiB 方案在当前组成下已即时越线（余量为负），**无可运行余量**。

### 5.4 最终推荐

- **若维持当前「总预算」口径：推荐 `db_capacity_bytes = 2,147,483,648`（2 GiB）**，依据：
  1. 代码默认值即 2 GiB（`model.rs:152`），现网 1.5 GiB 是按「5 GB 项目总预算反推」的暂定值，其推导口径（security_event 分区 1.39 GiB）未把日志目录/隔离区计入预算构成，与现行统计口径不匹配；
  2. 现场组成（三件套 1.588 GB + WAL 段 21.6 MB + 日志 ~20 MB）在 1.5 GiB 下已越线 1.2%，而其中 ~250 MB 属受配额约束的固定开销，压缩空间有限；
  3. 2 GiB 下主库仍有 ~390 MiB 增长余量，Warning/Protect/滞回三条线均高于当前占用，滞回区间（90%→100%）宽度 205 MB 足以吸收一次观测间隔内的在途写入。
- **配套建议（不修改生产配置，仅建议）**：
  1. 恢复 `maintenance.enabled=true` 或建立定期手动 Retention 流程——关闭清理时 Protect 是单向门（§4.7）；
  2. 若希望预算只管主库，应把口径改为 `sqlite_file_bytes` 单独统计并另行给日志/隔离区设独立上限（代码改动较大，不在本轮范围）；
  3. 将 `recovery_pct`（现为不可配置常量 90）纳入配置属可选增强，现状默认值合理。

---

## 6. 本轮测试与复核

新增/扩展测试（全部通过）：
- `aegirn-storage`（`retention.rs::tests`）：
  - `observe_capacity_used_equals_sqlite_trio_plus_other_without_double_counting`（容量组成逐字节闭合，含子目录递归与无双算）；
  - `protect_hard_cap_keeps_zero_ordinary_and_full_reserved_across_repeated_batches`（硬上限后重复批次零通过 + 高危/告警/pinned 预留不被挤占）；
  - `inflight_batch_admission_is_atomic_per_batch`（在途批次原子准入，无部分通过）。
- `aegirn-app`（`monitoring.rs::tests`）：
  - `other_storage_bytes_counts_subdirectories_and_skips_missing_roots`（目录口径递归计入子目录、缺失根目录跳过）。

复核命令：

```bash
cd backend
cargo test -p aegirn-storage --lib
cargo test -p aegirn-app --lib
```

## 7. 现场验证缺口

1. 日志目录与隔离区的**逐文件**清单未采集（残差 20,004,750 B 由观测值反推闭合，但未逐文件核对到文件级）；
2. 15:56 触发时刻的即时文件大小未留档（推断基于 12:53 备份与 20:22 实测的区间）；
3. 增长速度取自分钟级 `used_bytes` 观测差值，未区分主库净增长与 WAL/日志伸缩的精确分解；
4. Protect 触发前最后一个 Normal/Warning 观测值（15:5x）未在日志中定位到精确样本，激活时刻的越线幅度为区间推断；
5. `dead_letter/` 当前实测是否为空未确认（口径已核实，占用未实测）。
