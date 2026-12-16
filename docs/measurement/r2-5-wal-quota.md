# R2-5 WAL 配额与现场核验报告（可复算口径）

本报告只记录代码中实际生效的配置与可复算测量口径，不提高 WAL 配额，不把
`journal_size_limit` 当作硬上限。**当前仓库 `backend/var` 下没有可核验的现场数据库 /
WAL 段文件**，因此本文件不填写现场实测字节数；运行时请直接读取监控快照中的
`metrics.wal_quota` 与 `metrics.storage`（由 `StorageMeasurement` / `WalQuotaReport`
从真实文件与 PRAGMA 测量生成），或运行下列测试在临时库上复核口径。

## 1. 实际生效配置（来自代码，未修改 config.json）

| 项目 | 实际值 | 来源 |
|---|---|---|
| 应用 WAL 单段上限 | 16 MiB (`16 * 1024 * 1024`) | `backend/crates/app/src/monitoring.rs` `RuntimeMonitor::start` |
| 应用 WAL 总配额 | 128 MiB (`128 * 1024 * 1024`) | 同上 |
| 应用 WAL 刷盘策略 | `EveryRecord` | 同上 |
| 空间预警比例 | 80%（`WalConfig::default`） | `backend/crates/storage/src/wal/config.rs` |
| 最低磁盘剩余 | 512 MiB（`WalConfig::default`） | 同上 |
| 段是否预分配 | 否：`SegmentWriter::create` 只写 36 B 段头，按记录追加 | `wal/segment.rs`、`wal/manager.rs` |
| 配额检查边界 | `check_space()` 在写入前比较 WAL 目录顶层物理字节 `used >= total_quota_bytes` 即拒绝；非原子预占 | `wal/manager.rs` |
| SQLite `journal_mode` | `WAL`（每连接设置） | `storage/src/database.rs` |
| SQLite `synchronous` | `NORMAL`（每连接设置） | 同上 |
| SQLite `journal_size_limit` | 64 MiB（`DEFAULT_SQLITE_WAL_SIZE_LIMIT_BYTES`），**软截断目标，不是硬上限**，不拒绝写入 | 同上 |
| SQLite `auto_vacuum` | `INCREMENTAL` | 同上 |

## 2. 可复算公式

- 配额余量：`nominal_headroom_bytes = total_quota_bytes - peak_wal_bytes`（可为负；
  负值表示实测峰值越过配额，属于写入前检查 + 非原子预占的越界，不得截成 0）。
- 峰值利用率：`peak_wal_bytes * 100 / total_quota_bytes`。
- WAL 目录物理字节：`sum(metadata.len() for 顶层普通文件 in wal_dir)`，包含 `.seg`
  与 `.wal.lock`；不包含 `dead_letter/` 等子目录。与 `WalManager::space_usage` 同口径。
- SQLite 物理字节：主库 + 实际存在的 `-wal`/`-shm`（缺失侧车为 0 且 `present=false`）。
- SQLite 逻辑页：`page_count * page_size`；有效页 `page_count - freelist_count`；
  可复用页 `freelist_count`（DROP 后先进入 freelist，不等于立即释放磁盘）。
- 迁移阶段每告警 WAL 字节：两个测量边界间 `-wal` 物理字节净增量 / 期间告警写入数；
  净增量为负（checkpoint 截断）或告警数为 0 时为 `None`，不报 0 冒充测量。该值为
  区间聚合口径，包含同区间其他页帧/DDL/填充，不是单行编码的精确值。
- 事件分支字节：单条事件在应用 WAL 中的真实编码字节（36 B 记录头 + 编码载荷，
  不含段头与 ACK 记录），按互斥分支 `非Open / T1 / T2 / 证据固化 / 其他` 累计，
  不使用行数占比估算字节占比。

## 3. 复核命令（有限、非破坏性，不运行 Retention/VACUUM）

```bash
cd backend
cargo test -p aegirn-app-common --offline --lib metrics::tests
cargo test -p aegirn-storage --offline --lib measurement::tests
cargo test -p aegirn-storage --offline --lib wal::manager::tests::peak_wal_bytes
cargo test -p aegirn-app-api --offline --lib monitoring::tests
cargo test -p aegirn-app --offline --test real_pipeline_wal monitoring_exposes_tier_breakdown_multi_window_and_wal_quota_report
```

## 4. 三值区分口径（R2-5 补强核实结论）

应用配额、单段上限、实测峰值是三个独立口径，代码与报告中显式区分、不得互相替代：

| 口径 | 字段 | 来源 | 位置 |
|---|---|---|---|
| 应用配额 | `WalSpaceUsage.quota_bytes` / `WalQuotaReport.total_quota_bytes` | 配置值（写入前 `check_space()` 拒绝阈值） | `wal/manager.rs`、`app-api/monitoring.rs` |
| 单段上限 | `WalSpaceUsage.segment_limit_bytes` / `WalQuotaReport.segment_limit_bytes`（配置另以 `max_segment_size_bytes` 暴露） | 配置值（轮转阈值），**不是测量值** | 同上 |
| 实测峰值 | `WalMetrics.peak_wal_bytes` / `WalQuotaReport.peak_wal_bytes` | 目录扫描实测的 WAL 目录顶层文件字节高水位 | `wal/manager.rs` |
| 实测当前值 | `WalSpaceUsage.wal_bytes` / `WalQuotaReport.wal_bytes` | 目录扫描实测当前物理字节（峰值同口径的现值） | 同上 |

命名澄清：`peak_wal_bytes` 是**应用 WAL 目录**的物理字节峰值（与 `wal_bytes` 同口径），
不是 SQLite `-wal` 文件的峰值；SQLite `-wal` 只测当前大小（`SqliteFileBytes.wal_bytes` /
`WalQuotaReport.sqlite_wal_bytes`），没有峰值跟踪，如实记录该限制。

## 5. 文件级测量与卷余量（R2-5 补强核实结论）

- **三件套**：`SqliteFileBytes`（`storage/src/measurement.rs`）分别记录主库
  `main_bytes`、`-wal` 的 `wal_bytes`、`-shm` 的 `shm_bytes`，各带 `present` 标志；
  缺失侧车按 0 字节 + `present=false` 如实报告，不伪造文件。汇总口径
  `total_bytes = main + 实际存在的侧车`。`database.rs` 另有 `sqlite_file_bytes()`
  汇总三件套总字节。
- **卷余量**（两处独立探测，可能是不同卷，不合并）：
  - `StorageMeasurement.volume_free_bytes`：**数据库所在卷**剩余字节（fs2 探测
    `sqlite_path` 父目录；失败为 `None`，不伪造 0）。
  - `WalSpaceUsage.disk_free_bytes`（及 `WalQuotaReport.disk_free_bytes`）：
    **WAL 目录所在卷**剩余字节（fs2 探测 `config.dir`；探测失败时
    `metrics().space` 整体为 `None`，不降级为 0）。
  - 只读探测，不做任何清理动作；`retention.rs` 的 `disk_free_bytes` 观测逻辑
    与此同源（fs2 `available_space`），未复用其策略字段。
- **测试锚点**：`measurement::tests::file_trio_reports_missing_sidecars_as_zero_and_volume_free_is_real`、
  `wal::manager::tests::quota_segment_limit_and_peak_are_reported_as_distinct_values`。

## 6. 峰值边界语义（如实记录，未改变任何策略）

- **计数/重置语义**：峰值由 `AtomicU64::fetch_max` 维护，是进程内单调高水位；
  每次目录扫描（append/ack 路径的 `update_space_status`、`metrics()` 采样）都用
  实测当前字节尝试推高。已确认段被回收使 `wal_bytes` 下降时，峰值**不回退**
  （避免回收后峰值变小掩盖历史越界）；ACK 记录写入本身计入峰值（真实字节增长）。
- **采样遗漏（已知低估风险）**：峰值只在上述扫描点采样。若在两次扫描之间 WAL
  目录字节先增长后被完全截断/回收（例如一次大批量写入后立刻全部确认回收），
  中间的瞬时峰值不会被采到，`peak_wal_bytes` 可能低估真实瞬时峰值。生产配置
  `EveryRecord` 每次写入都触发扫描，遗漏窗口极小，但语义上如实记录该限制。
- **服务重启/异常退出**：峰值**不持久化**。`WalManager::open` 创建新的
  `WalOperations`，峰值从 0 开始；`metrics()` 的第一次目录扫描把它重建为重启后
  的实测目录字节。进程崩溃后重启，崩溃前历史峰值丢失（即使重启后段文件更大，
  也只能重建为重启后实测值，不恢复崩溃前峰值）；若重启前段文件被外部截断，
  新峰值等于剩余文件的实测字节。锚点测试：
  `wal::manager::tests::peak_wal_bytes_never_regresses_when_confirmed_segments_are_recycled`、
  `wal::manager::tests::peak_wal_bytes_is_re_established_from_scan_after_reopen_not_persisted`。
- **测量分支已知限制（未改，仅记录）**：`measure_app_wal` 对「目录存在但读取
  失败」返回 `dir_exists=true` 且全 0，与「空目录」不可区分（无独立错误字段，
  加字段会破坏 app-api 现有结构字面量，留待暴露层配合时一并处理）。

## 7. 未完成/阻塞

- 现场数据库与 WAL 段文件不在仓库中，无法填写现场 `db`/`-wal`/应用段/卷余量实测值；
  需要在实际部署机运行服务后读取 `metrics.wal_quota`、`metrics.storage` 或调用
  `aegirn_storage::measure_database` 生成真实报告。
- 本轮补强为**测量能力**（三值区分核实、文件三件套与卷余量字段核实、峰值边界
  语义测试与文档化），未提高任何配额、未修改存储策略、未新增现场数据。
- 峰值不持久化导致的崩溃后峰值丢失为如实记录的语义，非本轮修复范围；如需跨重启
  峰值，需要持久化高水位（涉及存储结构变更，未批准不做）。
- 192 MiB 方案未批准，本次未修改任何配额配置。

## 8. N8 容量体系核查交叉引用（2026-12-16）

N8 全面核查（见 `n8-capacity-inventory.md`）已用 2026-12-16 现场数据复核本报告
第 1 节代码口径，结论一致，并补充：

- 应用 WAL 段目录现场实测 21,612,198 B（两个 .seg：16,729,455 + 4,882,743），
  在 16 MiB 单段 / 128 MiB 总配额内；
- SQLite `-wal` 现场 18,766,632 B，未触及 64 MiB `journal_size_limit` 软截断线，
  验证「软截断目标非硬上限」口径在现场成立；
- `db_capacity_bytes` 预算统计范围包含应用 WAL 段目录与日志目录（口径见
  N8 报告 §3.1），现场四目录之和与 `used_bytes` 观测值逐字节闭合，无双算；
- 1.5 GiB 预算（config.json）已由四目录之和越线触发 Protect；2 GiB 评估与
  最终推荐值见 N8 报告 §5。本轮未修改任何配额与生产配置。
