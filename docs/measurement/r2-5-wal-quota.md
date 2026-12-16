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

## 4. 未完成/阻塞

- 现场数据库与 WAL 段文件不在仓库中，无法填写现场 `db`/`-wal`/应用段/卷余量实测值；
  需要在实际部署机运行服务后读取 `metrics.wal_quota`、`metrics.storage` 或调用
  `aegirn_storage::measure_database` 生成真实报告。
- 192 MiB 方案未批准，本次未修改任何配额配置。
