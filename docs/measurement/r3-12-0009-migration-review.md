# R3-12 · 0009 迁移兼容性整改记录（evidence_pin_allocator）

- 整改项：R3-12「0009 迁移兼容性：旧读者兼容 / reverse rebuild / 版本检查 / 冲突处理 / 失败回滚 / 审批与演练记录」
- 日期：2026-12-16
- 状态：**生产数据库已确认应用迁移 1–9（见附录 §8 现场只读核对）；本轮演练最初在临时目录测试数据库完成。** 顶部旧表述“未执行生产迁移”仅指演练当时，不代表当前状态。

## 1. 迁移内容摘要

`backend/migrations-sqlite/0009_evidence_pin_allocator.sql`（已存在，内容核实无误）：

- 新增单行表 `evidence_pin_allocator`：`next_pin_id`（下一分配值）、`high_water_pin_id`（已用高水位）、`exhausted`（u32 域耗尽标记），永久递增，保证证据字典 `evidence_id_map.pin_id` 不复用（此前 0007 依赖隐式 rowid，GC 清空表后 pin_id 会被复用，新证据可能继承旧证据的引用/安全窗语义）。
- 初始化：以当前 `MAX(evidence_id_map.pin_id)` 作为已用高水位起点（`INSERT OR IGNORE`，行已存在时不覆盖）。
- 防御性推进 UPDATE：行存在但 `next_pin_id` 落后于已用最大 pin_id 时（手工恢复/旧代码写入），启动迁移时把高水位推进到已用最大值之后。
- 只新增表、不修改既有表与数据；分配使用方为 `alert_evidence_store.rs::allocate_pin_id`（与写事务同一 `BEGIN IMMEDIATE`，天然原子；`u32::MAX` 耗尽后报错并整体回滚，不回绕）。

## 2. 版本检查 / 失败回滚核查（migrate.rs）

`backend/crates/storage/src/migrate.rs:5-14` 为薄封装，直接使用 `sqlx::migrate!("../../migrations-sqlite")` 内嵌迁移器，语义由 sqlx 迁移框架保证，核查结论：

- **版本记录**：使用 `_sqlx_migrations` 表（非 `PRAGMA user_version`）逐条记录版本、校验和与 success 标记。校验和不匹配报 `VersionMismatch`；库版本高于二进制内嵌迁移时同样报 `VersionMismatch`（应用在旧库/新库场景均显式失败而非静默继续）。生产启动在 `backend/crates/app/src/bootstrap.rs:162` 调用 `run_migrations`。
- **事务边界 / 失败回滚**：sqlx 默认每个迁移包裹在独立事务内执行（0001–0009 均无 `- no-transaction` 标注，0009 已核实），迁移失败即整条回滚，不留半成品；已完成迁移不受影响。
- **幂等性**：已应用迁移按版本跳过，重复执行为 no-op。
- 测试覆盖：`storage/tests/sqlite_backend.rs` 新增 `migrations_rerun_is_idempotent_and_preserves_pin_allocator`（版本表 9 条 success=1、重跑不重置分配器）与 `failed_transaction_rolls_back_schema_and_data`（含 DDL 的同事务约束失败回滚，覆盖迁移/写入所依赖的回滚机制）；`alert_evidence.rs::backfill_batch_failure_rolls_back_without_advancing_cursor` 覆盖回填失败回滚。

## 3. 冲突处理核查（0009）

- 表已存在：`CREATE TABLE IF NOT EXISTS`（0009 第 12 行）。
- 行已初始化：`INSERT OR IGNORE`（0009 第 20 行），重复执行不覆盖已有 next_pin_id/high_water。
- 高水位落后：防御 UPDATE 仅在 `next_pin_id <= MAX(pin_id)` 时推进（0009 第 33-38 行）；不落后时 no-op，不会回退高水位。
- 重复跑迁移后分配器状态保持：由上述新增测试断言（重跑前后 `(next, high_water)` 相等）。

## 4. 旧读者兼容结论

- 0009 **只新增表、不修改既有表/数据**：旧版本代码（仅知道 0008 及以下 schema）的查询与写入不受新表影响（旧 SQL 不引用该表），读路径兼容。
- **回退到旧代码时 pin 分配**：旧代码按 0007 行为使用隐式 rowid 分配 `evidence_id_map.pin_id`。SQLite 隐式分配取当前最大 rowid+1，不会与既有行撞主键、不会破坏数据；`evidence_pin_allocator` 表会被保留但旧代码不读不写，无副作用。唯一残留风险是 0007 时代已知的「GC 清空后 rowid 复用」问题（0009 所修复的原问题），回退期间恢复旧语义，属预期内降级。
- **再次升级回新代码**：sqlx 不会重跑已应用的 0009，迁移内防御 UPDATE 无法覆盖此场景。本轮修复的真实缺陷：`database.rs::connect_sqlite` 的幂等初始化路径原先只有 `INSERT OR IGNORE`，缺少防御推进；已在 `backend/crates/storage/src/database.rs:154`（连接建库路径）补上与 0009 同语义的防御 UPDATE，每次建库连接幂等生效。因此回退后再升级、手工恢复字典等「高水位落后」场景在重连时自动修复。
- 若高水位落后未被修复（历史库不重连等极端情况），`allocate_pin_id` 分配值与既有行冲突时 INSERT 报主键错误、写事务整体回滚——**显式失败，不会静默覆盖或损坏映射**；同时 `reconcile_evidence_integrity` 以 `allocator_below_used` 检出该状态并阻止证据清理（`alert_evidence_store.rs:485`、`retention.rs:667`）。

## 5. Reverse rebuild 结论

- 反向索引重建入口：`alert_evidence.rs::backfill`（0007/0008 升级回填，按游标分批、批次同事务对账、失败回滚不推进游标）与 `alert_evidence_store.rs::persist_alert_references`（写入路径同事务维护 `alert_evidence_index`）。两条路径经 `allocate_pin_id` 从持久化分配器分配，rebuild 产生的新 pin_id 一律走高水位。
- rebuild/手工恢复后高水位推进：迁移内防御 UPDATE 覆盖「迁移时落后」；连接期防御 UPDATE（本轮 database.rs 修复）覆盖「迁移已应用后落后」。代码层缺口已闭合，并有 `allocator_high_water_advances_on_reconnect_after_manual_recovery` 测试锁定（模拟字典手工写入 pin_id=7、分配器落后，重连后推进到 8，后续分配不撞主键）。
- 完整性侧：`reconcile_evidence_integrity` 报告 `allocator_missing`/`allocator_below_used`/`allocator_high_water`，`blocks_deletion()` 命中时阻止证据/事件清理。

## 6. 演练记录（本轮真实执行，全部在系统临时目录测试库）

1. **迁移执行**：`cargo test -p storage --test sqlite_backend` 基于临时目录数据库执行 `Database::connect_sqlite` → `run_migrations`（0001→0009 全量），断言 `_sqlx_migrations` 记录 9 条、success=1，PRAGMA（WAL/foreign_keys）生效。
2. **重跑（幂等）**：同一测试库二次执行 `run_migrations`，分配器 `(next_pin_id, high_water_pin_id)` 保持不变，单例行不被重复插入。
3. **回退读取 → 再升级**：在迁移完成的测试库上模拟旧代码/手工恢复写入（字典直接插入 pin_id=7、分配器回拨到 1），关闭后重新以新代码 `connect_sqlite` 打开（不重跑迁移），验证高水位推进到 7/next=8，随后写入新告警分配 pin_id=8，无主键冲突。
4. **失败回滚**：`failed_transaction_rolls_back_schema_and_data` 验证同事务内 DDL + DML 在约束冲突后整体回滚，不留表与脏数据。
5. 旧读者兼容推演（第 4 节）由上述回退/再升级演练与既有写入测试共同佐证。

演练产出与断言全部来自本轮实际运行；未触碰仓库内任何 `*.db`/`*.sqlite` 生产或样例文件。

## 7. 生产迁移审批与现场缺口

- **未执行生产数据库迁移，需现场审批后执行。**
- 现场执行前需确认的缺口清单：
  1. 部署机生产库当前 `PRAGMA user_version`/`_sqlx_migrations` 实际版本与校验和需现场核对（确认停在 0008 或更低）。
  2. 迁移窗口：需停写窗口执行（与 0007 回填窗口同一约束）；迁移失败按 sqlx 单迁移事务自动回滚，但需现场确认应用退出语义。
  3. 回退预案：若需回退到旧版本代码，确认旧代码版本 ≤0008 的行为（第 4 节结论）；再次升级由连接期防御推进自动修复高水位。
  4. 迁移后需现场运行证据完整性对账（`reconcile_evidence_integrity`），确认 `allocator_missing=0`、`allocator_below_used=0`。
  5. 本文档即审批材料之一；正式审批签字/流程记录由现场运维补齐。

## 8. 现场只读核对附录（2026-12-16 20:25，主代理执行）

- 方法：将生产库三件套（`D:\AEGIRN-data\runtime\var\aegirn.db`/`-wal`/`-shm`，服务已于 15:59 停止）**复制到系统临时目录**后以 `sqlite3 mode=ro` 只读查询副本，原库零写入；副本核对后已删除。
- 结果：`_sqlx_migrations` 版本 1–9 **全部 success=1**（0009 已在此前服务运行期间随新二进制自动应用，本记录第 5 行"未执行生产迁移"的表述自此已被事实超越）；`evidence_pin_allocator` 存在，行值 `(next_pin_id=73784, high_water_pin_id=73783, exhausted=0)`，与 `MAX(evidence_id_map.pin_id)=73783` **严格一致**，高水位无落后，防御 UPDATE 未触发亦无需触发。
- `reconcile_evidence_integrity` 完整验收需运行实例执行（服务停止+注册二进制已被清理，本轮未执行）；下位替代核对（allocator vs 字典高水位）已通过。
- GATE-11/12（迁移编号 1..9 严格递增、证据迁移只增）同日经 release-gate DryRun 在真实仓库 PASS。
