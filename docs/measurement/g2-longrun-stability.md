# G2 长期运行稳定性：已有证据、探针能力矩阵与现场验收缺口

> 本文件只做证据整理与缺口澄清，**不伪造任何运行数据**。所有引用均给出来源文件路径；
> 仓库内不存在的证据一律明确写「仓库内无」。撰写日期：2026-12-16。

## 1. 结论摘要

- 仓库内**存在**：合成负载浸泡探针（短时、参数化）、队列拓扑对照探针、WAL 崩溃恢复测试、
  retention 年龄分布逻辑单测、WAL 配额测量口径文档。
- 仓库内**不存在**：任何 4h/72h/7–10 天同负载稳态记录、增长斜率数据、内存/句柄/磁盘增长曲线、
  预置年龄分布的现场验收记录、真实服务级异常恢复观测记录。
- 现网观测片段（文件采集 decoded 1800 万+/51min、used_bytes 79.37%、retention 7 轮删除数等）
  记录于 `AEGIRN_整改状态追踪.md`，但其原始运行日志与数据库**均不在本仓库内**，只能引用、不可复算。
- 本轮未运行任何探针（原因见 §4），未修改任何源码与配置。

## 2. 已有证据清单（仓库内可复核 / 仅可引用）

### 2.1 可复算证据（代码与测试，均在仓库内）

| 证据 | 来源 | 内容 | 边界 |
|---|---|---|---|
| 合成浸泡探针 | `backend/crates/event-pipeline/examples/m4h_soak_probe.rs` | 四 lane 合成事件持续施压，`--duration-secs/--rate/--burst-count/--burst-interval-secs/--per-event-us` 全参数化；输出逐 lane 产生/入队/丢弃（按原因分解）、深度峰值、batch_wait 与 persist_latency 分位数、吞吐、进程 CPU 时间与峰值工作集（Windows 实测）、窗口 25/50/75/100% 时刻快照（观察稳态/漂移） | 内存 sink：无真实 ETW 采集、无 WAL 落盘、无 MySQL；无句柄计数；无系统级 CPU/内存/磁盘趋势（代码内如实标注「未采集」）；lifecycle 段是探针级启停，**不是服务级重启** |
| 队列拓扑对照探针 | `backend/crates/event-pipeline/examples/m4_isolation_probe.rs` | 同一下游成本（200µs/事件）下共享队列（场景 A/C/D）与隔离 lane+批量调度（场景 B/E）对照；文件洪峰 2 万/4 万事件 | 一次性洪峰场景，非时间驱动长稳；内存 sink，同上边界 |
| 共享队列挤占审计 | `backend/crates/event-pipeline/examples/m4_shared_queue_probe.rs` | 文件洪峰占满 1024 容量共享队列后，进程事件丢失率直证 `pipeline_dropped` 来源是共享入口队列 | 单次短场景，无长稳维度 |
| WAL 崩溃恢复 | `backend/crates/storage/tests/m4_batch_crash_recovery.rs` | 4 场景：stage 后崩溃全量重放序号连续 / 已 ack 前缀不重放 / ack 越界报错 / 跨 3 次崩溃序号不复用；「崩溃」用 drop 句柄模拟，刷盘 EveryRecord | 模拟崩溃 ≠ Windows 强杀/掉电/满盘；无 1h 连续运行记录 |
| 批量持久化幂等 | `backend/crates/storage/tests/batch_writer_integration.rs` | 临时 SQLite：首次插入/重复写幂等跳过/连接关闭后失败计数与重试口径 | 短时功能验证 |
| SQLite 后端端到端 | `backend/crates/storage/tests/sqlite_backend.rs` | WAL/foreign_keys PRAGMA、批量写入、事件/告警查询、`schema_size()` 容量统计可用性 | 单次少量事件 |
| 风险事件幂等 | `backend/crates/storage/tests/m5_risk_event_idempotency.rs` | Alert 经 BatchWriter 幂等落库、确定性 dedup_key | 短时 |
| 信任名单 | `backend/crates/storage/tests/trust_list.rs` | 幂等新增/路径与哈希抑制/删除恢复/规则域信任 | 与长稳无直接关系 |
| retention 年龄分布逻辑 | `backend/crates/storage/src/retention.rs`（lib tests） | `retention_hours` 覆盖天数语义、durable pin 保留、证据完整性拦截、手动 retention 3 轮上限、容量状态机 | 逻辑单测（构造数据），**不是**预置年龄分布的现场数据验收 |
| WAL 配额口径 | `backend/crates/storage/src/wal/manager.rs`（`peak_wal_bytes_is_measured_from_directory_scans_and_reports_segment_limit` 等）、`backend/crates/storage/src/wal/config.rs` | 配额拒绝、峰值字节目录扫描口径 | 临时库口径复核 |

### 2.2 口径文档（可复核，无运行数据）

- `docs/measurement/r2-5-wal-quota.md`：WAL 配额与测量口径（16 MiB 单段 / 128 MiB 总配额 /
  EveryRecord / SQLite journal_size_limit=64 MiB 软截断）、可复算公式与复核命令。
  该文件自己明确声明：**「当前仓库 `backend/var` 下没有可核验的现场数据库 / WAL 段文件，
  本文件不填写现场实测字节数」**。
- `probe-out.txt`（仓库根）：`etw_file_probe.exe` 一次运行的输出片段（Kernel-File 会话
  keywords=0x1fb0、事件直方图为空）。文件本身无日期；`AEGIRN_整改状态追踪.md`（九-N6，
  2026-12-16）将其作为「用户会话下内核 ETW 零事件」的环境问题证据引用。与长稳无直接关系，
  但说明探针类程序曾在本机以 release 形式运行过（该 `backend/target` 现已不存在）。

### 2.3 现网观测片段（只能引用，不可复算；原始日志/数据库不在仓库内）

来源均为 `AEGIRN_整改状态追踪.md`：

- 文件采集吞吐（服务 SYSTEM 账户运行期）：「decoded 1800 万+/51min」（九-N6）。
- 容量观测（2026-12-16 15:10）：`used_bytes=1,278,337,639`（79.37%），逼近 `db_warning_pct=80`；
  `maintenance.enabled=false` 期间无自动清理（九-N8）。
- Retention 现场删除：7 轮实际删除 100000/100000/100000/34898/961/5831/52337（条目 G3 行），
  但「仓库/现场尚无同窗 A_peak 与 D 的 1.2× 对比验收」。
- ETW 会话泄漏与清理（2026-12-16 14:34 服务被外部终止，`AEGIRN-ProcessCollector` 会话残留，
  已 `logman stop` 清理）（九-N7）——这是服务级异常终止后的**单点现场观测**，非系统性恢复验收。
- 会话记忆补充（`.workbuddy/memory/2026-12-13.md`，非审计证据，仅作线索）：
  security_event 2642.9MB / 1,497,724 行（单日 08:31–11:50 UTC）、file 1,435,025（96%）、
  抽样 5 万条 file 的操作占比与路径重复度 6.9×；MySQL binlog 21.78GB/14.6 天增长斜率片段。
  原始数据库与运行日志不在仓库内，以上数字不可复算。

### 2.4 明确「仓库内无」的项

- 4h/72h/7–10 天固定负载稳态记录：**仓库内无**。
- 混合负载（真实 ETW 四通道并发）长时间记录：**仓库内无**。
- 预置年龄分布 + retention 现场验收记录：**仓库内无**（G3 行已注明 1.2× 对比缺失）。
- 内存/句柄/磁盘增长曲线（时间序列）：**仓库内无**。
- 数据库/索引/WAL 增长斜率（按天）：**仓库内无**。
- 服务级异常恢复（强杀/掉电/满盘）系统性观测矩阵：**仓库内无**（G4 行已注明）。
- 现场服务运行日志：`backend/var/log/` 为空目录，**仓库内无**任何服务日志。

## 3. 探针/测试能力矩阵

| 验收维度 | m4h_soak_probe | m4_isolation_probe | m4_shared_queue_probe | storage/tests/* | retention.rs 单测 | r2-5-wal-quota 口径 |
|---|---|---|---|---|---|---|
| 固定负载稳态（短窗） | ✅（参数化时长，窗口分位快照） | ❌（一次性洪峰） | ❌ | ❌ | ❌ | ❌ |
| 4h/72h/7–10 天长稳 | ⚠️ 仅机制上可跑长窗，但内存 sink、无现场记录 | ❌ | ❌ | ❌ | ❌ | ❌ |
| 混合负载（四通道） | ⚠️ 四 lane 合成 + File 突发（非真实 ETW） | ⚠️ 洪峰+并发侧通道 | ⚠️ File 洪峰+Process 探针 | ❌ | ❌ | ❌ |
| 预置年龄分布验收 | ❌ | ❌ | ❌ | ❌ | ⚠️ 仅逻辑（hours/days、pin 保留、3 轮上限） | ❌ |
| 增长斜率（DB/WAL/索引） | ❌ | ❌ | ❌ | ❌ | ⚠️ reclaimed_bytes/容量状态机逻辑 | ⚠️ 公式与 metrics 入口，无数据 |
| 内存增长曲线 | ⚠️ 仅峰值工作集（单调值，非时间序列） | ⚠️ 同左 | ❌ | ❌ | ❌ | ❌ |
| 句柄增长 | ❌（代码内无句柄计数） | ❌ | ❌ | ❌ | ❌ | ❌ |
| 磁盘增长 | ❌（代码内标注「未采集」） | ❌ | ❌ | ❌ | ❌ | ⚠️ 测量入口 |
| 异常恢复（崩溃→重放） | ❌ | ❌ | ❌ | ✅ WAL 子集（drop 模拟） | ⚠️ 证据完整性拦截逻辑 | ❌ |
| 服务级重启/强杀/掉电/满盘 | ❌（lifecycle 明示非服务级） | ❌ | ❌ | ❌ | ❌ | ❌ |

## 4. 本轮验证记录

- **本轮未运行任何探针。** 原因：`backend/target` 目录当前不存在（`ls backend/target` 确认），
  从零编译 workspace 全部依赖以构建 example 耗时不可控，超出本轮「≤5 分钟运行 + 优先静态阅读」
  的约束；探针能力均依据静态阅读源码如实记载（§3），未做运行推断。
- 本轮产生的临时文件：无（未编译、未运行，无需清理）。
- 本轮修改的文件：仅新建本文档；未触碰 `backend/config.json`、`AEGIRN_整改状态追踪.md`、
  任何后端源码与既有未提交修改文件；未执行任何 git 操作。

## 5. 现场验收缺口清单（明确到环境与步骤）

以下每项都需要：**部署机（Windows，SYSTEM 或等效服务上下文）+ 负载发生器 + 观测周期 + 指标采集方式**。

### G2-a 4h 固定负载长稳
- 环境：部署机；负载发生器可用 `m4h_soak_probe`（`--duration-secs 14400 --rate <目标速率>`），
  但必须把内存 sink 换成真实 WAL+SQLite sink（当前探针不支持，属代码缺口，非本轮范围），
  或直接对运行中的服务注入固定合成负载。
- 观测：probe 自带 500ms 采样（深度/吞吐/batch_wait 分位/峰值工作集）+ 外部采样器
  （PowerShell 定时 `Get-Process` WS/句柄计数、WAL 目录字节）。
- 周期：4h 连续；产出时间序列而非单点。

### G2-b 72h 混合负载
- 环境：部署机 + 真实 ETW 四通道（需服务上下文，参照九-N6 用户会话下 Kernel-File 零事件的教训）；
  或 soak probe 四 lane 不同速率 + File 周期突发（`--burst-count/--burst-interval-secs`）。
- 观测：逐 lane 丢弃原因分解、调度等待分位、`metrics.pipeline`/`metrics.wal_quota`/`metrics.storage`
  每小时导出；记录每次突发后的恢复时间。

### G2-c 7–10 天增长斜率与预置年龄分布
- 环境：部署机 + 独立实例（`scripts/isolated-instance.ps1` 可用于隔离验证，避免污染现网库）；
  预置年龄分布需先构造 seed 库（按 age 桶插入事件，覆盖 <1d/1–7d/>7d，含 pinned 证据与
  持久化告警），当前仓库**没有** seed 脚本，属缺口。
- 观测：每日固定时刻导出 `schema_size()`（data/index 分解）、WAL 目录字节、freelist 页数、
  MySQL（如启用）binlog 字节；按 `docs/measurement/r2-5-wal-quota.md` §2 公式计算增长斜率与
  `nominal_headroom_bytes`；retention 3 轮内验证各年龄桶删除量与 `reclaimed_bytes`，
  核对 G3 的 D ≥ 1.2×A_peak。
- 注意：现网 `backend/config.json` 当前 `maintenance.enabled=false`（未提交修改，本轮未触碰），
  验收前需明确是否恢复自动 retention 或手动触发
  `POST /api/v1/maintenance/retention/run`（参照九-N8）。

### G2-d 内存/句柄/磁盘增长曲线
- 环境：任一长稳运行的外部采样器即可，**探针内部不支持句柄计数**（代码内无该采集点）。
- 方式：PowerShell 计划任务每 5–10 分钟记录：进程 WorkingSet/PrivateBytes/HandleCount、
  WAL 与 DB 目录字节、卷剩余空间；验收时对曲线做首尾/分段斜率对比，不允许只看终点。

### G2-e 异常恢复观测
- 环境：部署机；可先在临时库复跑 `cargo test -p aegirn-storage --test m4_batch_crash_recovery`
  （测试级基线），现场再做服务级：服务运行中强杀进程 → 记录时间线 → 重启 → 读取
  WAL RecoveryReport（重放事件数/截断）、`acked_sequence` 连续性、dedup 幂等（重启后重复
  事件不产生第二行，参照 `batch_writer_integration.rs` 口径）、ETW 会话残留检查
  （`logman query -ets`，参照九-N7 已知泄漏问题）。
- 现场缺口：满盘（WAL 配额拒绝路径 `quota_exceeded_returns_explicit_error` 的现场对应行为）
  与掉电矩阵**仓库内无任何测试或记录**（G4 行）。

## 6. 建议的最小验收步骤（不做实现，仅流程）

1. 在部署机以服务上下文运行 G2-a（4h），产出含时间序列的记录文件，命名与口径沿用
   `docs/measurement/` 既有风格（注明机器、起止时刻、负载参数）。
2. 4h 通过后跑 G2-b（72h），每日导出 metrics 快照。
3. 在隔离实例上构造 seed 库执行 G2-c，独立记录年龄桶分布与删除量。
4. G2-d 采样器在 1–3 中并行运行，交付增长曲线。
5. G2-e 在 72h 窗口内至少安排一次受控强杀+重启观测。
6. 每份记录必须包含：原始命令行、原始输出文件路径、机器标识；缺测项写「未采集」，禁止推算补齐。

## 7. 引用文件清单

- `backend/crates/event-pipeline/examples/m4h_soak_probe.rs`
- `backend/crates/event-pipeline/examples/m4_isolation_probe.rs`
- `backend/crates/event-pipeline/examples/m4_shared_queue_probe.rs`
- `backend/crates/storage/tests/m4_batch_crash_recovery.rs` / `batch_writer_integration.rs` /
  `sqlite_backend.rs` / `trust_list.rs` / `m5_risk_event_idempotency.rs`
- `backend/crates/storage/src/retention.rs`、`backend/crates/storage/src/wal/manager.rs`、
  `backend/crates/storage/src/wal/config.rs`
- `docs/measurement/r2-5-wal-quota.md`
- `AEGIRN_整改状态追踪.md`（条目 G2/G3/G4/G6 行、九-N6/N7/N8）
- `probe-out.txt`（仓库根）
- `.workbuddy/memory/2026-12-13.md`（会话记忆，非审计证据，仅线索）
- `scripts/isolated-instance.ps1`（隔离实例环境工具）
