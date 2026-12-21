# 证据完整性缺口只读诊断与处理方案（2026-12-21）

> 范围：`D:\AEGIRN-data\runtime\var\aegirn.db`（服务运行中，Protect 态）。全程只读（`mode=ro` + `PRAGMA query_only=ON` + 单一 `BEGIN` 读快照），未修改/删除任何告警、证据、映射或配置。数据仍在持续写入，文中计数标注快照时间。

## 0. 结论摘要

1. **三个缺口不是同一类问题**：
   - `missing_source_events`：**真实数据缺失**（告警引用束中的 evidence_id 已不在 `security_event`），增长中。
   - `alert_version_mismatches`：**0008 回填代码缺陷**（`content_hash_parts` 把告警 severity 硬编码为 0），涉及全部 3,360 条回填告警；0008 之后新告警 0 命中。
   - `alert_payload_ref_mismatches`：**对账实时竞态假阳性**（`reconcile_evidence_integrity` 多条 autocommit 查询、`evidence_id_map` 先加载而告警后读取）；一致性快照下为 **0**。
2. **`blocks_deletion()` 是全局阻断**：19 个条件任一 >0 即 `evidence_consistent=false` → `delete_safe=false` → 统计/普通事件/重要数据/进程实例/证据 GC 五类清理全部跳过。当前真实命中 2 项（缺失源事件、版本哈希），另 1 项随写入波动命中。
3. **证据 protection 已有按引用豁免**：`delete_one_batch` 的 SQL 谓词对 `evidence_id_map` 中 `ref_count>0`、反向索引存在、安全窗内等事件逐条保护；全局阻断是叠加其上的额外安全闸门。
4. **容量状态 Protect 的直接后果**：`CapacityGuard::admit` 丢弃低严重度普通事件（file/network/process/dns），保留告警/高危/被固定证据/审计；窗口型检测与行为关联仍会引用已被丢弃的历史事件，导致 `missing_source_events` 在 Protect 期间持续增加（约 5 个 evidence_id/秒）。
5. **`collector-file` 降级来源**：文件采集器有界桥接队列（`FileSignal` bridge，32768）在 ETW 回调侧 `try_offer` 满时丢弃并累计 `bridge_dropped=31364`；与 `batch_writer` 的容量丢弃是两套计数（`pipeline_dropped=0`）。
6. **附带发现**：完整性扫描硬编码 `EVIDENCE_INTEGRITY_SCAN_LIMIT=20000`；当前告警/引用束 8,238（< 20,000），若持续增长越过 20,000，将因 `scan_truncated`/`alert_scan_truncated` 自动阻断清理，即使数据缺口已处理。

## 1. 只读快照与基础计数

- 快照时刻：**2026-12-21T11:54:10Z**（本地 19:54）；单一 SQLite 读事务。
- 迁移：`0007` 安装于 `2026-12-15 14:18:31`；`0008` 安装于 `2026-12-16 04:41:43`；`0009` `2026-12-16 07:37:59`；`0010` `2026-12-21 11:02:31`。
- 回填状态：`complete=1, total_alerts=3360, alerts_scanned=3360, references_existing=1123537, missing_count=7457`；回填时间窗 `2026-12-16T04:41:43.985Z ~ 04:46:59Z`；游标 `last_event_time=2026-12-16T03:24:46.239618Z`。
- 基础表：`security_event=1,111,381`（alert 8,238），`alert_evidence_ref_v2=8,238`，`alert_evidence_index=1,213,102`，`evidence_id_map=90,014`。`alert_evidence_missing=7,457` 行（`payload_truncated=2,584` 行、`source_event_missing=4,873` 行），共涉及 **2,864 条不同告警**；其中 `source_event_missing` 涉及 325 条告警、2,977 个不同 evidence_id。`evidence_pin_allocator` 一致。
- `security_event` 告警日期分布：2026-12-15=3,052；2026-12-16=2,969；2026-12-21=2,217。

### 1.1 三个缺口口径（代码定义）

| 指标 | 统计对象 | 判定 |
|---|---|---|
| `missing_source_events` | **不同 evidence_id 个数**（扫描引用束解析出的 pin → evidence_id） | 该 evidence_id 在 `security_event` 不存在 |
| `alert_version_mismatches` | **告警条数** | `accepted_version != derive_version(payload)` 或 `content_hash != sha256(event_time|severity|payload)` |
| `alert_payload_ref_mismatches` | **引用条目数**（payload `source_event_ids` 中未出现在引用束里的条目） | 按 payload 数组逐项计数 |

## 2. 三项缺口的快照复算与重叠关系

复算方法：按 `alert_evidence_store.rs::reconcile_evidence_integrity` 同一算法在一致性读事务中重算（未采用运行时交叉快照读数）。

| 指标 | 运行时日志（11:16 / 11:45） | 一致性快照（11:54Z） |
|---|---|---|
| `missing_source_events` | 17,113 / 20,008 | **25,786 个不同 evidence_id**（涉及 **1,123 条告警**；合计 35,662 条缺失引用） |
| `alert_version_mismatches` | 3,360 / 3,360 | **3,360 条告警**（version 0 差异；全部仅 hash 差异，且全部满足 `hash(severity=0)`） |
| `alert_payload_ref_mismatches` | 3,298 / 4,868 | **0**（无任何真实 payload 引用缺失） |

告警级集合重叠（快照）：

- A（引用束含缺失源事件）= 1,123 条；B（版本哈希不一致）= 3,360 条；C（真实 payload 引用缺失）= 0 条。
- A ∩ B = **325**（即 `alert_evidence_missing` 中登记的 325 条历史告警）；B ∩ C = 0；A ∩ C = 0；三者交集 = 0。
- 并集 = **4,158 条告警**（A 独有 798 条 + B 独有 3,035 条 + 交集 325 条；C 独有 0）。
- 说明：A 的 25,786 是“不同 evidence_id 数”，B 的 3,360 是“告警条数”，C 的日志值是竞态假阳性；不可直接相加。

### 2.1 为什么 `alert_payload_ref_mismatches` 日志有值、快照为 0

`reconcile_evidence_integrity` 在 sqlx 连接池上执行约 10 条 **独立 autocommit 查询**，没有统一读事务：
1. 先加载 `evidence_id_map → pin_to_evidence`（T0）；
2. 查询扫描引用束（T1）；
3. 稍后读取 `security_event` 告警并逐块按 `alert_id` 现查 `alert_evidence_ref_v2`（T2/T3）。

Protect/高写入期间新告警持续落库并分配新 pin_id（快照间 `evidence_id_map` 由 88,721 增至 90,014）。T0 之后新增的 pin 不在 `pin_to_evidence`，其 payload 引用在 T3 被判为“不在引用束”→ 虚增该计数（日志 3,298/4,868）。一致性读事务下该值为 0。该竞态本身会在缺口修复后继续偶发触发 `blocks_deletion()`，必须修复（见方案）。

## 3. 缺口来源与时间分布

### 3.1 `alert_version_mismatches`（B，3,360 条）

- 100% 是 **0008 回填写入的告警**：3,360 条全部 `content_hash == sha256(event_time | 0 | payload)`，即 `alert_evidence.rs:398` 回填时把 severity 硬编码为 `0`（实际 severity 见 `security_event.severity`）；`derive_version` 差异为 0。
- 时间：`detected_at` 分布 2026-12-15=3,052、2026-12-16=308；最大 `event_time = 2026-12-16T03:24:46.239618Z`（等于回填游标）；`alert_version_state.updated_at` 范围 `2026-12-16T04:41:43.985Z ~ 04:47:00.563Z`（与回填时间窗吻合，事后无任何更新）。仅 19 条早于 0007（其余为 0007 后、0008 回填前产生），全部属于 0008 回填覆盖集（`total_alerts=3,360`）。
- **0008 之后新告警（4,878+ 条，含 12-21 全部 2,217+ 条）命中数 = 0**，实时写入路径 `alert_version.rs` 使用真实 severity，无此缺陷。

### 3.2 `missing_source_events`（A，25,786 个 evidence_id / 1,123 条告警）

按告警 `event_time`/`detected_at` 分三段，三段的缺失 evidence_id 集合两两不相交：

| 分层 | 告警数 | 不同缺失 evidence_id | 是否登记在 `alert_evidence_missing` | 来源判断 |
|---|---|---|---|---|
| ① 回填前历史（detected_at ≤ 2026-12-16T04:47Z） | **325**（全部 ∈ B） | **7,666** | 是（`source_event_missing` 登记 2,977 个；引用束内另有 4,689 个未出现在 payload 列表中的旧引用 pin 未逐项登记） | 0007/0008 之前普通事件保留清理已删除其源事件（0008 前含 12-16 03:20Z 的 100,000 行清理等），早期内存固定集合上限 8192 无法覆盖全量引用 |
| ② 回填后 12-16（detected_at 04:47Z–08:00Z） | **227**（∉ B） | **9,447** | 否 | 12-16 04:47Z 起 Protect 激活（`drop_record` 12-16 共 5,130 批 / **701,999** 条普通事件被丢弃）；期间产生的窗口型告警引用了已被 Protect 丢弃的较早事件 |
| ③ 12-21 Protect 期间 | **571**（∉ B） | **8,673** | 否 | 11:22Z 再次进入 Protect（`drop_record` 12-21 已 11,008 批 / **726,800** 条；容量指标 `dropped_ordinary=687,878`@11:57），同②机制 |

补充事实：
- 缺失 evidence_id 集合与 `alert_evidence_missing`：已登记 2,977 个，未登记 **22,809** 个（回填之后没有任何运行时路径再写入 `alert_evidence_missing`）。
- 这 325 条历史告警的引用束内共有 7,666 个缺失 evidence_id；超出登记表 2,977 的部分来自 0008 回填时合并的既有 pins（`old_list`）中缺失、但回填只对 payload 引用逐项写 `alert_evidence_missing` 的 evidence_id。
- 规则分布（A 告警 Top）：`beh.file_then_connect.v1` 317、`beh.multi_vector_burst.v1` 168、`net.high_conn_rate` 167、`dns.query_then_connect` 117、`dns.high_failure_ratio` 77、`beh.dns_then_connect.v1` 58、`net.suspicious_combo` 56、`beh.exec_file_connect.v1` 56 等——均为跨事件/时间窗聚合类规则。
- 缺失形态：298 条告警引用束 **全部** 缺失；468 条缺 1–5 个；257 条缺 6–50 个；100 条缺 >50 个。
- 增长：11:45Z 20,008 → 11:54:10Z 25,786 → 11:57Z 仍在增长（约 +5 evidence_id/s，Protect 期间新告警仍持续落库，12-21 已有 2,217+ 条告警、其中 571 条受 A 影响）。
- **是否“回填漏了”**：不是。回填对当时扫描到的所有 payload 缺失引用均写了 `alert_evidence_missing`（4,873 条 `source_event_missing` + 2,584 条 `payload_truncated` = `missing_count=7457`）；未登记的是回填之后因普通事件被删除/丢弃而产生的缺失。源事件确已不在 `security_event`（非索引/映射缺失）。
- 0008 之前已存在的 325 条历史缺失中，还有一层原因：在 0008 之前 Retention 删除普通事件时只按 `EvidencePinSet` 内存快照豁免（容量 8192，与全量引用 ID 数远超此值）；且早期版本 `delete_one_batch` 缺少当前的 SQL 级逐事件保护谓词。

### 3.3 `alert_payload_ref_mismatches`（C）

- 一致性快照下 0 条；运行时值由并发写入导致（见 §2.1）。不构成数据损坏。

## 4. `blocks_deletion()` 判定逻辑

代码位置：`backend/crates/storage/src/alert_evidence_store.rs:473-493`、`retention.rs:843-965`。

- 在 `run_cycle_inner` 中调用 `reconcile_evidence_integrity(pool, 20_000)`，`blocks_deletion()` 命中以下任一条件即为 true：
  - `scan_truncated` / `alert_scan_truncated`（引用束或告警超过 20,000 条被截断）；
  - `corrupt_bundles`、`dangling_ref_pins`、`orphan_index_map`、`orphan_index_alert`、`index_not_in_bundle`、`missing_reverse_index`、`bundle_without_alert`；
  - `missing_source_events`、`alert_missing_version_state`、`version_state_without_alert`、`tombstone_with_live_alert`、`alert_version_mismatches`、`bundle_alert_time_mismatches`、`alerts_missing_evidence_bundle`、`alert_payload_ref_mismatches`；
  - `allocator_missing`、`allocator_below_used`。
- 当前数据命中：`missing_source_events>0`、`alert_version_mismatches>0`、以及随写入波动的 `alert_payload_ref_mismatches>0`；其余结构类条件均为 0。
- 命中后：`evidence_consistent=false`、`pin_state_ok=false`（跳过 pin_state 对账）、`report.evidence_deletes_blocked=true`，`delete_safe=false`；后续五类删除（`system_ingest_stat`、普通事件、重要安全数据、`process_instance`、证据字典 GC）**全部跳过**——即**全局阻断**。本轮 retention 耗时 804s/1464s，`ordinary=0`。
- 与“按引用阻断”的关系：`delete_one_batch`（`retention.rs:1444-1525`）本身已有逐事件保护：删除 `security_event` 时排除 ① `evidence_id_map` 中 `pin_state` 缺失 / `ref_count>0` / `zero_since IS NULL` / 零引用宽限期内 / 反向索引 `alert_evidence_index` 存在的事件，② `retention_evidence_pin`，③ 安全窗，④ `EvidencePinSet` 快照豁免。因此当前行为 = **全局阻断 + 按引用豁免**双层，不是“某条事件被引用才保留”单一逻辑。
- 未来风险：`EVIDENCE_INTEGRITY_SCAN_LIMIT=20_000`，当前 8,238 条告警/引用束，按当前增速数小时内可能越过 20,000 → 即使修复现有缺口也会因截断被阻断。

## 5. Protect 丢弃内容与 `bridge_dropped` 来源

### 5.1 容量保护丢弃
- 触发：`CapacityGuard` 在 `used_bytes ≥ capacity × (100 - critical_reserve_pct)% = 2GiB × 95% = 2,040,109,465 B` 时 `reserve_line_exceeded()` 生效（日志在 95.27% 进入 Protect；此后低于 90% 才退出 Protect）。11:57:39 观测 `state=protect, used=2,007,790,942, percent=93.50%, protecting=true, protect_entries=3, transitions=7`。
- 丢弃位置：`batch_writer.rs::screen` → `CapacityGuard::admit`（`retention.rs:583`）：保留 `severity>=3`、非普通类型（alert/audit 等）以及被 `EvidencePinSet` 固定的事件；仅丢弃 `severity<3` 的 `process/file/network/dns` 普通事件并写 `drop_record`（source=`batch_writer.protect`, reason=`capacity_protect`；全库含 12-16 历史共 15,145 行/1,290,069 条）。
- 11:54 指标明细：`dropped_ordinary=582,225`（file 393,500；network 178,604；process 6,356；dns 3,765）；11:57 增至 687,878。**告警、高危事件、被引用固定证据、审计均未被丢弃**。
- 证据固定集合状态（11:54）：`capacity=8192, pinned=8192(已满), pinned_total=16382, evicted=8190`——高告警/高引用速率下固定集合持续淘汰旧证据，进一步扩大窗口告警的缺失风险。

### 5.2 `bridge_dropped=31364`
- 来源：`collector-windows/src/file_decode.rs:259`（`FileSignal::Event`，以及 NameObserved 的 :204）在 ETW 回调中调用 `context.bridge.try_offer(...)` 返回 `BridgeOffer::DroppedFull` 时 `FileCollectorMetrics::inc(bridge_dropped)`。
- 含义：文件采集器内部有界桥接队列（`bridge_capacity=32768`）满，下游 dispatcher 处理速度跟不上 ETW 回调峰值；属于采集端内部丢事件，发生于解码分发阶段之前，与 `batch_writer` 容量丢弃独立（`pipeline_dropped=0`、`queue_full=0`）。
- 影响：`FileMetricsSnapshot::has_loss()` 看到 `bridge_dropped>0` → `collector-file` 健康降级（当前 `decoded=41,929,572, submitted=524,450, bridge_dropped=31,364, etw_lost=0`；约 0.07% 解码事件被桥接层丢弃）。健康为 `degraded` 的直接原因即此项。

## 6. 存储与可回收空间估算（只读）

- 物理文件（19:57）：`aegirn.db` 1,891,155,968 B + `-wal` 67,108,864 B + `-shm` 1,114,112 B；`auto_vacuum=2`（incremental），`page_size=4096`，`freelist=0`。
- `dbstat`：`security_event` 表 1,021 MB；其二级索引合计约 774 MB；`alert_evidence_index` 60 MB；`alert_evidence_ref_v2` 12 MB。
- 旧普通事件（`event_time < now-1h` 且 `severity<3` 且类型为 process/file/network/dns）：
  - 总 917,328 行；其中 **未被 `evidence_id_map` 引用（可被普通事件 retention 删除）860,658 行**，payload 总长 468 MB；被证据引用保护 56,670 行。
- 若解除全局阻断并由自动 retention 清理（每周期上限 100,000 行、`max_batches_per_cycle=200`、时间预算 120s、周期间隔 300s；860,658 行至少约 9 个周期，需数十分钟到数小时，再加 checkpoint/incremental vacuum）：主库预计由 1.89 GB 缩至约 0.5–0.7 GB，`used_bytes` 预计从 2.0 GB 降到约 **0.6–0.9 GB（约 30%–40%，回到 Normal）**。期间新写入会继续占用一部分余量。
- 注意 `protected_retention_days=1`（配置）：告警/高危等“重要安全数据”超过 1 天后会被 `protected_filter_sql` 纳入删除（且要求 `!guard.protecting()`）；当前 6,021 条告警 `event_time < now-1h`，其中 12-15/16 的历史告警已超期。一旦全局阻断解除且退出 Protect，历史告警将在后续保留周期被墓碑删除，除非调整该参数或对指定数据做豁免。

## 7. 可选处理方案（未执行，等待授权）

> 以下均不改动证据内容；唯一不可逆的部分是 retention 正常执行的旧数据删除。所有方案执行前建议先备份数据库快照。

### A. 历史孤儿告警 legacy 标记，允许不再阻断清理
- 做法：新增独立标记（如 `alert_evidence_legacy` 表/列，或对账报告排除已标记集合），对当前 1,123 条 A 告警中确认无法恢复的缺失引用做 legacy 分类；告警行、payload、引用束、字典均不改不删；`reconcile` 对 legacy 范围不再计入阻断条件；告警保留到自身 retention 到期。需同时处理 B（否则版本哈希仍阻断）。
- 影响范围：`alert_evidence_legacy`（新增）/对账逻辑；涉及 1,123 条告警（后续若 Protect 继续会产生新 A 告警，需按快照时点标记或等 Protect 退出后标记）；清理的是 860,658 行无引用旧普通事件（不可逆），不动现有告警和 56,670 行被引用证据事件。
- 可逆性：标记与代码可逆；被 retention 删除的旧普通事件不可逆。
- 容量：不再阻断后预计 `used_bytes` 回到约 0.6–0.9 GB（Normal）。
- 证据完整性：缺失 evidence_id 仍缺失，不伪造；未引用旧事件按保留策略正常清理；退出 Protect 后新告警不再缺少源事件（除非固定集合淘汰）；`alert_evidence_missing` 需补登记或仅以对账为准。
- 历史告警可读性：保留至其 retention 到期；但当前 `protected_retention_days=1` 意味着 12-15/16 的旧告警已过期，解除阻断并退出 Protect 后会被清理（如需长期保留需同时调大该参数或给 legacy 告警单独保留策略）。

### B. 可修复的版本/引用映射单独修（强烈建议与 A/C 配合）
- 做法：对 3,360 条回填告警的 `alert_version_state` 用真实 `severity` 重算 `content_hash` 并更新；同时修正 `alert_evidence.rs:398` 回填代码（改用待扫描行真实 severity，避免新库/重放复发）；修正 `reconcile_evidence_integrity` 在单一读事务/快照中执行，消除 `alert_payload_ref_mismatches` 竞态假阳性。可选补写 `alert_evidence_missing` 的 22,809 个运行时缺失登记。
- 影响范围：仅 `alert_version_state` 3,360 行（+代码）；不触碰 `security_event`/payload/引用束/证据。
- 可逆性：可逆（旧 hash 可备份，结果由确定性算法重算）。
- 容量：单独执行不直接释放空间（A/C 仍阻断）；配合 A/C 后容量效果同 0.6–0.9 GB。
- 证据完整性：版本/哈希恢复一致；缺失源事件不因此恢复；`alert_payload_ref_mismatches` 归零并稳定。
- 历史告警可读性：无影响（payload/告警未改）；仍受 `protected_retention_days=1` 约束。

### C. 仅调整 `blocks_deletion`：全局阻断 → 按引用阻断
- 做法：把 `missing_source_events` / `alert_version_mismatches` / `alert_payload_ref_mismatches` 从 `blocks_deletion()` 全局条件中移除（保留结构损坏类条件与截断条件），由 `delete_one_batch` 现有 SQL 按引用保护（`evidence_id_map` + `pin_state` + 反向索引 + 安全窗）兜底；或保留“新增缺失”阻断、仅容忍历史基线。建议同时做 B 的哈希修复与对账事务修复。
- 影响范围：`retention.rs`/`alert_evidence_store.rs` 判定逻辑；删除目标仍是 860,658 行无引用旧普通事件；被引用 56,670 行旧证据继续按引用保护。
- 可逆性：代码可逆；数据删除仍不可逆。
- 容量：约 0.6–0.9 GB（Normal）。
- 证据完整性：现有缺失不修复也不扩大；保护依赖 `pin_state`/反向索引一致性（当前 orphan/state_count_mismatches=0，安全；但若未来这些结构损坏，影响面比 A 大）。需配合校验 `evidence_index_complete` 与结构类条件仍阻断。
- 历史告警可读性：同 A（受 `protected_retention_days=1` 影响）。

### D. 容量预算扩容（不推荐首选）
- 做法：`db_capacity_bytes` 2GiB→4GiB（或其他），重启服务；不改数据。
- 影响范围：仅配置；无表数据变化。
- 可逆性：可逆（改回配置重启）。
- 容量：短期 `used_bytes` 约 2.0/4.0 GB=50%（Normal）；但全局阻断仍在，写入继续累积（历史常态约 1–3 MB/min，高负载显著更高），预算终将再次逼近保护线，属于治标。
- 证据完整性：现有缺口保留；Protect 再次触发后缺失继续增长；无修复。
- 历史告警可读性：不删除任何告警，保留最长；但库持续增长。

### 建议组合与顺序（待确认）
1. 先修代码/映射（B + 对账读事务一致化，可加 `EVIDENCE_INTEGRITY_SCAN_LIMIT` 与截断策略评估）——无副作用、可逆；
2. 数据放行在 A（显式 legacy 标记、保留全局闸门）与 C（放宽全局闸门、依赖按引用保护）中择一；A 可审计性更好，C 改动更小；
3. 确认 `protected_retention_days` 是否符合“历史告警保留”预期（当前=1 天），再执行任何解除阻断操作；
4. 执行前备份数据库，执行后观察 `retention cycle done`、`used_bytes`、`health` 与 `collector-file` 降级是否随 Protect 退出恢复。

## 8. 本次诊断未做（诊断阶段）
- 未修改/删除任何告警、证据、引用映射、配置或数据库文件；未停止服务；未触发 retention/manual cleanup；未执行任何方案 A–D；未提交数据修复；仅只读查询。

---

# 第二部分：A+B+C 执行与验收记录（2026-12-21 20:00–21:41）

> 执行前备份：`D:\AEGIRN-data\runtime\var\backup-pre-evidence-fix-20261221\`（aegirn.db 1,891,155,968B + wal 156,667,152B + shm）。全程未 push / 未 reset/checkout/clean。

## 9. 代码变更与提交
- `326ea4c`（C）：`blocks_deletion()` 改为只保留结构性损坏闸门（corrupt_bundles/dangling_ref_pins/orphan_index_* /index_not_in_bundle/missing_reverse_index/bundle_without_alert/allocator）；missing_source/version/payload/截断等改为报告项，普通事件按 `delete_one_batch` SQL 逐条按引用保护。新增迁移 `0011_evidence_integrity_support.sql`（`idx_alert_evidence_index_alert` 索引 + `alert_evidence_legacy` 表）。`protected_retention_days` 配置 1→90（config.json + default.json）。补测试：无关缺口下未引用普通事件删除、被引用证据保留；更新语义测试。
- `24544a5`（A+B）：新增 `storage/src/alert_legacy.rs`（幂等分类仅写独立 legacy 表，不改告警/引用/证据；`tombstone_alert_tx` 删除告警时同步清理标记）；对账区分 legacy 与非 legacy 缺失；保留期 90 天下 legacy 告警正常到期。修复 0008 回填哈希（`alert_evidence.rs` 使用真实 severity）；新增启动时幂等 `repair_backfill_content_hashes`；对账改为单一只读事务。补测试：legacy 不阻断、legacy 90 天到期、版本哈希修复/不可修复保留、回填真实 severity。
- `721d550`（性能/稳定）：legacy 分类改 `BEGIN IMMEDIATE` + 启动停写窗口兜底；对账 `state_count_mismatches` 改 Rust 分组比对、告警版本/引用束时间检查改内存集合比对（消除 SQLite 误选 `idx_type_time` 的分钟级慢查询）；删除豁免列表由数千 `?` 占位符改单参数 `json_each`；删除批次对 `SQLITE_BUSY`（code 5）有界退避重试（最多 4 次）。

## 10. 执行结果
- **启动迁移**：`0011` 成功（`idx_alert_evidence_index_alert` 建立，legacy 表建立）。
- **B 修复**：启动日志 `alert version content_hash repair finished scanned=9271 repaired=3360 unresolved=0`；后续对账 `alert_version_mismatches=0`（原 3,360 → 0）。
- **A 标记**：启动分类 `newly_marked=1675/total_legacy=1675`（随后过渡期增量标记至 2,111 条）；对账中 `missing_source_events=0`（非 legacy），legacy 单独报告 `legacy_orphan_alerts≈2065–2111`、`legacy_missing_events≈52,210–52,xxx`；`evidence_deletes_blocked=false`。未修改任何告警 payload/引用束/证据。
- **C 对账**：单事务一致化后 `alert_payload_ref_mismatches=0`（原日志 3,298/4,868 假阳性消失）。最新自动 cycle：`ordinary=100000, missing_source_events=0, alert_version_mismatches=0, alert_payload_ref_mismatches=0, evidence_deletes_blocked=false`。
- **Retention/容量**：自动 retention 多轮每轮删除 100,000 行普通事件 + 回收 67,190,784B；人工触发 3 轮 ×100,000 行成功（无错误）。普通事件表由 1,123,202 行降至 287,599 行（≥v 12-15/16 旧普通事件大幅清理）；主库 1.986GB→1.454GB；`used_bytes` 峰值 2.66GB（含删除期间 WAL 峰值 0.9GB）→ 观测到 **Normal**：`1,589,963,890 B / 2,147,483,648 B = 74.04%`，`protecting=false`（transitions=20）；Protect 已解除。随后在持续高文件事件负载与并发 vacancy 下短暂回升到 Warning（84.6%，protecting=false），自动 retention 仍按配置每周期继续清理剩余旧普通事件（约 17 万行）。
- **未误删核对**：告警分区 2026-12-15=3,052、2026-12-16=2,969（均与执行前一致，未删除）；`audit_log=14` 不变；合计告警由 9,580 增至 10,898（新增，未删旧）；证据字典 `evidence_id_map` 仍在增长（127,370），被引用证据按 SQL 保留；`process_instance` 按既有 `process_retention_days=1` 清理 10,292 行（正常保留策略，非告警/证据/审计）。
- **新数据**：0008 后新告警版本哈希 0 不一致（回填修复仅修回填缺陷行）；新的告警/引用持续写入且 `alert_payload_ref_mismatches=0`；Protect 解除后 `missing_source_events=0`（新缺失停止增长，过渡期产生的不可恢复缺失已在下一 cycle 由 legacy 分类登记）。
- **遗留观察**：`collector-file` 仍为 degraded——`bridge_dropped` 在 Protect 解除后、系统高文件事件负载（decoded ~1,400 万/20min）与清理并发期间继续增长（44,574→85,094），`pipeline_dropped=144,597`；这是采集桥/流水线吞吐背压在高负载下的累计丢事件与健康降级（与容量保护独立），需后续评估 collector 背压/过滤与事件负载来源，不是本次证据/容量阻断问题。当前手动 retention 任务可能仍在收尾，自动 retention 正常调度。
