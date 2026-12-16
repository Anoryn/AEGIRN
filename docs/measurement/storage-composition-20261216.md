# AEGIRN 生产库空间构成分析报告（只读副本实测）

采集时间：2026-12-16 20:55–21:00（副本复制完成 20:55，全部查询在 20:59 前完成）。
分析对象：`D:\AEGIRN-data\runtime\var\aegirn.db`（1,569,173,504 B）+ `aegirn.db-wal`（18,766,632 B）+ `aegirn.db-shm`（65,536 B），服务已于 15:59 停止，库为静止快照。
交叉参考：`docs/measurement/n8-capacity-inventory.md`（容量口径与 Protect 现场时序）。

## 0. 方法

- 临时盘（C:，剩余 110 GB）空间充足。三件套**复制**到系统临时目录 `%TEMP%\aegirn-db-analysis\`，对副本以 Python sqlite3 `file:...?mode=ro`（URI 只读模式）查询；**原库全程未写入**。
- 副本打开后 `PRAGMA integrity_check` = `ok`。
- `_sqlx_migrations` 核对：9 条迁移（init / event query indexes / source time index / quarantine / trust list / alert evidence refs / alert evidence store / evidence lifecycle audit drop / evidence pin allocator），全部 `success`，与当前代码 schema 一致，逐表分析在版本核对后进行。
- 物理占比使用 `dbstat` 虚拟表（逐对象页字节，精确值，非估算）；逻辑占比使用逐列 `SUM(LENGTH(col))`；分位数对全量 923,349 条 payload 长度排序计算。
- 分析结束副本已删除（见 §8）。

## 1. 库级参数与对账基准

| 项目 | 值 |
|---|---|
| `page_size` | 4,096 B |
| `PRAGMA page_count` | 383,105 页（×4096 = 1,569,198,080 B） |
| `PRAGMA freelist_count` | **0 页（0 B）** |
| `auto_vacuum` | 2（incremental） |
| `journal_mode`（副本视角） | wal |
| 主库文件大小 | 1,569,173,504 B = 383,099 页 |
| `dbstat` 全库对象字节合计 | 1,567,277,056 B（382,733 页） |

**page_count 与文件大小差 6 页**：副本以 WAL 模式打开，18.77 MB `-wal` 中尚有少量未 checkpoint 页计入逻辑页数，属只读视角的正常差异。
**dbstat 合计与 page_count 差 469 页（1,921,024 B）**：`auto_vacuum=incremental` 的 pointer-map 页（约 383,105/820 ≈ 467 页）不在任何对象名下，dbstat 不统计；差值与 ptrmap 页数吻合，构成闭合。

## 2. 逐表物理占比（dbstat，表 B = 数据表，I = 其索引）

全库索引合计 **650,420,224 B（41.50%）**，数据表合计 **916,856,832 B（58.50%）**。

| 排名 | 表 | 行数 | 表字节 | 索引字节 | 合计字节 | 占全库 |
|---|---|---:|---:|---:|---:|---:|
| 1 | security_event | 923,349 | 834,977,792 | 643,657,728 | **1,478,635,520** | **94.34%** |
| 2 | alert_evidence_index | 1,192,539 | 59,203,584 | 0 | 59,203,584 | 3.78% |
| 3 | alert_evidence_ref_v2 | 6,021 | 11,923,456 | 0 | 11,923,456 | 0.76% |
| 4 | evidence_id_map | 73,783 | 3,354,624 | 3,665,920 | 7,020,544 | 0.45% |
| 5 | process_instance | 10,292 | 3,059,712 | 2,080,768 | 5,140,480 | 0.33% |
| 6 | evidence_pin_state | 73,783 | 1,396,736 | 0 | 1,396,736 | 0.09% |
| 7 | alert_evidence_missing | 7,457 | 1,368,064 | 393,216 | 1,761,280 | 0.11% |
| 8 | alert_version_state | 6,021 | 856,064 | 303,104 | 1,159,168 | 0.07% |
| 9 | drop_record | 5,221 | 626,688 | 192,512 | 819,200 | 0.05% |
| 10 | 其余全部（含 13 张空表，各 1 页） | — | 68,416 | 25,088 | 93,504 | <0.01% |

空表（0 行，仅占 1 页）：file_event、network_connection、network_dns_event、security_alert、system_ingest_stat、device_registry、identity_user、quarantine_record、retention_evidence_pin、system_setting、trust_list、alert_version_conflict 等——事件明细只落在 security_event，其余事件表未使用。

## 3. security_event 分类占比

### 3.1 按 event_type（payload 字节 + 全行逻辑字节）

| event_type | 行数 | 行数占比 | payload 字节 | payload 占比 |
|---|---:|---:|---:|---:|
| file | 502,720 | 54.44% | 340,096,028 | 67.86% |
| network | 390,885 | 42.33% | 137,897,742 | 27.51% |
| process | 12,868 | 1.39% | 7,257,917 | 1.45% |
| dns | 10,855 | 1.18% | 3,486,370 | 0.70% |
| alert | 6,021 | 0.65% | 12,460,423 | 2.49%（全行逻辑字节 12,889,369） |

（注：process/dns 两类因部分固定列为 NULL，逐行拼接和返回 NULL，仅给出 payload；file/network 同理，表中全行列为 alert 单列。）

### 3.2 按 severity

| severity | 行数 | payload 字节 |
|---|---:|---:|
| 0（普通） | 917,328（99.35%） | 488,738,057（97.51%） |
| 1 | 742 | 931,550 |
| 2 | 4,054 | 10,678,259 |
| 3 | 1,221 | 847,911 |
| 4 | 4 | 2,703 |

全部非 alert 型事件（file/network/process/dns 共 917,328 行）severity 均为 0；severity≥1 的 6,021 行全部为 alert 型。

### 3.3 按日期（UTC）

| 日期 | 行数 | payload 字节 |
|---|---:|---:|
| 2026-12-15 | 18,319 | 14,408,810 |
| 2026-12-16 | 905,030 | 486,789,670 |

event_time 范围：2026-12-15T14:15:00Z ～ 2026-12-16T07:59:03Z（即本地 12-15 22:15 ～ 12-16 15:59，与服务停止时间一致，库仅含约 18 小时数据）。

### 3.4 payload 尺寸分布（n=923,349，实测分位数）

min 292 / p50 624 / p90 726 / p95 792 / p99 892 / p99.9 3,350 / max 3,770 B。**无超大 payload**，99% 的事件 <900 B；TOP5 最大 payload 均为 alert 型（3,507–3,770 B）。平均 payload 542.8 B。

## 4. 索引开销明细

security_event 的 9 个索引合计 **643,657,728 B（41.06% 全库）**，是除主表外最大开销：

| 索引 | 字节 | 占全库 |
|---|---:|---:|
| idx_device_event_time (device_id, event_time, event_id) | 121,102,336 | 7.73% |
| sqlite_autoindex_security_event_1（event_id 唯一约束） | 81,584,128 | 5.21% |
| idx_event_time_id | 81,580,032 | 5.21% |
| idx_correlation | 80,592,896 | 5.14% |
| idx_process | 80,343,040 | 5.13% |
| idx_source_time | 61,554,688 | 3.93% |
| idx_type_time | 49,410,048 | 3.15% |
| idx_dedup | 43,941,888 | 2.80% |
| idx_severity_time | 43,548,672 | 2.78% |

值得注意的是 **idx_dedup（43.9 MB）近乎空转**：security_event 的 dedup_key 有 918,516/923,349（99.47%）为 NULL，NULL 不进索引，该索引基本不占有效条目但整页开销已在；correlation_id 仅 1,631 行 NULL，idx_correlation 是有效开销。security_event 每行物理均摊（主表+索引）≈ 834,977,792+643,657,728)/923,349 ≈ **1,601 B/行**（派生值，供治理测算）。

## 5. 保护表核对（应很小、未受清理影响）

| 表 | 行数 | 逻辑字节 | 物理字节 |
|---|---:|---:|---:|
| identity_user | 0 | 0 | 4,096 |
| device_registry | 0 | 0 | 4,096 |
| audit_log | 8 | 1,552 | 4,096 |
| system_setting | 0 | 0 | 4,096 |
| trust_list | 0 | 0 | 4,096 |
| quarantine_record | 0 | 0 | 4,096 |
| _sqlx_migrations | 9 | 828 | 4,096 |

合计 <30 KB（含索引 <70 KB），占比 <0.01%：保护表完好，历史清理未触及。**注意 device_registry/identity_user 为 0 行属业务未写入，非被清理。**

## 6. Pinned 证据保护范围（清理侧约束）

- `alert_evidence_index` 1,192,539 条引用，指向 4,833 个不同 alert_id；`evidence_pin_state` 73,783 个 pin，全部 ref_count≥1（分布：1 次 42,764、2 次 22,184、3 次 1,309、…最大 10+ 次）。
- 被 pin 引用的 security_event 行：**56,670 行（6.14%）、payload 20,426,776 B**（实测 `EXISTS` 联查）。
- 即：即使按"保留 pinned + alert + severity≥3"的保护谓词，可清理的普通事件约 923,349 − 56,670 ≈ 866,679 行（alert 型 6,021 行本就受保护且与上述集合可能有交集，此处为上界口径）。

## 7. 对账结论与可回收空间

### 7.1 逻辑 vs 物理

全表逻辑字节合计 ≈ 777.6 MB（其中 security_event 717.7 MB、alert_evidence_index 47.8 MB），而物理 dbstat 合计 1,567.3 MB。差额 789.7 MB 的构成：全部索引 650.4 MB + 行头/页内碎片/ROWID 与页填充开销 ≈ 139.3 MB（security_event 逻辑 717.7 MB vs 物理主表 835.0 MB，页均利用率约 86%）。

### 7.2 Freelist 与 VACUUM 回收

- `freelist_count = 0`：**当前没有任何空闲页，VACUUM/incremental vacuum 可直接回收 0 字节**（实测）。
- 这与 n8 报告 §1 的 12:53 pre-vacuum 备份（1,602,260,992 B）呼应：此前的删除+增量回收已把空闲页收缩完；15:56–15:58 进入 Protect 后新删除基本未发生（drop_record 5,221 行中 capacity_protect 5,130 行 / 701,999 条事件，ordinary_truncated 91 行 / 9,673 条），空间被继续写入的新页占用。
- 结论：**治理释放不靠"对现状 VACUUM"，而靠"删除 + auto_vacuum incremental（逐页移交空闲页）"或"删后整表重建"**。主库文件 383,099 页中，security_event 主表+索引占 371,851 页（94.3%）——删除普通事件后配合 incremental vacuum 可将主库物理收缩到约 100–200 MB 量级（派生推算，未执行）。

### 7.3 对账总结

逐对象 dbstat 合计 1,567,277,056 B + ptrmap 页 1,921,024 B = 1,569,198,080 B ≈ page_count×4096，与文件 1,569,173,504 B 差 24,576 B（WAL 未 checkpoint 的 6 页），**账目完全闭合，无未解释空间**。

## 8. 临时副本清理确认

分析完成后已删除 `%TEMP%\aegirn-db-analysis\`（含 aegirn.db / -wal / -shm 及分析脚本），原库三件套未做任何写操作。清理后确认：`ls %TEMP%/aegirn-db-analysis` → No such file or directory。

## 9. 治理策略数据依据（只列数据，不代做决定）

1. **唯一的显著占用是 security_event 的普通事件**：file+network severity-0 共 893,605 行 / payload 477,993,770 B（67.86%+27.51%），加上分摊索引，物理上约 1.4 GB（派生）都属"18 小时普通事件流水"。
2. **收益最大的一刀**：按现有保护谓词清理非 pinned 普通（severity=0）事件，可释放上界 ≈ 866,679 行 × ≈1,601 B/行 ≈ **1.39 GB（派生估算）**；pinned 证据 56,670 行仅 20.4 MB，保护成本极低。
3. **事件类型聚合潜力**：file 型 payload 占 67.86% 且平均 payload ≈677 B，若对 file 事件做聚合并保留首末样本+计数，压缩比可达一个数量级；network 型占 27.51%，同理。
4. **索引侧**：idx_dedup（43.9 MB，99.47% NULL）与 idx_severity_time（43.5 MB，99.35% 的行为同值 severity=0）选择率极低，是重建索引时优先评估去掉/改部分索引的候选；9 个索引合计 643.7 MB，删除普通事件会连带按比例释放。
5. **alert 证据链**（alert_evidence_index 59.2 MB、1.19M 引用 / 4,833 告警，均摊 ~12.3 KB/告警）是第二大占用，若告警存活期缩短，该表会随之线性缩小。
6. **drop_record**（819,200 B / 5,221 行）记录 capacity_protect 丢弃 701,999 条事件——仅审计用途，可按保留期清理，但量级可忽略。
