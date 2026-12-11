# 阶段 3 / M2：Windows 文件系统事件采集 测试报告

日期：2026-12-11
范围：`Microsoft-Windows-Kernel-File` ETW 采集 → 路径关联 / 进程归因 → 标准化 → 流水线 → WAL → MySQL → API 查询全链路
对应实现文档：`file-event-collector.md`、`path-resolution.md`、`event-normalization.md`、`service-integration.md`
实测依据：`docs/phase3/m2/architecture-audit.md` §3.3（探针 `etw_file_probe.rs`）
代码基线：`backend/crates/app/src/monitoring.rs`、`backend/crates/collector-core/src/{file_normalize,file_resolver,file_event,instance}.rs`、`backend/crates/collector-windows/src/{file_decode,file_collector,etw}.rs`、`backend/crates/app-api/src/{events,event_detail}.rs`、`backend/crates/storage/src/repositories/event_repo.rs`

> **不得编造数据原则声明**：本报告所有计数、耗时与审计样本均直接取自本次实测输出，未做推算、放大或四舍五入；所有行为描述均给出 `file:line` 源码出处或实测证据位置。没有取得实测数值的项目（如内存增量）如实标为“未取得”，没有实际执行的验证标为“未执行”，不以推测、设计意图或文档记忆代替实测结果。测试框架中带条件早退语义的用例（见 §7）单独标注执行条件，不把“早退返回”解释为额外断言已经执行。

---

## 1. 测试环境与方法

### 1.1 环境

| 项目 | 实测值 |
| --- | --- |
| 操作系统 | Windows 11（内部版本 26100） |
| 工具链 | `rustc 1.99` / `cargo 1.99` |
| 数据库 | MySQL 8.4，`127.0.0.1:3306/usp`（口令仅经环境变量传入，未落盘） |
| 权限 | 管理员会话（已提升，可建立 ETW 内核实时会话） |
| 工作区 | 19 个 crate，`resolver = "2"`（基线见 `architecture-audit.md` §2） |

### 1.2 方法

1. **静态取证**：逐行阅读 §首部列出的源码与四份已完成实现文档，先确认“代码实际做了什么”，再写结论；不在源码中没有断言的地方宣称“已验证”。
2. **全量编译与自动化测试**：`cargo check --workspace --all-targets`、`cargo test --workspace`（并行模式）。
3. **Windows 真实集成测试**：`monitoring.rs` 中的两个 M2 端到端用例，在管理员会话下启动真实 ETW 会话、对隔离目录执行真实文件操作、经真实流水线写 WAL 与 MySQL，再用既有仓储反查断言。
4. **提供程序实测探针**：`cargo run -p usp-collector-windows --example etw_file_probe`，逐字段打印 TDH 属性名与事件量；证据表见 `architecture-audit.md` §3.3（本报告 §5.3、§6 直接引用，不重复造数）。
5. **计数口径**：所有“通过”均以断言实际执行为前提；缺前置条件时用例打印 `SKIP` 并返回，按规则记为“未执行”，不视为通过（`monitoring.rs:642-645,1284-1287,795-804,1400-1409`）。

---

## 2. 编译检查结果

| 检查 | 命令 | 结果 |
| --- | --- | --- |
| 全工作区全目标编译 | `cargo check --workspace --all-targets` | **通过**（无错误；与 `architecture-audit.md` §2 基线一致） |
| 全工作区测试构建与运行 | `cargo test --workspace`（并行模式） | **295 项通过 / 0 失败 / 0 忽略**，含编译总用时 **37.5 秒** |

说明：`cargo check --all-targets` 覆盖 `lib` / `bin` / `tests` / `examples` / `benches`，因此 `etw_file_probe` 示例与两个集成测试文件均参与类型检查；`cargo test --workspace` 的数字为该次运行的完整输出口径，未剔除任何 crate。

---

## 3. 自动化测试全表

本次 `cargo test --workspace` 的分 crate 结果（合计 **295**）：

| # | crate / 测试目标 | 通过项 | 备注 |
| --- | --- | --- | --- |
| 1 | `usp-app` | 7 | 含 M1 端到端 `real_process_events_reach_wal_mysql_and_recover_after_restart` 与 2 个 M2 端到端（`monitoring.rs:345,631,1275`） |
| 2 | `usp-app-api`（单元） | 24 | 含 `mysql_file_filters_select_the_right_events`（`events.rs:536`）等 |
| 3 | `usp-app-api/tests/m9_pipeline_query` | 1 | 集成测试目标 |
| 4 | `usp-app-common` | 7 | — |
| 5 | `usp-app-core` | 2 | — |
| 6 | `usp-auth` | 10 | — |
| 7 | `usp-collector-core` | 69 | 含 `file_normalize` / `file_resolver` / `file_event` / `instance` / `bridge` / `file_metrics` / `file_pipeline_sink` 等单测 |
| 8 | `usp-collector-windows` | 32 | 含 `file_decode` / `file_collector` / `etw` 等单测 |
| 9 | `usp-config` | 23 | 含文件采集器配置校验 |
| 10 | `usp-diagnostics` | 3 | — |
| 11 | `usp-event-model` | 9 | 含 `file_payload_roundtrips_with_m2_fields`、`legacy_file_payload_still_deserializes`（`payloads.rs:336,375`） |
| 12 | `usp-event-pipeline` | 46 | 有界队列 / 背压 / 去重 |
| 13 | `usp-storage`（单元） | 60 | 含 `file_filters_reject_unsafe_values`、`like_wildcards_are_escaped`（`event_repo.rs:293,312`） |
| 14 | `usp-storage/tests/batch_writer_integration` | 2 | 集成测试目标 |
| 15 | 其余 crate | 0 | 无测试用例 |
| | **合计** | **295** | **0 失败 / 0 忽略** |

其中 M2 端到端两个用例并行运行用时 **18.2 秒（不含编译）**。两个用例同时运行会放大整机文件事件洪峰，其审计计数见 §6.1。

---

## 4. 单元测试覆盖对任务书清单的逐项映射

下表只列源码中**已存在**的测试；断言要点均可按给出的行号复核。

| 任务书清单项 | 覆盖测试（源码位置） | 断言要点 | 结论 |
| --- | --- | --- | --- |
| **TDH 解码** | `file_decode.rs:260-289`：`real_event_ids_map_to_the_documented_operations`、`high_volume_or_pathless_events_are_ignored`、`path_carrying_events_are_exactly_the_documented_set`；`file_event.rs:292-298`：`micros_truncation_matches_database_precision` | 10/11 → `NameOnly`，12→Open、30→Create、15/16→Read/Write、27→Rename、26→Delete、14→Close；17–25、31/32/34/0/99 必须 `None`；仅 10/11/12/30/26/27 自带路径；微秒截断后 `nanos=123456000`。TDH 按属性名取值（`FileName`/`FilePath`/`FileObject`/`FileKey`）的实测类型见 `architecture-audit.md` §3.4 | 通过 |
| **标准化** | `file_normalize.rs:295-323`：`write_event_maps_to_file_payload_and_associates_the_process`；`file_normalize.rs:437-443`：`kind_mismatch_is_rejected` | `EventType::File` / source `etw.kernel_file` / device / 实例与关联 ID 填入；operation=Write、path/object_id 正确；`resolved.kind` 与 `raw.kind` 不一致返回 `Err` | 通过 |
| **路径转换** | `file_resolver.rs:289-364`：`resolves_reads_by_file_object`、`falls_back_to_file_key_when_object_unknown`、`entries_expire_after_the_ttl`、`cache_is_bounded_and_evicts_oldest`、`reobserved_object_wins_over_stale_value`、`empty_paths_are_never_cached`；`file_collector.rs:515-556`：`write_event_inherits_the_path_of_its_create`、`unknown_object_yields_no_path`、`close_releases_the_object_mapping` | 对象命中优先、`source=file_object`；对象未知回退 `file_key`；TTL（30s 命中 / 61s 过期且 `expired=1`）；容量 4 插入 20 条后 `evictions=16` 且旧值消失；空路径 `insertions=0`；Create→Write 路径继承；Close 后不再串用旧路径 | 通过 |
| **Rename 前后** | `file_collector.rs:536-546`：`rename_reports_both_paths_from_association`；`file_normalize.rs:357-383`：`rename_without_old_path_is_marked_not_invented`、`rename_with_old_path_exposes_both_paths` | 旧路径 `C:\Temp\old.txt` 来自关联、新路径 `C:\Temp\new.txt` 来自事件，后续 Read 跟随新路径；缺旧路径时 `old_path=None` 且标记 `old_path`，不编造；有旧路径时 `old_path` / `old_raw_path` 同时暴露且无缺失标记 | 通过 |
| **对象关联** | `file_resolver.rs:289-313`；`file_collector.rs:515-524,635-674`：`write_event_inherits_the_path_of_its_create`、`name_observations_update_the_cache_without_publishing`；`file_normalize.rs:445-456`：`path_source_reports_association_channel` | `file_object` / `file_key` 双索引；未观测对象不构造路径；`NameObserved`（仅 FileKey=7）只更新缓存不发布，后续 Read 通过 `file_key` 命中；`path_source` 文本为 `file_object` / `event` / `None` | 通过 |
| **InstanceId 关联** | `instance.rs:472-663`（16 项，含 `resolve_pid_returns_the_tracked_live_instance`、`resolve_pid_refuses_events_predating_the_instance`、`resolve_pid_uses_recent_exits_for_late_events`、`resolve_pid_reports_unmatched_for_unknown_process`）；`file_collector.rs:566-633`：`dispatcher_resolves_process_instances_from_the_shared_tracker`；`file_normalize.rs:385-417`：`unmatched_process_keeps_the_event_and_marks_the_gap`、`recent_exit_attribution_is_labelled_distinctly` | 实例 ID 由设备+PID+创建时间确定性派生（PID 相同时间不同即不同实例）；早于创建时间的事件 `mismatched` 且拒绝关联；迟到事件命中近期退出；未知 PID `unmatched`；共享 tracker 下两条文件事件 `submitted=2`、`path_unresolved=0`、`process_unmatched=0`；Mismatch 保留事件、无 `process_instance_id`、显式标记 `process_instance`；`recent_exit` 状态文本正确 | 通过 |
| **路径缺失** | `file_normalize.rs:325-335`：`missing_path_produces_empty_string_and_explicit_marker`；`file_resolver.rs:308-313`：`unknown_object_is_a_miss_without_fabrication`；`file_collector.rs:526-533`：`unknown_object_yields_no_path`；`file_event.rs:284-290`：`file_name_is_never_fabricated` | `payload.path==""`、标记 `path` / `raw_path`，但 `object_id` 仍保留；未知对象 `path=None`、`path_source=None`；路径缺失时 `file_name()` 返回 `None`，不构造伪值 | 通过 |
| **重复** | `file_normalize.rs:419-435`：`event_id_is_stable_for_repeated_delivery`；`file_event.rs:276-282`：`missing_markers_are_deduplicated`；`file_resolver.rs:349-356`：`reobserved_object_wins_over_stale_value`；`instance.rs:575-584`：`duplicated_start_is_counted_and_keeps_one_instance`；端到端 `monitoring.rs:1135-1190` | 重复投递同 ID、不同操作/不同路径不同 ID；重复 `mark_missing` 只留一项；重复 start 计 `duplicate_starts=1` 且仅一个实例；端到端按 `event_id` 重复写入一批后行数仍为 1 | 通过 |
| **乱序** | `file_collector.rs:391-401`（rename 先解析旧路径再 observe 新路径，由 `rename_reports_both_paths_from_association` 固化）；`instance.rs:618-642`（`resolve_pid_refuses_events_predating_the_instance`、`resolve_pid_uses_recent_exits_for_late_events`）；`file_collector.rs:316-338`（分发按到达顺序、Create 先于同句柄 Read/Write） | 顺序敏感逻辑有断言：重命名不会把新路径误报为旧路径；早于实例创建时间的迟到事件拒绝关联；退出后到达的事件命中 `recent`。**未覆盖独立的乱序注入/压力用例**（见 §7） | 部分覆盖 |
| **解码异常** | `file_decode.rs:273-297`：`high_volume_or_pathless_events_are_ignored`、`name_events_never_publish_business_events`；`file_decode.rs:299-317`：`read_write_suppression_follows_the_config_switch`；`etw.rs:449-461`：`empty_provider_list_is_rejected_before_touching_etw`；`file_event.rs:263-274`：`validation_rejects_unusable_pid_and_time` | 无关/高频无路径事件被忽略；名称事件不发布业务事件；关闭时 Read/Write 被解码层跳过、开启时放行，其余五类不受影响；空 provider 列表在触碰 ETW 前被拒；`pid=0` / `u32::MAX` / 越界年份被拒。双层 `catch_unwind` 存在于 `file_decode.rs:103-110`、`etw.rs:396-400`，但**无专门 panic 注入测试**（见 §7） | 部分覆盖 |
| **字段完整性** | `file_normalize.rs:295-355`：`write_event_maps_to_file_payload_and_associates_the_process`、`missing_path_produces_empty_string_and_explicit_marker`、`associated_path_clears_the_decode_time_missing_marker`；`file_event.rs:276-282`；`event_detail.rs:240-328`：`mysql_detail_uses_composite_key_and_limits_payload`、`mysql_detail_exposes_completeness_and_exit_status_only`；`events.rs:663-722`：`mysql_summary_exposes_identifiers_only` | `size` 恒为 `None` 且 `size`/`file_attributes` 恒标记；关联补全后清除解码期 `path` 标记而保留 `raw_path`；`completeness` 排序去重；详情按复合键取行、白名单脱敏（命令行/敏感字段不外泄、非法完整性 token 被过滤）；列表摘要仅含标识字段 | 通过 |
| **有界队列背压** | `file_resolver.rs:324-334`：`cache_is_bounded_and_evicts_oldest`；`instance.rs:586-595,653-663`：`tracker_is_bounded_and_evicts_oldest`、`recent_exit_cache_is_bounded`；`bridge.rs:156-167`：`file_and_process_queues_are_independent`（经 `file-event-collector.md` §6.2 与源码定位核对）；`file_metrics.rs:126-146`：`snapshot_reflects_counters_and_loss`、`unresolved_paths_alone_are_not_reported_as_loss`；端到端审计恒等式 `monitoring.rs:1121-1125` | 路径缓存与实例表均有界并淘汰最旧；文件队列满时进程队列仍可投递；`has_loss()` 只把真实丢失/异常计为 loss，路径/归因未解析与有意跳过读写不计；端到端 `decoded + bridge_dropped + read_write_skipped >= submitted + pipeline_dropped` | 通过 |

补充：`event_repo.rs:293-319` 的 `file_filters_reject_unsafe_values` / `like_wildcards_are_escaped` 覆盖仓储层的操作类型小写校验、路径非空/无控制字符校验及 `LIKE` 通配符转义；`events.rs:535-644` 的 `mysql_file_filters_select_the_right_events` 覆盖 `operation` / `path` / `path_prefix` 三类 API 过滤（含大小写不敏感、`%` 不误匹配、必须显式 `event_type=file`、非法参数返回 `E_INVALID_INPUT`）。

---

## 5. Windows 真实集成测试

### 5.1 用例与前置条件

| 用例 | 源码 | 前置条件 | 本次结果 |
| --- | --- | --- | --- |
| `real_file_events_reach_wal_mysql_and_recover_after_restart` | `monitoring.rs:631-1268` | `USP_DATABASE_URL`（`642-645`）+ 管理员/`LocalSystem` ETW；文件 ETW 启动失败时打印 `SKIP` 返回（`815-825`） | **通过** |
| `real_file_read_write_events_resolve_paths_by_association` | `monitoring.rs:1275-1465` | 同上（`1284-1287`、`1400-1409`） | **通过** |

两用例均使用唯一会话名（`monitoring.rs:771-772,1379`）避免与常驻服务抢会话，数据目录与操作目录均为 `tempfile::tempdir()`（`747-749,764-768,1368-1372`），不触碰用户业务文件。第二用例显式 `include_read_write = true`（`1381`）。

### 5.2 验收项逐项结果（20 项）

每一项均给出“通过 + 证据”；证据来自测试代码的实际断言或本次实测输出。

| # | 验收项 | 结果 | 证据（代码断言 / 实测数据） |
| --- | --- | --- | --- |
| 1 | 文件 ETW 会话成功建立并处于活动状态 | 通过 | `monitoring.rs:826-829`：`session_exists_named(&config.file_collector.session_name)` 为 true；启动失败路径会 `SKIP` 返回而非通过（`815-825`） |
| 2 | 采集器状态自述与配置一致：会话活动、Provider 启用、共享进程追踪表、默认不订阅读写 | 通过 | `monitoring.rs:830-837`：`status.session_active`、`status.provider_enabled`、`status.process_tracking` 为 true，`!status.include_read_write` 为 true |
| 3 | 真实 `cmd /c` 批处理在隔离目录完成创建与重命名 | 通过 | `monitoring.rs:839-849`：子进程 `status.success()`；`ops_dir.join("b.txt").exists()` |
| 4 | 真实删除由 `DeleteFileW` 路径产生且只删目标文件 | 通过 | `monitoring.rs:851-856`：`std::fs::remove_file(b.txt)` 后 `!b.txt.exists()` 且脚本自身仍存在；原因见 §5.3 |
| 5 | create / open / rename / delete / close 五类事件全部进入 MySQL | 通过 | `monitoring.rs:858-912`：逐操作 `wait_for_rows` 后断言 `payload.operation.as_str() == operation`，最终 `assert_eq!(observed, ["create","open","rename","delete","close"])` |
| 6 | 创建事件指向真实文件，原始 NT 路径与标准化 Win32 路径并存 | 通过 | `monitoring.rs:922-940`：`path` 以 `a.txt` 结尾、`raw_path` 以 `\Device\` 开头、`path` 含 `:\` |
| 7 | 文件对象标识以 `0x` 开头（64 位指针文本化） | 通过 | `monitoring.rs:941-948`：`object_id.as_deref().is_some_and(|id| id.starts_with("0x"))` |
| 8 | 结构性缺失字段显式标记，`IOSize` 不冒充文件大小 | 通过 | `monitoring.rs:949-959`：`size` / `file_attributes` 在 `completeness` 中，`payload.size.is_none()` |
| 9 | 采集器元数据如实标注 provider 与路径来源 | 通过 | `monitoring.rs:960-968`：`provider == "Microsoft-Windows-Kernel-File"`，`path_source ∈ {event,file_object,file_key}` |
| 10 | 重命名旧路径来自关联缓存、新路径来自事件 | 通过 | `monitoring.rs:970-986`：`old_path` 以 `a.txt` 结尾且 `path` 以 `b.txt` 结尾 |
| 11 | 删除事件指向被删除文件 | 通过 | `monitoring.rs:988-996`：`delete.path` 以 `b.txt` 结尾 |
| 12 | 进程归因自洽：命中必带实例且不标记缺失，未命中必不带实例且显式标记；同一子进程状态一致 | 通过 | `monitoring.rs:998-1042`：`attribution_of(create) == attribution_of(rename)`；`live_instance`/`recent_exit` → `instance.is_some()` 且不含 `process_instance`；`unmatched`/`mismatch` → `instance.is_none()` 且含 `process_instance` |
| 13 | 未被追踪的测试进程，其删除事件如实标记 `unmatched` | 通过 | `monitoring.rs:1043-1057`：`delete_attribution == "unmatched"` 且 `completeness` 含 `process_instance` |
| 14 | WAL 追加、MySQL 批量提交指标前进，WAL 段文件落盘 | 通过 | `monitoring.rs:1059-1107`：`wal.appended_events >= 1`、`writer.event_persisted >= 1`、`.seg` 文件数 `>= 1` |
| 15 | 采集计数前进且无真实丢失/解码失败/无效事件/下游错误 | 通过 | `monitoring.rs:1109-1118`：`decoded > 0`、`submitted > 0`、`etw_events_lost == 0`、`decode_failures == 0`、`invalid == 0`、`sink_errors == 0`；实测样本见 §6.1 |
| 16 | 丢弃如实计入审计，不静默消失 | 通过 | `monitoring.rs:1119-1133`：断言 `decoded + bridge_dropped + read_write_skipped >= submitted + pipeline_dropped`；实测审计样本见 §6.1 |
| 17 | 幂等：同一 `event_id` 重复投递不产生重复行 | 通过 | `monitoring.rs:1135-1190`：探针事件查询恰好 1 行，`write_batch` 重复投递同一批后仍为 1 行 |
| 18 | 停止后不遗留文件 ETW 会话（进程采集器会话同样清理） | 通过 | `monitoring.rs:1192-1197`、`1262-1265`：两次 `session_exists_named(...)` 断言为 false |
| 19 | 同会话名 + 同设备标识重启后恢复采集 | 通过 | `monitoring.rs:1199-1256`：重启后新会话活动 + Provider 启用 + `metrics.decoded > 0` 为硬断言（`1215-1245`），备份证据 `eprintln` 见 `1248-1256`。MySQL 可见性仅作软证据（背压下可能延迟），不作为硬断言；“不同进程实例不同 InstanceId”由 M1 用例 `monitoring.rs:609-615` 断言，不属于本 M2 用例的验收范围 |
| 20 | 显式开启读写后可采集 read/write，且事件本身无路径、路径来自文件对象/文件键关联 | 通过 | `monitoring.rs:1410`（`include_read_write` 为 true）、`1412-1434`（真实写入/追加/读回内容为 `first second`，read/write 入库且路径指向 `rw-probe.txt`）、`1436-1456`（两行 `raw_path.is_none()`、`path` 以 `rw-probe.txt` 结尾、`path_source ∈ {file_object, file_key}`）、`1458-1462`（停止后无遗留会话） |

### 5.3 实测事件序列与关键修正

- 探针实测序列（`architecture-audit.md:124-139`）：`#12 open → #30 create → #10 name → #15 read（obj/key/IOSize，无路径） → #27 rename（只有新路径） → #11 name → #26 delete（真实删除）`。该序列是验收项 6–11 的语义来源。
- 事件量证据（`architecture-audit.md` §3.3，3.5 秒采样）：**Read+Write 约 9,000/秒**、**OperationEnd 约 12,000/秒**、**Create + CreateNewFile 约 400/3.5 秒**；`OperationEnd`（24）无路径与文件对象，从不订阅。
- **关键实测修正**：`cmd /c del` 走 `SetDelete(18)` disposition，不产出 `DeletePath(26)`；`std::fs::remove_file`（DeleteFileW）稳定产出 `DeletePath(26)`。证据见 `architecture-audit.md` §3.3 探针与 `monitoring.rs:750-754,851-853` 的代码注释——端到端因此把删除操作从批处理中移出，改由测试进程在隔离目录内执行真实 `remove_file`。
- 名称表变化（10/11）只用于关联、不发布业务事件，避免一次重命名产生 27+11+10 三条重复记账（`file_decode.rs:291-297`、`file_collector.rs:635-674`）。

---

## 6. 性能与稳定性

### 6.1 实测审计样本与背压

一次并行运行（两个 M2 端到端用例同时执行）的原始审计计数，`monitoring.rs:1126-1133` 的 `eprintln` 输出口径：

| 指标 | 实测值 |
| --- | --- |
| `decoded` | 157,677 |
| `submitted` | 71,129 |
| `bridge_dropped` | 57,563 |
| `pipeline_dropped` | 115,606 |
| `read_write_skipped` | 135,733 |
| `decode_failures` | 0 |
| `invalid` | 0 |
| `etw_events_lost` | 0 |
| `sink_errors` | 0 |

恒等式复核：`157,677 + 57,563 + 135,733 = 350,973 ≥ 71,129 + 115,606 = 186,735`，满足 `monitoring.rs:1121-1125` 的断言。

结论：桥接队列与流水线的丢弃是**整机文件事件洪峰下的有界队列/流水线背压**，按 M2-D 设计如实计入审计；`etw_events_lost=0` 表明 ETW 提供程序侧没有报告缓冲区丢事件，`decode_failures=0` / `invalid=0` / `sink_errors=0` 表明解码与下游没有异常。这些丢弃**不影响目标事件入库**——目标事件由验收项 5 独立查询确认，且幂等与 WAL 重放按确定性 `event_id` 工作（`file_normalize.rs:119-138`、`monitoring.rs:1135-1190`）。`has_loss()` 把这些丢弃视为可观测的降级信号（`file_metrics.rs:91-101`），不是静默成功；`path_unresolved` / `process_unmatched` / `read_write_skipped` 单独增加不计为丢失。

### 6.2 默认不订阅读写的必要性

- 关键字掩码无法单独排除 Read/Write：15/16 与 `Cleanup`(13)/`Close`(14) 同受 `FILEIO`(0x20) 门控，而后者是必需事件；实测默认掩码下仍收到整机约 **9,000 事件/秒**的读写（`architecture-audit.md:163-169`、`file_decode.rs:92-99`）。
- 因此开关落在**解码层** `is_suppressed`（`file_decode.rs:97-99,135-141`）：关闭时在 `decode_record` 入口直接 `read_write_skipped += 1` 并返回，既不进桥接队列也不进流水线；此计数是**有意过滤**，不计为丢失。本次样本 `read_write_skipped=135,733`，与默认关闭配置一致。
- `OperationEnd`（24）约 12,000/秒、无路径与文件对象，价值低而量极大，从不订阅（`file_decode.rs:273-279`）。默认掩码下事件量约数百事件/秒，与读写相差约三个数量级，这是 `include_read_write=false` 为默认值的直接依据（`config.rs:89-99`、`file-event-collector.md` §2.4）。
- 开启读写时（`include_read_write=true`）必须依赖有界桥接（`bridge_capacity` 默认 16,384）与流水线背压控制内存，代价由 §6.1 的审计计数体现。

### 6.3 稳定性观察

- 两个 M2 端到端用例并行运行用时 18.2 秒（不含编译），在整机洪峰下仍完成五类事件入库、幂等、停止/重启全流程，未出现 `decode_failures` / `invalid` / `sink_errors`。
- 停止顺序为“文件采集器 → 进程采集器 → 流水线 → 数据库”；验收项 18 确认停止后两个 ETW 会话均消失（`monitoring.rs:1192-1197,1262-1265`），`EtwSession::stop` 还校验会话确实被移除（`etw.rs:254-263`）。
- 单事件异常隔离为双层 `catch_unwind`（`etw.rs:396-400`、`file_decode.rs:103-110`），锁中毒容忍见 `file_collector.rs:457-460`，采集器不因单条异常事件退出。

---

## 7. 已知限制与未执行项

以下均为**如实登记**，不视为通过项：

1. **非管理员权限的拒绝路径未实测**：实现侧有 `ERROR_ACCESS_DENIED → PermissionDenied` 映射（`etw.rs:363-383`）与启动前 `probe.elevated` 告警（`file_collector.rs:130-135`），但本机未做“非管理员会话启动采集器应失败”的验证；`architecture-audit.md` §3.11 已将该项列为未执行。缺权限时端到端用例走 `SKIP` 返回，**不计为通过**。
2. **无专门的解码 panic 注入测试**：双层 `catch_unwind` 存在于源码，但没有构造异常 `EVENT_RECORD` 验证“单事件异常只丢弃自己”的自动化用例；该行为由代码审查确认，非实测。
3. **无独立的乱序注入/压力测试**：§4“乱序”行覆盖的是顺序敏感逻辑（重命名新旧路径顺序、迟到事件归因、早于创建时间拒绝关联），没有“故意打乱事件到达顺序”的用例。
4. **文件详情 API 缺专门的 M2 单测**：`event_detail.rs:165-199` 实现了文件字段白名单（`path` / `raw_path` / `old_path` / `object_id` / `operation` / `path_source` / `process_attribution` / `completeness`），但该文件现有 3 个测试（`event_detail.rs:224-328`）覆盖的是详情复合键、载荷上限与 M1 脱敏机制；M2 端到端通过 `EventRepository::detail` 直接查库（`monitoring.rs:695-705`），**没有经过详情 API 的文件字段断言**。
5. **依赖 `USP_M9_DATABASE_URL` 的用例存在条件早退语义**：`events.rs:345-352`、`event_repo.rs:329-332` 中数据库不可用时用例提前返回（框架计为通过而非 ignored）。本次全量结果为 295 通过 / 0 忽略，但本报告不把“早退返回”解释为额外断言已执行；M2 两个端到端用例使用 `USP_DATABASE_URL` 且有真实审计样本输出，不属于此情形。
6. **内存增量数据未取得**：`architecture-audit.md` §3.2 提到“实测内存增量见 test-report.md”，但本次实测未提供该数值，故本报告不填写，属未取得项。
7. **`file_event` 表仍无写入方**：审计 §3.8 已确认；M2 文件事件以 `event_type='file'` 写入 `security_event`，`file_event` 表保持未使用，登记为遗留项。
8. **其他设计限制**（来自已实现代码，非缺陷隐瞒）：`old_raw_path` 当前采集链路不填充（`file_decode.rs:238`，`path-resolution.md` §5）；`size` / `file_attributes` 结构性不可得且恒标记（`file_normalize.rs:205-207`）；`Close` 被丢弃时内核指针复用可能串到旧路径，靠 `release` + TTL + 容量上限缓解（`file_resolver.rs:14-15`）；会话缓冲区参数为编译期常量，洪峰调优需改代码（`file-event-collector.md` §8）；事件 12 映射为 `Open` 而非 `Create`（`file_event.rs:56-62`）；重启用例中 MySQL 侧可见性仅为软证据（`monitoring.rs:1246-1256`）。
9. **长稳/大并发压力测试未执行**：未提供连续运行数小时、多采集器实例并发或跨版本 Windows 的实测数据，本报告不作相关稳定性结论。
