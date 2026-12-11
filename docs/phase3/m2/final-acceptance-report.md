# 阶段 3 / M2：Windows 文件系统事件采集 最终验收报告

日期：2026-12-11
基线：`main`（阶段 3 / M1 完成后 `b8eb54b`）
范围：`Microsoft-Windows-Kernel-File` ETW 采集 → 解码 / 路径关联 / 进程归因 → 标准化 → 流水线 → WAL → MySQL → API 查询全链路，以及开发前架构审计、服务集成与测试验收
验收依据：同目录 6 份模块文档、`backend/crates/app/src/monitoring.rs` 两个端到端用例，以及本次全工作区实测输出

> **不得编造数据原则声明**：本报告全部计数、耗时与审计样本均直接取自 `test-report.md` 记录的本次实测，未做推算、放大或四舍五入；行为结论均给出 `file:line` 源码出处或实测证据位置。未取得实测数值的项目（如内存增量）与未执行的验证如实标注，不以设计意图或文档记忆代替实测。

## 1. 验收结论

**有条件通过**——开发前审计 10 项、M2-A~M2-F 六个模块均已实现并验证，目标文件事件经真实 ETW 链路独立确认入库，全部已知限制（洪峰背压丢弃、非管理员会话未实测、`cmd del` 不产出 `DeletePath`、`FileObject` 指针复用残余风险）已如实登记且不阻断交付。

## 2. 交付物清单

### 2.1 代码模块

| 层 | 模块 / 源码 | 职责 |
| --- | --- | --- |
| 通用会话 | `collector-windows/src/etw.rs` | 通用实时 ETW 会话生命周期，进程 / 文件采集器共用 |
| 解码 | `collector-windows/src/{file_decode,constants}.rs` | 事件分类、TDH 按属性名解码、解码层读写开关 |
| 采集器编排 | `collector-windows/src/file_collector.rs` | 独立会话、有界桥接、路径关联分发、进程归因、状态与健康 |
| 路径关联 | `collector-core/src/file_resolver.rs` | 文件对象 / 文件键双索引、TTL、容量淘汰、Close 释放 |
| 标准化 | `collector-core/src/{file_normalize,file_event,instance}.rs` | `ResolvedFileEvent → UnifiedEvent`、确定性 `event_id`、完整性标记、实例归因 |
| 有界桥接 / 指标 / 投递 | `collector-core/src/{bridge,file_metrics,file_pipeline_sink}.rs` | 非阻塞投递、独立队列、单调递增计数、只经既有流水线 |
| 模型 | `event-model/src/payloads.rs` | `FilePayload` 可选字段扩展，JSON 向后兼容 |
| 配置 | `collector-core/src/config.rs`、`config/src/model.rs`、`backend/config/default.json` | `file_collector` 配置段与校验，缺省即生效 |
| 服务集成 | `app/src/{bootstrap,monitoring}.rs` | 启停顺序、共享实例追踪表、健康刷新、两个端到端用例 |
| API | `app-api/src/{events,event_detail}.rs`、`storage/src/repositories/event_repo.rs` | `operation` / `path` / `path_prefix` 过滤与详情白名单 |

复用（未重复建设）：M1 的 ETW 会话骨架、TDH 解码、路径规范化、实例追踪、Pipeline/WAL/BatchWriter/EventRepository、健康聚合；未新增数据库、中间件、驱动或系统级权限配置。

### 2.2 文档（7 份，本目录）

| # | 文档 | 内容 |
| --- | --- | --- |
| 1 | `architecture-audit.md` | 开发前审计：10 项能力评估、3 项缺口（G1–G3）、Kernel-File 实测证据 |
| 2 | `file-event-collector.md` | 提供程序 / 关键字、事件分类解码、会话生命周期、读写开关、背压、配置、指标 |
| 3 | `path-resolution.md` | NT→Win32 规范化、双索引关联、Rename 顺序、Close 释放、缺失标记、有界 / TTL |
| 4 | `event-normalization.md` | 字段映射、操作语义、对象标识、实例归因、完整性、确定性 ID、去重修正、指标 |
| 5 | `service-integration.md` | 模块边界、启停顺序、追踪表共享、前置校验、异常隔离、配置、API、重启恢复 |
| 6 | `test-report.md` | 测试方法与全表、20 项端到端验收、实测审计样本、已知限制逐项登记 |
| 7 | `final-acceptance-report.md`（本报告） | 最终验收结论、逐项对照、证据链、合规声明与签收 |

### 2.3 提交链（均已完成，未 Push）

| 顺序 | Commit | 说明 |
| --- | --- | --- |
| 1 | `e31d65f` | `docs(phase3-m2): audit architecture with real Kernel-File ETW evidence` |
| 2 | `4b3c8e6` | `feat(collector): model and normalize Windows file events for the existing pipeline` |
| 3 | `e3756e8` | `feat(collector): capture real Windows file events over Kernel-File ETW` |
| 4 | `3997089` | `feat(api): filter file events by operation and path` |
| 5 | `f2d0856` | `fix(collector): gate read/write at decode and prove real file chain end to end` |
| 6 | `4a50131` | `docs(phase3-m2): document file collector, path resolution, normalization and service integration` |
| 7 | `493c282` | `docs(phase3-m2): add test report and final acceptance report` |

注：`test-report.md` 与本报告由第 7 段提交纳入版本库。工作区另有受保护的 `.workbuddy/memory/2026-12-10.md` 未提交修改（按规则不暂存、不提交）。全程未执行 `git push`。

## 3. 需求逐项验收表

### 3.1 开发前审计 10 项（见 `architecture-audit.md` §3）

| # | 审计项 | 结论 | 证据 |
| --- | --- | --- | --- |
| 1 | M1 采集器模块边界与接口（§3.1） | 通过 | 边界清晰、复用面明确；必要重构为抽取通用 `etw.rs`，进程 / 文件各一队列；`architecture-audit.md:48-68` |
| 2 | ETW 会话生命周期管理（§3.2） | 通过 | 残留清理、`ERROR_ALREADY_EXISTS` 重试、停止顺序与 `Drop` 兜底均验证可靠；文件侧用独立会话 `USP-FileCollector`；`architecture-audit.md:70-82` |
| 3 | ETW Kernel-File 实测（§3.3，关键证据） | 通过 | 探针 `etw_file_probe.rs` 逐字段打印 16 类事件 ID 与完整操作序列；Read/Write 同受 `FILEIO` 门控、开关落解码层的修正已固化；`architecture-audit.md:84-169` |
| 4 | TDH 解码实现（§3.4） | 通过 | 按属性名取值、不依赖二进制偏移，类型实测覆盖 `UnicodeString`/`Pointer`/`UInt64`/`UInt32`；`architecture-audit.md:171-178` |
| 5 | 事件标准化与完整性标记（§3.5） | 通过 | 沿用 `completeness` 与详情白名单；`size`/`file_attributes` 结构性不可得恒标记，不用读文件补全；`architecture-audit.md:180-190` |
| 6 | Pipeline 背压与丢弃审计（§3.6） | 通过 | `SendOutcome` 四级语义沿用，失败不虚报成功；新增 `path_unresolved`/`process_unmatched`/`etw_events_lost` 独立记账；`architecture-audit.md:192-196` |
| 7 | WAL 持久化与恢复（§3.7） | 通过 | 追加 → `INSERT IGNORE` → ack，失败重放；确定性 `event_id` 满足幂等，无需新机制；`architecture-audit.md:198-202` |
| 8 | Storage 现有事件模型（§3.8） | 通过（含遗留登记） | 文件事件以 `event_type='file'` 写 `security_event`，`file_event` 表保持未使用并登记遗留；`architecture-audit.md:204-209` |
| 9 | API 事件查询与详情（§3.9） | 通过 | 复用 `/api/v1/events`，增量 `operation`/`path`/`path_prefix` 与详情白名单，不新增端点；`architecture-audit.md:211-217` |
| 10 | 当前服务账户权限（§3.10） | 通过 | 服务以 `LocalSystem` 运行，ETW 内核会话与 Kernel-File 使能实测返回 0；不修改账户、ACL、审核策略、不装驱动；`architecture-audit.md:219-223` |

补充：§3.11 审计了 M1 已知问题对 M2 的影响，均按“不处理 / 登记遗留 / 记录”处置（`architecture-audit.md:225-234`）；G1–G3 三项缺口以最小增量修补，不改变分层与依赖方向（`architecture-audit.md:19-25`）。

### 3.2 M2-A~M2-F 六个模块（逐项对照见 `test-report.md`）

| 模块 | 结论 | 证据（`test-report.md` 逐项对照与源码） |
| --- | --- | --- |
| M2-A：架构审计与 ETW 提供程序实测（含读写默认关闭） | 完成并验证 | 审计 10 项与 Kernel-File 探针证据（`architecture-audit.md` §3）；读写开关落解码层 `is_suppressed`、默认关闭（`test-report.md` §6.2；`monitoring.rs:834-837,1410`） |
| M2-B：文件事件模型、TDH 解码与路径关联 | 完成并验证 | `test-report.md` §4 TDH 解码 / 路径转换 / Rename 前后 / 对象关联 / 路径缺失 / 重复各行；双索引、TTL、有界淘汰单测（`file_resolver.rs:289-364`） |
| M2-C：标准化、进程实例归因与确定性 `event_id` | 完成并验证 | `test-report.md` §4 标准化 / InstanceId 关联 / 字段完整性行；20 项端到端验收项 12–13 归因自洽断言（`monitoring.rs:998-1057`） |
| M2-D：有界队列背压与丢弃审计 | 完成并验证 | `test-report.md` §6.1 实测审计样本与恒等式复核；`monitoring.rs:1119-1133` 断言丢弃如实计入；`has_loss()` 把丢弃视为可观测降级（`file_metrics.rs:91-101`） |
| M2-E：服务生命周期集成与 API 文件查询 | 完成并验证 | 启停顺序与追踪表共享（`service-integration.md` §2–3）；列表过滤与详情白名单（`test-report.md` §4 补充段；`events.rs:535-644`；`event_repo.rs:293-319`） |
| M2-F：字段完整性与缺失标记 | 完成并验证 | `architecture-audit.md:24` 将字段与缺失标记归于 M2-D/M2-F；`test-report.md` §4 字段完整性行、`event-normalization.md` §6；端到端验收 20 项逐项“通过 + 证据”（§5.2） |

## 4. 真实 Windows 操作证据链

链路（Windows 11 内部版本 26100，管理员会话）：`cmd /c` 批处理在隔离目录写入 `a.txt` → `ren` 重命名为 `b.txt` → 测试进程以 `DeleteFileW`（`std::fs::remove_file`）删除 `b.txt`；进程采集器提供实例追踪表，文件采集器以独立会话 `USP-FileCollector` 采集并经同一流水线写 WAL 与 MySQL，再用既有仓储反查断言（`test-report.md` §5.1、`monitoring.rs:839-856`）。

| 环节 | 实测证据 |
| --- | --- |
| ETW 会话建立 | `session_exists_named(...)` 为 true、`session_active`/`provider_enabled`/`process_tracking` 为 true、`!include_read_write` 为 true（`monitoring.rs:826-837`） |
| 五类事件入库 | 逐操作 `wait_for_rows` 后 `assert_eq!(observed, ["create","open","rename","delete","close"])`（`monitoring.rs:858-912`） |
| 原始与标准化路径并存 | `path` 以 `a.txt` 结尾、`raw_path` 以 `\Device\` 开头、`path` 含 `:\`；`object_id` 以 `0x` 开头（`monitoring.rs:922-948`） |
| 结构缺失不伪造 | `size` / `file_attributes` 在 `completeness` 中，`payload.size.is_none()`；provider 为 `Microsoft-Windows-Kernel-File`，`path_source ∈ {event,file_object,file_key}`（`monitoring.rs:949-968`） |
| 重命名前后路径 | `old_path` 以 `a.txt` 结尾、`path` 以 `b.txt` 结尾；删除事件指向 `b.txt`（`monitoring.rs:970-996`） |
| 事件操作序列 | `#12 open → #30 create → #10 name → #15 read（obj/key/IOSize，无路径）→ #27 rename（仅新路径）→ #11 name → #26 delete`（`architecture-audit.md:124-139`） |
| 关键修正 | `cmd /c del` 走 `SetDelete(18)` disposition，不产出 `DeletePath(26)`；`std::fs::remove_file`（DeleteFileW）稳定产出 `DeletePath(26)`，端到端据此改用真实 `remove_file`（`test-report.md` §5.3；`monitoring.rs:751-754,851-853`） |
| 读写关联证据 | 显式 `include_read_write=true` 后写入 / 追加 / 读回内容 `first second`，read/write 入库且路径指向 `rw-probe.txt`；两行 `raw_path.is_none()`、`path_source ∈ {file_object,file_key}`（`monitoring.rs:1410-1456`） |
| 幂等与重启 | 同 `event_id` 重复投递后行数仍为 1；停止后无遗留会话、同会话名 / 设备重启后 `decoded>0`（`monitoring.rs:1135-1190,1192-1265`） |

## 5. 测试与性能结论

| 项目 | 实测结果 |
| --- | --- |
| 全工作区测试（`cargo test --workspace`，并行） | **295 通过 / 0 失败 / 0 忽略**，含编译总用时 **37.5 秒** |
| M2 端到端 2 用例 | **18.2 秒**（不含编译）；两个用例同时运行放大整机洪峰 |
| 全工作区全目标编译 | `cargo check --workspace --all-targets` 通过（`test-report.md` §2） |

实测采集审计样本（`monitoring.rs:1126-1133` 输出口径，原文数字）：

| 指标 | 实测值 |
| --- | --- |
| `decoded` | 157677 |
| `submitted` | 71129 |
| `bridge_dropped` | 57563 |
| `pipeline_dropped` | 115606 |
| `read_write_skipped` | 135733 |
| `decode_failures` | 0 |
| `invalid` | 0 |
| `etw_events_lost` | 0 |
| `sink_errors` | 0 |

恒等式复核：`157677 + 57563 + 135733 = 350973 ≥ 71129 + 115606 = 186735`，满足 `monitoring.rs:1121-1125` 断言。

结论：桥接队列与流水线的丢弃是**整机文件事件洪峰下的有界队列 / 流水线背压**，按 M2-D 设计如实计入审计；`etw_events_lost=0` 表明 ETW 提供程序侧未报告缓冲丢事件，`decode_failures=0` / `invalid=0` / `sink_errors=0` 表明解码与下游无异常。这些丢弃**不影响目标事件入库**——目标事件已由验收项 5 独立查询确认，幂等与 WAL 重放按确定性 `event_id` 工作（`file_normalize.rs:119-138`；`monitoring.rs:1135-1190`）。`read_write_skipped=135733` 为默认关闭读写时的有意过滤，不计为丢失；`has_loss()` 把真实丢弃视为可观测降级信号，不是静默成功（`file_metrics.rs:91-101`）。

## 6. 明确禁止项合规声明

下列明确禁止项**全部未触碰**，实现只采集元数据（路径 / 对象标识 / 大小标记等）：

| 禁止项 | 合规结论 |
| --- | --- |
| 文件内容读取 | 未触碰：不读取文件字节，`IOSize` 仅为 I/O 传输长度，不作文件大小 |
| 文件上传 | 未触碰：无上传链路 |
| 哈希（sha256）全盘扫描 | 未触碰：`payload.sha256` 始终为 `None`，不计算、不扫描（`event-normalization.md` §2、§6） |
| 勒索处置 / 文件隔离 / 删除与修改阻断 | 未触碰：只观测，不干预 |
| 自有文件系统驱动 | 未触碰：仅用系统 ETW 提供程序，不安装驱动 |
| 网络与 DNS 监控 | 未触碰：`Kernel-File` 提供程序不涉及网络 / DNS |
| 越权访问 | 未触碰：不修改账户、启动类型、ACL、审核策略；以既有 `LocalSystem` 权限运行；详情走白名单脱敏 |

载荷侧佐证：`size` 始终为 `None`、`sha256` 始终为 `None`，`size`/`file_attributes` 恒进入 `completeness`；路径缺失写空串并标记，不构造伪值（`monitoring.rs:949-959`；`event-normalization.md` §2、§6）。禁止项清单见 `architecture-audit.md` §6、§3.10。

## 7. 已知限制与未覆盖项

以下均为如实登记，不视为通过项（详见 `test-report.md` §7）：

1. **整机范围事件洪峰下有背压丢弃**：桥接队列 / 流水线丢弃按 M2-D 已审计（见 §5 样本），非静默成功，目标事件已独立确认入库；`has_loss()` 将其报为降级信号。
2. **非管理员会话未实测**：实现有 `ERROR_ACCESS_DENIED → PermissionDenied` 映射与启动前 `probe.elevated` 告警（`etw.rs:363-383`、`file_collector.rs:130-135`），但本机未做拒绝路径验证；缺权限时端到端走 `SKIP`，不计为通过。
3. **`cmd del` 不产出 `DeletePath`**：走 `SetDelete(18)` disposition，已改用 `DeleteFileW`（`std::fs::remove_file`）验证真实删除（`monitoring.rs:751-754,851-853`）。
4. **`FileObject` 指针复用残余风险**：`Close` 被丢弃时内核可能复用对象指针并串到旧路径，靠 `release` + TTL（120 秒）+ 容量上限（16384）缓解（`file_resolver.rs:14-15`、`file_collector.rs:411-414`）。
5. **其它已登记限制**：内存增量数据未取得；`file_event` 表仍无写入方；`old_raw_path` 当前采集链路不填充；`size`/`file_attributes` 结构性不可得；会话缓冲区为编译期常量；事件 12 映射为 `Open` 而非 `Create`；无专门解码 panic 注入、独立乱序注入、文件详情 API 的 M2 单测与长稳 / 大并发压力测试（`test-report.md` §7）。

## 8. 交付摘要（含 10 要点）

M2 完成 Windows 文件系统事件采集最小闭环：以独立 ETW 会话订阅 `Microsoft-Windows-Kernel-File`，经解码、路径关联、进程归因、标准化进入既有流水线 / WAL / MySQL / API，未新增数据库、驱动或权限配置。全工作区 295 测试通过、0 失败，目标事件经真实操作独立确认入库。

十要点：
1. 开发前审计 10 项全部通过，缺口 G1–G3 最小修补。
2. M2-A~F 六模块均已实现并验证。
3. 提供程序与事件选型来自本机探针实测证据。
4. 独立会话与独立队列，文件洪峰不挤占进程事件。
5. 路径缺失、归因失败显式标记，不伪造字段。
6. 确定性 `event_id` + `INSERT IGNORE` 保证幂等。
7. 读写默认解码层关闭，跳过计入 `read_write_skipped`。
8. 背压丢弃按 M2-D 如实审计，`etw_events_lost=0`。
9. 禁止项全部未触碰，`sha256`/`size` 恒为 `None`。
10. 已知限制如实登记，不阻断交付。

## 9. 签收信息

| 项目 | 内容 |
| --- | --- |
| 验收结论 | 有条件通过 |
| 交付范围 | 阶段 3 / M2：Windows 文件系统事件采集（代码模块 + 7 份文档 + 7 段提交链） |
| 代码基线 | `main`（M1 完成后 `b8eb54b`），提交链 `e31d65f` → `493c282` |
| 测试基线 | 295 通过 / 0 失败（编译 37.5 秒）；M2 端到端 2 用例 18.2 秒 |
| 提交状态 | 7 段提交均已完成，未 Push；受保护 memory 文件未暂存提交 |
| 残余风险 | 见 §7（洪峰背压丢弃、非管理员未实测、`cmd del` 语义、指针复用残余） |
| 签收日期 | 2026-12-11 |
