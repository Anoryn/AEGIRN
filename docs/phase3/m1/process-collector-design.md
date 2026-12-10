# 阶段 3 / M1-B：Windows 进程事件采集器设计

日期：2026-12-10
范围：`usp-collector-core`（平台无关）+ `usp-collector-windows`（Win32/ETW）
目标：真实采集本机进程**创建**与**退出**事件，不使用轮询、不引入驱动、不做注入。

## 1. 采集方式选型

| 候选 | 评估 | 结论 |
| --- | --- | --- |
| **ETW 实时会话 + `Microsoft-Windows-Kernel-Process`** | 事件驱动、无轮询、无驱动、提供 ProcessStart/ProcessStop 及创建/退出时间、退出码、会话 ID、映像名 | **采用** |
| NT Kernel Logger（`StartTrace` + `EVENT_TRACE_FLAG_PROCESS`） | 全系统仅允许一个实例，需抢占系统级单例，与其它工具冲突 | 不采用 |
| `Win32_ProcessStartTrace` / WMI | 依赖 COM/WMI 服务，本质是事件订阅但语义弱于 ETW，且无法取得退出码与创建时间精度 | 不采用 |
| `EnumProcesses` 轮询 | 明确禁止轮询作为主要机制；会丢短命进程 | 不采用 |
| 内核驱动 / 回调 | 明确禁止 | 不采用 |
| 安全审计事件 4688 | 需修改系统审核策略（系统级配置变更），违背"不得擅自修改系统级权限配置" | 不采用 |

## 2. 会话与会话参数

| 参数 | 值 | 说明 |
| --- | --- | --- |
| 会话名 | `USP-ProcessCollector`（可配置） | 私有实时会话 |
| `LogFileMode` | `EVENT_TRACE_REAL_TIME_MODE` | 实时消费，不落 ETL |
| `Wnode.ClientContext` | `2` | 事件时间戳为系统时间（FILETIME，UTC） |
| `BufferSize` / `MinimumBuffers` / `MaximumBuffers` | 64KB / 16 / 64 | 有界缓冲 |
| `FlushTimer` | 1 秒 | 降低事件可见延迟 |
| 提供程序 | `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` | `Microsoft-Windows-Kernel-Process` |
| 关键字 | `0x10`（Process） | 仅进程事件 |
| 级别 | `4`（Information） | ProcessStart/Stop 的发布级别 |
| 事件 ID | `1` = ProcessStart，`2` = ProcessStop | 其余 ID 直接忽略 |

生命周期：

```
启动：清理同名残留会话（若存在）→ StartTraceW → EnableTraceEx2 → OpenTraceW → ProcessTrace（独立线程）
停止：CloseTrace（唤醒 ProcessTrace）→ ControlTraceW(STOP, 会话句柄) → join 消费线程 → 校验会话已删除
兜底：Drop 实现重复上述停止流程；启动任一步失败都会先停止已创建的会话再返回错误
```

`StartTraceW` 返回 `ERROR_ALREADY_EXISTS(183)` 时，先按名字停止旧会话并重试一次，
避免上次异常退出留下孤儿会话；停止后额外用 `ControlTraceW(QUERY)` 断言会话确实不存在。

## 3. 线程模型与队列

```
ETW 回调线程（ProcessTrace）          分发任务（tokio task）              流水线
──────────────────────────────        ─────────────────────────────      ─────────────
TDH 解码 → try_send(有界)  ────────→  实例追踪 → 标准化(M1-C)  ────────→  EventProducer(有界)
   │ 满则丢弃+计数                        │ 背压结果逐条记账
   └ 绝不阻塞、绝不 panic 越过 FFI         └ 单线程按到达顺序处理（保证 start→exit 顺序）
```

- 回调侧只做解码与 `try_send`，队列容量 `collector.bridge_capacity`（默认 8192）。
- 队列满时丢弃并计入 `bridge_dropped`，**不阻塞回调**（阻塞会导致 ETW 丢缓冲）。
- 分发任务严格按到达顺序处理，PID 上的创建/退出天然有序。
- 流水线侧的丢弃/保护失败由 `EventProducer::send` 的 `SendOutcome` 显式记账
  （`pipeline_dropped` / `pipeline_protection_failed` / `pipeline_closed`），不虚报成功。

## 4. 字段映射（实测，非文档推测）

实测环境：Windows 本机，会话启动后触发 `cmd.exe /c echo`，ETW 回调在**首次**遇到每个事件 ID 时
输出一次真实属性表（`tracing` INFO 级，代码位置 `session.rs`）。

`ProcessStart`（ID 1，version 4）实际载荷字段：

```
ProcessID:8  ProcessSequenceNumber:10  CreateTime:17  ParentProcessID:8
ParentProcessSequenceNumber:10  SessionID:8  Flags:8  ProcessTokenElevationType:8
ProcessTokenIsElevated:8  MandatoryLabel:19  ImageName:1  ImageChecksum:8
TimeDateStamp:8  PackageFullName:1  PackageRelativeAppId:1  SecurityMitigations:8
```

`ProcessStop`（ID 2，version 2）实际载荷字段：

```
ProcessID:8  ProcessSequenceNumber:10  CreateTime:17  ExitTime:17  ExitCode:8
TokenElevationType:8  HandleCount:8  CommitCharge:10  CommitPeak:10  CPUCycleCount:10
ReadOperationCount:8  WriteOperationCount:8  ReadTransferKiloBytes:8
WriteTransferKiloBytes:8  HardFaultCount:8  ImageName:2
```

（数字为 TDH **InType**：1=UnicodeString、2=AnsiString、8=UInt32、10=UInt64、17=FileTime、19=SID。）

| 要求字段 | 实际来源 | 本机实测 |
| --- | --- | --- |
| PID | `ProcessID` | 有 |
| 父 PID | `ParentProcessID`（仅 Start 事件提供） | 有 |
| 进程名称 | 解析路径最后一段 | 有（`cmd.exe` / `conhost.exe`） |
| 可执行文件路径 | `QueryFullProcessImageNameW`（按创建时间校验 PID 复用）→ 失败时 NT 设备路径经 `QueryDosDeviceW` 映射为盘符 | 有（`C:\Windows\System32\cmd.exe`） |
| 创建时间 | `CreateTime`（FILETIME） | 有 |
| 用户 / 安全主体 | 载荷无 SID 时用进程令牌只读查询（`OpenProcess(QUERY_LIMITED_INFORMATION)` + `TokenUser`）；账户名由 `LookupAccountSidW` 解析 | 部分（长生命周期进程成功，秒级短命进程存在竞态 → 标记缺失） |
| 会话 ID | `SessionID`（仅 Start 事件提供） | 有 |
| 命令行 | 载荷不含该字段 | **不可得**，显式标记 `command_line` 缺失（详见 §8） |
| 采集时间 | `ingest_time`（标准化阶段写入） | 有 |
| 事件来源 | 固定 `etw.kernel_process` | 有 |
| 退出时间 | `ExitTime`（FILETIME，与记录时间偏差 > 120 秒视为不可信） | 有 |
| 退出状态/退出码 | `ExitCode` | 有（实测 `0`） |

## 5. 缺失标记语义

`ProcessPayload.completeness` 是**稳定标识**数组，只列举"最终事件中确实不可用"的字段：

| 标识 | 含义 |
| --- | --- |
| `parent_pid` | 提供程序未给出父 PID（ProcessStop 不提供） |
| `image_path` | 无法解析出可信的绝对路径 |
| `process_name` | 无法从路径或映像名推导进程名 |
| `command_line` | 提供程序不含命令行 |
| `user_sid` / `user_name` | 无 SID 或账户名解析失败 |
| `session_id` | 提供程序未给出会话 ID |
| `exit_status` / `exit_time` | 退出码/退出时间缺失或不可信 |
| `create_time` | 创建时间缺失或不可信（超出可信窗口） |
| `parent_instance_id` | 父进程实例未被追踪（采集器启动前已在运行） |
| `instance_match` | 退出事件未能匹配到创建事件 |

缺失即缺失：不使用 `0`、`""`、`"unknown"` 之类的占位值伪装数据。

## 6. 实例标识与 PID 复用

- `InstanceId = UUIDv5(固定命名空间, "usp/process-instance/{device}/{pid}/{create_micros}")`：
  确定性、可重复投递、与 PID 复用天然区分。
- `InstanceTracker` 维护 `pid → LiveInstance`（含实例标识、创建时间、进程名、路径、父实例），
  容量受 `collector.max_tracked_instances` 限制（默认 10 万），超限按插入顺序淘汰并计数。
- 退出事件按 PID 命中存活实例，并用载荷创建时间校验（容差 2 秒）：
  - 一致 → 关联同一实例；
  - 不一致 → 判定为 PID 复用或事件丢失，派生独立实例标识并标记 `instance_match` 缺失；
  - 无存活实例 → 生成"退出专用"实例标识（同一 PID + 创建时间仍可确定），计入 `unmatched_exits`。
- 同一 PID 出现新创建事件而旧实例未退出 → 计入 `missed_exits`（表示丢失了退出事件），不静默覆盖。

## 7. 异常处理

| 场景 | 处理 |
| --- | --- |
| TDH 解码失败（无 schema/字段越界/types 不符） | 计 `decode_failures`，丢弃该事件，采集继续 |
| 回调内 panic | `catch_unwind` 隔离，计 `decode_failures`，不让 panic 越过 FFI |
| 桥接队列满 | 丢弃 + `bridge_dropped`，不阻塞回调 |
| ETW 缓冲丢失 | `BufferCallback` 读取 `EventsLost`，`fetch_max` 记录 `etw_events_lost` |
| 流水线背压丢弃 / 保护失败 / 关闭 | 分别计入 `pipeline_dropped` / `pipeline_protection_failed` / `pipeline_closed` |
| 会话启动失败（权限/占用） | 停止已创建资源并返回 `E_PERMISSION` / `E_WINDOWS`，状态置 `failed` |
| 会话停止失败 | 返回错误并在 `Drop` 中再次尝试；健康状态转为 `unhealthy` |

## 8. 已知限制（如实记录）

1. **命令行不可得**：本机 Kernel-Process v4 载荷不含 `CommandLine`。获取命令行需要读取目标进程
   PEB（跨进程内存读取），属侵入式手段，明确禁止。因此命令行恒为 `None` 并标记缺失。
2. **用户主体存在竞态**：载荷未提供 SID，只能通过进程令牌查询；秒级短命进程可能在查询前已退出，
   表现为 `user_sid`/`user_name` 缺失。该行为已实测（同批 `cmd.exe` 缺失、`conhost.exe` 成功）。
3. **会话启动时的 rundown**：ETW 会在会话启用时对已运行进程补发 ProcessStart（真实创建时间早于
   会话启动）。这些事件是真实事实，按原样保留；其 `event_time` 为真实创建时间，可据此识别。
4. **退出事件字段较少**：`ProcessStop` 不提供父 PID 与会话 ID；这些字段由实例追踪缓存在 M1-C 补齐，
   缓存缺失时保留缺失标记。
5. **缓冲区溢出仅可观测不可恢复**：`etw_events_lost` 反映提供程序侧丢失，丢失的事件无法补齐。

## 9. 权限要求

- 创建 ETW 会话并使能 Kernel-Process 需要**管理员**或 `LocalSystem`；
  服务账户已是 `LocalSystem`（阶段 2.5 实测），开发会话实测已提升。
- 拒绝时错误为 `E_PERMISSION`，消息明确指向 `StartTraceW`/`EnableTraceEx2` 的
  `ERROR_ACCESS_DENIED`，不含敏感信息。
- 未修改服务账户、未修改系统审核策略、未安装任何驱动。

## 10. 修改文件

| 文件 | 变更 |
| --- | --- |
| `backend/Cargo.toml` | `uuid` 增加 `v5`；`windows-sys` 增加 ETW/TDH/Threading/Security/FileSystem/Globalization 特性 |
| `crates/collector-core/Cargo.toml` | 新增依赖 |
| `crates/collector-core/src/{lib,event,instance,bridge,sink,metrics,config}.rs` | 新增平台无关核心 |
| `crates/collector-windows/Cargo.toml` | 新增依赖 |
| `crates/collector-windows/src/{lib,constants,time,identity,paths,tdh,session,collector,unsupported}.rs` | 新增 Win32 采集实现 |
| `crates/collector-windows/examples/etw_probe.rs` | 手工验证工具（真实采集打印） |

## 11. 测试

```
cargo test -p usp-collector-core -p usp-collector-windows
```

结果：`usp-collector-core` 20 通过 / 0 失败；`usp-collector-windows` 15 通过 / 0 失败。

覆盖要点：时间截断与 FILETIME 转换、可信窗口、实例标识确定性、PID 复用两实例、创建/退出关联、
未匹配退出、重复创建、容量淘汰、父实例解析、有界桥接、背压记账、SID 与令牌查询、路径映射、
TDH 属性表布局、回调不 panic 假定、真实探针运行。

真实采集验证（管理员会话）：

```
cargo run -p usp-collector-windows --example etw_probe
```

实测输出（节选）：3 个 `cmd.exe` 子进程各产生 1 条 start + 1 条 exit，`instance_id` 一一对应，
`image_path=C:\Windows\System32\cmd.exe`、`exit=Some(0)`；`metrics` 为
`decoded=10 submitted=10 etw_lost=0 bridge_dropped=0`，追踪表在全部退出后归零。
