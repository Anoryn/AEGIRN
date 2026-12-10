# 阶段 3 / M1：最终验收报告

日期：2026-12-10
基线：`main` @ `b7f51c2`（阶段 2.5 完成后）
范围：M1-A 架构审计 → M1-F 测试验收，Windows 进程创建/退出事件真实采集最小闭环
结论：**M1 完成**（4 项验证受环境限制未执行，已如实标注，不阻断进入下一模块）

## 1. 交付判定

| 模块 | 状态 | 依据 |
| --- | --- | --- |
| M1-A 架构与能力审计 | 完成 | `architecture-audit.md`；4 项缺口以最小增量处理，无重构 |
| M1-B 进程事件采集器 | 完成 | ETW 实时会话 + TDH 解码；实机捕获创建/退出事件 |
| M1-C 标准化与 Pipeline 接入 | 完成 | 复用 `UnifiedEvent`/`ProcessPayload`；确定性事件 ID；只经既有流水线 |
| M1-D 服务生命周期集成 | 完成 | SCM 启停实测；ETW 会话无残留；重启恢复 |
| M1-E API 与可验证查询 | 完成 | 复用 `/api/v1/events`，新增 `pid`/`action` 与详情完整性 |
| M1-F 测试与验收 | 完成（4 项未执行） | 233 项后端测试 + 12 项集成验收逐条记录 |

## 2. 验收标准逐项

| 验收标准 | 结果 | 证据 |
| --- | --- | --- |
| 创建事件能够真实采集 | 通过 | 服务运行期间 `PID 26980` 的 `action=start`，`event_time` 为进程创建时间 |
| 退出事件能够真实采集 | 通过 | 同 PID 的 `action=exit`，`exit_status=0` |
| InstanceId 正确区分进程实例 | 通过 | 同一实例两条事件共享 `656e671b-…`；不同进程实例标识不同；PID 复用用例覆盖 |
| 事件进入现有 Pipeline | 通过 | `queue received=375 enqueued=375 consumed=375 dropped=0 protection_failures=0` |
| WAL 与 MySQL 持久化 | 通过 | `var\wal\wal-…05.seg`（56,555 B）；`batch_writer.event_persisted` 增长；API 查到行 |
| API 能查询真实事件 | 通过 | `/api/v1/events?pid=26980` 返回 2 行；详情含 `exit_status`/`completeness` |
| 服务重启后恢复采集 | 通过 | SCM 重启后 PID 32612 仍被捕获；自动化用例内重启同样通过 |
| 不影响阶段 1/2/2.5 既有功能 | 通过 | 全量 233 测试通过；健康/监控/查询/认证接口正常；前端 29 通过 |

## 3. 架构与实现要点

```
ETW（Microsoft-Windows-Kernel-Process, keyword 0x10）
  → 回调线程：TDH 按属性名解码（不依赖二进制布局）
  → 有界桥接队列（默认 8192，满则丢弃并计数，绝不阻塞回调）
  → 分发任务（单线程按序）：InstanceTracker（PID + 创建时间 → 确定性 InstanceId）
  → 标准化：UnifiedEvent + ProcessPayload（复用）+ 确定性 event_id + 进程谱系 correlation_id
  → 既有 Pipeline（Filter → Normalize → Dedup → 有界队列，背压结果逐条记账）
  → 既有 WalSink → BatchSink → MySQL（INSERT IGNORE 幂等）
  → 既有 /api/v1/events 查询
```

新增 crate：`usp-collector-core`（平台无关）、`usp-collector-windows`（Win32/ETW）。
未新增数据库、中间件、驱动或系统级权限配置；未修改服务账户与 ACL。

## 4. 事件字段（实测）

创建事件：`pid`、`parent_pid`、`process_name`、`image_path`（真实绝对路径）、
`event_time`（进程创建时间）、`user_sid`/`user_name`（载荷无 SID 时经进程令牌只读查询）、
`session_id`、`ingest_time`（采集时间）、`source=etw.kernel_process`、`completeness`。

退出事件：`pid`、`process_name`（缓存补齐）、`event_time`（`ExitTime`）、`exit_status`（`ExitCode`）、
`ingest_time`、`source`、`completeness`。

无法获取的字段一律 `None`/空串并进入 `completeness`（本机实测：`command_line` 恒缺失，
因为 Kernel-Process v4 不提供且读取 PEB 属禁止的侵入式手段）。

## 5. API

| 方法 | 路径 | 权限 | 变更 |
| --- | --- | --- | --- |
| GET | `/api/v1/events` | `ReadEvents` | 新增可选 `pid`、`action`（`start`/`exit`）过滤 |
| GET | `/api/v1/events/{event_id}?event_time=` | `ReadEvents` | payload 白名单新增 `session_id`、`exit_status`、`completeness` |

未新增端点；错误码沿用 `E_INVALID_INPUT` / `E_DATABASE` / `E_QUERY_TIMEOUT` / `E_EVENT_NOT_FOUND`；
无新增审计要求（只读查询，沿用既有认证与请求关联 ID）。

## 6. 修改文件

| 文件 | 变更 |
| --- | --- |
| `backend/Cargo.toml` | `uuid` 增加 `v5`；`windows-sys` 增加 ETW/TDH/Threading/Security/FileSystem/Globalization 特性 |
| `crates/collector-core/**` | 新增：事件模型、实例追踪、桥接队列、指标、标准化、流水线接收器、配置 |
| `crates/collector-windows/**` | 新增：ETW 会话、TDH 解码、路径/身份解析、时间转换、采集器编排、探针示例 |
| `crates/event-model/src/{payloads,lib}.rs` | `ProcessPayload` 可选字段、`ProcessCollectorMetadata`、导出 |
| `crates/config/src/{model,device,lib}.rs` | `collector` 配置段、设备标识持久化 |
| `crates/app/src/{bootstrap,monitoring}.rs` | 采集器生命周期、健康刷新、`RuntimeMonitor::producer()`、端到端测试 |
| `crates/app-api/src/{events,event_detail,routes}.rs` | `pid`/`action` 过滤、详情白名单、构建标识 `phase3-m1` |
| `crates/storage/src/repositories/event_repo.rs` | `payload_pid`/`process_action` 过滤、摘要回落、标识访问器 |
| `backend/config/default.json` | 登记 `collector` 配置段 |
| `docs/phase3/m1/*.md` | 7 份模块文档（本报告为其一） |

## 7. 测试命令与真实结果

```powershell
$env:USP_M9_DATABASE_URL = $env:USP_DATABASE_URL
cargo check --workspace --all-targets     # 通过，0 warning / 0 error
cargo test --workspace                    # 233 通过 / 0 失败
npm test; npm run build                   # 29 通过 / 2 跳过；构建通过
```

真实采集探针：`cargo run -p usp-collector-windows --example etw_probe`
服务级：`Start-Service USPCoreService` + `logman query -ets` + `/api/v1/health` + `/api/v1/events`。

## 8. 性能观察

| 指标 | 实测 |
| --- | --- |
| 采集→标准化延迟 | 1.28–1.35 s（ETW `FlushTimer=1s` 固有下限） |
| 流水线入队延迟 | p50 0 µs / p99 3 µs |
| 30 进程突发 | 82 事件、0 丢弃、0 ETW 丢失、队列归零 |
| API 查询 100 行 / PID 过滤 | 72.2 ms / 3.6 ms |
| 服务资源 | 工作集 23.8 MB、33 线程、CPU 0.9 s（约 3 分钟） |
| WAL | 56,555 B 单段（375 事件） |

## 9. 权限要求

- ETW 会话与 Kernel-Process 使能需管理员或 `LocalSystem`；服务账户已是 `LocalSystem`，
  实测 `elevated=true`，会话建立成功；
- 进程令牌/路径查询使用 `PROCESS_QUERY_LIMITED_INFORMATION`（只读，无注入）；
- 未修改服务账户、启动类型、ACL 或系统审核策略；未安装驱动。

## 10. 已知问题（不阻断 M1）

| # | 问题 | 影响 | 处置 |
| --- | --- | --- | --- |
| 1 | `command_line` 恒不可得（Kernel-Process v4 无该字段） | 命令行上下文缺失 | 显式标记 `command_line`；后续如需，须单独评审合法采集手段 |
| 2 | 用户主体存在竞态（短命进程令牌查询失败） | 个别事件缺 `user_sid`/`user_name` | 标记缺失；实测长生命周期进程成功 |
| 3 | `process_instance` 表仍无写入方 | 进程详情页无法直接取实例行 | 属详情/关联模块职责，本模块不新增第二写入链路 |
| 4 | 会话启动时 rundown 事件使事件量短时上升 | 启动瞬间事件条数增多（均为真实历史进程创建事实） | 事件时间即真实创建时间，可识别；已记录 |
| 5 | PID/动作过滤走 JSON 提取，无专用索引 | 大时间窗口下查询变慢 | 现有 7 天窗口内实测 3.6 ms；如需扩展再评估生成列索引 |
| 6 | 4 项验证未执行（权限拒绝实测、ETW 溢出、跨日轮转、中文路径 ANSI 解码） | 覆盖度缺口 | 已在 `test-report.md` 标注"未执行" |

阶段 2.5 遗留问题（Token DPAPI、数据根目录仍在系统盘、磁盘耗尽、跨日 WAL 轮转、
`System32\var` 旧 WAL）**未处置**，本模块默认范围外，继续登记。

## 11. Git 记录

| 顺序 | Commit | 说明 |
| --- | --- | --- |
| 1 | `1eef932` | docs(phase3-m1): audit architecture and reusable capabilities |
| 2 | `5113426` | feat(collector): capture real Windows process start/exit events over ETW |
| 3 | `2e6308c` | feat(collector): normalize process events into the existing pipeline |
| 4 | `a6f2030` | feat(app): manage the process collector inside the service lifecycle |
| 5 | `9706870` | fix(collector): log the capture capability probe at startup |
| 6 | `5ab253e` | feat(api): expose pid/action filters and completeness for process events |
| 7 | `0787dca` | test(phase3-m1): verify real process capture end to end and record results |
| 8 | 本报告提交 | docs(phase3-m1): final acceptance report（Hash 见 `git log`，无法自引用） |

未执行 `git push`；`.workbuddy/memory/2026-12-10.md` 始终未暂存、未提交、未修改内容。

## 12. 需要用户决策

1. **命令行采集**：是否需要以其它合法手段（例如经批准的 ETW 提供程序或审计策略）补齐
   `command_line`？涉及系统配置变更，需明确授权。
2. **`process_instance` 表写入**：是否在下一模块引入（经流水线之外的第二个存储写入方需评审）
   或改为查询期从事件推导。
3. **`collector.required`**：生产部署是否改为 `true`（采集失败即服务启动失败）。

## 13. 下一步建议

阶段 3 下一模块：**M2 文件系统事件采集（ETW `Microsoft-Windows-Kernel-File`）**。
理由：与 M1 共用同一会话管理/解码/标准化骨架，可复用度最高，且能立即把
`(parent_instance_id, process_instance_id)` 关联用于文件行为归因；
不建议先做网络/DNS（需额外内核事件与连接归因，复杂度更高）。
