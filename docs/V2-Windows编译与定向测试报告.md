# AEGIRN V2：Windows x64 编译与定向测试报告

日期：2026-12-24
阶段：Windows x64 编译验证（不新增功能、不重构、不提交 commit、未修改驱动协议）

---

## 一、Windows 环境信息

| 项 | 值 |
|---|---|
| OS | Microsoft Windows 10.0.26300（x64，Windows 11 内核版本） |
| Rust | `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| Cargo | `cargo 1.100.1 (3acc79c0c 2026-11-05)` |
| Host target | `x86_64-pc-windows-msvc`（仅安装该 target） |
| MSVC | Visual Studio 2022（`C:\Program Files\Microsoft Visual Studio\2022`） |
| Windows SDK | `10.0.26100.0`（`C:\Program Files (x86)\Windows Kits\10\Include`） |
| CARGO_HOME | `D:\AEGIRN\data\cargo-home`（离线缓存可用，全部命令使用 `--offline`） |
| 分支 | `main`（未提交 commit） |
| 依赖缓存 | `backend/target/debug/deps` 初始不存在；`cargo check`/`test` 正常编译通过，`Cargo.lock` 仅新增 1 行 `aegirn-defense` 依赖边（app crate 第二轮新增的 workspace 依赖，属必要锁文件同步） |

---

## 二、编译命令、退出码与耗时

| # | 命令 | 退出码 | 耗时 | 结果 |
|---|---|---|---|---|
| 1 | `cargo check --workspace --offline` | 0 | 18s | 通过（warning：workspace `authors` 未使用；defense 2 条 warning） |
| 2 | `cargo check -p aegirn-defense --offline` | 0 | 29s | 通过（修复 `devices` 未使用赋值 warning 后复检 1.55s，仅剩既有 `loaded` 未使用变量 warning） |
| 3 | `cargo check -p aegirn-app-api -p aegirn-collector-windows -p aegirn-app --offline` | 0 | 4s | 通过（app-api 既有 warning 5 条） |
| 4 | `cargo build --release -p aegirn-app --offline` | 0 | 102s | 通过；产物 `backend/target/release/aegirn-service.exe`（39,240,192 bytes） |
| 5 | `cargo check --workspace --offline`（最终复检） | 0 | 6s | 通过 |

说明：Release 构建使用 workspace 既定 `lto = "thin"`，未修改构建配置；未执行 WDK 驱动编译（驱动源码未改动）。

---

## 三、定向测试执行统计

| # | 命令 | 退出码 | 耗时 | 通过 | 失败 | 过滤/忽略 |
|---|---|---|---|---|---|---|
| 1 | `cargo test -p aegirn-defense --lib --offline`（首次） | 101 | 13s | 65 | 2 | 0 |
| 2 | `cargo test -p aegirn-defense --lib --offline`（修正测试期望后） | 0 | 6s | **67** | **0** | 0 |
| 3 | `cargo test -p aegirn-app-api --offline` | 0 | 60s | **123**（单元 81 + 集成 3+1+11+11+5+11） | **0** | 0 |
| 4 | `cargo test -p aegirn-app --lib --offline ransom_bridge` | 0 | 41s | **2** | **0** | 13 filtered |
| 5 | 合计 | — | — | **192** | **0** | — |

覆盖说明：
- defense 67 项：minifilter（消息解析/边界、策略默认放行与前缀边界、决策缓存 TTL/容量、设备路径映射、策略重载失败保留旧策略、策略文件加载）、response（确认策略、低分高风险不执行、幂等重试、手动回滚、失败重试、默认关闭开关）、intel（签名/重放/回滚）、behavior、ransomware（组合信号/诱捕/备份恢复）、wfp（请求校验 + block/unblock 真实 API 或 AccessDenied）、selfprotect、yara、scan、identity、reputation。
- app-api 123 项：含 `security_v2_api`（响应策略/手动动作/威胁事件/行为评估/反勒索在线入口/自保护/WFP 状态）、RBAC、隔离区、风险事件、监控 API 等。
- app 2 项：`ransom_bridge` 文件事件映射（仅变更类事件+路径非空）、Tap 转发与队列满丢弃统计。

### 首次失败的完整原因与处理

1. `minifilter::tests::default_policy_allows_everything_and_prefix_deny_is_boundary_aware`（`minifilter.rs:1120`）
   - 失败：`assertion left == right failed: left: (0,0) right: (1,1)`。
   - 原因：测试直接构造 `MinifilterPolicy` 字面量（前缀为混合大小写）后调用 `decide`，绕过了 `load_policy`/`normalize()` 的小写规范化；生产路径经 `load_policy` 规范化，属**测试构造缺陷**。
   - 修复：测试中调用 `policy.normalize()`（与生产加载路径一致），生产代码未改。
2. `response::tests::below_threshold_high_risk_actions_never_auto_execute_without_confirmation_requirement`（`response.rs:651`）
   - 失败：`assertion left == right failed: left: 2 right: 3`。
   - 原因：测试预期 3 个 `pending_confirmation`，但 `plan` 对 `risk_score=30` 且非勒索的事件按既有规则不生成 `QuarantineFile`（仅 `TerminateProcess` + `BlockNetwork`），属**测试期望错误**。
   - 修复：测试期望改为 2 并断言高风险计划数为 2，生产代码未改。

---

## 四、本轮修改文件及理由

| 文件 | 修改 | 理由 | 验证 |
|---|---|---|---|
| `backend/crates/defense/src/minifilter.rs` | 1) `let mut devices: Vec<(String, String)>;`（去掉初始未使用赋值）；2) 测试中补 `policy.normalize()` | 消除编译 warning；修正测试构造与生产加载不一致 | `cargo check -p aegirn-defense` 通过；`cargo test -p aegirn-defense --lib` 67/67 通过 |
| `backend/crates/defense/src/response.rs` | 修正测试 `pending_confirmation` 期望 3→2 并补充高风险动作数断言 | 测试期望与 `plan` 既有规则（低分非勒索不隔离）不符 | 同上 67/67 通过 |
| `backend/Cargo.lock` | 自动新增 1 行 `aegirn-defense` 依赖边（`aegirn-app`） | 第二轮在 `app/Cargo.toml` 新增 workspace 依赖后首次编译同步 lock，非依赖版本变更 | `cargo check/build --offline` 通过 |

未修改生产逻辑语义；未修改驱动源码/协议；未删除任何失败测试；未降低安全检查或改变 fail-open 语义；未提交 commit。

---

## 五、Git diff 摘要

- 相对 `HEAD`（`10f301e`）累计：`12 files changed, 1453 insertions(+), 60 deletions(-)` + 未跟踪 `backend/crates/app/src/ransom_bridge.rs` 与 `docs/V2-第二/三/四轮…报告.md`（本轮新增 `docs/V2-Windows编译与定向测试报告.md`）。
- 修改文件：`backend/Cargo.lock`、`app-api/src/{defense.rs,security_response.rs,security_threats.rs}`、`app/{Cargo.toml,src/bootstrap.rs,src/lib.rs}`、`collector-windows/src/lib.rs`、`defense/{Cargo.toml,src/intel.rs,src/minifilter.rs,src/response.rs}`。
- 代码审查结论：修改文件非测试代码中无 `unwrap()`/`expect()`/`panic!`/`todo!`；`unwrap_or_else(|poisoned| …)` 均为锁中毒恢复；无新增死代码；`#[cfg(windows)]` 分支编译通过；非 Windows 分支未在本次环境编译（仅有 stub 路径，未验证）；无意外修改。
- 编译 warning：`minifilter.rs` probe 中 `loaded` 未使用（既有代码遗留，未改动以保持范围收敛）；app-api `security_response.rs:863/896`、`security_tools.rs` 既有 warning；workspace `authors` 字段 warning。

---

## 六、验证边界（重要）

| 模块 | 已验证（编译/单测/API 测试） | 未验证（需实机/驱动） |
|---|---|---|
| Minifilter | 消息体解析与长度/Magic/Version 校验、策略前缀边界、路径规范化（设备→DOS、`\??\`、重复分隔符、Unicode 小写）、决策缓存 TTL/容量、策略热加载失败保留旧策略、`QueryDosDeviceW`/`FilterGetMessage`/`FilterReplyMessage`/`CancelIoEx`/`GetOverlappedResult` 编译链接通过 | 真实驱动加载与端口连接；`FilterGetMessage`/`FilterReplyMessage` 实际往返与 `MessageId` 接受；`CancelIoEx` 超时放弃路径；`FLT_FILE_NAME_NORMALIZED` 实际前缀形态；驱动 500ms 超时延迟；拒绝阻断生效与审计日志 |
| 自动响应 | `plan/execute` 确认规则、低分高风险不执行、内存幂等与 result_ref、重试与失败记录、手动回滚、默认 `auto_respond_enabled=false`；API 策略读写、手动动作确认与落库、审计 | worker 后台循环端到端（真实 `threat_event` 消费）、worker 与人工 HTTP 并发交叉、UPSERT 在重复幂等键下的实际 SQL 行为、重启后幂等、真实 terminate/quarantine/block_network 执行 |
| 反勒索 | 文件事件映射（仅 Create/Write/Rename/Delete+非空路径）、Tap 转发与队列满 dropped 计数、Detector 组合信号/合法工具降权/诱捕/备份恢复；`ransom_bridge` 编译链接 | 真实 ETW 文件事件进入桥接、熵基线与 `entropy_jumps` 实际触发、30s prune 实际运行、`resolve_image_path` 进程归因、桥接落库 `threat_event`、队列满告警日志、大文件/头部采样盲区实测 |
| WFP | 请求校验单测；`wfp_block_and_unblock_real_api_or_access_denied` 通过（可能走 `AccessDenied` 分支，无法从输出区分） | IPv4 字节序实际过滤命中、IPv6 阻断缺口（无 `remote_ip` 仅 V4 层）、动态会话过滤器清理、管理员/SYSTEM 下的真实阻断 |

**编译通过不等于驱动可加载；单元测试通过不等于内核阻断有效；API 测试通过不等于实时 ETW 链路有效。**

---

## 七、未解决问题（沿用前三轮记录）

1. 自动响应：执行成功但落库前崩溃的 at-least-once 窗口；多进程共享 DB 无跨进程互斥。
2. Minifilter：默认策略全部放行（设计保留，需配置 `minifilter_policy.json`）；策略热加载在接收循环内同步读文件；Unicode 折叠与 Windows ordinal case folding 仍可能有差异；`PRE_WRITE/PRE_SET_INFO` 仅计数未入反勒索。
3. 反勒索：队列满仍可能丢失样本（有计数+限速告警）；2s PID 缓存窗口与按 PID 聚合窗口存在复用误归因；仅采样文件头 256 KiB 且 >64 MiB 跳过（大文件/头部保留型勒索存在盲区）；同 PID/同名/30s 桶去重可能合并不同攻击；桥接指标未暴露到 HTTP 状态接口。
4. WFP：无 `remote_ip` 时仅建 V4 过滤器（IPv6 缺口）；IPv4 字节序待实机确认。
5. 其他：`behavior_toggle` 版本隔离与 `IntelStore.rollback` 防重放已修改但无专门新增测试断言（现有测试通过）；前端/配置模板未暴露 `auto_respond_enabled` 与 `minifilter_policy.json`。

---

## 八、是否具备进入 Windows 实机功能验证的条件

**具备。** workspace `cargo check`、关键 crate 单独 check、Release 构建（`aegirn-service.exe`）均通过；defense/app-api/app 定向测试 192 项全部通过（其中 2 项为测试期望修正后通过，生产代码未放宽）。可进入 Windows 实机验证：驱动加载与用户态接收/阻断、ETW→反勒索→自动响应端到端、WFP 过滤、服务重启幂等与资源清理。实机验证前需注意驱动为 WDK 独立构建（本轮未编译驱动），且管理员/SYSTEM 权限、测试签名环境需就绪。

---

## 九、机器可读摘要

```json
{
  "phase": "windows_x64_compile_and_targeted_tests",
  "date": "2026-12-24",
  "environment": {
    "os": "Windows 10.0.26300 x64",
    "rustc": "1.100.1",
    "cargo": "1.100.1",
    "host": "x86_64-pc-windows-msvc",
    "msvc": "VS2022",
    "windows_sdk": "10.0.26100.0",
    "offline": true,
    "branch": "main",
    "git_commit": null
  },
  "commands": [
    {"cmd": "cargo check --workspace --offline", "exit": 0, "seconds": 18},
    {"cmd": "cargo check -p aegirn-defense --offline", "exit": 0, "seconds": 29},
    {"cmd": "cargo check -p aegirn-app-api -p aegirn-collector-windows -p aegirn-app --offline", "exit": 0, "seconds": 4},
    {"cmd": "cargo build --release -p aegirn-app --offline", "exit": 0, "seconds": 102, "artifact": "backend/target/release/aegirn-service.exe"},
    {"cmd": "cargo check --workspace --offline (final)", "exit": 0, "seconds": 6},
    {"cmd": "cargo test -p aegirn-defense --lib --offline (first)", "exit": 101, "seconds": 13, "passed": 65, "failed": 2},
    {"cmd": "cargo test -p aegirn-defense --lib --offline (after test fixes)", "exit": 0, "seconds": 6, "passed": 67, "failed": 0},
    {"cmd": "cargo test -p aegirn-app-api --offline", "exit": 0, "seconds": 60, "passed": 123, "failed": 0},
    {"cmd": "cargo test -p aegirn-app --lib --offline ransom_bridge", "exit": 0, "seconds": 41, "passed": 2, "failed": 0, "filtered": 13}
  ],
  "test_totals": {"passed": 192, "failed": 0},
  "failures_fixed": [
    "minifilter policy test did not normalize literal policy entries (test bug)",
    "response test expected 3 pending_confirmation but QuarantineFile not planned for score 30 non-ransomware (test expectation bug)"
  ],
  "files_changed_this_phase": [
    "backend/crates/defense/src/minifilter.rs",
    "backend/crates/defense/src/response.rs",
    "backend/Cargo.lock"
  ],
  "verification_boundaries": {
    "minifilter": "compile+unit only; real driver port/IO/cancel/device-path/block unverified",
    "auto_response": "unit+API only; worker end-to-end/concurrency/restart/real actions unverified",
    "ransom_bridge": "mapping/tap unit only; real ETW->detector->ThreatEvent unverified",
    "wfp": "validation+block/unblock test passed (may be AccessDenied branch); IPv4 byte order and IPv6 gap unverified"
  },
  "ready_for_windows_functional_verification": true,
  "report": "docs/V2-Windows编译与定向测试报告.md"
}
```
