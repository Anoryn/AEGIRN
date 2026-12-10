# 阶段 2.5 · 服务账户与目录权限（M2）

日期：2026-12-10
对象：`USPCoreService`（LocalSystem）+ 数据目录 `C:\ProgramData\Unified Security Platform`

## 1. 服务账户

| 项目 | 值 | 获取方式 |
| --- | --- | --- |
| 服务名 | `USPCoreService` | `Get-CimInstance Win32_Service` |
| 运行账户 | `LocalSystem`（`NT AUTHORITY\SYSTEM`，SID `S-1-5-18`） | 同上 `StartName` |
| 启动类型 | `Auto` | 同上 `StartMode` |
| 二进制 | `D:\Unified Security Platform\backend\target\debug\usp-service.exe` | 同上 `PathName` |
| 部署版本 | `phase2-m9`（阶段 2.5 构建，SHA256 `CCA965DF…DDB71A2`） | `/api/v1/version` |

未修改服务账户、未更改服务启动类型、未触碰其它 Windows 服务。

## 2. 目录与 ACL

数据根目录由 M1 的规则解析为 `C:\ProgramData\Unified Security Platform`（服务模式默认值）。

ACL（`icacls` 实测，使用 SID 授权以避免本地化名称差异）：

```
C:\ProgramData\Unified Security Platform
  NT AUTHORITY\SYSTEM:(OI)(CI)(F)
  BUILTIN\Administrators:(OI)(CI)(F)
  BUILTIN\Users:(OI)(CI)(RX)
```

子目录（`var`、`var\wal`、`var\log`）为继承项 `(I)`，实测：

```
C:\ProgramData\Unified Security Platform\var\wal
  BUILTIN\Users:(I)(OI)(CI)(RX)
  BUILTIN\Administrators:(I)(OI)(CI)(F)
  NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
```

设计要点：

1. `/inheritance:r` 移除 `ProgramData` 的继承项，避免普通用户通过默认继承获得写权限；
2. `Users` 仅 `RX`（读与遍历），**无写、无删除、无修改权限**；
3. 服务以 `SYSTEM` 运行，具备 `F`（完全控制），满足创建、追加、轮转、回收的需要；
4. 管理员保留 `F` 以便运维与回滚；
5. 未使用 `Everyone`，未授予 `Network Service`/`IIS_IUSRS` 等无关主体。

复现脚本：`scripts/phase2.5/set-data-dir-acl.ps1`（幂等，可重复执行）。

## 3. 读写与轮转验证

| 验证项 | 结果 | 证据 |
| --- | --- | --- |
| 服务创建 WAL 目录 | 通过 | 启动后生成 `var\wal\.wal.lock` 与 `wal-00000000000000000001.seg` |
| 服务追加 WAL | 通过 | 段文件由 WalManager 创建并刷盘，启动日志 `wal opened … replay=0` |
| 服务轮转 WAL | 通过（测试覆盖） | `wal::manager::tests::rotation_creates_new_segments` 通过；运行态未产生足够事件触发轮转，见 M3 |
| 服务写日志 | 通过 | `var\log\usp-service.log.2026-12-10` 含启动序列与审计条目 |
| 日志按天轮转 | 未执行（需跨日） | 使用 `tracing_appender::rolling::daily`，见 M3 说明 |
| 服务重启后权限仍有效 | 通过 | 22:23 与 22:33 两次重启后均正常写入新目录 |
| 普通用户写入被拒绝 | 未直接执行 | 当前会话为管理员，无法构造等价的非管理员令牌；以 ACL 与继承分析替代，见第 4 节 |
| 权限不足时报错明确 | 通过 | 预检失败返回 `E_CONFIG` 并带绝对路径（单测 `preflight_fails_when_parent_is_a_file`、`preflight_rejects_relative_paths`） |

## 4. 权限边界说明与限制

- 普通用户理论上可通过 `Users:(RX)` 读取目录列表与文件内容。日志含审计条目（路径、状态码、request_id），不含令牌或数据库凭据；WAL 段含事件载荷，属敏感数据，当前对普通用户可读是已知取舍。如需进一步收紧，可将 `Users` 降为无权限（仅 `SYSTEM` + `Administrators`），代价是运维需提权查看。
- 未能以非管理员令牌实测“写入被拒绝”，因为当前环境只有一个可用管理员交互会话；这一项以 ACL 语义与继承被切断作为证据，属于**验证方式限制**，不应视为已实测。
- 未修改系统级账户（`LocalSystem` 本身）、未修改其它服务的 DACL。

## 5. 回滚

- ACL 回滚：`icacls "C:\ProgramData\Unified Security Platform" /inheritance:e` 恢复继承，或直接删除该目录（仅在确认无 WAL 数据后）。
- 权限问题不影响数据库：数据目录仅承载 WAL 与日志，回滚不影响 `security_event`。
