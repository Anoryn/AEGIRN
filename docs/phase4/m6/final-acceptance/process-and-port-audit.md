# 进程与端口核查

核查时间：2026-12-12 19:13 ~ 19:20（GMT+8）
方法：不按进程名判定，结合 PID、可执行文件绝对路径、父进程、启动时间、服务注册、端点行为交叉验证。

---

## 1. 端口

| 端口 | 状态 | 说明 |
| --- | --- | --- |
| 18787 | **无监听** | 本轮全部隔离实例均已停止 |
| 8787 | 127.0.0.1:8787 监听中 | 由 PID 7632 持有，正式服务 |

---

## 2. 进程身份

```
PID 7632
├─ 名称        usp-service.exe
├─ 可执行路径  D:\Unified Security Platform\backend\target\debug\usp-service.exe
├─ 父进程      PID 1620 = services.exe（服务控制管理器）
├─ 启动时间    2026-12-12 17:15:09
└─ 命令行      "D:\Unified Security Platform\backend\target\debug\usp-service.exe"
```

服务注册交叉验证：

```
Name        : USPCoreService
Status      : Running
StartType   : Automatic
ProcessId   : 7632
PathName    : "D:\Unified Security Platform\backend\target\debug\usp-service.exe"
```

三项独立信息（进程父级、服务注册的 ProcessId、端口持有者）全部指向同一 PID，
可确认 **PID 7632 是用户既有的正式服务，不是本轮启动的任何测试实例**。
本轮未对其执行任何 stop/kill/restart 操作。

**残留检查**：`Get-CimInstance Win32_Process -Filter "Name='usp-service.exe'"`
仅返回 1 个进程（7632），无其他同类进程；`usp-app.exe` 进程数为 0。

---

## 3. 可执行文件与运行镜像的时间差

| 项 | 值 |
| --- | --- |
| 磁盘文件 LastWrite | 2026-12-12 **19:09:26** |
| 磁盘文件 Size | 15,785,472 |
| 进程启动 | 2026-12-12 **17:15:09** |

最新一次 `cargo build -p usp-app` 在本轮 19:09 完成，磁盘产物随之更新，
而进程仍在运行 17:15 加载的镜像。

### 3.1 运行镜像版本的判定

单靠时间戳不足以结论，因此用端点行为做独立判定：

```
GET http://127.0.0.1:8787/api/v1/correlation/timeline?entity=ip&entity_id=1.1.1.1
Authorization: Bearer <admin token>
→ 403
```

推理链：

1. 服务端角色固定为 `Role::Administrator`（`bootstrap.rs:145`）。
2. M6 已为 Administrator 授予 `ReadCorrelation`。
3. 中间件逻辑：`required_permission(path)` 返回 `None` 时同样返回 403
   （`middleware.rs:65-74`）。
4. 因此 403 表示"该路径没有权限映射" → 运行镜像**不含 M6 路由注册**。

补充证据：磁盘二进制包含路由字符串 `correlation/timeline`（字符串检索命中 1 次），
说明磁盘是 M6 构建，运行镜像是旧构建。

### 3.2 影响与处置

- 影响：M6 关联端点当前**不可用**（8787 上），重启服务后生效。
- 风险：若服务因崩溃或重启被 SCM 拉起，会静默切换到 M6 构建，行为与当前不一致。
- 处置：**本轮不重启、不替换、不回滚**。是否重启由用户决定。
- 记录：`docs/phase2-m9-implementation.md` 中"服务锁定二进制、cargo 无法覆盖"的记载
  在本机不成立，后续文档与脚本不应依赖该假设。

---

## 4. ETW 会话

`logman query -ets` 结果：

| 会话 | 状态 | 归属判定 |
| --- | --- | --- |
| `USP-ProcessCollector` | 运行中 | 正式服务（配置中的 `collector.session_name`） |
| `USP-FileCollector` | 运行中 | 正式服务（配置中的 `file_collector.session_name`） |
| `USP-DnsInt-9316` | 运行中 | **孤儿**：宿主 PID 9316 已退出 |
| `USP-DnsProcInt-9316` | 运行中 | **孤儿**：宿主 PID 9316 已退出 |

孤儿会话判定依据：

1. 会话名带 `-9316` 后缀，与 PID 9316 对应；`Get-CimInstance Win32_Process -Filter "ProcessId=9316"`
   查无此进程 → 宿主已退出，会话未被回收。
2. 正式服务 PID 为 7632，与 9316 不符。
3. 当前 `config/default.json` 顶层键只有 `server/database/collection/metrics/logging/paths/
   collector/file_collector`，**没有 DNS 采集器配置**；本轮隔离实例使用该配置的副本，
   且显式关闭了 `collector` 与 `file_collector`，不可能创建 DNS 会话。

结论：这两个孤儿会话**不是本轮产生**，属既有残留（可能来自早期的 DNS 采集器开发构建）。

**本轮未删除**：按"身份不明确的历史资源只记录、不删除"的要求，停止他人创建的
内核跟踪会话需用户确认。建议用户确认后执行
`logman stop USP-DnsInt-9316 -ets` 与 `logman stop USP-DnsProcInt-9316 -ets`。

---

## 5. 端口释放验证（本轮每次停止后）

每次停止隔离实例后均独立复核（不依赖脚本自述）：

| 时点 | 18787 | 8787 | 结束后 children | 工作目录 |
| --- | --- | --- | --- | --- |
| 19:22 停止 `…-5686` | 已释放 | 正常 | 0 | 已删除 |
| 19:24 停止 `…-5645` | 已释放 | 正常 | 0 | 已删除 |
| 19:26 停止 `…-5661` | 已释放 | 正常 | 0 | 已删除 |
| 19:30 最终复核 | 空闲 | 正常 | 0 | 不存在 |

---

## 6. 服务注册与其他资源

- `USPCoreService`：仍为 `Running` / `Automatic`，未被修改。
- 未创建任何新服务注册、计划任务、防火墙规则。
- 未创建新的 ETW 会话（隔离实例采集器均关闭）。
- 子进程：各实例在终止时其子进程一并终止；最终 `usp-service.exe` 仅剩正式服务 1 个。
