# 阶段 2.5 · 数据目录设计（M1）

日期：2026-12-10
目标：消除 Windows 服务工作目录（`C:\Windows\System32`）导致的相对路径不确定性

## 1. 问题与根因

- 服务通过 SCM 启动，工作目录固定为 `C:\Windows\System32`。
- 原配置 `collection.wal_dir = "var/wal"`、`logging.dir = "var/log"` 为相对路径，实际落盘为
  `C:\Windows\System32\var\wal` 与 `C:\Windows\System32\var\log`。
- 该位置不适合长期存储（系统盘、系统目录、权限继承宽泛），且路径依赖工作目录，属于隐式行为。

## 2. 解析规则（唯一、确定）

| 优先级 | 数据根目录来源 |
| --- | --- |
| 1 | 配置 `paths.data_root`（必须绝对路径） |
| 2 | 环境变量 `USP_DATA_DIR`（必须绝对路径） |
| 3 | 平台默认：服务模式 `%ProgramData%\Unified Security Platform`；控制台模式 `%LOCALAPPDATA%\USP` |

WAL 与日志路径：

- 绝对路径 → 原样使用；
- 相对路径 → **相对数据根目录**解析（绝不相对当前工作目录）；
- 任一路径含 `..` → `E_CONFIG` 拒绝。

据此，现有配置 `var/wal` / `var/log` 在服务模式下解析为：

```
C:\ProgramData\Unified Security Platform\var\wal
C:\ProgramData\Unified Security Platform\var\log
```

## 3. 启动预检

在初始化日志与 WAL 之前执行（顺序：加载配置 → 解析路径 → 预检 → 日志 → WAL → API）：

1. `create_dir_all` 创建目录；
2. 写入并删除探针文件 `.usp-write-probe`，验证可写；
3. 读取文件系统剩余空间，低于 64 MiB → 失败；
4. 任一步失败返回 `E_CONFIG`，带绝对路径与原因，**不回退**到其它目录。

启动日志输出解析结果（实际样例）：

```json
{"message":"USP core service bootstrap started",
 "config":"D:\\Unified Security Platform\\backend\\config\\default.json",
 "data_root":"C:\\ProgramData\\Unified Security Platform",
 "wal_dir":"C:\\ProgramData\\Unified Security Platform\\var/wal",
 "log_dir":"C:\\ProgramData\\Unified Security Platform\\var/log"}
{"message":"wal opened","dir":"C:\\ProgramData\\Unified Security Platform\\var/wal","replay":0,"acked":0}
```

## 4. 代码改动

| 文件 | 改动 |
| --- | --- |
| `backend/crates/config/src/paths.rs`（新增） | `ResolvedPaths`、`AppConfig::resolve_storage_paths()`、`ensure_storage_dir()`，8 个单元测试 |
| `backend/crates/config/src/model.rs` | 新增 `paths: PathsConfig { data_root: Option<String> }`，参与 `validate()` |
| `backend/crates/config/src/lib.rs` | 导出 `paths` 模块与 `PathsConfig`、`ensure_storage_dir`、`MIN_FREE_BYTES`、`DATA_DIR_ENV` |
| `backend/crates/config/Cargo.toml` | 增加 `fs2`（剩余空间查询，与 storage 使用同一依赖） |
| `backend/crates/app/src/bootstrap.rs` | 解析路径 + 预检 + 日志使用解析后的日志目录 + 启动日志输出绝对路径 |
| `backend/crates/app/src/monitoring.rs` | `RuntimeMonitor::start` 接收 `&ResolvedPaths`，WAL 使用绝对目录 |
| `backend/config/default.json` | 显式声明 `"paths": { "data_root": null }`（null = 平台默认） |

未改动：WAL 二进制格式、刷盘策略、Ack 语义、事件幂等逻辑、数据库结构。

## 5. 验证结果

| 检查 | 结果 |
| --- | --- |
| 单元测试（配置 crate） | 15 通过 / 0 失败（含 8 个路径用例） |
| 控制台模式解析 | 落盘 `C:\Users\anysg\AppData\Local\USP\var\{wal,log}`，日志 `wal opened dir=…\USP\var/wal` |
| 服务模式解析 | 落盘 `C:\ProgramData\Unified Security Platform\var\{wal,log}`，启动日志输出上述绝对路径 |
| 新 WAL 文件 | `C:\ProgramData\Unified Security Platform\var\wal\.wal.lock`、`wal-00000000000000000001.seg` |
| 新日志文件 | `C:\ProgramData\Unified Security Platform\var\log\usp-service.log.2026-12-10`（含启动与审计条目） |
| 旧目录 | `C:\Windows\System32\var` 内容在服务重启后 8 秒内无任何变化（大小、时间戳一致） |
| 不可用目录 | 预检失败返回 `E_CONFIG`（探针/创建失败用例已覆盖）；端口占用等启动失败均为显式错误 |
| 服务健康 | 部署后 `/api/v1/version` = `phase2-m9`，`/health` = healthy，`database_ok=true` |

## 6. 旧数据处置

- `C:\Windows\System32\var\wal` 中仅有 `.wal.lock`（0 B）与 `wal-…0002.seg`（36 B，段头），启动日志 `replay=0`，无未确认事件。
- 按要求**未删除、未迁移、未覆盖**：该目录保留原样作为历史现场；新实例不再写入。
- 若后续需要归档，建议由运维在维护窗口手工移动，不在本阶段自动处理。

## 7. 回滚方式

1. 还原 `backend\target\backup\usp-service-20261210-223304.exe`（部署前二进制）并重启服务 → 旧行为回到 `System32\var`；
2. 或在不换二进制的前提下，将 `paths.data_root` 显式设为 `C:/Windows/System32`（不推荐）；
3. 配置与代码均可独立回滚，数据库无变更。

## 8. 遗留建议

- 数据目录当前仍在系统盘（`ProgramData`）。若后续事件量大，建议把 `paths.data_root` 指向数据盘（如 `D:\USP\data`），仅需改配置并重启服务。
- 日志按天轮转（`tracing_appender::rolling::daily`），未配置保留天数，建议在阶段 3 前补充清理策略。
