# 阶段 2.5 · WAL 与日志运行稳定性验证（M3）

日期：2026-12-10
环境：隔离 MySQL 8.4.11（端口 3307）+ 隔离数据根（`%TEMP%\usp25-runtime`）+ 控制台实例（端口 8795）
约束：未触碰真实 WAL、真实日志、真实数据库数据；故障注入仅作用于隔离目录与隔离实例。

## 1. 逐项结果

| # | 验证项 | 结果 | 证据 |
| --- | --- | --- | --- |
| 1 | 服务正常启动与停止 | 通过 | 22:23、22:33 两次部署启停；SCM `Stopped → Running`，端口释放后重建 |
| 2 | 异常退出后重新启动 | 通过 | 对隔离实例 `Stop-Process -Force`（PID 3932）后重启，`wal opened … replay=0`，`health=healthy`，consumers 4/4 |
| 3 | WAL 未确认事件恢复 | 通过（测试覆盖） | `wal::manager::tests::unacked_events_survive_reopen`、`multi_segment_recovery_in_order`、`truncated_tail_is_reported_and_recovering` 全部通过 |
| 4 | 已确认事件不产生重复业务行 | 通过（测试覆盖，真实 MySQL） | `wal_sink::tests::full_chain_mysql_commit_then_ack_then_replay_idempotent`：重放后 `inserted=0`、`duplicates>0` |
| 5 | WAL segment 轮转 | 通过（测试覆盖） | `wal::manager::tests::rotation_creates_new_segments`；运行态无事件源，未触发实际轮转 |
| 6 | WAL 配额限制 | 通过（测试覆盖） | `wal::manager::tests::quota_exceeded_returns_explicit_error` |
| 7 | 日志正常轮转 | **未执行** | `tracing_appender::rolling::daily` 按天轮转，验证需跨自然日；当日文件已正常写入（`usp-service.log.2026-12-10`） |
| 8 | 磁盘空间不足行为 | **未执行** | 需填满卷才能触发；启动预检含 64 MiB 下限（`MIN_FREE_BYTES`），运行态有配额与 `disk_space_low` 指标，但未做真实耗尽实验 |
| 9 | 数据目录不可写/不可用 | 通过（部分） | 以“父路径为普通文件”构造，启动返回 `E_CONFIG`：`cannot create logging directory … (os error 267)`；单测覆盖相对路径与创建失败。ACL 拒绝场景未单独构造 |
| 10 | 重启后目录与恢复状态 | 通过 | 崩溃重启后仍使用同一绝对路径，日志同一日报文件内出现 2 次 `bootstrap started`，WAL 段文件保持原样 |

## 2. 关键命令与输出

隔离实例启动（第一轮）：

```
INFO usp_service::bootstrap: USP core service bootstrap started
     data_root=%TEMP%\usp25-runtime
     wal_dir=%TEMP%\usp25-runtime\var/wal
     log_dir=%TEMP%\usp25-runtime\var/log
INFO usp_storage::wal::manager: wal opened dir=…\var/wal replay=0 acked=0
INFO usp_app_api::state: local API server started bind=127.0.0.1 port=8795
```

崩溃前后 WAL 现场：

```
wal files after kill: .wal.lock, wal-00000000000000000001.seg
lock file size=0
```

崩溃后重启：

```
wal opened dir=…\var/wal replay=0 acked=0
GET /api/v1/pipeline/status → 200 health=healthy wal=healthy consumers=4/4
```

不可用数据根：

```
bootstrap failed: configuration error:
cannot create logging directory …\usp25-blocker/data\var/log: 目录名称无效。(os error 267) (E_CONFIG)
```

## 3. 测试统计

| 范围 | 命令 | 结果 |
| --- | --- | --- |
| WAL 相关 | `cargo test -p usp-storage --lib wal` | **45 通过 / 0 失败** |
| 其中轮转/配额/恢复/幂等/并发用例 | 同上 | 全部通过（见第 1 节证据列） |

## 4. 未执行项与原因

| 项 | 原因 | 建议 |
| --- | --- | --- |
| 日志跨日轮转 | 需跨自然日观察 | 次日检查是否生成 `usp-service.log.2026-12-11`；或临时把系统时间前移（不建议） |
| 磁盘空间耗尽 | 填满磁盘会影响整机与数据库，风险不可接受 | 阶段 3 前在专用测试机或独立卷做一次耗尽实验 |
| ACL 拒绝写 | 需非管理员令牌或显式 deny 情形 | 已用 `E_CONFIG` 路径与 ACL 语义替代；可在阶段 3 用受限账户补测 |
| 运行态 segment 轮转 | 当前无事件源（采集器为骨架），无法产生足够写入量 | 阶段 3 采集接入后复测 |

## 5. 风险与结论

- 数据目录迁移未破坏 WAL 恢复与确认语义：崩溃重启后仍读取同一目录，`replay` 计数与健康状态正常。
- 隔离实例的强制终止未造成锁文件残留阻塞：重启可重新获得目录锁。
- 未执行项均属“环境条件不具备”而非“未通过”；上线阶段 3 前需补齐磁盘耗尽与跨日轮转两项。
- 真实服务（`C:\ProgramData\Unified Security Platform`）在两次重启后目录与日志均正常，未出现回退到 `System32` 的迹象。
