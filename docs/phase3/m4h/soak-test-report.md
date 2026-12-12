# M4-H-D 持续压力浸泡测试报告

日期：2026-12-12  
环境：Windows `10.0.26300.10075`，Rust workspace `rustc 1.99.0`，工作目录 `D:/Unified Security Platform/backend`。  
本轮性质：**合成事件浸泡探针**（内存 sink），不是真实 ETW / WAL / MySQL 压测，也不是两小时服务级浸泡。

---

## 0. 本轮临时资源清单

| 资源 | 本轮情况 | 清理责任 |
| --- | --- | --- |
| WAL 目录 / WAL 文件 | **未创建**：探针使用内存 sink，不落盘 | 无 |
| MySQL 连接 / 记录 | **未创建**：不依赖 MySQL，无客户端、无写入 | 无 |
| 日志文件 | 冒烟轮仅写入工具 stdout，无文件；长窗口轮通过 `tee` 写入会话临时文件 `/tmp/m4h_soak_long.log`（即 `C:\Users\anysg\AppData\Local\Temp\m4h_soak_long.log`，Git Bash 临时目录，不在仓库内，114 行完整输出） | 会话临时文件，可按需删除；不影响仓库 |
| 探针进程 | `m4h_soak_probe.exe`：冒烟轮（15 s）已正常退出（exit code 0）；长窗口轮（540 s）已正常退出（exit code 0，无残留） | 无残留，无需清理 |
| 既有 `usp-service.exe`（PID 5536） | **未触碰、未终止、未干扰**；仍由其所有者管理 | 无 |
| 编译产物 | `cargo build` 使用既有共享 `backend/target` 缓存；未新建独立 target 目录，未手工删除/改动缓存 | 无 |
| 新增源码 | 仅 `backend/crates/event-pipeline/examples/m4h_soak_probe.rs` 与本报告 | 无 |

探针自身不写文件、不连数据库、不启动后台守护进程；进程退出后无残留子进程。

---

## 1. 本轮真实执行

### 1.1 编译

```
cargo build -p usp-event-pipeline --example m4h_soak_probe
```
结果：**成功**（exit code 0，无 warning）。首次编译因 Windows `GetCurrentProcess()` 返回类型与 `0` 比较不匹配报错，已修正探针内资源采集模块后重编译通过；未改动任何源码。

### 1.2 冒烟轮（真实执行，15 秒）

```
cargo run -p usp-event-pipeline --example m4h_soak_probe -- \
  --duration-secs 15 --rate 200 --burst-count 12000 --burst-interval-secs 5
```
exit code 0，进程正常退出。参数：每 lane 200 事件/秒，File 每 5 秒叠加 12000 条无节流洪峰，内存 sink 模拟下游成本 200 µs/事件，lane 容量 Process/Network 4096、File 8192、DNS 2048，`QueueFullPolicy::Reject`，批次 500 / 最大等待 50 ms。

实测窗口：`produce_window_secs=15.003`、`shutdown_drain_secs=0.000`、`total_secs=15.004`。

### 1.3 长窗口轮（真实执行）

运行命令（直接执行已编译二进制，避免再次竞争 cargo 编译锁）：

```
target/debug/examples/m4h_soak_probe.exe --duration-secs 540 \
  --rate 200 --burst-count 12000 --burst-interval-secs 5 | tee /tmp/m4h_soak_long.log
```

结果：**已正常退出（exit code 0）**。实测窗口 `produce_window_secs=540.003`、`shutdown_drain_secs=0.000`、`total_secs=540.003`（目标 540 s）。共 1081 次 500 ms 采样（`t=0.002s ~ t=540.002s`），每 10 秒一次进度输出。分位时刻快照显示：25%/50%/75%/100% 时累计提交 `263849 / 526407 / 793193 / 1054120` 事件，线性稳定；File 深度在洪峰后短暂积压（最高 `5735`）并快速排空，窗口末端四类 lane 均回到 `0`；`batch_wait p50=32767us` 全程恒定、`p99` 在 `1482756~1490646us` 小幅波动，未见持续增长或退化趋势。进程 CPU 累计 `19.688s`，峰值工作集 `16.3 MB`（起始 `0.375s / 15.3 MB` 来自 15 s 冒烟轮，单独进程不可跨轮直接比较）。

> 说明：任务书要求连续 2 小时。本轮最长窗口为 9 分钟（540 秒），受单次工具调用 10 分钟上限与会话时长限制；**两小时浸泡未完成**，不得将 9 分钟结果表述为两小时通过。

---

## 2. 分阶段指标表（本轮真实数据 / 未完成如实标注）

数据口径：两轮均为本轮真实执行（15 s 冒烟轮与 540 s 长窗口轮），全部为合成事件 + 内存 sink 口径，不是 WAL/MySQL/ETW 数据。

| 阶段 / 指标 | 15 s 冒烟轮（真实） | 540 s 长窗口轮（真实） | 证据边界 |
| --- | --- | --- | --- |
| Process 产生 / 入队 / 丢弃 | `3000 / 3000 / 0` | `108000 / 108000 / 0` | 合成事件，无采集阶段 |
| File 产生 / 入队 / 丢弃 | `27000 / 14854 / 12146` | `1368000 / 730120 / 637880` | 丢弃全部来自 File lane 入队背压 |
| Network 产生 / 入队 / 丢弃 | `3000 / 3000 / 0` | `108000 / 108000 / 0` | 合成事件 |
| DNS 产生 / 入队 / 丢弃 | `3000 / 3000 / 0` | `108000 / 108000 / 0` | 合成事件 |
| 合计 产生 / 入队 / 丢弃 | `36000 / 23854 / 12146` | `1692000 / 1054120 / 637880` | `accepted+dropped=produced`，无静默消失 |
| 采集阶段丢失（ETW lost count） | **N/A**：合成事件无采集阶段，无 ETW 事件源 | N/A | 不得与 Lane 丢弃合并 |
| Lane 入队丢弃（含原因 / 策略） | `12146`，策略 `Reject`；`warning=12146, high=0, queue_full_unprotected=0, protection_failed=0, closed=0` | `637880`，策略 `Reject`；`warning=637880, high=0, queue_full_unprotected=0, protection_failed=0, closed=0` | `LaneProducer::send` 逐条审计；与 `pipeline_dropped` 无关 |
| Lane 当前 / 峰值深度 | 当前全 `0`；峰值 P/F/N/D = `20 / 4455 / 20 / 20`（合计 `4515`） | 当前全 `0`；峰值 P/F/N/D = `40 / 5735 / 40 / 40`（合计 `5855`），总容量 `18432` | 关闭后排空；深度来自 500 ms 采样 |
| 调度阶段等待 | `batch_wait n=193, p50=32767us, p95=1048575us, p99=1465075us, max=1465075us` | `batch_wait n=6666, p50=32767us, p95=1490646us, p99=1490646us, max=1490646us` | 组批等待；可测深度见上一行 |
| 事件等待 p50/p95/p99（入队→提交，逐 lane） | P `65535/202212/202212`；F `1048575/1529772/1529772`；N `65535/202228/202228`；D `65535/202104/202104` us | P `65535/248793/248793`；F `1048575/1571559/1571559`；N `65535/248750/248750`；D `65535/248789/248789` us | 含排队 + 组批等待，非纯 WAL 耗时 |
| WAL 写入量 / Ack 进度 | **未参与**：内存 sink，无 WAL 目录与 WAL 数据 | 未参与 | 不得声称任何 WAL 写入数字 |
| MySQL 批次耗时 / 失败 / 重试 | **未参与**：内存 sink，无 MySQL 连接 | 未参与 | 不得声称任何 MySQL 数据 |
| WAL 恢复重放 | **未执行** | 未执行 | 本轮未做崩溃/恢复用例 |
| 调度器吞吐 | `persisted=23854`、`batches=193`、`avg_batch=123.60`、`persist_failures=0`、`pending_batches=0` | `picked=staged=persisted=1054120`、`batches=6666`、`avg_batch=158.13`、`persist_failures=0`、`pending_batches=0` | 内存提交，非落盘 |
| 端到端吞吐 | 产生 `2399.4/s`、入队 `1589.9/s`、提交 `1589.9/s`（15.004 s） | 产生 `3133.3/s`、入队 `1952.1/s`、提交 `1952.1/s`（540.003 s） | 合成口径 |
| 进程 CPU / 峰值工作集 | `cpu_time=0.375s`（kernel+user）、`peak_working_set=15.3 MB` | `cpu_time=19.688s`、`peak_working_set=16.3 MB` | Windows API 实测（探针自身） |
| 系统 CPU / 内存 / 磁盘趋势 | **未采集**：Windows 标准库无便捷接口，未引入额外采集依赖 | 未采集 | 如实标注，不估算 |
| 服务停止 / 启动验证 | **未执行**（服务级）；探针级 lifecycle：首实例 `persisted=100, pending_batches=0`，新实例 `persisted=10, pending_batches=0` | 同左（探针级两实例启停均 `running=false, pending_batches=0`） | 明确不是 `usp-service.exe` 重启 |

补充：540 s 轮 `stage+commit p50/p95/p99 = 32767/103877/103877 us`；四个分位时刻（135/270/405/540 s）累计提交 `263849/526407/793193/1054120`，峰值工作集从 15 s 轮的 `15.3 MB` 到长窗口轮 `16.3 MB`（不同进程实例，仅分别记录，不推断泄漏趋势）。

---

## 3. 验收结论（当前）

- 两小时连续浸泡：**未完成**。本轮最长 9 分钟（540 s），原因是单次工具调用 10 分钟上限、会话时长限制；无独立隔离主机、共享服务进程、无真实 MySQL 客户端，也不具备真实 ETW 采集条件。
- 真实 ETW 压力：**未执行**。合成事件无采集阶段。
- 真实 WAL / MySQL 长时压力：**未执行**。内存 sink，WAL/MySQL 均未参与。
- 运行期服务停止/启动：**未执行**。未触碰 `usp-service.exe`（PID 5536）；仅完成探针级实例启停验证。
- 9 分钟合成窗口：**已完成且进程正常退出**（540.003 s，入队 `1054120`、丢弃 `637880`、`persist_failures=0`、`pending_batches=0`，深度与工作集无持续增长）。但这只证明合成压力下的短时稳定性，不能替代两小时真实浸泡。
- 稳定性观察：540 s 内 1081 次采样，提交量呈线性；`batch_wait p50` 全程 `32767us`、`p99` 在 `1482756~1490646us` 区间波动，无退化趋势；峰值工作集 `16.3 MB`。以上均为内存 sink 口径。

---

## 4. 历史证据引用（非本轮重跑，仅作边界说明）

以下来自已提交的历史 M4-F 报告 `docs/phase3/m4/stress-test-report.md` 及其取证，不是本轮结果；历史测试使用合成 `UnifiedEvent`，不能代表 ETW 真实采集或两小时稳定性：

| 场景 | 历史结果 | 证据边界 |
| --- | --- | --- |
| File Lane 洪峰 | 接受 `2868/40000`，丢弃 `37132`；Process/Network/DNS 各 `500/500`；落盘 `4368` | M4-F `m4_stress`，短时合成 |
| Network Lane 洪峰 | 接受 `1434/30000`，丢弃 `28566`；其他三类各 `300/300` | M4-F 历史测试 |
| 四 Lane 同时负载 | 各 Lane 落盘 `717`，合计 `2868`，批次峰值 `128` | M4-F 历史测试 |
| 生命周期 | 首轮落盘 `423`，重启实例后 `10`，关闭无待处理工作 | M4-F 历史用例，非两小时运行期重启 |
| WAL 崩溃恢复 | 4 个恢复用例通过 | M4-F 历史测试，`drop` 模拟异常关闭 |
| 隔离性能探针 | File 40000 场景接受 `23438`、丢弃 `16562`，其他三类各 `200/200`；p99 `4.872 s`，CPU `93 ms`，峰值工作集 `29.1 MB` | M4-F 历史探针，内存 sink，非真实 WAL/MySQL |

不得把历史 M3 `pipeline_dropped` 与 M4 Lane 丢弃、WAL 故障、MySQL 失败或 ETW 丢失混为一个指标。

---

## 5. 后续条件

需在隔离测试主机上明确测试数据库、WAL 目录与服务实例，连续运行 ≥2 小时，并按阶段采集事件来源、Lane 入队/丢弃、调度等待、WAL 写入/Ack、MySQL 提交/重试、ETW lost count 与资源使用；浸泡结束后按 `docs/testing/test-artifact-cleanup.md` 核对临时资源。本轮不修改该文件。
