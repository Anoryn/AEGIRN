# M3：网络与 DNS 事件的进程归因

日期：2026-12-11
代码：`backend/crates/collector-core/src/instance.rs`（M1 既有）、
`collector-windows/src/{network_collector.rs, dns_collector.rs}` 的 `attribute()`、
`collector-core/src/{network_normalize.rs, dns_normalize.rs}`

---

## 1. 数据来源

| 采集器 | PID 字段 | 说明 |
| --- | --- | --- |
| 网络 | `PID`（`Kernel-Network` 属性 `PID`） | 发起该连接的进程 PID |
| DNS | `ClientPID`（`DNS-Client` 属性 `ClientPID`） | 发起查询的**客户端**进程 PID |

DNS 的特殊性：3006/3008 由客户端进程写出，3016/3018 由 `svchost.exe`（DNS Client 服务）
代理发出。因此**不能**用事件头里的 `ExecutionPID`（那会是 svchost），必须取 `ClientPID`，
否则所有 DNS 查询都会被归到同一个系统进程上。该判定由 `is_service_side(event_id)` 显式表达。

---

## 2. 归因结果四态

`InstanceTracker::resolve_pid(pid, at)` 返回 `PidResolution{live, recent, mismatched}`，
采集器映射为 `ProcessAttribution`：

| 归因状态 | 触发条件 | 事件上的表现 |
| --- | --- | --- |
| `Live` | 该 PID 在事件时刻仍存活，且创建时间与记录一致 | 带 `process_instance_id`，`completeness` **不**标记 `process_instance_id` |
| `RecentExit` | 进程已退出，但在近期退出表内（TTL 120 s、容量 2048） | 带 `process_instance_id`，不标记缺失（短命进程仍可归因） |
| `Mismatch` | PID 相同但进程创建时间差超过 2 秒容差 → **PID 复用** | **不带** `process_instance_id`，标记缺失 |
| `Unmatched` | 表里没有该 PID（采集器启动前已存在、或进程采集器未运行） | **不带** `process_instance_id`，标记缺失 |

**核心原则**：归因不确定时**宁可不填**，也不挂到可能错误的进程实例上。PID 复用是真实的
攻击面（陈旧 PID 指向新进程会污染时间线），2 秒容差是 M1 已定的判决口径。

---

## 3. 与 M1/M2 的一致性

网络/DNS 采集器**不新建追踪表**，通过 `shared_tracker()` 共享进程采集器的那一张
（`Arc<std::sync::Mutex<InstanceTracker>>`）。因此：

- 同一次进程运行，在进程事件、文件事件、网络事件、DNS 事件里的 `process_instance_id` **完全相同**；
- 进程采集器未运行时（`tracker=None`），三类事件一律 `Unmatched` 并标记缺失，
  采集照常进行（不因缺少归因丢弃事件）；
- 锁中毒（某线程 panic）时用 `unwrap_or_else(PoisonError::into_inner)` 继续，不永久失去归因能力。

---

## 4. 时间基准

归因使用**事件发生时刻**（`event_time`）而不是入库时刻，因此：

- 事件延迟到达（桥接队列积压/背压）不会把归因结果指向"当前"进程；
- 短命进程（如 `nslookup.exe`）在其退出后仍能通过近期退出表正确归因；
- 跨进程生命周期的长连接：记录的是**事件发生那一刻**的解析结果，不做回溯修正
  （回溯会把后来的进程状态写进历史事实）。

---

## 5. PID 为 0 / 4 的情况

`System`（4）与 `Idle`（0）不是普通用户态进程，可能不在实例表内：

- 结果即 `Unmatched`，事件带 `pid=0`/`pid=4` 与 `completeness=["process_instance_id"]`，
  **不伪造** `System` 实例；
- 载荷里仍保留真实 `pid`（`NetworkPayload.pid` / `DnsPayload.pid`），因此按 PID 查询可用，
  只是拿不到 `process_instance_id`。

---

## 6. 测试口径

- **不要求**"必须捕获到实例"：进程 start 事件入库与采集时序相关，强断言会产生假阴性。
  改用**归因自洽断言**：带 `process_instance_id` 的事件不得同时标记该字段缺失；
  标记缺失的事件必须没有 `process_instance_id`。
- 同一子进程的多次网络事件，归因状态必须**一致**（不能一次 live 一次 unmatched）。
