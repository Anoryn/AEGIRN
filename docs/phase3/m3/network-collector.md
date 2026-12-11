# M3-A：Windows 网络连接采集器

日期：2026-12-11
代码：`backend/crates/collector-windows/src/{network_decode.rs, network_collector.rs}`、
`backend/crates/collector-core/src/{network_event.rs, network_metrics.rs, network_normalize.rs, network_sink.rs}`
实测证据：`docs/phase3/m3/provider-probe-evidence.md`

---

## 1. 采集内容与边界

只采 **ETW 提供的流级元数据**：五元组、协议、方向、传输字节数、连接标识、事件时刻、发起进程 PID。

**不采、不做**（任务书禁止项，代码层面无对应能力）：

| 禁止项 | 本实现的边界 |
| --- | --- |
| 完整抓包 / Npcap | 无 socket 抓包代码，只消费 ETW 事件 |
| 读取负载内容 | `Kernel-Network` 的 `size` 是长度、`seqnum` 是序号，事件中不含数据缓冲区 |
| 解密 TLS | 不持有任何密钥与流重组能力 |
| WFP Callout / 自有驱动 | 全用户态，`windows-sys` 仅调用 ETW/TDH |
| 修改防火墙 / 阻断连接 / ARP 欺骗 / 流量重定向 | 只读订阅，无任何注入点 |

---

## 2. 提供程序与订阅参数（实测确定）

| 项 | 值 | 依据 |
| --- | --- | --- |
| Provider | `Microsoft-Windows-Kernel-Network` | `enable_code=0`，实时可订阅 |
| GUID | `7dd42a49-5329-4832-8dfd-43d979153a88` | `wevtutil gp` 实测 |
| 关键字 | `0x30`（`0x10|0x20`） | 实测 1113 条/3.5 s，与全掩码 1079 条同量级 |
| 会话名 | `USP-NetworkCollector`（可配置） | 与进程/文件/DNS 会话互不复用 |
| 缓冲 | 128 KB × 64..256，`FlushTimer=1`，实时模式 | 实测 `events_lost=0`、`rt_buffers_lost=0` |

`Kernel-Socket`、`Network-Connection` 在本机**不存在**：代码不假设它们可用，注册失败即降级。

---

## 3. 事件到语义的映射

| 事件 ID | 方向判定（opcode） | 产出 `direction` | 协议 |
| --- | --- | --- | --- |
| 12 CONNECT | `Outbound` | `connect` | TCP |
| 13 DISCONNECT | `Outbound`（收尾） | `close` | TCP |
| 15 ACCEPT | `Inbound` | `accept` | TCP |
| 18 TCPCOPY | `Inbound` | `accept` | TCP |
| 10 SEND / 11 RECV | `Outbound` / `Inbound` | `data` | TCP/UDP |
| 42 / 43 UDP SEND/RECV | `Outbound` / `Inbound` | `datagram` | UDP |

字段全部**按属性名**经 `tdh::EventSchema` 取值：`PID`、`size`、`saddr`/`daddr`、`sport`/`dport`、
`seqnum`、`connid`。属性序号随事件版本变化，因此不使用序号。未知事件 ID → `classify` 返回
`None`，计入 `malformed`，不猜测语义、不伪造方向。

---

## 4. 解码层开关：SEND/RECV 默认关闭

实测 SEND(10)/RECV(11) 在 3.5 秒窗口占全部网络事件的约 88%，整机常态下可达成千上万条/秒。

- 开关 `include_send_recv`（默认 `false`）**落在解码入口** `is_suppressed()`，不是关键字掩码：
  `0x30` 同时门控 CONNECT/DISCONNECT/ACCEPT，靠掩码排除 SEND/RECV 会把连接生命周期一起丢掉
  （与 M2 的 `FILEIO` 掩码陷阱同源）。
- 跳过的事件计入 `send_recv_skipped`，**不计入丢失**；`has_loss()` 不把它算作损失。
- 关闭时 `bytes_sent`/`bytes_recv` 记为 `0` 并在 `completeness` 标记 `bytes`（不伪造字节数）。

---

## 5. 连接归并与字节累计

分发任务单线程按序处理，用 `connid` 作为流键累计：

```
ETW 回调线程：解码 → try_offer（有界队列，不阻塞）
分发任务：connid 归并 → 实例归因 → 标准化 → Pipeline（异步提交）
```

- `connid` 缺失时**不按五元组猜归并**：该事件独立成条并在 `completeness` 标记 `conn_id`。
  按五元组猜会把「同一对地址端口的不同连接」合并，属于伪造事实。
- 字节数只来自 `size` 累加，不做估算。

---

## 6. 事件 ID 与幂等

`event_id = UUIDv5(namespace, "usp/network-event/{device}/{kind}/{pid}/{direction}/{事件时刻微秒}/{connid}")`。

- **五元组不参与键**：同一进程对同一远端的多次连接，靠 `connid` + 事件时刻区分，
  单元测试断言「同五元组两次连接 → 不同 `event_id`」；
- 幂等由确定性 `event_id` + MySQL `INSERT IGNORE` 保证，因此流水线对 `network` 的
  30 秒窗口去重**必须关闭**（`processing_dedup_config()` 已关闭，见 `app/src/monitoring.rs`），
  否则同五元组的多次连接会被合并成一条，等于丢事件。

---

## 7. 提交路径与隔离

`NetworkPipelineEventSink` → `EventProducer::send()` → 既有 Pipeline → WAL → BatchWriter → MySQL。
**不绕过 Pipeline**，不直写数据库。

隔离结构（M3-D，方案 A）：

| 层 | 隔离方式 | 丢弃计数 |
| --- | --- | --- |
| 采集器队列 | 独立 `Bridge<RawNetworkEvent>`，容量 `bridge_capacity`（默认 8192） | `bridge_dropped` |
| 流水线入队 | 全局队列 + 既有优先级背压（高危事件受保护） | `pipeline_dropped` |
| ETW 缓冲 | 128 KB × 64..256 | `events_lost`（由 `EVENT_TRACE_BUFFER_CALLBACK` 上报） |

网络洪峰不会进入进程/文件采集器的桥接队列；下游共享队列由背压与优先级保护，压力测试以
「洪峰期间 M1/M2 的 `submitted` 与 WAL `appended_events` 仍增长」为未被挤占的证据。

---

## 8. 指标与健康

`NetworkMetricsSnapshot`：`decoded / submitted / bridge_dropped / pipeline_dropped /
send_recv_skipped / malformed / unattributed / events_lost / schema_miss / sink_errors`。

审计恒等式（测试与运维都用它代替"丢弃为零"）：

```
decoded = submitted + bridge_dropped + malformed + (仍在队列中)
```

`has_loss()` 只在 `bridge_dropped`、`events_lost`、`pipeline_dropped`、`sink_errors` 非零时为真；
`send_recv_skipped` 是有意过滤，不算损失。

---

## 9. 生命周期

`start_with_device` → 探测（权限/残留会话/Provider）→ `StartTraceW` + `EnableTraceEx2` →
`OpenTraceW` + `ProcessTrace` 独立线程；`stop_collector` → `CloseTrace` → `ControlTraceW(STOP)` →
join 分发任务 → `session_exists_named()` 校验无孤儿会话；`Drop` 兜底。

启动失败（未提升权限、Provider 缺失、会话被占用）→ `CollectorState::Failed` + `last_error`，
`required=false` 时服务降级继续运行（默认），`required=true` 时才中断启动。

---

## 10. 已知限制（如实记录）

- IPv6 事件（`Kernel-Network` id 26~34、58、59）在本机探测窗口**未捕获**，地址属性未验证；
  实现按 `first_u32`/`first_u64` + `IpAddr` 处理，IPv6 分支未经真实事件验证。
- 未验证的场景：非管理员会话下的失败路径、长时间高压下的丢事件率、真实广域网流量下的
  字节累计准确性。
- UDP 的 `connid` 语义未实测确认：若为空则按"每条独立"处理并标记 `conn_id`，不做归并。
