# M3-B：Windows DNS 查询采集器

日期：2026-12-11
代码：`backend/crates/collector-windows/src/{dns_decode.rs, dns_collector.rs}`、
`backend/crates/collector-core/src/{dns_event.rs, dns_metrics.rs, dns_normalize.rs, dns_sink.rs}`
实测证据：`docs/phase3/m3/provider-probe-evidence.md` §1.2、§4.5、§4.6、§5

---

## 1. 采集内容与边界

采 `Microsoft-Windows-DNS-Client` 提供的**客户端 DNS 查询元数据**：查询名、查询类型、
查询状态、响应地址列表、发起进程 PID、查询时刻。

- **不上传外部**：不访问任何远端服务，不发送遥测；
- **不伪造响应地址**：`QueryResults` 缺失或为空时 `answer_ips` 为空数组 + `completeness` 标记；
- **不读 DNS 报文原文**：只取 ETW 已解码的字段，不做报文解析、不做 DoH/DoT 解密。

---

## 2. 提供程序与订阅参数（实测确定，含一个陷阱）

| 项 | 值 | 依据 |
| --- | --- | --- |
| Provider | `Microsoft-Windows-DNS-Client` | `enable_code=0` |
| GUID | `1c95126e-7eea-49a9-a3fe-a378b03ddb4d` | `wevtutil gp` 实测 |
| 关键字 | **`0x8000000000000000`（必需）** | `0x100` 实测 **0 条**；该位在 manifest `/gm:true` 中未列出 |
| 会话名 | `USP-DnsCollector`（可配置） | 与进程/文件/网络会话互不复用 |

> 这是本模块最容易踩的坑：用 `0x100` 或其它"看起来合理"的掩码会**静默收不到任何事件**，
> 表现为"采集器已运行、`decoded=0`"。该结论来自本机实测（同窗口：`0x100`→0 条，
> `0x8000000000000000`→10 条，全掩码→82 条）。

---

## 3. 事件到查询阶段的映射

| 事件 ID | 阶段 | 说明 |
| --- | --- | --- |
| 3006 | `Start` | 客户端查询开始 |
| 3008 | `Complete` | 客户端查询结束 |
| 3016 | `Start` | DNS 客户端服务发出查询 |
| 3018 | `Complete` | DNS 客户端服务收到响应 |
| 3009、1001、其它 | **忽略** | 语义未证实，**不解释成查询结果**（避免把服务内部事件误判为用户查询） |

字段按属性名取值：`QueryName`（UNICODESTRING）、`QueryType`（UINT16）、
`QueryStatus` **或** `Status`（UINT32，两个属性名都尝试）、`QueryResults`（UNICODESTRING，
`;` 分隔）、`ClientPID`（UINT32）。

---

## 4. 查询配对（同一次查询 = 一条事件）

分发任务单线程内按 `(ClientPID, 归一化查询名, 查询类型)` 配对：

```
Start 事件 → 挂起表（容量 4096）
Complete 事件 → 配对成功 → 产出一条事件
配对超时（默认 5000 ms） → 仍产出一条 query_status=timeout 的事件，计 pair_timeout_miss
停止采集 → drain() 把剩余挂起查询按 timeout 结案
```

**超时不丢弃**：「查询发生了」本身是安全事实，丢它会低估主机的外联行为。
因此 `timeout` 是四态之一，不是"无事件"。

**缓存命中不误判**：只有 Provider 实际写出的事件才成为查询；同一查询的 Start/Complete
是**同一条**事件的两个阶段，不会产生两条记录。

排空顺序：每次处理新事件前先 `expire()` 推进超时，保证乱序/丢尾事件下也能定案。

---

## 5. 四态判定（严格区分，不合并）

| `query_status` | 条件 | 含义 |
| --- | --- | --- |
| `success` | 状态码 `0` 且有结果地址 | 查询成功且有记录 |
| `no_records` | 状态码 `0` 但结果为空；或 NXDOMAIN `9003`；或 `9501`（`DNS_INFO_NO_RECORDS`） | 查询完成但无该类型记录 |
| `failure` | 其它非零状态码 | 查询过程失败（SERVFAIL/REFUSED 等） |
| `timeout` | 配对超时，或状态码 `1460`（`ERROR_TIMEOUT`） | 无响应 |

- `9003` 与探测中 `nslookup localhost` 的 `Non-existent domain` 对应（本机实测该路径）；
- `9501`、`1460` 按 Windows 公开错误码约定映射，**本机探测窗口内未直接捕获**，已如实标注；
- 状态属性完全缺失时按结果集判定，并在 `completeness` 标记 `query_status`。

---

## 6. 原始值保留与脱敏

- **入库保留原始查询名**：不小写化、不做 IDN/Punycode 转码、不去掉末尾点。大小写与尾点在
  DNS 语义上等价，但在**取证**上是不同字面量（可区分编码/构造特征）。
- 归一化副本（小写 + 去尾点）**只用于配对与事件 ID 计算**，不写入事件。
- **日志脱敏**：`redact_query_name()` 输出 `前3字符 + ***len=总长度`（≤3 字符时全部隐藏）。
  完整域名只落本地数据库，不进日志文件。

---

## 7. 事件 ID 与幂等

```
event_id = UUIDv5(namespace, "usp/dns-event/{device}/{pid}/{归一化名}/{query_type}/{开始时刻微秒}/{序号}")
```

- 同一域名的**两次不同查询**（不同开始时刻或不同序号）→ 不同 `event_id`；
- 同一次查询的 Start/Complete → **一条**事件（配对后只 `normalize` 一次）；
- 幂等由确定性 `event_id` + `INSERT IGNORE` 保证，因此流水线对 `dns` 的窗口去重**关闭**
  （否则同一域名的重复查询会被 30 秒窗口合并，等于丢事件）。

---

## 8. 指标与审计

`DnsMetricsSnapshot`：`decoded / submitted / bridge_dropped / pipeline_dropped /
pair_timeout_miss / malformed / unattributed / events_lost / schema_miss / sink_errors`。

审计恒等式：

```
decoded = submitted + bridge_dropped + malformed + (挂起中且未超时)
```

`pair_timeout_miss` **不计入丢失**：它已经转化为一条 `timeout` 事件进入流水线。

---

## 9. 生命周期

与网络采集器**完全独立**：独立会话名、独立桥接队列、独立指标、独立健康状态。
任一采集器启动失败或停止，不影响另一个，也不影响进程/文件采集器。

`with_tracker()` 接入 M1 的实例追踪表：DNS 事件自带 `ClientPID`，归因结果与进程事件一致；
进程采集器未运行时归因为 `unmatched` 并在 `completeness` 标记，不伪造实例。

---

## 10. 已知限制（如实记录）

- `3009`、`1001` 语义**未证实**，当前显式忽略：可能因此漏掉部分失败路径的查询（倾向漏采而非误判）；
- NXDOMAIN `9003` 本机只通过 `nslookup` 的失败路径间接观察，未直接抓到带该状态码的事件；
- 若改用全掩码订阅，`3008` 与 `3018` 会让同一查询出现两次 Complete，配对逻辑按
  "先到者结案、后到者忽略"处理，但该路径未经真实全掩码验证；
- 未验证：DoH/DoT 客户端（如浏览器自带解析器）是否仍走 `DNS-Client` Provider ——
  若不经过系统解析器，本采集器**看不到**这类查询，这是 ETW 数据源的固有限制，不通过抓包补齐。
