# M3 网络/DNS ETW Provider 本机实测证据

> 采集时间：2026-12-11（本机 Windows，版本 `10.0.26300.10075`，`whoami` = `anysg`，`net session` 成功即管理员权限）。
> 探针源码（仅示例，未改生产代码）：
> - `backend/crates/collector-windows/examples/m3_net_probe.rs`
> - `backend/crates/collector-windows/examples/m3_dns_probe.rs`
>
> 运行方式：
> - `cargo run -p usp-collector-windows --example m3_net_probe`
> - `cargo run -p usp-collector-windows --example m3_dns_probe`
> - 关键字过滤实验：`USP_M3_KEYWORDS=<hex> cargo run -p usp-collector-windows --example ...`
>
> 约束遵守：只在本机 `127.0.0.1` 上做短时 TCP/UDP 回环、用系统自带工具查询 `localhost`；未抓包、未解密、未阻断连接、未改防火墙、未装驱动。

## 0. 结论摘要

| 项目 | 结论（均有本机输出） |
| --- | --- |
| `Microsoft-Windows-Kernel-Network` | **实测存在且可用**；`enable_code=0`；实测 TCP/UDP 回环事件 9 种 ID，字段含 PID、地址、端口、序号、connid |
| `Microsoft-Windows-DNS-Client` | **实测存在且可用**；`enable_code=0`；实测查询名、查询类型、状态、结果地址、ClientPID 字段 |
| DNS 关键字陷阱 | **实测**：`MatchAnyKeyword=0x100` 收到 **0** 条；必须包含高位 `0x8000000000000000`（manifest `/gm:true` 未列出该位） |
| Kernel-Network 最小掩码 | **实测**：`0x10|0x20 = 0x30` 收到 1113 条，与全掩码 1079 条同量级；高位 `0x8000...` 是事件保留位而非订阅必需 |
| 事件量 | Kernel-Network 约 3.5 s 窗口 1079~1113 条（全进程，SEND/RECV 占 ~90%）；DNS-Client 约 3.5 s 窗口 82 条（含后台查询）/10 条（安静窗口） |
| 丢事件 | 两次全量采集 `events_lost=0`、`rt_buffers_lost=0`（128 KB buffer × 64~256，FlushTimer=1） |

---

## 1. Provider 存在性与可用性

### 1.1 目标 Provider（实测存在）

`wevtutil gp Microsoft-Windows-Kernel-Network /gm:true` 实测输出摘录：

```text
name: Microsoft-Windows-Kernel-Network
guid: 7dd42a49-5329-4832-8dfd-43d979153a88
resourceFileName: %SystemRoot%\system32\Microsoft-Windows-System-Events.dll
messageFileName: %SystemRoot%\system32\Microsoft-Windows-System-Events.dll
channels:
  channel:
    name: Microsoft-Windows-Kernel-Network/Analytic
    id: 16
```

`wevtutil gp Microsoft-Windows-DNS-Client /gm:true` 实测输出摘录：

```text
name: Microsoft-Windows-DNS-Client
guid: 1c95126e-7eea-49a9-a3fe-a378b03ddb4d
resourceFileName: %SystemRoot%\system32\dnsapi.dll
messageFileName: %SystemRoot%\system32\dnsapi.dll
channels:
  channel:
    name: Microsoft-Windows-DNS-Client/Operational
    id: 16
  channel:
    name: System
    id: 8
```

实时会话启用结果（探针输出摘录，GUID 与上面一致）：

```text
session=USP-M3NetProbe-29756 provider={7DD42A49-5329-4832-8DFD-43D979153A88} keywords=0xffffffffffffffff enable_code=0
session=USP-M3DnsProbe-7776  provider={1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} keywords=0xffffffffffffffff enable_code=0
```

即两个 Provider 均可 `StartTraceW` + `EnableTraceEx2` 成功（返回码 0），且收到真实事件。

### 1.2 其它本机实际存在的网络相关 Provider（`logman query providers` 实测摘录）

```text
Microsoft-Windows-TCPIP                  {2F07E2EE-15DB-40F1-90EF-9D7BA282188A}
Microsoft-Windows-Winsock-AFD            {E53C6823-7BB8-44BB-90DC-3F86090D48A6}
Microsoft-Windows-Winsock-NameResolution {55404E71-4DB9-4DEB-A5F5-8F86E46DDE56}
Microsoft-Windows-Winsock-Sockets        {BDE46AEA-2357-51FE-7367-D5296F530BD1}
Microsoft-Windows-WinHttp                {7D44233D-3055-4B9C-BA64-0D47CA40A232}
Microsoft-Windows-Kernel-Network         {7DD42A49-5329-4832-8DFD-43D979153A88}
Microsoft-Windows-DNS-Client             {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
Microsoft-Windows-NetworkProfile         {FBCFAC3F-8459-419F-8E48-1F0B49CDB85E}
Microsoft-Windows-Schannel-Events        {91CC1150-71AA-47E2-AE18-C96E61736B6F}
TCPIP Service Trace                      {EB004A05-9B1A-11D4-9123-0050047759BC}
Windows Kernel Trace                     {9E814AAD-3204-11D2-9A82-006008A86939}
```

`logman query providers` 共 1143 行输出；上表仅为名字中确实含 network/tcpip/dns/winsock/winhttp 的部分。
`wevtutil gp` 对 `Microsoft-Windows-TCPIP`、`Microsoft-Windows-Winsock-AFD`、`Microsoft-Windows-WinHttp` 也返回了 manifest（GUID 与上表一致），但**本次未对这些 Provider 做事件级订阅/字段验证**，不能据此认定其字段可用。

### 1.3 未找到 / 不可用（实测，明确区分）

```text
$ wevtutil gp Microsoft-Windows-Kernel-Socket
无法打开发布者 Microsoft-Windows-Kernel-Socket 的元数据。
系统找不到指定的文件。

$ wevtutil gp Microsoft-Windows-Network-Connection
无法打开发布者 Microsoft-Windows-Network-Connection 的元数据。
系统找不到指定的文件。
```

结论：这两个候选名字在本机**未找到**，不可作为 Provider 来源。

---

## 2. 关键字掩码（`/gm:true` 实测）与过滤行为

### 2.1 `Microsoft-Windows-Kernel-Network`

`wevtutil gp Microsoft-Windows-Kernel-Network /gm:true` 的 `keywords:` 段**只有两条**：

```text
keywords:
  keyword:
    name: KERNEL_NETWORK_KEYWORD_IPV4
    mask: 10
    message:
  keyword:
    name: KERNEL_NETWORK_KEYWORD_IPV6
    mask: 20
    message:
```

但 `/ge:true` 显示事件实际 keyword 为 `0x8000000000000010` / `0x8000000000000020` / `0x8000000000000030`（高位保留位），探针事件输出亦为 `keyword=0x8000000000000010`。

### 2.2 `Microsoft-Windows-DNS-Client`

`wevtutil gp Microsoft-Windows-DNS-Client /gm:true` 的 `keywords:` 段实测（18 条）：

```text
keywords:
  name: ut:GenericEvent          mask: 100
  name: ut:DnsAutoLogKeyword     mask: 10000000
  name: ut:PolicyTable           mask: 20000000
  name: ut:PerfCheckPoints       mask: 40000000
  name: ut:RegistrationEvent     mask: 80000000
  name: ut:SendPath              mask: 100000000
  name: ut:ReceivePath           mask: 200000000
  name: ut:L3ConnectPath         mask: 400000000
  name: ut:L2ConnectPath         mask: 800000000
  name: ut:ClosePath             mask: 1000000000
  name: ut:Authentication        mask: 2000000000
  name: ut:Configuration         mask: 4000000000
  name: ut:Global                mask: 8000000000
  name: ut:Dropped               mask: 10000000000
  name: ut:PiiPresent            mask: 20000000000
  name: ut:Packet                mask: 40000000000
  name: ut:Address               mask: 80000000000
  name: ut:StdTemplateHint       mask: 100000000000
```

`/ge:true` 实测事件 keyword 主要是 `0x8000000000000000`，另有 `0x4000000010000000`、`0x8000000020000000`、`0x4000000000000000`、`0x8000000040000000`。**高位 `0x8000000000000000` 未出现在 `/gm:true` 名称列表中，但订阅时必须包含。**

### 2.3 关键字过滤实测（关键发现）

| Provider | `MatchAnyKeyword` | 实测结果 |
| --- | --- | --- |
| Kernel-Network | `0xffffffffffffffff` | `events_total=1079`，`distinct_ids=9` |
| Kernel-Network | `0x30`（IPv4+IPv6） | `events_total=1113`，`distinct_ids=9` |
| DNS-Client | `0xffffffffffffffff` | `events_total=82`，`distinct_ids=6` |
| DNS-Client | `0x100`（`ut:GenericEvent`） | **`events_total=0`，`distinct_ids=0`** |
| DNS-Client | `0x8000000000000000` | `events_total=10`，`distinct_ids=3`（3006/3008/1001） |

实测输出摘录：

```text
session=USP-M3NetProbe-30128 provider={7DD42A49-5329-4832-8DFD-43D979153A88} keywords=0x30 enable_code=0
stop_code=0 events_total=1113 events_lost=0 rt_buffers_lost=0
```

```text
session=USP-M3DnsProbe-21448 provider={1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} keywords=0x100 enable_code=0
stop_code=0 events_total=0 events_lost=0 rt_buffers_lost=0
```

```text
session=USP-M3DnsProbe-28032 provider={1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} keywords=0x8000000000000000 enable_code=0
stop_code=0 events_total=10 events_lost=0 rt_buffers_lost=0
```

**生产含义**：DNS-Client 订阅掩码必须包含 `0x8000000000000000`；仅照抄 `/gm:true` 的 `0x100` 会收不到任何 DNS 事件。

---

## 3. 事件 ID 分布

### 3.1 Kernel-Network manifest（`wevtutil gp ... /ge:true` 实测，22 条）

```text
value:10  opcode:10 task:10 keyword:0x8000000000000010   value:11  opcode:11 task:10 keyword:0x8000000000000010
value:12  opcode:12 task:10 keyword:0x8000000000000010   value:13  opcode:13 task:10 keyword:0x8000000000000010
value:14  opcode:14 task:10 keyword:0x8000000000000010   value:15  opcode:15 task:10 keyword:0x8000000000000010
value:16  opcode:16 task:10 keyword:0x8000000000000010   value:17  opcode:17 task:10 keyword:0x8000000000000030
value:18  opcode:18 task:10 keyword:0x8000000000000010   value:26  opcode:10 task:10 keyword:0x8000000000000020
value:27  opcode:11 task:10 keyword:0x8000000000000020   value:28  opcode:12 task:10 keyword:0x8000000000000020
value:29  opcode:13 task:10 keyword:0x8000000000000020   value:30  opcode:14 task:10 keyword:0x8000000000000020
value:31  opcode:15 task:10 keyword:0x8000000000000020   value:32  opcode:16 task:10 keyword:0x8000000000000020
value:34  opcode:18 task:10 keyword:0x8000000000000020   value:42  opcode:42 task:11 keyword:0x8000000000000010
value:43  opcode:43 task:11 keyword:0x8000000000000010   value:49  opcode:49 task:11 keyword:0x8000000000000030
value:58  opcode:42 task:11 keyword:0x8000000000000020   value:59  opcode:43 task:11 keyword:0x8000000000000020
```

opcode 名称（同一 `/gm:true` 输出实测）：`10=SEND`、`11=RECV`、`12=CONNECT`、`13=DISCONNECT`、`14=RETRANSMIT`、`15=ACCEPT`、`16=RECONNECT`、`17=FAIL`、`18=TCPCOPY`、`42=SENDUDP`、`43=RECVUDP`、`49=FAILUDP`；task `10=KERNEL_NETWORK_TASK_TCPIP`、`11=KERNEL_NETWORK_TASK_UDPIP`。
即 10~18 为 IPv4 TCP，26~34 为 IPv6 TCP，42/43/49 为 IPv4 UDP，58/59 为 IPv6 UDP。

### 3.2 Kernel-Network 运行时直方图（实测输出摘录）

```text
stop_code=0 events_total=1079 events_lost=0 rt_buffers_lost=0

--- event id histogram (all processes) ---
  id=11 count=404
  id=18 count=273
  id=10 count=270
  id=42 count=113
  id=13 count=6
  id=12 count=5
  id=16 count=4
  id=15 count=3
  id=43 count=1
  distinct_ids=9

--- event id histogram (pid=29756) ---
  id=10 count=6
  id=11 count=6
  id=12 count=3
  id=13 count=3
  id=15 count=3
  id=18 count=6
  id=42 count=1
  id=43 count=1
```

### 3.3 DNS-Client manifest 与运行时直方图

`wevtutil gp Microsoft-Windows-DNS-Client /ge:true` 实测共 **147** 条事件定义（`grep -cE '^  event:'` 结果）；本次实际收到的 ID 摘录：

```text
stop_code=0 events_total=82 events_lost=0 rt_buffers_lost=0

--- event id histogram (DNS-Client) ---
  id=3006 count=20
  id=3008 count=20
  id=3016 count=16
  id=3018 count=16
  id=3009 count=8
  id=1001 count=2
  distinct_ids=6
```

manifest 中关键 ID 的 task/keyword（`/ge:true` 实测摘录）：

```text
value:1001 task:1001 keywords:0x8000000000000000
value:3006 task:0    keywords:0x8000000000000000
value:3008 task:0    keywords:0x8000000000000000
value:3009 task:0    keywords:0x8000000000000000
value:3016 task:0    keywords:0x8000000000000000
value:3018 task:0    keywords:0x8000000000000000
```

> `/ge:true` 的 `message:` 字段在本机显示为资源 ID（如 `513`、`60004`），未渲染为可读事件名；下文按事件 ID 与实测属性名描述，不臆造官方事件名。

---

## 4. 关键事件字段（TDH 属性名 + IN 类型）与真实样本

> TDH 类型记号：`T1`=UNICODESTRING，`T4`=INT16，`T6`=UINT16，`T8`=UINT32，`T10`=UINT64，`T14`=BINARY，`T16`=POINTER。
> 这些数字来自 `TRACE_EVENT_INFO.EventPropertyInfoArray[].Anonymous1.nonStructType.InType` 实测值，与 `TDH_IN_TYPE` 对应。

### 4.1 Kernel-Network：TCP CONNECT（id=12，opcode=12）

实测属性清单（TDH 输出摘录）：

```text
=== id=12 version=0 opcode=12 level=4 task=10 keyword=0x8000000000000010 pid=29756 tid=28124 provider={7DD42A49-5329-4832-8DFD-43D979153A88} ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] mss:T6
  [7] sackopt:T6
  [8] tsopt:T6
  [9] wsopt:T6
  [10] rcvwin:T8
  [11] rcvwinscale:T6
  [12] sndwinscale:T6
  [13] seqnum:T8
  [14] connid:T8
```

实测值样本（本机 127.0.0.1 回环连接）：

```text
=== id=12 ... pid=29756 tid=31232 ... ===
  [0] PID:T8 = 29756 (0x743c)
  [1] size:T8 = 0 (0x0)
  [2] daddr:T8 = 16777343 (127.0.0.1)
  [3] saddr:T8 = 16777343 (127.0.0.1)
  [4] dport:T6 = 56599 (0xdd17)
  [5] sport:T6 = 57111 (0xdf17)
  [6] mss:T6 = 65495 (0xffd7)
  [7] sackopt:T6 = 1 (0x1)
  [8] tsopt:T6 = 0 (0x0)
  [9] wsopt:T6 = 1 (0x1)
  [10] rcvwin:T8 = 65535 (0xffff)
  [11] rcvwinscale:T6 = 8 (0x8)
  [12] sndwinscale:T6 = 8 (0x8)
  [13] seqnum:T8 = 0 (0x0)
  [14] connid:T8 = 0 (0x0)
```

### 4.2 Kernel-Network：SEND（id=10）/ RECV（id=11）/ DISCONNECT（id=13）

实测属性清单摘录：

```text
=== id=10 ... opcode=10 ... ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] startime:T8
  [7] endtime:T8
  [8] seqnum:T8
  [9] connid:T8

=== id=11 ... opcode=11 ... ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] seqnum:T8
  [7] connid:T8

=== id=13 ... opcode=13 ... ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] seqnum:T8
  [7] connid:T8
```

实测值样本（id=10，注意 SEND 事件里 `sport` 是本地端口、`dport` 是远端端口）：

```text
=== id=10 ... pid=29756 tid=25768 ... ===
  [0] PID:T8 = 29756 (0x743c)
  [1] size:T8 = 4 (0x4)
  [2] daddr:T8 = 16777343 (127.0.0.1)
  [3] saddr:T8 = 16777343 (127.0.0.1)
  [4] dport:T6 = 56855 (0xde17)
  [5] sport:T6 = 56599 (0xdd17)
  [6] startime:T8 = 1349366 (0x1496f6)
  [7] endtime:T8 = 1349366 (0x1496f6)
  [8] seqnum:T8 = 0 (0x0)
  [9] connid:T8 = 0 (0x0)
```

### 4.3 Kernel-Network：UDP SENDUDP（id=42）/ RECVUDP（id=43）

实测属性清单摘录（两者相同，task=11）：

```text
=== id=42 version=0 opcode=42 level=4 task=11 keyword=0x8000000000000010 pid=29756 tid=25768 provider={7DD42A49-5329-4832-8DFD-43D979153A88} ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] seqnum:T8
  [7] connid:T8

=== id=43 version=0 opcode=43 level=4 task=11 keyword=0x8000000000000010 pid=29756 tid=25768 provider={7DD42A49-5329-4832-8DFD-43D979153A88} ===
  [0] PID:T8
  [1] size:T8
  [2] daddr:T8
  [3] saddr:T8
  [4] dport:T6
  [5] sport:T6
  [6] seqnum:T8
  [7] connid:T8
```

实测事件头（UDP 已触发并计数：全进程 id=42 count=113、id=43 count=1；目标进程各 1 条）。本窗口内目标进程的 id=42/43 各只有 1 条，而探针对该 ID 的首条事件只打印字段清单（schema），因此未产生值样本；字段清单与计数来自同一真实会话，未编造值。

### 4.4 Kernel-Network 字段归纳（仅基于上述实测）

| 语义 | 字段名 / 类型 | 备注 |
| --- | --- | --- |
| 发起进程 PID | `PID:T8`（UINT32） | 事件头 `ProcessId` 也实测为同一进程 29756 |
| 本地/远端 IPv4 地址 | `saddr:T8`、`daddr:T8`（UINT32，小端低 32 位为 IPv4，如 16777343 → 127.0.0.1） | 所有已观测 TCP/UDP 事件均含 |
| 本地/远端端口 | `sport:T6`、`dport:T6`（UINT16） | 所有已观测 TCP/UDP 事件均含 |
| 连接关联 | `connid:T8`（UINT32） | 本次回环样本实测为 0 |
| 载荷长度 | `size:T8`（UINT32） | 本次样本 0 或 4 字节 |
| 方向 | **无独立字段** | 由 `Id`/`Opcode` 判定：10/42=发出，11/43=收到，12=CONNECT，13=DISCONNECT，15=ACCEPT，18=TCPCOPY |
| 协议 | **无独立字段** | 由 `Task` 判定：10=TCPIP，11=UDPIP；或 ID 段（10~18/26~34 为 TCP，42/43/49/58/59 为 UDP） |
| TCP 选项 | `mss`、`sackopt`、`tsopt`、`wsopt`、`rcvwin`、`rcvwinscale`、`sndwinscale`（仅 id=12/15 等 CONNECT/ACCEPT） | 实测值见 4.1 |

IPv6 事件（manifest id=26~34、58、59）**本窗口未捕获到**，因此 IPv6 地址属性名与类型（预期不同于 `saddr/daddr`）**本机未验证**，不得按 IPv4 字段推断。

### 4.5 DNS-Client：查询开始（id=3006）

实测属性清单与真实样本（受控 `Resolve-DnsName localhost -Type A`，发起进程 pid=32748）：

```text
=== id=3006 version=0 opcode=0 level=4 task=0 keyword=0x8000000000000000 pid=32748 tid=13240 provider={1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} ===
  [0] QueryName:T1
  [1] QueryType:T8
  [2] QueryOptions:T10
  [3] ServerList:T1
  [4] IsNetworkQuery:T8
  [5] NetworkQueryIndex:T8
  [6] InterfaceIndex:T8
  [7] IsAsyncQuery:T8
```

```text
=== id=3006 ... pid=32748 tid=13240 ... ===
  [0] QueryName:T1 = localhost
  [1] QueryType:T8 = 1 (0x1)
  [2] QueryOptions:T10 = 196616 (0x30008)
  [3] ServerList:T1 =
  [4] IsNetworkQuery:T8 = 0 (0x0)
  [5] NetworkQueryIndex:T8 = 0 (0x0)
  [6] InterfaceIndex:T8 = 0 (0x0)
  [7] IsAsyncQuery:T8 = 0 (0x0)
```

### 4.6 DNS-Client：查询结束（id=3008）

实测属性清单与真实样本（同一查询）：

```text
=== id=3008 version=0 opcode=0 level=4 task=0 keyword=0x8000000000000000 pid=32748 tid=13240 provider={...} ===
  [0] QueryName:T1
  [1] QueryType:T8
  [2] QueryOptions:T10
  [3] QueryStatus:T8
  [4] QueryResults:T1
```

```text
=== id=3008 ... pid=32748 tid=13240 ... ===
  [0] QueryName:T1 = localhost
  [1] QueryType:T8 = 1 (0x1)
  [2] QueryOptions:T10 = 196616 (0x30008)
  [3] QueryStatus:T8 = 0 (0x0)
  [4] QueryResults:T1 = 127.0.0.1;
```

### 4.7 DNS-Client：DNS Client Service 侧事件（id=3009 / 3016 / 3018）

这些事件由 `svchost.exe`（实测 pid=3140）写出，通过 `ClientPID:T8` 关联真正发起查询的进程。

实测属性清单摘录：

```text
=== id=3009 version=2 ... pid=3140 tid=27672 ... ===
  [0] QueryName:T1
  [1] IsParallelNetworkQuery:T8
  [2] NetworkIndex:T8
  [3] InterfaceCount:T8
  [4] AdapterName:T1
  [5] LocalAddress:T1
  [6] DNSServerAddress:T1
  [7] ClientPID:T8
  [8] QueryBlob:T16
  [9] ParentBlob:T16

=== id=3016 version=2 ... pid=3140 tid=27672 ... ===
  [0] QueryName:T1
  [1] QueryType:T8
  [2] QueryOptions:T10
  [3] InterfaceIndex:T8
  [4] ClientPID:T8
  [5] QueryBlob:T16

=== id=3018 version=2 ... pid=3140 tid=27672 ... ===
  [0] QueryName:T1
  [1] QueryType:T8
  [2] QueryOptions:T10
  [3] Status:T8
  [4] QueryResults:T1
  [5] ClientPID:T8
  [6] QueryBlob:T16
```

实测值样本（后台查询，含 AAAA 与失败状态）：

```text
=== id=3016 version=2 ... pid=3140 tid=27672 ... ===
  [0] QueryName:T1 = www.workbuddy.cn
  [1] QueryType:T8 = 28 (0x1c)
  [2] QueryOptions:T10 = 722827741266862080 (0xa08000040026000)
  [3] InterfaceIndex:T8 = 0 (0x0)
  [4] ClientPID:T8 = 8564 (0x2174)
  [5] QueryBlob:T16 = 2623915706960 (0x262ed904a50)

=== id=3018 version=2 ... pid=3140 tid=27672 ... ===
  [0] QueryName:T1 = www.workbuddy.cn
  [1] QueryType:T8 = 28 (0x1c)
  [2] QueryOptions:T10 = 722827741266862080 (0xa08000040026000)
  [3] Status:T8 = 0 (0x0)
  [4] QueryResults:T1 = 111.31.3.49;111.31.2.250;
  [5] ClientPID:T8 = 8564 (0x2174)
  [6] QueryBlob:T16 = 2623915706960 (0x262ed904a50)
```

另一条查询的失败状态样本（实测）：

```text
=== id=3018 ... ===
  [1] QueryType:T8 = 28 (0x1c)
  [3] Status:T8 = 9701 (0x25e5)
```

另有 id=1001（DNS 服务器配置，pid=3140）实测字段：`Interface:T1 = WLAN`、`TotalServerCount:T8 = 2`、`Index:T8 = 2`、`DynamicAddress:T4 = 1`、`AddressLength:T8 = 16`、`Address:T14 = hex[16]=0200000065c6c6c60000000000000000`。

### 4.8 DNS-Client 字段归纳（仅基于上述实测）

| 语义 | 字段名 / 类型 | 出现事件 ID |
| --- | --- | --- |
| 查询名 | `QueryName:T1`（UNICODESTRING） | 3006、3008、3009、3016、3018 |
| 查询类型 | `QueryType:T8`（UINT32，1=A，28=AAAA 实测） | 3006、3008、3016、3018 |
| 查询状态 | `QueryStatus:T8`（3008）、`Status:T8`（3018） | 实测值 0（成功）、9701（失败/无结果，未渲染文案） |
| 结果地址串 | `QueryResults:T1`（分号分隔，如 `127.0.0.1;`、`111.31.3.49;111.31.2.250;`） | 3008、3018 |
| 真正发起进程 PID | 3006/3008 用事件头 `ProcessId`；3009/3016/3018 用 `ClientPID:T8` | 全窗口 |
| 服务器/接口 | `ServerList:T1`（3006）、`DNSServerAddress:T1`/`AdapterName:T1`/`LocalAddress:T1`（3009）、`InterfaceIndex:T8`（3006/3016） | — |
| 查询关联 ID | `QueryBlob:T16`（POINTER）、`ParentBlob:T16` | 3009、3016、3018 |

---

## 5. 事件量与背压评估（实测）

会话配置（探针代码与输出）：`BufferSize=128 KB`、`MinimumBuffers=64`、`MaximumBuffers=256`、`FlushTimer=1`、`EVENT_TRACE_REAL_TIME_MODE`。

| 采集 | 窗口 | 事件数（全进程） | 目标进程事件数 | events_lost | rt_buffers_lost |
| --- | --- | --- | --- | --- | --- |
| Kernel-Network 全掩码（3 轮 TCP + 1 轮 UDP 回环） | 约 3.5 s（0.5 s 预热 + 操作 + 2.5 s 排空） | 1079 | 29（id 10×6、11×6、12×3、13×3、15×3、18×6、42×1、43×1） | 0 | 0 |
| Kernel-Network `0x30` | 同上 | 1113 | 29 | 0 | 0 |
| DNS-Client 全掩码（后台 + localhost 查询） | 约 3.5 s | 82（id=3006/3008 各 20、3016/3018 各 16、3009×8、1001×2） | 受控 powershell pid=32748 的样本见 4.5/4.6 | 0 | 0 |
| DNS-Client `0x8000000000000000` | 同上 | 10 | 3006×4、3008×4、1001×2 | 0 | 0 |

分布特征：Kernel-Network 的 `id=11(RECV) 404`、`id=18(TCPCOPY) 273`、`id=10(SEND) 270` 合计约 88%；DNS-Client 的 3006/3008/3016/3018 成对出现（查询开始/结束、发出/响应）。

**背压含义**：本机短时窗口即可达约 300 事件/秒（仅回环+后台），且 SEND/RECV 占绝大多数；生产实现需要环形缓冲 + 批量消费 + 可丢弃策略，并对 DNS 的 `ClientPID`/`QueryBlob` 做关联，不能按同步逐条处理设计。

---

## 6. 受控触发操作（实测）

Kernel-Network 探针内部操作（输出摘录）：

```text
>>> MARK controlled-loopback-start
>>> MARK tcp-listen 127.0.0.1:6109
>>> MARK tcp-round-0
>>> MARK tcp-accept from 127.0.0.1:6110
>>> MARK tcp-round-1
>>> MARK tcp-accept from 127.0.0.1:6111
>>> MARK tcp-round-2
>>> MARK tcp-accept from 127.0.0.1:6112
>>> MARK tcp-closed
>>> MARK udp-loopback
>>> MARK udp-closed
>>> MARK controlled-loopback-end
```

DNS 探针调用系统自带工具（输出摘录）：

```text
>>> MARK controlled-dns-start
>>> MARK spawn powershell.exe pid=32748
>>> MARK exit  powershell.exe pid=32748
>>> MARK spawn nslookup.exe pid=31656
>>> MARK exit  nslookup.exe pid=31656
>>> MARK spawn ping.exe pid=19572
>>> MARK exit  ping.exe pid=19572
>>> MARK controlled-dns-end
```

说明：`nslookup localhost` 经本机配置的 DNS 服务器返回 `Non-existent domain`（实测输出：`*** public1.114dns.com 找不到 localhost: Non-existent domain`），`Resolve-DnsName localhost -Type A` 则由 hosts 解析得到 `QueryResults=127.0.0.1;`，`ping localhost` 解析到 `::1`。所有查询名均为 `localhost`，未访问外部主机。

---

## 7. 限制与未验证项（如实记录）

- 探针的值格式化器对名字含 `Addr` 的 UINT32 统一附加点分十进制显示；因此原始日志中 `AddressLength:T8 = 16 (16.0.0.0)`，本文只取数值 16。这是探针显示副作用，不是事件字段语义。
- IPv6 网络事件（Kernel-Network id=26~34、58、59）在本窗口**未捕获**，IPv6 地址属性名/类型未验证。
- DNS-Client 的 147 条 manifest 事件中仅 6 种在窗口内出现；其余 ID 字段未验证。
- `wevtutil gp /ge:true` 的 `message` 为资源 ID，本机未渲染事件名；文档中的事件语义描述仅基于 opcode/task 与属性名，未引用未渲染的文案。
- 仅验证本机（Windows `10.0.26300.10075`）管理员会话；其它 Windows 版本的 Provider/关键字差异未验证。
- 未做长时间高压压力测试；事件量结论仅覆盖上述约 3.5 秒窗口。
