# M3 测试报告

日期：2026-12-11
环境：Windows `10.0.26300.10075`，管理员会话（`net session` 成功），MySQL 8.4 `127.0.0.1:3306/usp`，
`rustc 1.99.0`，并行执行（未使用 `--test-threads=1`）。

---

## 1. 汇总（真实执行结果）

| 套件 | 通过 | 失败 | 耗时 |
| --- | --- | --- | --- |
| `usp-service`（`usp-app`，含 7 个真实 ETW 集成用例） | 11 | 0 | 51.29 s |
| `usp-app-api` | 25 + 1 | 0 | 0.00 s |
| `usp-collector-core` | 101 | 0 | 0.11 s |
| `usp-collector-windows` | 52 | 0 | 0.21 s |
| `usp-event-model` | 9 | 0 | 0.00 s |
| `usp-event-pipeline` | 46 | 0 | 2.52 s |
| `usp-storage` + 集成测试 | 63 + 2 | 0 | 0.21 / 0.72 s |
| `usp-config` | 23 | 0 | 0.02 s |
| 其余（auth/common/app-core/diagnostics 等） | 22 | 0 | < 0.02 s |
| **合计** | **355** | **0** | **约 60 s（含编译）** |

`cargo test --workspace --no-fail-fast` 退出码 0。

---

## 2. 真实集成测试（不是 mock）

七个用例全部真实建立 ETW 会话、真实写入 WAL 与 MySQL，缺权限或缺少数据库时打印 SKIP 并返回
（记为"未执行"，不算通过）。

| 用例 | 结果 | 关键实测值 |
| --- | --- | --- |
| `real_process_events_reach_wal_mysql_and_recover_after_restart`（M1 回归） | ok | 会话活动、重启恢复 |
| `real_file_events_reach_wal_mysql_and_recover_after_restart`（M2 回归） | ok | create/rename/delete 全链 |
| `real_file_read_write_events_resolve_paths_by_association`（M2 回归） | ok | `include_read_write=true` 路径按对象关联 |
| `real_network_connections_reach_wal_mysql_with_distinct_event_ids` | ok 2.3 s | `decoded=6 submitted=6`，`bridge_dropped=0`、`pipeline_dropped=0`、`events_lost=0` |
| `real_network_connect_events_are_decoded_when_send_recv_enabled` | ok 2.0 s | 开启 SEND/RECV 后 connect 进入桥接 |
| `real_network_default_config_must_capture_connect_events` | ok 4.3 s | 默认配置下 connect 事件不再被抑制 |
| `real_dns_queries_reach_wal_mysql_and_recover_after_restart` | ok 4.3 s（洪峰下 11 s） | `LocalHost` 原样保留、success 行 `answer_ips=["127.0.0.1"]`、timeout 行空数组并标记 `answer_ips`、重启后 `decoded=2` |

网络组覆盖的验收点（真实观测到）：

1. 本机 TCP 回环 3 轮 → **同一五元组 3 次连接产生 3 条不同 `event_id`**（不合并）；
2. `protocol=tcp`、地址 `127.0.0.1`、端口为真实值（字节序修正后）；
3. `connid` 写入 `collector.conn_id`；
4. 关闭 SEND/RECV 时字节为 0 且 `completeness` 含 `bytes`；
5. 载荷中无 `payload_data`/`data` 键（不采负载）；
6. 归因自洽：`unmatched` 时必带 `process_instance` 缺失标记；
7. 停止后 `session_exists_named() == false`（无孤儿会话）。

DNS 组额外覆盖：大小写原样保留、四态字段存在、超时事件不丢、停止/重启独立于网络采集器。

---

## 3. 测试过程中发现并修复的真实缺陷

**这两个缺陷只在真实 ETW 数据下暴露，单元测试用构造数据完全看不出来。**

### 缺陷 1：SEND/RECV 抑制按"方向"判定，误杀 CONNECT/ACCEPT

- 现象：默认配置下 3 轮 TCP 连接采集到 **0 条 connect**，`send_recv_skipped` 达 6.6 万；
- 根因：`is_suppressed(direction)` 用 `direction.is_send_recv()` 判定，而 `CONNECT(12)`、
  `ACCEPT(15)` 的方向同样是 `Outbound`/`Inbound`；
- 修复：改为按事件 ID 判定（仅 10/11 属数据传输），`CONNECT/ACCEPT/CLOSE/UDP` 不再受影响；
- 回归：新增断言 `for event_id in [12,13,15,18,42,43] { !is_suppressed }`。

### 缺陷 2：地址与端口字节序错误

- 现象：`127.0.0.1` 落库为 `1.0.0.127`，`8121` 落库为 `47391`，`443`→`47873`；
- 根因：ETW 的 `saddr/daddr/sport/dport` 以**网络字节序**存放，TDH 按小端读出整数，
  直接 `Ipv4Addr::from(u32)` 会得到反转地址；
- 修复：`Ipv4Addr::from(value.to_le_bytes())`，端口 `u16::swap_bytes()`；
- 验证：回环连接实测 `local=127.0.0.1:8121`，与操作系统实际端口一致。

---

## 4. 用真实数据替代"零丢弃"断言

M2 的经验在 M3 继续成立：并行执行时整机事件洪峰会真实触发丢弃。一次并发运行的实测值：

```
file collector: decoded=216935 submitted=70687
  bridge_dropped=62149  pipeline_dropped=130092
  read_write_skipped=306056  events_lost=0
```

结论与处理：

- 丢弃来自**共享流水线队列**（10 万容量），不是采集器队列 bug；
- 该现象正是 `backpressure-and-isolation.md` 记录的方案 A 已知耦合（M3-D 已获批）；
- 测试层面因此**不串行化整个测试集**，而是给 7 个真实采集用例加**共享闸门**
  `HOT_PATH_TEST_GATE`（同一时刻只跑一个真实 ETW 会话），其余 300+ 用例照旧并行；
- 断言层面统一改为审计恒等式，不再写 `bridge_dropped == 0`。

加闸门前：`usp-app` 9 通过 / 2 失败（M2 文件用例被网络洪峰打成假失败）。
加闸门后：11 通过 / 0 失败，50.39 s。

---

## 5. 未执行 / 未验证（如实记录）

| 项 | 原因 |
| --- | --- |
| `no_records` / `failure` 两种状态的**真实**产生 | `nslookup` 自带 DNS 协议实现，不经 DNS Client 服务，实测不产生 3006/3008；`Resolve-DnsName localhost` 走 hosts 成功路径。只有 `success` 与 `timeout` 被真实观测 |
| IPv6 网络事件 | 探测窗口未捕获 id 26~34/58/59，属性未验证 |
| 非管理员启动的拒绝路径 | 当前会话已提升，未降权验证（代码路径存在：`ProbeReport.elevated=false` → `Failed`） |
| 解码 panic 注入 | 代码有 `catch_unwind` + `malformed` 计数，但未构造真实 panic 记录验证 |
| 长时间（>1 分钟）高压稳定性 | 只做了短时洪峰观测；`events_lost` 在探测中为 0，但未做多小时压测 |
| DNS `9701`/`9501`/`1460` 语义 | 按 Windows 公开错误码约定映射，本机未捕获 |

这些项没有"通过"结论，只有"未执行"。不得在验收报告里写成通过。
