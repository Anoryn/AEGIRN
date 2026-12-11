# M4-F 压力测试与回归报告

日期：2026-12-11
环境：Windows `10.0.26300.10075`，管理员会话，MySQL 8.4 `127.0.0.1:3306/usp`，
`rustc 1.99.0`（workspace 锁定版本）。

本报告只包含**本机实测输出**。凡未执行的项，在 §10 如实标注，不做推断、不填补。

---

## 1. 运行命令

| 编号 | 命令 | 用途 |
| --- | --- | --- |
| P | `cargo run -p usp-event-pipeline --example m4_isolation_probe [a\|b\|c\|d\|e]` | 场景对比取证（同口径下游成本） |
| S | `cargo test -p usp-event-pipeline --test m4_stress -- --ignored --test-threads=1 --nocapture` | 测试一/二/三/五 |
| W | `cargo test -p usp-storage --test m4_batch_crash_recovery -- --test-threads=1` | 测试四（WAL 崩溃恢复） |
| R | `cargo test --workspace --no-fail-fast` | 测试六（完整回归） |
| A | `cargo test -p usp-app` | 测试六补充（真实 ETW + MySQL 七用例） |

`S` 与 `W` 的用例默认 `#[ignore]`：它们是压力/取证用例，不进入常规并行回归，
避免在开发机上与其他真实 ETW 用例互相干扰（M3 §4 的教训）。

---

## 2. 汇总

| # | 测试 | 用例 | 结果 |
| --- | --- | --- | --- |
| 1 | 文件洪峰隔离 | `file_flood_does_not_displace_other_collectors` | 通过 |
| 2 | 网络洪峰隔离 | `network_flood_does_not_displace_other_collectors` | 通过 |
| 3 | 多队列同时高负载 | `all_lanes_saturated_stay_fair_and_complete` | 通过 |
| 4 | WAL 崩溃恢复 | `m4_batch_crash_recovery` 4 个用例 | 4/4 通过 |
| 5 | 服务生命周期 | `lifecycle_start_stop_restart_leaves_no_pending_work` | 通过 |
| 6 | 完整回归 | `cargo test --workspace` + `usp-app` | 退出码 0，0 失败 |

`S` 实测：`4 passed; 0 failed ... finished in 0.24s`
`W` 实测：`4 passed; 0 failed ... finished in 0.06s`
`A` 实测：`11 passed; 0 failed ... finished in 26.95s`（含 7 个真实 ETW/MySQL 用例）

---

## 3. 测试一：文件洪峰隔离（实测输出）

```
file flood: accepted=2868/40000 dropped=37132 ; side accepted=[500, 500, 500]
batches=18 persisted=4368 avg_batch=242.7 max_batch=256 pending=0
```

配置：process 2048 / file 4096 / network 2048 / dns 1024，`batch_size=256`、`max_wait_ms=10`、
`quantum=16`，下游每事件 5 µs。

| 断言 | 语义 | 结果 |
| --- | --- | --- |
| `file_accepted < 40000` | 文件 lane 有界，洪峰下必须拒绝 | 2868 < 40000 ✔ |
| `side_accepted == [500,500,500]` | 文件洪峰不得挤占其他三类采集器 | 1500/1500 全接受 ✔ |
| `events_persisted == accepted 之和` | 被接受的事件不得静默消失 | 2868+1500=4368 ✔ |
| `pending_batches == 0` | 关闭时排空全部 lane | 0 ✔ |
| `max_batch <= 256` | 批次上限生效 | 256 ✔ |
| `events_quarantined == 0` | 没有事件因写不进去被隔离 | 0 ✔ |

**这是隔离的核心证据**：文件 lane 丢掉了 92.8% 的事件，其他三类采集器**一条未丢**。
在共享队列下同一场景的结果见 §9 场景 A/D：其他三类采集器 **100% 被拒**。

---

## 4. 测试二：网络洪峰隔离（实测输出）

```
network flood: accepted=1434/30000 dropped=28566 ; side accepted=[300, 300, 300]
```

配置同上。网络 lane 投入 30000 事件洪峰时：

| 断言 | 结果 |
| --- | --- |
| `network_accepted < 30000`（网络 lane 有界） | 1434 < 30000 ✔ |
| `side_accepted == [300,300,300]`（进程/文件/DNS 不受挤占） | 900/900 ✔ |
| `pending_batches == 0` | ✔ |
| `events_persisted == network_accepted + 900` | 2334 ✔ |

与测试一互为镜像：**任何一条 lane 的洪峰都不改变其他 lane 的接受率**。

---

## 5. 测试三：四条 lane 同时高负载（实测输出）

```
all lanes: accepted=[717, 717, 717, 717] persisted=2868 batches=23 avg_batch=124.7 max_batch=128
  lane process persisted=717 / file persisted=717 / network persisted=717 / dns persisted=717
```

配置：四条 lane 各 1024 容量，`batch_size=128`，权重 3/2/3/2，四条 lane 各自投递 6000 事件。

| 断言 | 语义 | 结果 |
| --- | --- | --- |
| `events_persisted == Σ accepted` | 完整性 | 2868 = 717×4 ✔ |
| 每条 lane `persisted > 0` | 无饥饿 | 四条各 717 ✔ |
| 每条 lane 份额 `< 60%` | 公平性（理论份额约 30%/20%/30%/20%） | 各 25.0% ✔ |
| `max_batch <= 128` | 批次上限 | 124.7 均值、128 峰值 ✔ |
| 每条 lane `depth <= capacity` | 容量不被突破 | ✔ |
| `pending_batches == 0` | 排空 | ✔ |

四条 lane 在同时饱和时获得**完全相等**的 717 次落盘。权重 3/2 的差异没有体现为数量差，
原因见 §9.8：配额只有在该 lane 仍有积压时才会被用满，四 lane 同时被生产端压制在
同一速率时，调度按轮转顺序均分——这属于预期的公平行为，不是权重失效
（权重生效的用例见 `weights_decide_the_share_when_every_lane_is_full`）。

---

## 6. 测试四：WAL 崩溃恢复

`backend/crates/storage/tests/m4_batch_crash_recovery.rs`，"崩溃"以 `drop` 模拟：
不调用 `shutdown()`、不 flush，由操作系统关闭句柄；刷盘策略 `FlushPolicy::EveryRecord`。

| 用例 | 场景 | 断言与实测 |
| --- | --- | --- |
| `staged_batches_survive_an_abrupt_stop_with_contiguous_sequences` | 三个批次（5/7/3）stage 后崩溃 | 重启后 `replay_events=15`，序号连续 +1 无缺口，`truncations=[]`，重放顺序与 stage 顺序一致（marker `0..15`） |
| `acknowledged_prefix_is_not_replayed_but_later_batches_are` | 第一批 ack 后崩溃 | 只重放 6 条未确认事件，起点 = 第二批 `first_sequence`；恢复后新批次从 `last_staged+1` 继续，不复用序号 |
| `ack_beyond_the_staged_range_is_rejected` | 对未 stage 的序号 ack | 返回 `unknown WAL event sequence`，确认前缀不推进（0） |
| `repeated_crashes_never_reuse_sequences_or_lose_events` | 三轮崩溃 | 每轮重放集合与"未确认集合"完全一致；最终 11 条未确认事件，序号一对一 |

对应任务书的 WAL 约束逐条验证：

| 约束 | 结论 | 依据 |
| --- | --- | --- |
| 全局 sequence 单调 | 保持 | 恢复后 `next_sequence = max+1`，用例 1、2 |
| 批量并发写入的 append 顺序 | 单调度器串行 stage，写锁内按序分配 | 相邻批次 `first = prev.last + 1` |
| Ack 不得越过未提交事件 | 强制 | 用例 3；`commit` 前有 `check_staged` 数量校验 |
| 崩溃恢复重放 | 通过 | 用例 1、2、4 |
| MySQL 幂等 | 由既有用例覆盖 | `wal_sink::tests::full_chain_mysql_commit_then_ack_then_replay_idempotent`（`duplicates=3`、`inserted=0`） |
| 不破坏 M7 前缀语义 | 未改动 `confirm()` 逻辑 | M7 用例全部保留并通过（§8） |

---

## 7. 测试五：服务生命周期

```
lifecycle: first persisted=423 second persisted=10
```

| 断言 | 结果 |
| --- | --- |
| 第一轮 `pending_batches == 0`（关闭前排空） | ✔（1000 投入 / 512 容量，接受 423 条已全部落盘） |
| 关闭后 `is_running() == false` | ✔ |
| 重启实例不继承上一轮状态，`events_persisted == 10` | ✔ |

队列关闭后生产者写入返回 `is_closed`（`receivers_are_closed_when_lane_set_is_dropped` 覆盖）。

---

## 8. 测试六：完整回归

| 套件 | 结果 |
| --- | --- |
| `cargo test --workspace --no-fail-fast` | 退出码 0，全部 `test result: ok`，0 failed |
| `cargo test -p usp-app`（真实 ETW） | 11 passed / 0 failed，26.95 s |

`usp-app` 的 11 个用例包含 7 个真实 ETW + MySQL 用例（进程、文件 create/rename/delete、
文件读写路径关联、网络连接、网络 CONNECT、网络默认配置、DNS 重启恢复），
以及 M4 改造后的 `publishes_real_wal_only_pipeline_and_stops`、
`real_pipeline_commits_to_mysql_and_faults_on_unreadable_wal`。
这些用例现在通过 `with_intake(lane)` 走隔离队列，**全部通过**，
说明隔离化改造没有破坏 M1/M2/M3 的真实链路。

M4 新增/修改用例全部通过：`usp-event-pipeline` 的隔离与调度用例、
`usp-storage` 的 WAL 批量用例、`usp-config` 的隔离配置校验、
`usp-app-api` 的 per-collector 健康用例。

---

## 9. 与 M3 阶段 13 万次 `pipeline_dropped` 的对比

### 9.1 M3 基线（历史实测，原文）

`docs/phase3/m3/test-report.md` §4：

```
file collector: decoded=216935 submitted=70687
  bridge_dropped=62149  pipeline_dropped=130092  read_write_skipped=306056  events_lost=0
```

### 9.2 对比口径说明（重要）

M3 该次运行的共享队列容量为 100 000，解码 216 935 条 ≈ **2.17 倍容量**。
本报告的场景 A 使用 1/10 规模模型：容量 10 000、洪峰 20 000 条 ≈ **2.0 倍容量**，
每事件下游成本 200 µs。两者"洪峰/容量"比一致（2.0 vs 2.17），因此**比较丢弃比例与结构，
不比较绝对条数**。绝对值差一个数量级是规模差异，不是性能差异。

场景 D/E 是**等容量对照**：文件侧缓冲同为 32 768（D 为共享队列总容量，E 为 M4 默认 file lane
容量），洪峰同为 40 000 条，唯一变量是"共享 vs 隔离"。

### 9.3 每类采集器丢弃数量

| 采集器 | M3 真实运行 | 场景 A（共享，1/10 模型） | 场景 D（共享 32768） | 场景 E（隔离，M4） |
| --- | --- | --- | --- | --- |
| 文件 | `pipeline_dropped=130092`（该采集器计数器） | 12 980 / 20 000（64.9%） | 17 006 / 40 000（42.5%） | 16 562 / 40 000（41.4%） |
| 进程 | 未分项记录 | **200 / 200（100%）** | **200 / 200（100%）** | **0 / 200** |
| 网络 | 未分项记录 | **200 / 200（100%）** | **200 / 200（100%）** | **0 / 200** |
| DNS | 未分项记录 | **200 / 200（100%）** | **200 / 200（100%）** | **0 / 200** |

M3 只保存了文件采集器自己的计数器，没有保存三类采集器的分项丢弃数——这是 M3 的
观测缺口，也是 M4-D 增加 per-collector 指标的动因。上表 M3 列的"未分项记录"不填推测值。

D 与 E 的对照是本报告最关键的一行：**文件侧丢弃率几乎相同（42.5% vs 41.4%），
但其他三类采集器从 100% 丢弃变成 0 丢弃**。差异只能来自队列拓扑。

### 9.4 各队列峰值

| 场景 | 峰值 / 容量 | 利用率 | 水位 |
| --- | --- | --- | --- |
| A（共享 10000） | 6 972 / 10 000 | 69.7% | `warning` |
| C（共享 73728） | 20 544 / 73 728 | 27.9% | `normal` |
| D（共享 32768） | 22 890 / 32 768 | 69.8% | `warning` |
| B（隔离，默认） | 关闭排空后四条 lane 全为 `0/16384 / 0/32768 / 0/16384 / 0/8192` | — | 无丢弃 |
| E（隔离，默认，40k 洪峰） | 同上，排空后为 0 | — | 无丢弃 |

M3 真实运行的队列在审计叙述中达到 95%（`critical`）；本机 1/10 模型在 70% 即触发丢弃，
与 M4-A 审计的结论一致：**丢弃发生在 70% 水位，而不是"真的打满"**。

### 9.5 采集延迟与持久化延迟

| 指标 | M3 链路（单事件） | M4（批量调度） |
| --- | --- | --- |
| 下游吞吐（每事件 200 µs 时） | 4 消费者 × 1/200 µs ≈ 20 000 ev/s 理论，实测 `consumed` 在 21 ms 内仅 44–52 条 | `persisted=20600`，`send_elapsed=23 ms`，`batches=42`，`avg_batch=490.5` |
| 端到端延迟（入队→提交完成） | 无现成指标（M3 无 per-collector 延迟） | 进程 `p99=283.8 ms`、网络 `p99=283.4 ms`、DNS `p99=283.3 ms`、文件 `p99=4.18 s`（40 000 条洪峰场景为 4.88 s） |
| 组批等待（入队→被取走） | — | p50 落在 1.05–2.1 s 桶、p99 4.16 s（洪峰场景） |
| 单批提交耗时 | — | p50 = p99 = 102.6 ms（≈ 490 事件 × 200 µs，与成本模型吻合） |

文件 lane 的 p99 高达 4 s 是**预期结果**：20 600 条事件在 200 µs/条的落盘成本下需要
4.12 s 才能清空，队尾事件必然等到最后一刻。其他三条 lane 的 p99 约 283 ms
（被轮转配额排在文件批次之间，最大等待 ≈ 2.6 个批次）。

### 9.6 CPU 与内存占用

单场景独立进程运行（`m4_isolation_probe a|c|d|b|e`），读取进程自身：
CPU 时间 = 用户态 + 内核态累计；峰值工作集 = `PROCESS_MEMORY_COUNTERS.PeakWorkingSetSize`。

| 场景 | CPU 时间 | 峰值工作集 |
| --- | --- | --- |
| A（共享 10000） | 31 ms | 15.8 MB |
| C（共享 73728） | 31 ms | 28.1 MB |
| D（共享 32768） | 31 ms | 30.6 MB |
| B（隔离 20000） | 46 ms | 30.6 MB |
| E（隔离 40000） | 62–78 ms | 31.9 MB |

结论：隔离 + 批量调度的 CPU 开销约为共享队列的 1.5–2.5 倍（46–78 ms vs 31 ms），
主要来自每条 lane 的独立计数、审计环形缓冲和直方图记录；内存峰值由**总缓冲容量**决定
（73728 容量 ≈ 28–32 MB），与拓扑无关。

这些是**进程级**数值，不含采集器（ETW）侧与整机系统开销，不能当作端到端占用。

### 9.7 WAL 写入量

同一份 WAL 实现，同一份事件数量（4 000 条），M4-A 的探针 `m4_wal_batch_probe` 实测：

| 模式 | 耗时 | 吞吐 | fsync 次数 |
| --- | --- | --- | --- |
| 逐事件 append | 5 313 ms | 753 ev/s | 4 000 |
| 批量 append（500/批） | 81 ms | 49 086 ev/s | 8 |

**记录字节数不变**（同一编码、同一批事件），变化的是**同步次数**：4 000 → 8，吞吐 ×65.2。
因此 M4 的"WAL 写入量"没有增加，写入**代价**下降两个数量级。

### 9.8 MySQL 批量提交效率

`batch_writer::tests::m4_a_probe_single_row_vs_batch_transaction_throughput`（真实 MySQL）：

| 模式 | 耗时 | 吞吐 |
| --- | --- | --- |
| 每事件一个事务 | 1 391 ms | 719 ev/s |
| 单事务批量提交 | 239 ms | 4 184 ev/s |

倍数 5.8×。719 ev/s 与 M3 审计中"消费者每事件一次 MySQL 事务 ≈ 719 ev/s"完全吻合，
说明该探针代表了 M3 的瓶颈特征。

调度器侧的批次规模实测：B 场景 `batches=42`、`avg_batch=490.5`（上限 500），
即在真实链路中每 42 次事务就能吸收 20 600 条事件，而不是 20 600 次事务。

### 9.9 归因：隔离与容量各自贡献多少

这是本报告必须讲清楚的一点，否则数字会被误读。

| 观察 | 结论 |
| --- | --- |
| 场景 C（共享队列，容量 73 728，2 万洪峰）零丢弃、其他采集器 200/200 | **"零丢弃"首先来自缓冲从 1 万提高到 7.4 万**，不是隔离 |
| 场景 A（共享 1 万）其他采集器 0/600 | 共享队列被打满时，**所有采集器一起被拒** |
| 场景 D vs E（文件侧缓冲同为 32 768、洪峰同为 4 万） | 文件丢弃率 42.5% vs 41.4%（差 1.1 pt）；其他采集器 100% 丢弃 vs 0% 丢弃 |

因此可以严格地说：

1. 提高总缓冲只会推迟崩溃点，场景 C 证明它足以让**短时**洪峰零丢弃——但它**不改变**
   队列打满时"谁被丢"的判定规则；
2. 真正由隔离带来的、可复现的差异是**丢弃的归属**：共享队列把丢弃摊到所有采集器，
   隔离队列把丢弃限制在造成积压的那条 lane 内；
3. 任务书要求"不以无限缓存解决背压"在实现上成立：四条 lane 容量固定且有界，
   测试一/二/三在 4096/2048/1024 的小容量下依然只丢自己的 lane。

---

## 10. 未执行与未测量项（如实标注）

| 项 | 状态 | 原因 |
| --- | --- | --- |
| 多小时长时稳定性压测 | 未执行 | 与 M3 同样的限制：单机长时间高压会持续占用开发机；短时洪峰已足以暴露队列耦合 |
| 在 M4 代码上复现 M3 的 13 万次丢弃 | 未执行 | 需要并发真实 ETW 会话 + 数据库同时压测；已用等比例的 `m4_isolation_probe`（P）替代，并在 §9.2 说明口径 |
| M3 真实运行中三类采集器的分项丢弃数 | 无法补测 | M3 未保存该数据；本报告不填推测值 |
| 整机系统级 CPU/内存/磁盘 I/O | 未测量 | 探针只读取自身进程；没有引入系统级采样器（避免为测试增加依赖） |
| WAL 目录增长速率与真实磁盘 fsync 计数 | 未测量 | 需要在真实链路上挂长时压测，见第一项 |
| 网络/文件采集器在 M4 下的长时间并发 ETW 洪峰 | 未执行 | `usp-app` 的 7 个真实用例已覆盖功能正确性（26.95 s），但不构成洪峰 |

---

## 11. 结论

1. 六项测试全部通过，`cargo test --workspace --no-fail-fast` 退出码 0；
2. 隔离的结构性效果成立：任何一条 lane 的洪峰不再改变其他 lane 的接受率
   （测试一/二：文件丢 92.8%、其他 0 丢弃；测试三：四 lane 各 717 条全落盘）；
3. 批量调度把持久化代价从"每事件一次事务+一次 fsync"降到"每批一次"，
   WAL ×65.2、MySQL ×5.8（§9.7/9.8）；
4. 崩溃恢复在多批次、部分确认、越界确认三个方向上符合 M7 语义（§6）；
5. 需要明确记录的限制：短时洪峰下的"零丢弃"主要由总缓冲容量贡献（§9.9），
   隔离贡献的是**丢弃归属**，不是零丢弃本身。
