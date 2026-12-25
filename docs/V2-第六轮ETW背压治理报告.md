# AEGIRN V2 第六轮：ETW 背压治理与回归报告

日期：2026-12-25　范围：SQLite 保留清理写锁治理、ETW 持久化隔离指标、自保护清单重建超时修复、生产规模库回归与真实内核 ETW 实机重验。

**结论先行**：第六轮针对「保留清理长写事务阻塞实时 ACK」的治理在 7 类生产规模库合成负载场景中 **7/7 PASS（dropped=0，单批写事务最大 781ms，实时写锁等待 ≤1ms）**，数据完整性无回归，全量工作区测试 1056 项通过。但**真实内核 ETW 实机重验未完全通过**：30 秒短窗口 dropped=0，持续 4 分钟高突发 + 长时人工清理时出现 file 30,401 / network 1,465 丢弃；无清理对照组在相同真实 ETW 洪峰下 network 丢弃 161,444（83.35%），证明残留根因已从「清理长写事务」转移为「原始 ETW 突发速率超过采集/落盘吞吐与队列容量」。因此**最终判定为 PARTIAL（部分通过，不可认定背压问题已彻底解决）**。

---

## 一、根因与修改前后 EXPLAIN QUERY PLAN

第五轮生产实测：手动与自动保留清理期间 `DELETE` 单语句持写锁 **24.8s**，SQLite WAL 单写者模型阻塞实时事件 ACK 提交，导致 network dropped 32.52%～67.35%、p99 45s。旧实现在单个 `BEGIN IMMEDIATE` 事务内执行 `DELETE ... WHERE rowid IN (SELECT rowid FROM security_event WHERE ... ORDER BY event_time, rowid LIMIT 2000) RETURNING ...`，候选定位与删除同时持写锁，且每批从最早时间重扫数十万受保护行。

生产规模源库 `data/round6/prod_before.db`（1,710,960,640 字节；945,879 条 `security_event`；313,222 条 `evidence_id_map`；455,928 条 `alert_evidence_index`；52,850 条受保护事件；18,967 条源库既有的悬空证据引用）上的查询计划（完整输出见 `data/round6/explain_plans.txt`）：

| 阶段 | SQL | 关键 EXPLAIN QUERY PLAN | 含义 |
|---|---|---|---|
| 修改前 | `DELETE ... WHERE rowid IN (SELECT rowid FROM security_event WHERE event_time<? AND ... AND 证据保护谓词 ORDER BY event_time, rowid LIMIT 2000) RETURNING ...` | `SEARCH security_event USING INDEX idx_type_time (event_type=? AND event_time<?)`；`USE TEMP B-TREE FOR ORDER BY`；3 个相关子查询 | 写事务内完成大范围索引扫描 + 排序 + 证据子查询，持写锁时间与候选数线性相关 |
| 修改后（只读候选） | `SELECT rowid, event_time, event_id, event_type FROM security_event INDEXED BY idx_event_time_id WHERE event_time<? AND (event_time,event_id)>(?,?) AND ... ORDER BY event_time, event_id LIMIT 500` | `SEARCH security_event USING INDEX idx_event_time_id (event_time<?)`；无 `USE TEMP B-TREE FOR ORDER BY` | 不持写锁；keyset 游标越过受保护前缀，避免每批 O(N²) 重扫 |
| 修改后（小批删除） | `DELETE FROM security_event WHERE rowid = ? AND event_time < ? AND ... AND 证据保护谓词 RETURNING ...` | `SEARCH security_event USING INTEGER PRIMARY KEY (rowid=?)` + 3 个点查相关子查询 | 单行主键点查复验，单批 ≤500 行小事务 |

配套治理：`WriteGate` 实现「实时优先、维护等待登记后禁止新实时写插队」，单批有界推进并在批间让出；`reclaim_free_pages` 改为 `PRAGMA incremental_vacuum(256)` 最多 16 次、块间 20ms；`RetentionControl` 支持暂停/恢复；补齐 `cleanup_tx_*`、`scan_max`、`lock_wait_max` 与各 lane 的 `peak_depth`、`oldest_event_age_ms`、吞吐与写锁等待指标。

---

## 二、代码改动与测试修复

- `storage/src/retention.rs`：只读 keyset 候选扫描 + `MAX_DELETE_TX_ROWS = 500` 硬限制 + `DELETE_BATCH_YIELD_MS = 50` 批间让出 + `RetentionControl` 暂停/恢复 + `cleanup_tx_total_ms/max_ms`、`cleanup_scan_max_ms` 统计。
- `storage/src/database.rs`：`WriteGate` 优先级门控、`maintenance_write_guard()`、分块 `incremental_vacuum(256)`。
- `storage/src/batch_writer.rs`、`wal/wal_sink.rs`、`event-model/src/batch.rs`：写锁等待耗时统计。
- `event-pipeline/src/{health,queue,isolation,persistence}.rs`、`app-api/src/monitoring.rs`：每 lane `peak_depth`、`oldest_event_age_ms`、`enqueue_rate`/`dequeue_rate`、`write_lock_wait_max_ms` 等健康快照字段。
- `app-api/src/{maintenance,routes}.rs`、`app/src/{bootstrap,monitoring}.rs`：手动保留清理 `/run|/status|/pause|/resume` 与权限映射，监控任务接入 `RetentionControl`。
- **额外修复（原遗留失败项）**：`aegirn-app-api` 用例 `self_protection_integrity_and_wfp_status_are_real` 的 `POST /api/v1/self-protection/manifest/rebuild` 返回 408 `E_REQUEST_TIMEOUT`。根因为该接口在 5s 请求超时内对约 50MB 测试可执行文件同步执行 3 次全量 SHA-256（`defense.rs` 重建基线与 `verify_with_binary` 各一次，handler 随后 `check_integrity()` 再一次），且阻塞 Tokio current-thread 运行时。修复：`rebuild_integrity_manifest_with_report` 复用单次真实哈希写入基线与报告校验（`check_integrity` 仍重算实时哈希，不跳过校验、不伪造 manifest）；status/rebuild handler 移入 `spawn_blocking`；两条路由绑定 `request_timeout.max(30s)` 有界超时，认证与权限映射不变。提交 `0229c6d`。

验证：`cargo test --workspace --offline --locked -j 2` **62 个测试二进制、1056 项测试全部通过，0 失败**；此前 `test_all.log` 中唯一失败的 408 用例现 3.48s 通过（`test_app_api_after.log`：7 个二进制 123 项通过）。

---

## 三、生产规模库 7 类合成负载回归（探针实测）

探针 `backend/crates/app/examples/round6_backpressure_probe.rs`，release 构建，从 `prod_before.db` 独立拷贝 1.71GB 库，经真实 `IsolatedPipeline → WAL → BatchWriter → SQLite` 链路投递合成 ETW 事件，与真实 `run_cycle_with_control` 并发；每场景 10s，结果 `data/round6/probe_results.json`：

| # | 场景 | 投递/接收/落库 | dropped | 队列峰值 | p99(ms) | 写锁等待 p95/max(ms) | 清理行数/批数 | 单批事务 max(ms) | 扫描 max(ms) | 总耗时(ms) | 判定 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 01 | 无清理基线（file/network 各 300/s，process/dns 各 20/s） | 6520/6520/6520 | 0 | 160 | 427 | 1/1 | — | — | — | — | PASS |
| 02 | 同负载并发清理（上限 20k 行） | 6500/6500/6500 | 0 | 100 | 234 | 0/1 | 20000/40 | 612 | 6583 | 26617 | PASS |
| 03 | 受保护证据密集库并发清理 | 4240/4240/4240 | 0 | 40 | 163 | 0/0 | 20000/40 | 374 | 2401 | 29868 | PASS |
| 04 | File/Network 各 1200/s 高速并发清理 | 24024/24024/24024 | 0 | 576 | 497 | 0/0 | 20000/40 | 600 | 1761 | 18613 | PASS |
| 05 | 清理暂停 1.5s 后恢复 | 6100/6100/6100 | 0 | 40 | 186 | 0/0 | 20000/40 | 350 | 3003 | 27319 | PASS（暂停期新增批次 0） |
| 06 | 清理中途数据库重启续删 | — | 0 | 0 | — | — | 5000/10 + 5000/10 | 314 / 137 | 3620 / 1808 | 24409 / 23230 | PASS（幂等续删） |
| 07 | High 级 process 100/s 与低优先级洪峰/清理并发 | 13530/13530/13530 | 0 | 370 | 453 | 0/0 | 20000/40 | 781 | 3066 | 26522 | PASS（受保护事件 +1010） |

**关键改善**：单批写事务最大 781ms（第五轮 24.8s → 约 31.8 倍下降）；7 场景累计 65,914 条合成事件全部落库，`dropped=0`、`ingress_dropped=0`、`protection_failures=0`；p99 最大 497ms（第五轮 45s）；实时写锁等待最大 1ms；每次清理回收 16,797,696 字节。

---

## 四、数据完整性 before/after 终检

对照源库 `prod_before.db` 与全部 7 个探针后置库（以及两次实机后置库）：

| 指标 | before（源库） | after（01～07） | 说明 |
|---|---|---|---|
| `PRAGMA integrity_check` | ok | ok | 全部一致 |
| `PRAGMA foreign_key_check` | 0 | 0 | 无外键违规 |
| `evidence_id_map` 行数 | 313,222 | 313,222 | 证据映射未丢失 |
| `alert_evidence_index` 行数 | 455,928 | 455,928 | 证据索引未丢失 |
| 证据索引悬空引用 | 18,967 | 18,967 | **源库既有历史值，清理未增加** |
| 受保护事件数 | 52,850 | 52,850（07 为 53,860） | 07 增加的 1,010 条为本次注入的 High 级受保护事件，未被清理 |
| `security_event` 总数 | 945,879 | 与 `before + 落库数 - 删除数` 精确一致（如 02：945,879+6,500−20,000=932,379） | 无静默丢失 |

---

## 五、是否实机重验：是（隔离实例 + 真实内核 ETW）

使用 release `aegirn-service.exe --console` 启动隔离实例（端口 18796、`AEGIRN_DATA_DIR=data/round6/verify-run6`、独立 ETW 会话 `*-VERIFY6`、生产规模库拷贝），由真实文件创建/重命名/删除（9,120 次文件操作）与真实 TCP 连接（2,280 次）产生 **Windows 内核 Kernel-File / Kernel-Network ETW 事件**，并记录 `/api/v1/health` 与 `/api/v1/maintenance/retention/status`。结果见 `data/round6/real_etw_results.json`、`real_etw_final.json`、`real_etw_baseline.json`。

1. **短窗口（30s，人工清理 run/pause/resume 均返回 202/200/200）**：四 lane `dropped=0`，`protection_failures=0`；file 接收 28,186 / peak 6,703（19.96%容量），network 接收 18,511 / peak 5,877（18.80%）；`write_lock_wait_max_ms ≤1`；p99 file 8,741ms、network 9,928ms。
2. **持续窗口（约 4 分钟，人工清理 3 轮 × 100,000 行仍在执行）**：清理已执行 132 批 / 删除 35,500 行，`max_batch_ms=3,918`、`max_scan_ms=7,394`、`max_lock_wait_ms=11,485`；容量升至 strict 96.2%（2GB 上限）；出现 **file dropped 30,401（37.2%）、network dropped 1,465（3.95%）**，p99 升至 227,035ms / 185,350ms，实时 `write_lock_wait_max_ms=3,726`。`protection_failures=0`，即真实队列背压丢弃而非容量保护丢弃。
3. **无清理对照组（同负载、同库拷贝、`maintenance.enabled=false`）**：network 在 t=4s 即开始丢弃，最终接收 193,688（约 6,400 事件/s 突发）、**dropped 161,444（83.35%）**，而 `write_lock_wait_max_ms ≤3`；file `dropped=0`。

**实机诊断**：残留背压并非由保留清理写锁单独造成——无清理时原始网络 ETW 洪峰（约 6,400/s）已远超 network lane 16,384 容量与落盘吞吐（约 1,200～1,700/s），4 秒内即触发丢弃；长时人工清理在 1.7GB→2GB 库上进一步把落盘吞吐压低至约 60～250/s，并出现 7.4s 候选扫描与 11.5s 门控等待，使丢弃提前并放大。数据库 `integrity_check=ok`、外键违规 0。

**环境复原**：已停 `*-VERIFY6` 五个 ETW 会话、终止隔离实例、端口 18796 无监听；生产 `AegirnService` 全程未被改动。

---

## 六、最终判定与后续建议

| 维度 | 判定 | 依据 |
|---|---|---|
| 编译与全量测试 | PASS | release 成功；工作区 1056 项测试通过；408 用例已修复 |
| 7 类合成负载背压回归 | PASS（7/7） | dropped=0，单批事务 ≤781ms，写锁等待 ≤1ms，p99 ≤497ms |
| 数据完整性 | PASS | integrity_check ok、FK 0、证据映射/索引不变、无新增悬空引用 |
| 真实内核 ETW 实机重验 | **FAIL（残留背压）** | 持续高突发 + 长时清理：file 30,401 / network 1,465 丢弃；无清理对照组 network 161,444 丢弃 |
| **总体** | **PARTIAL（部分通过）** | 第六轮成功消除「清理长写事务阻塞 ACK」这一主因，但**不能认定 ETW 背压问题已完全解决** |

后续第七轮建议（按优先级）：
1. 为单批删除事务增加**时间预算硬上限**（如 250～300ms 主动收尾），并按实时队列深度自适应拉长批间让出，压低实时写锁等待尾延迟。
2. 优化证据保护候选扫描（当前实机最长 7.4s），避免长读事务阻塞 WAL checkpoint 与写吞吐。
3. 针对真实内核 ETW 突发做采集端准入/限流与队列容量重估，并评估磁盘与 2GB 容量预算（1.7GB 生产库叠加实时写入极易触发 strict 水位）；在不降低高危事件保障的前提下处理低价值洪峰。
4. 生产部署后按真实负载重验，以 `dropped=0`、p99 与 `cleanup_tx_*` 为放行门槛。

> 复现命令与数据：`data/round6/probe_results.json`、`data/round6/explain_plans.txt`、`data/round6/real_etw_results.json`、`real_etw_final.json`、`real_etw_baseline.json`、`data/round6/test_workspace2.log`。
