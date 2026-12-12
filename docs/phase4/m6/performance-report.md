# M6 性能报告

测量环境：真实 MySQL 8.4，`security_event` ≈ 4.5M 行（51 小时数据），
主服务以 ≈1,560 事件/秒持续写入（验证期间累计持久化 470 万条）。
测量方式：只读探针（`crates/storage/src/audit_m6.rs`）+ 隔离只读 API 实例（端口 18787，采集器关闭）。

---

## 1. 关键结论

1. **全表 JSON 聚合不可行**：4.5M 行全分区扫描 4.8–6.1 s，JSON 聚合超 20 s。
2. **`event_type` 限定是分水岭**：可选行数从 4.5M 降到 13.3 万（下降 34 倍）。
3. **`device_id` 谓词会让优化器选错索引**：`idx_device_event_time` 不含 `event_type`，
   设备维度扫描会遍历百万级行（>6 s）；强制 `idx_type_time` 后同查询 **689 ms**。
4. **两阶段查询把实例聚合从 >20 s 降到 21 ms**。
5. **实例维度关联（`idx_process`）是毫秒级**，这是 M6 的主路径。

---

## 2. 实测数据

### 2.1 基线能力

| 操作 | 耗时 |
| --- | --- |
| `MIN/MAX(event_time)`（松散索引） | 1 ms |
| `COUNT(*)` 全表（分区扫描） | 4.8–6.1 s |
| `event_type='process'` 计数（index-only） | 44–120 ms |
| `event_type='file'` 计数（index-only） | 6.1–7.7 s |

### 2.2 索引选择（决定性）

| 查询形态 | 选择的索引 | 耗时 | 结论 |
| --- | --- | --- | --- |
| `device_id` + `event_time` + JSON `pid` | `idx_device_event_time` | **>6 s（超上限）** | ❌ |
| 同上 + `FORCE INDEX (idx_type_time)` | `idx_type_time` | **689 ms** | ✅ |
| 同上，无 `device_id` | `idx_type_time` | 3–7 ms（2h 窗口） | ✅ |

### 2.3 两阶段 vs 单次聚合

| 方案 | 耗时 |
| --- | --- |
| 单次查询：对候选行做 12 字段 JSON 聚合（`GROUP BY instance`） | **>20 s（超上限）** |
| 两阶段：`instance_ids_by_pid`（单字段提取）+ `process_facts_many`（按实例聚合） | **20.95 s → 0.021 s（facts 部分）** |

`process_facts_many` 处理 26 个实例耗时 **21 ms**。

### 2.4 M6 上线查询形态

| 查询 | 实测 |
| --- | --- |
| Q1 实例事件时间线（`idx_process` 前缀） | 0–4 ms |
| Q2 实例关联网络事件（`idx_process` + 类型过滤） | 0 ms |
| Q3 实例关联 DNS 事件 | 0 ms |
| 按 `remote_addr` 反查（15 分钟窗） | 3–4 ms |
| 按 `query_name` 反查（15 分钟窗） | 0–1 ms |
| `instance_ids_by_pid`（24h 窗口，400 行） | 756 ms |
| `instance_ids_by_pid`（48h 窗口，66k 行，高负载） | ≈21 s |
| 同 device+pid 实例集合（全 48h，无时间窗） | 18.4 s |

### 2.5 端到端（隔离只读实例）

| 请求 | 结果 |
| --- | --- |
| `GET /correlation/ip/198.51.100.7?1h` | 4 条网络事件 + 3 个实例，成功 |
| `GET /correlation/domains/a.example.com?1h` | 4 条 DNS，成功 |
| `GET /correlation/timeline?entity=domain&limit=2` 两页 | 4 条，无重复无遗漏 |
| `GET /correlation/processes/{id}?1h` | 成功，links/gaps 完整 |
| `GET /correlation/alerts/{不存在}` | 404 |

首次实现中 IP 包串行执行 3 次查询，在库高负载下累计超请求预算并返回 504；
改为「单次富化时间线 + 并发 DNS 查询」后通过。

---

## 3. 设计取舍

| 决策 | 理由 |
| --- | --- |
| 查询时关联，不落库 | 避免写放大（1,560 事件/秒）；避免关联结果与原始事件不一致 |
| 强制 `event_type` 限定 | 唯一有效的行数收敛手段（34× 降幅） |
| 强制 `idx_type_time` | 优化器在设备谓词下会选错索引（实测 10× 差距） |
| 两阶段实例查询 | 避免对全部候选行做 12 字段聚合 |
| keyset 分页，不用 OFFSET | 深分页不退化；分页不漏不重（已实测两页验证） |
| 时间窗上限 7 天、默认 24h | 兼顾问调查可用性与分区裁剪 |
| `MAX_EXECUTION_TIME` 提示 | 慢查询由数据库中断，而非挂死连接池 |
| 查询并发闸门（Semaphore=1）+ 截止时间 | 关联查询不得拖垮事件列表 |

---

## 4. 对采集流水线的影响

- 采集热路径**零改动**：`collector-*`、`event-pipeline`、WAL 均未修改。
- 关联查询只走 `usp-storage` 的独立连接，且受 `event_queries` 信号量约束。
- 未引入任何缓存或队列；无不有界内存结构。
- 关联查询失败不影响事件写入：两条路径无共享状态。

---

## 5. 残留风险

| 风险 | 现状 | 建议 |
| --- | --- | --- |
| `payload.pid` 无索引 | 全量窗口按 PID 反查 >15 s | 评估 MySQL 8.4 功能性索引（需技术决策 + 在线 DDL 评估） |
| `payload.remote_addr` / `query_name` 无索引 | 1 小时以上窗口在高负载下数秒 | 同上；或采集侧结构化落列到已有 `network_connection` 表 |
| 库写入压力 | 1,560 事件/秒，查询抖动明显 | 关联查询与采集共用同一实例；后续可考虑读副本（架构变更，需批准） |
| `device_id` 默认不过滤 | 多设备部署会合并事实 | 多设备场景必须显式传 `device_id`（已记录为安全风险） |

---

## 6. 与 15 秒测试限制的关系

性能探针（`m6_a_audit_real_database`）为手动触发的审计工具，单次运行约 107–143 s，
**不属于回归测试**，已标记 `#[ignore]` 并在文档中标注。
回归测试的耗时见 `testing-report.md` §4。
