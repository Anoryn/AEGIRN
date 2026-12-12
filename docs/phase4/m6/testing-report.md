# M6 测试报告

日期：2026-12-12
环境：Windows / Rust 1.99 / MySQL 8.4（真实库）/ Node + vitest。

---

## 1. 测试结果总览

| 包 / 目标 | 结果 | 测试函数耗时 |
| --- | --- | --- |
| `usp-correlation`（lib） | **51 passed / 0 failed** | 0.01 s |
| `usp-auth`（lib + 集成） | **17 passed / 0 failed** | 0.00 s |
| `usp-storage --lib` | **84 passed / 0 failed / 3 ignored** | 0.40 s |
| `usp-storage --test batch_writer_integration` | **1 passed / 0 failed** | — |
| `usp-storage --test m4_batch_crash_recovery` | **4 passed / 0 failed** | 0.08 s |
| `usp-storage --test m5_risk_event_idempotency` | **1 passed / 0 failed** | 0.03 s |
| `usp-app-api`（lib + 5 集成目标） | **73 passed / 0 failed** | 0.05 s 合计 |
| 前端 `src/features/investigation` | **28 passed / 0 failed** | — |
| 前端全量 | **168 passed / 3 failed / 2 skipped** | — |

**编译**：`cargo build -p usp-app` 通过；`npx tsc --noEmit` 通过。

**真实 MySQL 测试**：已执行且通过（`m6_mysql_tests::mysql_correlation_queries_return_real_evidence`）。

**前后端集成验证**：已执行——在隔离只读实例（端口 18787，采集器关闭）上对真实库发起端到端请求，
覆盖 7 个端点、认证、错误码与两页分页（详见 §6）。

---

## 2. 15 秒硬限制

### 2.1 合规命令（热构建，实测）

| 命令 | 实测耗时 |
| --- | --- |
| `cargo test -p usp-correlation` | **1.34 s** |
| `cargo test -p usp-auth` | **1.30 s** |
| `cargo test -p usp-storage --lib` | **1.98 s** |
| `cargo test -p usp-storage --test batch_writer_integration` | **2.09 s** |
| `cargo test -p usp-storage --test m4_batch_crash_recovery` | **1.57 s** |
| `cargo test -p usp-storage --test m5_risk_event_idempotency` | **1.40 s** |
| `cargo test -p usp-app-api` | **1.79 s** |
| `npx vitest run src/features/investigation/query.test.ts` | **4.02 s** |
| `npx vitest run src/features/investigation/CorrelationPanel.test.tsx` | **7.56 s** |

### 2.2 超限命令与处理

| 命令 | 实测 | 处理 |
| --- | --- | --- |
| `cargo test -p usp-storage`（全部目标） | 冷构建 >15 s | **拆分**为 `--lib` 与 3 个集成目标分别执行 |
| `cargo test -p usp-storage --lib`（冷构建/重链接） | 14.6 s（临界） | 先 `--no-run` 预构建，再运行；热构建 1.98 s |
| `npx vitest run src/features/investigation`（两文件） | 17.2 s | **拆分**为单文件执行（4.02 s / 7.56 s） |
| `npx vitest run`（全量前端） | 45.4 s | 不作为门禁命令；仅用于回归全景。原因：vitest 冷启动 transform+setup 约 10 s、jsdom 环境初始化约 9 s，属既有基线条件（改动前全量约 40 s） |

**没有通过延长 timeout 解决问题**：上述超限均以拆分批次 + 预构建方式消除，
`timeout 15` 始终作为硬上限使用。

### 2.3 超时中断的后果（已修复）

以 `timeout 15` 直接运行全量 storage 目标时，进程被杀死，导致：

- `m5fe_monitoring_api` 的测试行未执行清理，遗留 `source='m5fe.monitoring.api.test'` 的行；
- `batch_writer_integration` 本身无清理逻辑，累计遗留 88 行 `integration.test`。

后果是 `mysql_risk_stats_aggregate_by_level`（按时间窗精确计数的断言）**持续失败**。
清理后复跑通过。此问题已记录在 `test-artifact-cleanup.md`。

---

## 3. 测试覆盖对照（对照 M6 §11 要求）

### 3.1 进程

| 要求 | 覆盖用例 |
| --- | --- |
| PID 复用 | `pid_reuse_detected_by_overlapping_windows`、真实库 PID 复用 Top10、`overlapping_same_pid_instances_force_ambiguity` |
| InstanceId 匹配 | `instance_id_match_is_exact_and_conclusive`、真实库 `process_facts` |
| 父子进程关系 | `unique_covering_parent_resolves_with_strong_evidence`、`children_are_bounded_by_parent_lifetime` |
| 缺失创建事件 | `missing_create_time_yields_no_lifetime`、`child_without_create_time_cannot_be_resolved` |
| 缺失退出事件 | `missing_exit_uses_last_observed_not_now` |
| 时间边界 | `parent_started_after_child_is_not_matched`、`parent_exited_before_child_is_not_matched`、`lifetime_applies_exit_slack` |

### 3.2 网络

| 要求 | 覆盖用例 |
| --- | --- |
| TCP | 真实库 `network_events_for_correlation`（protocol=tcp 过滤） |
| UDP | 真实库 IP 包 `protocols` 统计出现 udp 2 条 |
| 相同五元组不同连接实例 | `same_tuple` 依据上限 `Weak`（`pid_alone_never_exceeds_weak`） |
| PID 复用 | `overlapping_same_pid_instances_force_ambiguity` |
| 进程退出后连接事件 | `event_outside_lifetime_is_unattributable`（含 exit_slack 边界） |
| IPv4 | `isValidIp` + 真实数据 `198.51.100.7` |
| IPv6 | `ipv4_mapped_v6_is_not_treated_as_ipv4` + 真实数据 `2001:DB8::1` |

### 3.3 DNS

| 要求 | 覆盖用例 |
| --- | --- |
| Success | 真实库 `status_breakdown.success = 3` |
| Timeout | 真实库 `status_breakdown.timeout = 1` |
| NoRecords | `dns_tail` 种子事件 `query_status='no_records'` + 前端空应答展示 |
| Failure | 真实库审计 `query_status` 分布 233 条 |
| 多个响应 IP | 审计 `multi_ip=89`；`answer_ips` 含 2 个地址的种子 |
| 相同 IP 被多个域名使用 | 审计 `shared_ip_count=1`；`ip_sharing` 缺口 |
| DNS 缓存与时间窗口 | `dns_window_requires_query_before_connection`、`dns_after_connection_is_not_an_explanation` |
| DoH/DoT 不可见边界 | 不推断、不补全；`no_dns_answer` 缺口显式呈现 |

### 3.4 API

| 要求 | 覆盖用例 |
| --- | --- |
| 认证 | 真实实例 `401`；`correlation_requires_token_and_loopback_route` |
| RBAC | `correlation_endpoints_require_auth_and_new_permission`（`ReadCorrelation`）；`Auditor` 无该权限 |
| 非法参数 | `window_and_limit_validation`、`cursor_roundtrip_and_window_bounds`、`entity=foo → 400` |
| 分页 | 真实实例两页验证（4 条，无重复无遗漏） |
| 稳定排序 | `event_time DESC, event_id DESC`（同时间戳靠 `event_id` 区分，已实测） |
| 时间范围 | ≤7 天校验（真实实例 `>7d → 400`） |
| 空数据 | `empty_timeline` 缺口、前端 Empty 状态 |
| SQL 注入防护 | 全部 `.bind()`；`sql_templates_are_parameterized_and_typed` 断言模板不含 `?`/`{}` |
| 查询边界 | `FACTS_LOOKBACK=7d`、`MAX_FACTS_BATCH=64`、`MAX_REFERENCED_IDS=32`、`limit ≤100` |
| 数据完整性 | 真实库用例断言 7 条种子事件全部取回并按主键清理归零 |

### 3.5 前端

| 要求 | 覆盖用例 |
| --- | --- |
| 详情跳转 | 路径构造器用例（进程/事件/IP/域名/告警/时间线） |
| 关联关系展示 | `关联明细展示关系类型、证据等级与依据` |
| 弱关联标记 | `弱关联标注为推测`、`服务端判定非结论时前端不得提升` |
| 时间线排序 | `按接口顺序渲染`（两条同时间戳事件顺序稳定） |
| 空状态 | `无关联且无事件时显示空状态` |
| 错误状态 | `错误状态显示 Error 并可重试` |
| 分页 | `存在下一页游标时提供加载更多` / `没有下一页时不显示` |
| 筛选 | 窗口校验、实体切换、输入合法性校验 |
| 组件卸载 | 请求 `AbortController` 在卸载/重载时中断（`useEffect` 清理） |

**未删减任何有效断言；未把失败测试改成 skipped；未用 Mock 替代真实 MySQL 验证。**

---

## 4. 既有失败用例（非 M6 引入）

前端全量套件中 3 个用例失败：

- `SystemHealth > 暂停自动刷新后不再轮询，恢复后重新开始`
- `SystemHealth > 在途请求未结束时自动刷新不叠加新请求`
- `RiskEventLink > 从详情打开原始事件详情，全部走真实事件接口`

**证据：这三个用例单独运行时通过；将 M6 前端改动 `git stash` 后在基线上跑全量，同样这 3 个失败。**
因此属于既有的测试隔离/时序敏感问题（jsdom 定时器 + 并行 worker），与本阶段无关，未在本阶段修复。

---

## 5. 真实 MySQL 验证

### 5.1 库内集成测试

`crates/storage/src/m6_mysql_tests.rs::mysql_correlation_queries_return_real_evidence`

种子（同一设备、唯一 dedup 前缀）：父 start、子 start、父 exit、network（无实例标识 /
`pid=9002` / `conn_id=0x1234` / `attribution=unmatched`）、dns（`Example.COM.` + 2 个应答）、
dns_tail（`no_records`）、alert（引用 network 事件）。

断言 12 组：事实聚合、批量取事实、同 PID 实例、实例时间线（含 PID 推断条目）、
IP 时间线（含 DNS 分支）、域名时间线（尾点规范化）、告警反查、告警时间线、
网络过滤（PID/IP/协议/`without_instance`）、DNS 过滤（域名/状态/有应答）、单事件要素。

结束后按 `event_id` 主键删除并复核为 0。**0.32 s 通过。**

### 5.2 服务级端到端

隔离实例：端口 `18787`、`collector.enabled=false`、`file_collector.enabled=false`、
独立 `wal`/`log` 目录、独立令牌。**只读**：不产生新事件。

| 场景 | 结果 |
| --- | --- |
| 无令牌 | 401 |
| `pid=0` | 400 `pid must be a real process id` |
| `entity=foo` | 400 `entity must be one of ...` |
| 窗口 >7 天 | 400 `time window must be increasing ...` |
| 不存在的告警 | 404 |
| PID 历史（24h） | 200 + `no_instance_in_window` 缺口 |
| 进程调查包 | 200（`status=unclosed`、`completeness=missing_both`、links 含 `network_remote_ip` exact） |
| 事件 → 进程 | 200 `attribution=exact`，`candidates` 1 条 |
| IP 包 | 200（4 条网络事件、3 个实例、协议/端口分布） |
| 域名包 | 200（四态分布 success 3 + timeout 1、应答 IP、IP 边等级 `weak`） |
| 统一时间线（domain） | 200（4 条） |
| 两页分页 | 4 条合计，无重复无遗漏 |

---

## 6. 未执行 / 未覆盖项（如实标注）

1. **真实攻击链验证**：库中 network/dns/process 数据为少量真实采集 + 部分此前阶段种子数据，
   不足以验证"完整攻击链"场景。关联逻辑的正确性由单元测试 + 库内集成测试保证。
2. **多设备场景**：未验证（本机单设备）。
3. **WAL 与采集链路回归**：M6 未改动采集与 WAL 代码，仅执行既有 `usp-storage` 测试确认未破坏。
4. **UI 真机（Tauri 窗口）验证**：仅做 vitest + tsc，未在 Tauri 窗口中人工点检。
