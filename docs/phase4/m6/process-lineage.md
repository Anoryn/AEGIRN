# M6-B 进程实例与进程谱系

提交：`4eedd06`（逻辑）、`ebeb63f`（数据访问）、`9eb58aa`（API）
文档口径：所有数字来自 `docs/phase4/m6/data-model-audit.md` 的真实库测量。

---

## 1. 功能目标

以 `InstanceId` 为核心建立进程实例视图，支持：

1. 按 `InstanceId` 归集进程事件；
2. 展示 PID、进程名、创建时间、退出时间；
3. 展示父进程（含"无法确定"的显式状态）；
4. 展示子进程；
5. 展示创建/退出时间线；
6. 标注证据等级；
7. 标注父进程信息缺失；
8. 标注无法确认的关系；
9. 处理创建事件丢失；
10. 处理退出事件缺失；
11. 正确处理 PID 复用。

---

## 2. 架构设计

### 2.1 事实聚合（`process_facts` / `process_facts_many`）

```
create_time = MIN(event_time WHERE event_type='process' AND action='start')
exit_time   = MAX(event_time WHERE event_type='process' AND action='exit')
last_observed = MAX(event_time)          -- 覆盖全部事件类型
pid / parent_pid = 仅从 start 事件取     -- 退出事件的空值不得覆盖
```

- `last_observed` 覆盖**所有**事件类型：网络/DNS/文件事件都能延长存活上界，
  这样"进程还活着但还没退出"的窗口判据才不会过窄。
- `pid` / `parent_pid` 只从 `start` 事件取，避免退出事件里 `parent_pid=null` 把真实父 PID 覆盖掉。
- 回看窗口：`[window_start - 7d, window_end)`，保证创建时间不被请求窗口截断，同时扫描有界。
  早于 7 天前创建的实例会如实报告 `missing_create`。

### 2.2 两阶段查询（性能要求下的必要设计）

直接对候选行做 12 字段 JSON 聚合在真实库上超过 6 秒（触发查询上限）。
因此：

1. `instance_ids_by_pid` / `instance_ids_by_parent_pid` / `instances_for_device`：
   只做**单字段** JSON 提取（`payload->>'$.pid'` 等），返回实例 ID 集合；
2. `process_facts_many`：按 `IN (...)` 走 `idx_process` 按实例聚合完整事实（实测 21 ms）。

### 2.3 谱系判定（`correlation::lineage`）

```rust
resolve_parent(child, candidates, policy) -> ParentResolution
resolve_children(parent, candidates, same_pid_instances, policy) -> ChildrenResolution
```

判定规则：

| 条件 | 结果 | 等级 |
| --- | --- | --- |
| 唯一候选且其存活窗口覆盖子进程创建时刻 | `Resolved` | Strong |
| 多个候选同时覆盖（PID 复用 / 时间重叠） | `Ambiguous`（列出全部候选，**不选定**） | Weak |
| 有 `parent_pid` 但同设备无匹配实例 | `Missing` | Unconfirmed |
| 无 `parent_pid`，或子进程缺创建时间 | `Unresolved` | Unconfirmed |

额外防御：候选中的自身被排除（不把自己当父进程）；候选列表截断至
`MAX_PARENT_CANDIDATES = 8`，防止无界响应。

子进程侧还需父实例**自身身份唯一**：若同设备同 PID 存在时间重叠的其他实例，
返回 `ChildrenResolution::Ambiguous`，不把候选子进程归给"这个"父实例。

---

## 3. 修改文件

| 文件 | 变更 |
| --- | --- |
| `crates/correlation/src/instance.rs` | 新增：`InstanceFacts`、`InstanceCompleteness`、存活窗口与重叠判定 |
| `crates/correlation/src/lineage.rs` | 新增：谱系判定与两族结果类型 |
| `crates/correlation/src/lib.rs` | 导出上述模块 |
| `crates/storage/src/repositories/correlation_repo.rs` | 新增：事实聚合、按 PID/父 PID 的实例 ID 投影 |
| `crates/app-api/src/correlation.rs` | `process_bundle`、`pid_history` 端点 |

---

## 4. API

### 4.1 `GET /api/v1/correlation/processes/{instance_id}`

返回 `process`（事实）+ `parent`（`state` / `evidence` / `candidates`）+ `children` +
`links` + `timeline` + `gaps`。

`process.status` 只有两种取值：

- `exited`：观测到退出事件；
- `unclosed`：**未观测到退出**（不代表仍在运行，前端必须按此文案展示）。

`process.completeness`：`complete` / `missing_create` / `missing_exit` / `missing_both`。

### 4.2 `GET /api/v1/correlation/processes?pid=&device_id=&start=&end=`

PID 历史实例列表。`device_id` **必填**：PID 只在单设备命名空间内有意义。
返回 `instances[]` 与 `pid_reuse_detected` 缺口。

---

## 5. 数据字段

| 字段 | 来源 | 可靠性 |
| --- | --- | --- |
| `instance_id` | `security_event.process_instance_id` | 唯一，CHAR(36) ascii |
| `pid` | `payload.pid`（start 事件） | 99.96% 覆盖；**可复用** |
| `parent_pid` | `payload.parent_pid`（start 事件） | 99.95% 覆盖 |
| `create_time` | 最早 start 事件 | 可能缺失（进程早于采集启动） |
| `exit_time` | 最晚 exit 事件 | 可能缺失（仍在运行或事件丢失） |
| `last_observed` | 该实例任一事件的最晚时间 | 恒存在 |

---

## 6. 关联证据规则

| 依据 | 说明 | 等级贡献 |
| --- | --- | --- |
| `same_parent_pid` | 父 PID 相同 | Weak（单独） |
| `same_device` | 同一设备 | Weak（单独） |
| `parent_lifetime_covers_child` | 父存活覆盖子创建时刻 | Strong |
| `instance_id_match` | 实例标识相等 | Exact |

三者同时成立 → `Strong`（2 个以上独立依据 + 含 Strong 级）。

---

## 7. 测试

```bash
cargo test -p usp-correlation --lib          # 51 passed, 0.01s
cargo test -p usp-storage --lib              # 84 passed, 0.4s（含真实 MySQL 用例）
```

覆盖用例：

| 用例 | 断言 |
| --- | --- |
| 唯一覆盖父进程 | `Resolved` + Strong |
| 父进程晚于子进程创建 | `Missing`，不关联 |
| 父进程早于子进程退出 | `Missing`，不关联 |
| 两个父候选时间重叠 | `Ambiguous` + Weak + 不返回 established parent |
| 无 `parent_pid` | `Unresolved` + Unconfirmed |
| 子进程缺创建时间 | `Unresolved` |
| 自己作为父候选 | `Missing`（防御自指） |
| 候选超过上限 | 截断到 8 |
| 子进程按父存活窗过滤 | 只保留窗口内创建的 |
| 父实例身份歧义 | 子进程 `Ambiguous` |
| 父实例无创建时间 | 子进程 `Unresolved` |

---

## 8. 真实 MySQL 验证

`crates/storage/src/m6_mysql_tests.rs::mysql_correlation_queries_return_real_evidence`
在真实库上插入 7 条事件（父 start / 子 start / 父 exit / network / dns / dns / alert），
断言：父实例 `create_time` 与 `exit_time` 均取得、子实例 `exit_time IS NULL` 但
`last_observed >= create_time`、批量取事实返回 2 条、同 PID 只有 1 个实例。
执行后按主键删除并复核为 0。**通过**（0.32 s）。

---

## 9. 性能

| 操作 | 实测 |
| --- | --- |
| `process_facts`（单实例，`idx_process`） | 0–4 ms |
| `process_facts_many`（26 实例） | 21 ms |
| `instance_ids_by_pid`（24h 窗口，400 行） | 756 ms |
| `instance_ids_by_pid`（48h 窗口，66k 行，库高负载） | ≈21 s → 由 API 截止时间兜底为 `E_QUERY_TIMEOUT` |

**已知限制**：`payload.pid` 无索引，窗口放大到全量时该查询会变慢。
缓解：默认窗口 24h；前端调查页默认 24h。根治需功能性索引（需单独批准，见 §10）。

---

## 10. 已知问题

1. `parent_instance_id` 未持久化 → 谱系最高只到 `Strong`，无法达到 `Exact`。
2. `payload.pid` 无索引 → 全量窗口下按 PID 反查很慢（>15 s）。
   建议后续评估 MySQL 8.4 功能性索引 `INDEX ((CAST(payload->>'$.pid' AS UNSIGNED)))`，
   须走技术决策流程（写放大 + 在线 DDL）。
3. 缺少 `start` 事件的实例（进程早于采集启动）无法参与任何时间窗关联，只能靠
   `instance_id` 精确匹配。
