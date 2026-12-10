# F11 · 死信补写与清理实施计划（设计阶段）

编制：2026-12-10
状态：计划，未开发；不含迁移文件、代码或运行逻辑变更
前置决策：见 `docs/phase2/f11-dead-letter-design.md` 第 11 节

## 1. 里程碑划分

| 阶段 | 范围 | 交付 | 是否改变运行逻辑 |
| --- | --- | --- | --- |
| P0 | 设计与评审 | 三份文档（设计/风险/计划） | 否 |
| P1 | 只读可观测 | `0003` 迁移、JSONL 导入、`GET /dead-letters`、指标 | 是（新增表与读取接口，写路径不变） |
| P2 | 单条补写 | `POST /{id}/replay`、状态机、对账任务、审计 | 是（新增补写路径，仍走 BatchWriter） |
| P3 | 批量与清理 | 批量补写、丢弃、`purge`、容量与保留策略 | 是 |
| P4 | 桌面端 | 死信页面、筛选、详情、操作确认 | 否（复用 P1–P3 接口） |

建议顺序：P1 → P2 → P3 → P4；P1 可与阶段 3 采集并行，P2 之后再评估是否需要定时清理。

## 2. P1 只读可观测（最小可用）

**迁移 `0003_dead_letter.sql`**（新表，见设计第 5 节）：

- 只 `CREATE TABLE`，不修改既有表；
- 迁移文件独立、可重复执行保护（sqlx 版本表）；
- 在隔离 MySQL 8.4.11 验证：空库全量迁移、已有库增量迁移各一次。

**导入器**（一次性命令，非后台任务）：

- 输入：`<wal_dir>/dead_letter/events*.jsonl`；
- 逐行解析，按 `(event_id, event_time)` 去重插入（`INSERT IGNORE`）；
- 记录导入统计（行数、跳过、失败）与文件 SHA256 到审计日志；
- 导入成功后把文件移入 `archive/`，不删除；
- 可重复执行（幂等）。

**读取接口**：

- `GET /api/v1/dead-letters`：状态 + 时间窗口（≤7 天）+ 类型/严重程度筛选 + 键集分页（≤100）；
- `GET /api/v1/dead-letters/{id}`：脱敏载荷 + 原因 + 尝试记录；
- 权限 `ReadDeadLetters`（Administrator、Observer）；
- 统一错误结构，新增 `E_DEAD_LETTER_NOT_FOUND`。

**指标**：

- `dead_letter_pending`（`quarantined` 计数）、`dead_letter_replay_failed`、`dead_letter_oldest_age_seconds`；
- 接入 `/api/v1/pipeline/metrics` 的 `persistence` 段，前端监控页增加“待处理死信”卡片。

**验收**：隔离库导入 N 条 JSONL → 接口可查、分页稳定、脱敏生效、`Observer` 可读、匿名 401。

## 3. P2 单条补写

**状态机实现**（`storage` crate 内，唯一 DB 访问方）：

```
UPDATE dead_letter_event
SET status='replaying', attempts=attempts+1, last_attempt_at=?
WHERE dead_letter_id=? AND status IN ('quarantined','under_review','replay_failed')
```

影响行数为 0 → 409 `E_DEAD_LETTER_STATE`。

**补写流程**：

1. 读取记录，`payload` + 元数据重建 `UnifiedEvent`；
2. 重新执行 `validate_event_columns`；失败 → `replay_failed`（R9）；
3. `BatchWriter::write_batch([event])`：
   - `inserted=1` → `replayed`；
   - `duplicates=1` → `replayed`（记为 `already_present`）；
   - 错误 → `replay_failed` + `last_error`（截断 512）；
4. 更新状态与 `resolved_*`，写审计。

**对账任务**（启动时执行一次）：

- `replaying` 且 `last_attempt_at` 早于 5 分钟 → 回退 `replay_failed`；
- 可选：抽样比对 `security_event` 是否已有该主键，若有直接置 `replayed`。

**测试**：

- 单条补写成功入库；重复补写返回 `already_present` 且不新增行；
- 并发两次补写：一次 200、一次 409；
- 非法事件补写 → `replay_failed`，不写库；
- 审计包含 `request_id`、目标 ID、结果；
- 权限：`Observer` → 403。

## 4. P3 批量与清理

**批量补写**：

- `POST /dead-letters/replay`：`ids` ≤ 100 或筛选条件 + `expected_count` 必须匹配（防误操作）；
- 逐条执行 P2 流程，返回 `{replayed, already_present, failed}` 汇总 + 逐条结果；
- 限速：每秒 ≤ 100 条（令牌桶），避免与采集写入争用。

**丢弃**：

- `POST /{id}/discard`：`reason` ≥ 10 字符 + `confirm=true`；
- 状态置 `discarded`，记录 `resolved_by/at/note`，审计；
- 不物理删除（保留可追溯），由 `purge` 统一清理。

**清理**：

- `POST /dead-letters/purge`：`older_than_days`（默认 90，最小 7）+ `confirm=true`，单次 ≤ 10,000 行；
- 仅删除 `replayed`/`discarded`；
- 返回删除行数，写审计；
- 定时任务在 P3 之后评估（先手动，观察 2 周）。

**容量保护**：

- 表行数 > 100 万或占用 > 2 GiB → 健康降级 + 告警，并停止新的隔离写入（改为阻塞确认，优先保数据）。

## 5. P4 桌面端

- 侧栏“安全运营”下新增“死信事件”；
- 列表列：隔离时间、事件时间、类型、严重程度、错误码、状态、尝试次数；
- 详情抽屉：脱敏载荷、原因、审计尾部；
- 操作：单条补写/丢弃；批量需二次确认并显示数量；
- 状态徽标：`quarantined` 黄、`replay_failed` 红、`replayed` 绿、`discarded` 灰；
- 全部使用真实接口，无 mock；空/错误/加载态与现有页面一致。

## 6. 测试方案

| 层级 | 用例 |
| --- | --- |
| 单元 | 状态机合法/非法流转；脱敏白名单；`reason` 长度校验；批次上限 |
| 集成（真实 MySQL 8.4.11） | 迁移从零/增量；导入幂等；补写幂等；并发 409；清理只删终态 |
| API | 权限（Observer 只读、匿名 401、Admin 全通）；分页与筛选；统一错误码 |
| 回归 | `cargo test --workspace` 全绿；前端构建与测试；M9 联调不受影响 |
| 灾备 | 补写中断进程 → 对账修复；死信写入失败 → WAL 不确认 |

## 7. 工作量与依赖（相对估计）

| 阶段 | 主要工作 | 依赖 |
| --- | --- | --- |
| P1 | 迁移 + 导入器 + 2 个只读接口 + 指标 | 用户批准迁移与能力 |
| P2 | 状态机 + 补写服务 + 对账 + 审计 | P1 |
| P3 | 批量 + 丢弃 + 清理 + 容量保护 | P2 |
| P4 | 页面与交互 | P1–P3 接口稳定 |

## 8. 回滚策略

- P1：删除新表（无其他依赖）；接口下线；导入文件仍在归档目录，可重新导入；
- P2/P3：停止调用新接口即可，`security_event` 已有行不回滚（幂等，不会重复）；
- 任何阶段都不修改既有表结构，回滚不影响 M9 查询与采集写入。

## 9. 进入开发的前置条件

1. 用户批准 `0003` 迁移与三项新能力；
2. 明确保留期与容量上限；
3. 明确操作者身份方案（当前共享令牌无法归属到人，至少接受“审计 + 关联 ID”级别）；
4. 阶段 3 采集上线计划确认，避免同时变更写入路径。
