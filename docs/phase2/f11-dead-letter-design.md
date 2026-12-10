# F11 · 死信清理与补写流程设计（仅设计）

编制：2026-12-10
状态：**设计，未开发**（本文档不改变任何运行逻辑，不含数据库迁移）
关联：`docs/phase2-m9-followups.md`、`docs/phase2-pipeline-architecture.md`、`docs/phase2-audit-m8-m9.md`（F4/F11）

## 1. 现状（F4 已实现部分）

| 项目 | 现状 |
| --- | --- |
| 触发条件 | `BatchWriter` 校验失败（`USPError::InvalidInput`，如 `source` 超 64 字符、`dedup_key` 非 ASCII 或超 128 字节、时间戳越界、`schema_version` 溢出） |
| 写入位置 | `<wal_dir>/dead_letter/events.jsonl`，追加式 JSONL，单文件 64 MiB 后轮转为 `events-<epoch_ms>.jsonl` |
| 记录字段 | `quarantined_at`、`sequence`、`event_id`、`event_time`、`device_id`、`event_type`、`severity`、`source`、`code`、`reason`、`payload` |
| 确认语义 | 死信写入成功后确认该 WAL 序号；写入失败**不确认**，事件保留在 WAL |
| 可见性 | 仅 `persistence.event_quarantined` 计数与 `warn` 日志；无查询、无重放、无清理 |
| 数据保护 | 文件含明文载荷（可能含命令行），无 ACL 加固、无保留策略、无自动清理 |

因此 F11 的缺口是：**没有可运营的生命周期**——无法查看、无法判定、无法补写、无法按期清理。

## 2. 设计目标

1. 让“永久失败但不可丢弃”的事件可被人工复核、补写或明确丢弃；
2. 不破坏 WAL 可靠性：补写不参与 WAL 确认协议，不改变 Ack 高水位语义；
3. 幂等：任何重试、并发补写、重复操作都不产生重复业务行；
4. 可审计：每次查看、重试、补写、丢弃都有操作记录（含关联 ID 与操作者）；
5. 数据最小化：敏感载荷按事件详情同一白名单策略脱敏后再出接口；
6. 可控清理：保留期、容量上限、丢弃需二次确认与权限。

**非目标**：不试图自动“修复”非法事件；不做跨设备再分发；不引入消息中间件。

## 3. 失败分类（决定是否进入死信）

| 类别 | 示例 | 现有处理 | 是否死信 |
| --- | --- | --- | --- |
| 临时失败 | 连接池暂时耗尽、网络抖动 | `BatchWriter` 指数退避重试（3 次） | 否，重试 |
| 可重试失败 | 数据库不可用、查询超时 | 事件留在 WAL，重启重放 | 否，等待恢复 |
| 永久失败 | 字段越界、编码非法 | F4：写入死信并确认序号 | **是** |
| 完整性失败 | WAL CRC 错、段头损坏 | `recover()` 判定 Failed/截断并保留现场 | 否（走运维恢复，不自动隔离） |
| 人工判定 | 业务认为不应入库 | 无 | 否（当前无入口） |

结论：死信只承接**确定性不可写入**的事件，不承接数据库故障，避免把“数据库挂了”误判为“事件坏了”。

## 4. 状态机

```
                    ┌──────────────┐
  写入失败(永久) ──►│ quarantined  │
                    └──────┬───────┘
                           │ 人工复核（可选）
                    ┌──────▼───────┐
                    │ under_review │
                    └──┬────────┬──┘
            补写请求   │        │ 判定丢弃
                    ┌──▼───┐  ┌─▼─────────┐
                    │replay│  │ discarded │
                    └──┬───┘  └───────────┘
            成功 ┌────┘ └────┐ 失败
         ┌───────▼──┐  ┌─────▼────────┐
         │ replayed │  │ replay_failed│
         └──────────┘  └──────┬───────┘
                              │ 再次补写/丢弃
                              └──► replay / discarded
```

| 状态 | 含义 | 允许的下一步 |
| --- | --- | --- |
| `quarantined` | 已隔离，等待处理 | `under_review`、`replay`、`discarded` |
| `under_review` | 人工复核中（可选中间态） | `replay`、`discarded` |
| `replayed` | 补写成功（或目标行已存在） | 终态 |
| `replay_failed` | 补写失败，保留原因 | `replay`、`discarded` |
| `discarded` | 明确丢弃（含原因与操作者） | 终态 |

不变式：

- 任何状态变更都写审计，且记录 `attempts`；
- `replayed` 与 `discarded` 为终态，不允许再次流转；
- 状态流转使用“条件更新”（`WHERE status = 期望值`），并发下只有一个成功；
- 过期清理只允许处理终态记录（`replayed`/`discarded`），`quarantined` 不允许被自动删除。

## 5. 数据模型建议（需用户批准后建迁移 `0003_dead_letter.sql`）

```sql
CREATE TABLE dead_letter_event (
    dead_letter_id   CHAR(36) CHARACTER SET ascii NOT NULL PRIMARY KEY,
    event_id         CHAR(36) CHARACTER SET ascii NOT NULL,
    event_time       DATETIME(6) NOT NULL,
    device_id        CHAR(36) CHARACTER SET ascii NOT NULL,
    event_type       VARCHAR(32) NOT NULL,
    severity         TINYINT NOT NULL,
    source           VARCHAR(64) NOT NULL,
    wal_sequence     BIGINT UNSIGNED NULL,          -- 隔离时已确认的序号，仅供追溯
    error_code       VARCHAR(32) NOT NULL,          -- 例 E_INVALID_INPUT
    error_reason     VARCHAR(512) NOT NULL,
    payload          JSON NOT NULL,                 -- 原始载荷，仅内部使用
    status           VARCHAR(16) NOT NULL,          -- quarantined/replay_failed/...
    attempts         INT UNSIGNED NOT NULL DEFAULT 0,
    last_attempt_at  DATETIME(6) NULL,
    last_error       VARCHAR(512) NULL,
    quarantined_at   DATETIME(6) NOT NULL,
    resolved_at      DATETIME(6) NULL,
    resolved_by      VARCHAR(64) NULL,
    note             VARCHAR(512) NULL,
    UNIQUE KEY uq_event (event_id, event_time),     -- 同一事件不得重复隔离
    INDEX idx_status_time (status, quarantined_at),
    INDEX idx_quarantined_at (quarantined_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
```

- 唯一键 `(event_id, event_time)` 与 `security_event` 主键一致，天然实现“同一事件只隔离一次”。
- `payload` 保留原始内容以便补写；对外接口一律走脱敏，不出原始 JSON。
- 不引入新表关联外键（与项目“无外键、逻辑 ID”约定一致）。
- 现有 JSONL 文件作为**导入源**：首次上线时按行导入并记录文件校验和，导入成功后归档文件，不直接删除（保留 30 天）。

## 6. API 设计（建议）

| 方法 | 路径 | 能力 | 说明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/dead-letters` | `ReadDeadLetters` | 列表：状态、时间窗口、事件类型、严重程度；键集分页；只返回脱敏摘要 |
| `GET` | `/api/v1/dead-letters/{id}` | `ReadDeadLetters` | 详情：脱敏载荷、失败原因、尝试次数、审计尾部 |
| `POST` | `/api/v1/dead-letters/{id}/replay` | `ReplayDeadLetters` | 单条补写；幂等；返回 `replayed`/`already_present`/`replay_failed` |
| `POST` | `/api/v1/dead-letters/replay` | `ReplayDeadLetters` | 批量补写（`ids` ≤ 100，或按筛选条件，需显式 `confirm` 计数） |
| `POST` | `/api/v1/dead-letters/{id}/discard` | `PurgeDeadLetters` | 丢弃：必须带 `reason`（≥10 字符）与 `confirm=true` |
| `POST` | `/api/v1/dead-letters/purge` | `PurgeDeadLetters` | 清理终态记录：`older_than_days` 与 `confirm` 必填，单次上限 10,000 |

响应统一使用 `{code, message}` 错误结构（F6 已统一）：

- `E_DEAD_LETTER_NOT_FOUND`（404）、`E_DEAD_LETTER_STATE`（409，状态不允许该操作）、`E_INVALID_INPUT`（400）、`E_DATABASE`（503）。

批量与单条均返回逐条结果，避免“整体成功/失败”掩盖部分失败。

## 7. 权限设计

新增能力（`usp_auth::Permission`）：

| 能力 | 允许的角色 | 说明 |
| --- | --- | --- |
| `ReadDeadLetters` | Administrator、Observer | 只读查看（载荷脱敏） |
| `ReplayDeadLetters` | Administrator | 补写；高危事件需二次确认 |
| `PurgeDeadLetters` | Administrator | 丢弃与清理；保留现有 `DeleteData` 语义，不合并 |

限制：

- 丢弃/清理必须 `confirm=true` 且带 `reason`，并记录操作者（当前为共享令牌，无主体身份，见风险 R6）；
- 单次批量 ≤ 100 条（补写）/ 10,000 条（清理）；
- 高危（`severity >= 3`）补写要求显式 `acknowledge_high_severity=true`；
- 所有操作写 `usp::audit`，字段：`request_id`、动作、目标 ID、结果、尝试次数。

## 8. 一致性与幂等

| 问题 | 方案 |
| --- | --- |
| 补写重复写入 | 统一走 `BatchWriter::write_batch`（`INSERT IGNORE` + 主键 `(event_id,event_time)`）；`inserted=0` 且 `duplicates>0` 记为 `already_present`，状态置 `replayed` |
| 并发补写同一条 | 条件更新 `UPDATE ... SET status='replaying' WHERE id=? AND status IN ('quarantined','replay_failed')`，影响行数为 0 则返回 409 |
| 已提交但状态未更新 | 状态更新失败不丢数据：行已在 `security_event`，下次补写仍返回 `already_present`；启动时可用对账任务修复状态 |
| 状态已更新但未提交 | 顺序固定为“先写业务表提交，再更新死信状态”；若第二步失败，状态停在 `replaying`，由对账任务回退为 `replay_failed` |
| WAL Ack 语义 | 补写**不触碰** WAL：序号在隔离时已确认，`acked_sequence` 不受影响；不存在越过未提交事件的风险 |
| 顺序保证 | 补写按 `event_time` 自然排序入库，与 WAL 序号无关；同毫秒事件在 `security_event` 主键下唯一 |
| 事件已不在死信 | 幂等：返回 404 或 `already_present`，不报 500 |

## 9. 清理策略

| 对象 | 策略 |
| --- | --- |
| 死信行（`replayed`/`discarded`） | 默认保留 90 天后由 `purge` 删除；`quarantined` 永不自动删除 |
| JSONL 文件 | 导入后归档到 `<wal_dir>/dead_letter/archive/`，保留 30 天后删除；未导入的文件禁止删除 |
| 容量上限 | 死信表 ≤ 100 万行或 2 GiB，超出时告警并拒绝新隔离（改为阻塞确认，宁可停写不丢数据） |
| 清理任务 | 优先手动触发（阶段 P3 再考虑定时任务），单次上限 + 审计 |

## 10. 前端（后续阶段）

- 侧栏“安全运营 → 死信事件”页面：列表（状态/时间/类型/严重程度）、详情抽屉（脱敏载荷 + 原因）、单条补写、单条丢弃；
- 批量操作需二次确认弹窗，展示“将影响 N 条”；
- 状态徽标区分 `quarantined`（黄）、`replay_failed`（红）、`replayed`（绿）、`discarded`（灰）。

本轮不实现前端。

## 11. 待用户决策

1. 是否同意新增 `dead_letter_event` 表与迁移 `0003`（含 JSONL 导入与归档）。
2. 是否同意新增三项能力（`ReadDeadLetters`/`ReplayDeadLetters`/`PurgeDeadLetters`），以及只读开放给 `Observer`。
3. 保留期取值（建议 90 天）与容量上限（建议 100 万行 / 2 GiB）。
4. 高危事件补写是否必须“双人确认”（当前单令牌体系下难以实现，建议先做显式确认 + 审计）。
5. 是否允许在阶段 3 采集上线后并行推进 F11（建议 P1 只读 + 导入先上，降低死信不可观测风险）。
