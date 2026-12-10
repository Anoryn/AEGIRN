# 阶段 2 · M7 WAL 设计方案

日期：2026-12-10

## 1. 职责与边界

WAL 模块位于 `storage` crate（`src/wal/`），只负责**事件持久化日志**：
写入、刷盘、轮转、确认、回收、恢复。**不访问 MySQL**（M5 BatchWriter 才访问），
不引入无界队列，不绕过 Storage API。

## 2. 与流水线/BatchWriter 的协作

```
Producer → [M6 背压] → 队列 → WalSink(EventSink)
                                  │ 1. wal.append(event)   → WAL 记录
                                  │ 2. 按刷盘策略达到持久化边界
                                  ▼
                             BatchSink(EventSink)
                                  │ 3. BatchWriter.write_batch → MySQL 提交
                                  │ 4. 提交成功后 wal.ack(max_sequence)
                                  ▼
                             WAL Ack 记录（追加写入）
```

- MySQL **提交成功后**才写 Ack 记录；提前确认被禁止。
- 事务失败/数据库断开：不 Ack，事件保留在 WAL，恢复后重放。
- 重放幂等：`(event_id, event_time)` 主键 + `INSERT IGNORE`（M5 已实测）。

## 3. 二进制格式（小端，禁用内存布局直拷）

**Segment 头（36 字节）**

| 偏移 | 字段 | 说明 |
|------|------|------|
| 0..4 | MAGIC `55 53 50 57`("USPW") | |
| 4..6 | VERSION u16 = 1 | |
| 6..8 | HEADER_LEN u16 = 36 | |
| 8..16 | SEGMENT_ID u64 | 全局递增 |
| 16..24 | CREATED_AT_MS i64 | |
| 24..32 | RESERVED u64 = 0 | |
| 32..36 | HEADER_CRC32 | 覆盖 0..32 |

**记录（36 字节头 + payload）**

| 偏移 | 字段 | 说明 |
|------|------|------|
| 0..2 | MAGIC u16 = 0x4556("EV") | |
| 2 | TYPE u8 | 1=Event 2=Ack |
| 3 | FLAGS u8 = 0 | 预留 |
| 4..8 | PAYLOAD_LEN u32 | 上限 16MB，防分配攻击 |
| 8..16 | SEQUENCE u64 | 全局递增顺序标识 |
| 16..32 | EVENT_ID 16B | UUID；Ack 记录填 0 |
| 32..36 | CRC32 | 覆盖头 0..32 + payload |
| payload | | Event=UnifiedEvent JSON；Ack=acked_sequence u64 LE |

- CRC32（IEEE），逐条独立校验。
- 未知版本 / 未知记录类型 / 超长 payload → 明确错误，不猜测解析。

## 4. 持久化边界

`Buffered`（用户态 BufWriter）→ `OsCached`（write 完成）→ `Synced`（sync_data 完成）。
策略：`EveryRecord` / `Batch{max_records, max_interval_ms}` / `Manual`。
Windows 同步机制：`File::sync_data()` → Win32 `FlushFileBuffers`；
不覆盖磁盘自身 write-back 缓存的断电窗口（与 ADR R 边界一致）。
正常关闭执行最终刷盘；刷盘失败返回错误，不虚报成功。

## 5. 崩溃恢复流程

1. 扫描目录，按 SEGMENT_ID 排序。
2. 验证头（MAGIC/VERSION/HEADER_CRC），头部损坏 → `Failed` 保留现场。
3. 逐条验证记录边界与 CRC：
   - **不完整尾部**（半条记录）→ 截断到上一条完整记录末尾，写 TruncationAudit；
   - **完整但 CRC 错**（非尾部损坏）→ `Failed`，保留现场，不静默跳过；
   - 未知版本/类型 → `Failed`。
4. 扫描 Ack 记录得到 `acked_sequence` 高水位。
5. 重放 `sequence > acked` 的事件（按序），幂等写 MySQL。
6. 恢复幂等：重复执行结果一致。

## 6. 轮转与配额

- 命名 `wal-{segment_id:020}.seg`；单段达 `max_segment_size` 轮转。
- 仅回收 `max_sequence ≤ acked_sequence` 的段；未确认段绝不删除。
- 配额：WAL 目录总上限 + 最低磁盘剩余（fs2 查询）。达预警 → Degraded 状态上报健康；
  达上限 → 拒绝写入返回 `QuotaExceeded`（不虚报成功），先回收已确认段。
- 不依赖文件修改时间判断可删性，只依据确认状态。

## 7. 状态与健康

`Healthy / Degraded / Recovering / Stopping / Failed`，经 `WalManager::status()` 暴露，
供 M8 纳入健康接口。降级条件：配额预警、CRC 尾部截断、刷盘失败。
失败条件：头部损坏、非尾部 CRC 损坏、未知版本。

## 8. 测试计划

格式编解码/CRC/超长拒绝/未知版本（单元）；刷盘三策略与失败传播（单元）；
轮转与多段恢复、确认回收、配额（单元+临时目录）；真实 MySQL 重放幂等/崩溃窗口
（集成，复用 M5 集成测试方式）；并发写入。断电/磁盘故障类场景标记为**未验证**。

## 9. 修改文件清单

新增：`storage/src/wal/{mod,format,error,config,segment,manager,recovery,wal_sink}.rs`、
`storage/tests/wal_integration.rs`、迁移无需变更（无新表/约束）。
修改：`storage/Cargo.toml`、`storage/src/lib.rs`、根 `Cargo.toml`（crc32fast/fs2）。

## 10. 子模块提交计划

| Commit | 内容 |
|--------|------|
| 1 | `feat(wal): binary format, CRC and config` |
| 2 | `feat(wal): segment writer/reader with flush policies` |
| 3 | `feat(wal): manager with rotation, ack, quota, recovery` |
| 4 | `feat(pipeline): integrate WAL sink with batch writer` |
