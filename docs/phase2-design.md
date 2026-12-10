# Unified Security Platform — 阶段 2 设计文档

日期：2026-12-10
状态：设计完成，开始 M1 实施

---

## 1. 当前工程结构检查结果

| 检查项 | 实际结果 |
|--------|----------|
| Git 仓库 | 已初始化，分支 `main`，工作区干净 |
| Git 提交 | 6 次（基线 → 图标），最新 `5df3c69` |
| Rust Workspace | 17 个 crate，全部可编译 |
| `event-pipeline` crate | **空骨架**（仅 `//! Skeleton`），本阶段填充 |
| 数据库迁移 | `0001_init.sql`，12 张表已创建 |
| 单元测试 | 50 项全部通过 |
| 核心服务 | `USPCoreService` = Running / Automatic，health=healthy，database_ok=true |
| 技术栈 | 与基线一致，无偏离 |

## 2. 阶段 1 实际完成情况

已完成：Rust Workspace、配置与日志、统一事件模型、SQLx 存储与仓储、DPAPI 认证与本地 API、Windows 服务入口、Tauri 桌面壳、服务安装脚本、中文化界面、盾牌图标。

未完成（留待后续阶段）：事件流水线（阶段 2）、Windows 采集器（阶段 3）、完整 SOC 页面（阶段 4）、检测与响应（阶段 5）、安装包（阶段 6）。

## 3. 阶段 2 模块依赖关系

```
M1 流水线核心 (有界队列/生命周期/健康)
 │
 ├──> M2 事件过滤 ──┐
 ├──> M3 标准化 ────┤
 ├──> M4 事件去重 ──┤
 │                  ├──> M5 批量持久化 ──> M6 背压 ──> M7 WAL
 └──> Pipeline 处理器链 ─────────────────────────────────┤
                                                        ├──> M8 指标统计
                                                        ├──> M9 查询接口
                                                        └──> 前端监控页
                                                              │
                                                        集成测试/压力测试
```

- **M1 是基础**：所有后续模块作为"处理器"插入流水线。
- **M2/M3/M4 是纯处理器**：无 I/O，可独立测试。
- **M5 依赖 storage**：唯一写库入口。
- **M6/M7 是可靠性层**：背压作用于生产者，WAL 保证持久化。
- **M8 横切**：从所有处理器采集指标。
- **M9 与前端依赖 M8**：查询真实指标。

## 4. WAL 技术方案

### 4.1 事件状态机（严格区分五个阶段）

```
RECEIVED（采集器接收）
   ↓
QUEUED（进入内存队列）      ← 此时未持久化
   ↓
WAL_WRITTEN（写入 WAL 并 fsync）
   ↓
COMMITTED（MySQL 事务提交）
   ↓
QUERYABLE（查询接口可见）
```

**明确原则**：进入内存队列 ≠ 已持久化。只有 `COMMITTED` 且 `QUERYABLE` 才算真正落库。

### 4.2 写入顺序（采用建议方案）

```
WAL 持久化 → MySQL 批量写入 → WAL 确认与清理
```

理由：先落 WAL 保证断电/崩溃不丢事件；MySQL 成功后标记 WAL 记录为已确认；定期清理已确认记录。

### 4.3 WAL 存储格式

采用**二进制 append-only 日志**，每条记录：

```
┌────────┬─────────┬────────┬──────────┬─────────────┐
│ MAGIC  │ VERSION │ LENGTH │  CRC32   │   PAYLOAD   │
│ 4 bytes│ 2 bytes │4 bytes │ 4 bytes  │  LENGTH B   │
└────────┴─────────┴────────┴──────────┴─────────────┘
```

- `PAYLOAD` = 序列化的 `UnifiedEvent` (JSON) + 状态标记（pending / confirmed）。
- CRC32 覆盖 `VERSION + LENGTH + PAYLOAD`，用于完整性校验。
- 顺序写入，单文件追加；记录头固定 14 字节。

### 4.4 崩溃恢复

- 启动时扫描 WAL 最后一个完整记录（校验 MAGIC + CRC）。
- 截断损坏的尾部记录（断电时的半写入）。
- 将所有 `pending` 记录重新投递到流水线。
- 未完成批次：依靠事件幂等（见第 5 节）避免重复写入。

### 4.5 轮转、配额与清理

- 单文件大小上限（默认 64MB），达到后轮转到新文件。
- 总磁盘配额（默认 1GB），达到警戒线触发背压并告警。
- 已确认记录所在文件可整体清理；未确认记录保留。
- 保留期策略：超过 N 天的已确认 WAL 文件删除。

### 4.6 持久化保证等级与边界（重要）

- 提供两级：`BatchSync`（每批 fsync，较安全）与 `PeriodicSync`（周期 fsync，较高性能），默认 `BatchSync`。
- **边界说明**：`fsync` 保证数据从 OS 页缓存刷到磁盘控制器，但磁盘自身缓存（write-back cache）仍可能在断电时丢失数据。要获得更强保证需禁用磁盘写缓存或依赖带电容的 RAID 卡，这超出软件可控范围。
- WAL 是"尽力保证"，不作绝对不丢的承诺；数据丢失统计会如实记录任何丢失。

## 5. 事件幂等方案

**核心机制：以 `event_id` (UUID) 作为幂等键。**

1. `security_event` 主键为 `(event_id, event_time)`，`event_id` 全局唯一。
2. 批量写入使用 `INSERT ... ON DUPLICATE KEY UPDATE event_id = event_id`（空更新），重复事件不产生新记录、不报错。
3. WAL 重放时使用**相同的 `event_id`**，因此崩溃恢复重放天然幂等。
4. `rows_affected` 区分真实插入（1）与重复（0），分别计入 `persisted` 与 `deduped` 指标。
5. 去重键 `dedup_key` 是**流水线内**去重（消除短时间内重复采集），与数据库幂等是不同层次，二者不冲突。

**注意**：不能只用 PID / 事件类型 / 时间戳判重——它们不具唯一性（PID 会复用、同类事件 legitimate 重复）。

## 6. 数据库迁移方案

新增 `0002_pipeline.sql`：

- `pipeline_metrics` 表：按分钟记录接收/过滤/去重/持久化/丢弃/延迟等指标。
- `pipeline_checkpoint` 表：记录 WAL 文件处理进度（checkpoint），支持恢复定位。
- 为 `security_event` 增加索引：`idx_event_time_range (event_time, severity)` 支撑查询接口。
- **不修改 `0001_init.sql`**——迁移只追加，保证已部署环境平滑升级。

## 7. 开发任务拆分

| 顺序 | 模块 | 交付物 | 独立提交 |
|------|------|--------|----------|
| 1 | M1 流水线核心 | 有界队列、生命周期、健康 | `feat(pipeline): ...` |
| 2 | M2 事件过滤 | 过滤规则与统计 | `feat(pipeline): ...` |
| 3 | M3 标准化 | 标准化处理器 | `feat(pipeline): ...` |
| 4 | M4 去重 | 指纹去重与统计 | `feat(pipeline): ...` |
| 5 | M5 批量持久化 | 批量写入、重试、事务 | `feat(storage): ...` |
| 6 | M6 背压丢弃 | 水位、优先级丢弃 | `feat(pipeline): ...` |
| 7 | M7 WAL | WAL 读写、恢复、轮转 | `feat(storage): ...` |
| 8 | M8 指标 | Pipeline Metrics | `feat(pipeline): ...` |
| 9 | M9 查询接口 | 事件查询 API | `feat(api): ...` |
| 10 | 前端监控页 | Pipeline 页面 | `feat(ui): ...` |
| 11 | 集成/压力测试 | 故障注入、基准 | `test(pipeline): ...` |

每个模块：先编译测试通过 → 再提交 → 记录 Commit Hash → 才开始下一个。
