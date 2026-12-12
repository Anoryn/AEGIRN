# M5-FE-03 系统健康监控

## 功能
- 状态卡片：总体 / Rust 服务 / API / MySQL / 流水线 / WAL / BatchWriter / 调度器。
- 采集器逐 lane 健康（process/file/network/dns）：状态、队列深度/容量、丢弃、保护失败、
  落盘失败、入队→落盘 p99，可展开明细。
- 队列深度、丢弃总数、最近健康更新时间（`sampled_at` / `generated_at`）。
- 手动刷新 + 可暂停自动刷新；异常状态说明（`degradation_reasons` / `critical_faults`）。

## 数据来源
- `GET /api/v1/health`（总体、模块、database_ok、pipeline 摘要）
- `GET /api/v1/pipeline/metrics`（`collectors[]`、WAL、数据库、丢弃、延迟）
- `GET /api/v1/pipeline/status`（queue、consumers、database_connected）
- 后端 `monitoring.rs` 的 `CollectorHealth` 字段逐一映射；旧接口缺 `collectors` 时显示
  "采集器明细未接入"，不补 0。

## 五态区分（关键）
- Healthy / Degraded / Failed / Unknown / Not Implemented 严格区分。
- `Unknown`（后端 null 或无法判定）绝不显示为 Healthy（`statusMeta(null)` 为"暂无样本"）。
- CPU / 内存 / 磁盘：后端未采集真实主机资源，统一显示"未接入/暂不可用"，
  **不使用** `performance.memory` 或 `navigator.hardwareConcurrency` 冒充，也不填固定值。

## 修改文件
- `frontend/src/features/health/SystemHealth.tsx`
- `frontend/src/features/health/query.ts`（状态归一化、总体态推导、采集器缺失判定、汇总）
- `frontend/src/features/health/types.ts`（后端 CollectorHealth 的本地只读镜像，因公共
  `types/api.ts` 未同步该字段；主代理遵守文件边界未越界修改）
- `frontend/src/features/health/testFixtures.ts`、`query.test.ts`、`SystemHealth.test.tsx`

## 测试
- 纯函数：`npx vitest run -c vitest.unit.config.ts src/features/health` 12 passed / 0.83s
- 组件：`npx vitest run src/features/health` 21 passed / 8.17s（<15s）
- 覆盖：真实状态渲染 + 采集器展开、全部失败 Error + 重试、暂停自动刷新后停止轮询。

## 已知限制
- 公共 `types/api.ts` 的 `PipelineHealthSnapshot` 尚未包含 `collectors/scheduler`；子代理
  在自身目录 mirror 并注释说明，未伪造。后续可将该镜头上提为公共类型。
