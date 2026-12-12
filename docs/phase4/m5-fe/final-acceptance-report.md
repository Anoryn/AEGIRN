# 阶段 4 / M5-FE 最终验收报告

## 完成状态
**部分完成**：六个前端模块与支撑只读 API 均已实现并通过编译/测试；"未处理告警数"
因后端无真实数据源（`security_alert` 表无写入路径）如实标注为"暂不可用"，未伪造为 0。

## 逐项验收

### M5-FE-01 Dashboard 告警统计
- 六卡片（严重/高危/中危/低危/今日新增/未处理）、分布饼图、最近告警、≤7天筛选、
  卡片跳转筛选后的告警页（`initialLevel`）。
- 真实 API `/risk-events/stats`；未处理显示"暂不可用"；空/错误/部分态区分。 ✅（未处理=不可用，如实）

### M5-FE-02 安全事件实时动态
- 五类事件、最新优先、自动/手动刷新、类型/等级/动作筛选、keyset 分页、详情+原始跳转。
- 列表不提供字段明确标注；不支持筛选标注；空/错误/部分态。 ✅

### M5-FE-03 系统健康
- 服务/Rust/API/MySQL/流水线/WAL/Batch/调度器卡；采集器逐 lane 可展开（深度/丢弃/失败/p99）。
- 五态严格区分，Unknown 不显示 Healthy；CPU/内存/磁盘"未接入"。 ✅

### M5-FE-04 进程监控
- 列表按 instance_id（ADR D3）、PID 复用不合并、状态权威、≤7天/PID/名称/状态筛选、
  分页、详情时间线、原始事件；命令行不可用明确标注。 ✅

### M5-FE-05 网络监控
- 统计（总量/协议/IP排名/端口/趋势）+ 列表 + IP/端口/协议/时窗筛选 + 分页 + 详情。
- 无流量字节/地理/TLS；UDP 非完整连接；IP 非身份。 ✅

### M5-FE-06 DNS 监控
- 统计（趋势/高频域名/类型/状态）+ 列表 + 域名/类型/状态/时窗筛选 + 分页 + 详情。
- 四态透传；空应答"未采集"；DoH/DoT 不可见明示。 ✅

## 测试与构建
- 后端 `cargo check --workspace` 通过；storage 75 / app-api 41 单测、7 集成（含真实 MySQL 4）
  全通过；既有 rbac/m9/risk 测试无回归。
- 前端 `tsc --noEmit` 通过；`npm run build` 成功；纯函数 82、组件 54 全通过。
- 15 秒限制：全部命令 <15s（最大 10.17s），无超限。

## Git 提交（未 Push）
| Hash | Message |
|---|---|
| e0eded9 | feat(api): add read-only monitoring query endpoints for SOC views |
| 944481e | feat(ui): wire SOC pages and add shared FE contracts |
| 511fd3c | feat(ui): add SOC dashboard alert statistics |
| f34430a | feat(ui): add secure event activity timeline |
| 95ab6fc | feat(ui): add system health dashboard |
| ba12d9b | feat(ui): add process monitoring page |
| 8365696 | feat(ui): add network and DNS monitoring pages |
| 21960fa | docs(phase4): add M5-FE SOC frontend documentation |
| c9b4a1f | docs(phase4): fill M5-FE doc commit hash in acceptance report |
| d95234e | test(ui): add app integration smoke test for SOC page mount |

## 未解决问题 / 已知限制
1. "当前未处理告警"无真实数据源（`security_alert` 无写入），显示"暂不可用"。
2. 公共 `types/api.ts` 未含 `collectors/scheduler`；健康页在自有目录镜像，未越界改公共类型。
3. ActivityPanel 仅交付 query.test.ts，组件交互由 EventExplorer 集成 + 纯函数测试覆盖。
4. 进程状态筛选的 Select UI 交互未做专门用例（URL 构造有纯函数测试）。
5. 网络/端口为 Top-N 有界统计，非全量导出。

## 需用户决策
- 是否将"未处理告警"接入 `security_alert` 的 ack/resolve 流程（需新写入路径，超出 M5-FE 只读范围）。

## 保护与清理
- 用户未提交修改 `network_collector.rs` 与记忆文件哈希全程未变，未纳入提交。
- 临时 `target-m5fe/`、诊断探针已删除；MySQL fixture 精确清零；无残留。

## 下一步
建议进入 M6 关联分析（进程树、跨事件时间窗、域名-IP 关联、攻击路径）。
