# M5-FE-01 SOC Dashboard 告警统计

## 功能
- 六个统计卡片：严重(critical)/高危(high)/中危(medium)/低危(low)、今日新增、未处理。
- 严重程度分布图（ECharts 饼图），数据来自 `GET /api/v1/risk-events/stats` 的 `by_level`。
- 最近告警列表（`GET /api/v1/risk-events?limit=8`）。
- 时间范围筛选（≤7 天），真实影响 stats 与 list 请求的 `from/to`。
- 点击统计卡片跳转告警中心并按等级筛选（`onNavigateToAlerts`，App.tsx 注入）。

## 数据来源与口径
- 统计接口由后端 `monitoring_queries::risk_stats` 提供，按 `security_event` 中
  `event_type='alert'` 且具备 `RiskEventPayload` 必需字段的行、按 `severity` 分组。
- `today_new`：UTC 当日 0 点至 `end` 的风险事件数。
- **未处理告警**：`unhandled=null`、`unhandled_source="not_implemented"`（`security_alert`
  表无写入路径），前端显示"暂不可用"，绝不显示 0。

## 数据状态
Loading / Refreshing / Success / Empty（真实空数据展示 Empty 组件） / Error（Alert + 重试） /
Partial（stats 失败但列表成功时保留列表并告警）。

## 修改文件
- `frontend/src/features/dashboard/Overview.tsx`（保留健康概览，新增统计区）
- `frontend/src/features/dashboard/AlertStatsPanel.tsx`
- `frontend/src/features/dashboard/AlertLevelPie.tsx`
- `frontend/src/features/dashboard/alertStats.ts`（纯函数：7天校验/路径/归一化/未实现判定/跳转）
- `frontend/src/features/dashboard/Overview.test.tsx`、`query.test.ts`

## 测试
- 纯函数：`npx vitest run -c vitest.unit.config.ts src/features/dashboard` 7 passed / 0.76s
- 组件：`npx vitest run src/features/dashboard` 11 passed / 9.78s（<15s）
- 覆盖：真实统计渲染、空数据、stats 失败保留列表、卸载中断请求、卡片导航回调。

## 已知限制
- `unhandled` 恒为"暂不可用"（无真实数据源）。
- 列表缺 `event_time` 时详情跳转禁用并说明复合主键原因。
- CPU/内存/磁盘标注"暂不可用"（后端未采集）。
