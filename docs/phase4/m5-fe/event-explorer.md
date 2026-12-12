# M5-FE-02 安全事件实时动态

## 功能
- 事件动态区挂载于系统事件页（EventExplorer），五类同源 `GET /api/v1/events`：
  process / file / network / dns / alert。
- 最新优先（`order=desc`）、自动刷新（默认开，可暂停）、手动刷新、≤7 天时窗、
  类型/严重程度/进程动作筛选、keyset 分页。
- 点击行打开结构化详情（解析 payload 的进程名/PID/目标地址等），可跳原始事件详情。

## 字段来源说明（关键）
- 列表接口 `EventSummary` 只提供 `summary / device_id / process_instance_id / severity /
  event_type / event_time`，**不提供结构化 payload**。
- 因此"进程名称 / PID / 目标地址或域名 / 事件状态"在列表层明确标注
  "列表接口未提供，请打开详情查看"，详情抽屉展示从真实 payload 解析的结构化字段。
- 后端不支持的按进程名直接搜列表，明确标注"该维度列表接口不支持，请打开事件详情查看"，
  不做前端伪造过滤。

## 数据状态
Loading / Refreshing / Success / Empty（"当前时间窗内暂无实时动态（真实空数据，非接口失败）"）/
Error（可重试）/ Partial（刷新失败保留上次结果并标注）。

## 修改文件
- `frontend/src/features/events/EventExplorer.tsx`（挂载 ActivitySection，复用详情抽屉）
- `frontend/src/features/events/activity/ActivityPanel.tsx`
- `frontend/src/features/events/activity/query.ts`、`query.test.ts`

## 测试
- `npx vitest run src/features/events/EventExplorer.test.tsx -t "使用真实接口|空结果|下一页|刷新失败"`
  4 passed / 9.73s；`-t "连接中断|点击事件行|详情接口失败|暂停自动刷新|页面卸载"` 5 passed / 10.17s
  （9 个用例合并 >15s，按批次拆分，各批 <15s）。
- `npx vitest run -c vitest.unit.config.ts src/features/events/activity` 9 passed。

## 已知限制
- ActivityPanel 组件交互测试由纯函数测试 + EventExplorer 集成测试覆盖；未单独交付
  ActivityPanel.test.tsx（子代理仅交付 query.test.ts），属如实记录的覆盖差异。
- 列表不提供的结构化字段在详情中展示，非列表内联。
