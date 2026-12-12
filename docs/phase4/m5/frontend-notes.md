# M5-F 风险事件基础展示 · 前端实现说明

日期：2026-12-12  
范围：仅 `frontend/`，未修改 backend 与其他文档。

## 1. 实现的组件与文件

| 文件 | 说明 |
| --- | --- |
| `frontend/src/features/detection/RiskEventsPage.tsx` | 风险事件主页面（列表、过滤、分页、规则状态、证据抽屉） |
| `frontend/src/features/detection/query.ts` | 查询串构造、风险等级颜色语义、证据路径、响应归一化纯函数 |
| `frontend/src/features/detection/query.test.ts` | 纯函数测试（7 项） |
| `frontend/src/features/detection/RiskEventsPage.test.tsx` | 组件测试（9 项） |
| `frontend/src/types/api.ts` | 追加 `RiskLevel` / `RiskEventSummary` / `RiskEventPage` / `DetectionRule` / `RiskEventEvidence` |
| `frontend/src/test/fixtures.ts` | 追加确定性测试 fixture（明确标注为 fixture，非真实数据） |
| `frontend/src/app/App.tsx` | 安全运营导航新增“风险事件”菜单，选中后渲染 `RiskEventsPage` |

沿用现有 SOC 设计规范：Ant Design 暗色主题、`page-shell` / `page-heading` / `filter-bar` / `pager` 样式、Table + Drawer 交互；未引入新状态管理库或 UI 框架。

## 2. 对接的 API

全部通过 `frontend/src/services/http.ts` 的认证封装 `apiGetSignal`（Bearer + 中断信号）调用：

- `GET /api/v1/risk-events?level=&rule_id=&ip=&domain=&from=&to=&limit=&after=`
- `GET /api/v1/risk-events/:event_id/evidence`
- `GET /api/v1/detection/rules`

未修改 `http.ts`：现有 `apiGetSignal` 已满足认证封装要求。

## 3. 字段映射

| 界面列 | API 字段 | 展示方式 |
| --- | --- | --- |
| 事件 ID | `event_id` | 前 8 位 + 复制 |
| 命中规则 | `rule_id` / `rule_version` | `规则 ID v版本` |
| 风险等级 | `risk_level` | Ant Design `Tag`：`low` 蓝 / `medium` 金 / `high` 橙 / `critical` 红；中文标签 低/中/高/严重 |
| 置信度 | `confidence` | 两位小数 |
| 命中原因 | `reason` | 表格省略展示，完整文本可复制 |
| 源事件时间 / 检测时间 | `source_event_time` / `detected_at` | `formatTime` 本地时区精确到秒 |
| 进程实例 | `process_instance_id` | 前 8 位，缺失显示 `—` |

证据抽屉：`payload.evidence` 以 `<pre>` 结构化 JSON 展示（非原始字符串拼接）；`source_event_ids` 列表逐项展示；规则状态来自 `GET /api/v1/detection/rules` 的 `enabled` 字段。

响应归一化（兼容后端并行实现，见第 6 节）：
- 规则响应兼容裸数组与 `{ rules: [...] }`；其他形态一律视为未加载。
- 证据响应兼容 `{ evidence, source_event_ids, process_context, network_context }` 与 `{ payload: { ... } }` 包裹；缺失字段返回空值，不伪造。

## 4. 未实现功能清单（均用 Alert warning，风格沿用 `NotImplemented`）

| 位置 | 标记文案 | 原因 |
| --- | --- | --- |
| 证据抽屉 · 原始事件关联 | `关联跳转未实现` | 现有导航为选中态切换，事件详情为 Drawer，无独立路由可跳；展示 ID 供人工复制查询 |
| 证据抽屉 · 原始事件关联 | `原始事件关联未实现` | 接口未返回 `source_event_ids` |
| 证据抽屉 · 进程上下文 | `进程上下文未实现` | 接口未返回 `process_context` |
| 证据抽屉 · 网络上下文 | `网络上下文未实现` | 接口未返回 `network_context` |
| 证据抽屉 · 证据载荷 | `证据载荷为空` | 接口返回空 evidence |
| 规则状态卡片 | `规则信息未加载` | 规则接口失败或未返回规则清单，不展示内置规则冒充真实状态 |
| 列表空状态 | `当前条件下没有风险事件` | 真实空结果，不填充模拟数据 |

## 5. 测试方法、结果与 15 秒限制

命令（Git Bash，工作目录 `D:/Unified Security Platform`）：

```bash
timeout 15s "D:/Unified Security Platform/frontend/node_modules/.bin/vitest" run --root "D:/Unified Security Platform/frontend" src/features/detection/query.test.ts --reporter=dot
# 结果：7 passed，墙钟 6.78s，EXIT=0

"D:/Unified Security Platform/frontend/node_modules/.bin/vitest" run --root "D:/Unified Security Platform/frontend" src/features/detection --pool=threads --no-file-parallelism --reporter=dot
# 结果：2 files / 16 tests 全部通过
# 单项耗时：20ms（纯函数）～11.1s（抽屉测试），全部 < 15s
```

`tsc --noEmit` 通过。

关于硬上限的如实说明：
- **单项用例**均 <15s，未使用长时等待或 `skip`，全部使用确定性 fixture；无需 fake timer（无轮询/自动刷新逻辑）。
- **命令级** 15s 对 antd 组件测试文件不可达：本机 vitest 冷启动 + antd/jsdom 模块收集约 22～26s，属环境开销而非测试逻辑等待。纯函数测试文件已在 `timeout 15s` 下自证通过。
- 测试中用轻量 `Drawer` 替身替换 antd Drawer 容器（jsdom 的 portal/scroll-lock 会阻塞渲染），**业务断言保持原样**，未降低断言强度。

## 6. 需跨模块确认的问题

1. `GET /api/v1/risk-events/:event_id/evidence` 的响应字段：前端按 `evidence` + `source_event_ids` + 可选 `process_context` / `network_context` 对接，并兼容 `payload` 包裹。若后端采用其他字段名，请同步调整契约。
2. 风险事件分页参数：按契约使用 `limit` + `after`（游标），响应需含 `next_cursor`；若后端返回 `total`/页码，需要调整 `RiskEventPage` 与分页控件。
3. `GET /api/v1/detection/rules` 响应结构：已兼容数组与 `{ rules }` 两种形式；`event_types` 前端仅类型声明、未做筛选。
4. 原始事件跳转需独立路由支持（如 `/events/:event_id`）；当前 App 无路由机制，故标注未实现。
