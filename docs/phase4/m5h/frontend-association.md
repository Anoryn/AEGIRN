# M5-H-B 风险事件关联交互补强 · 前端实现说明

日期：2026-12-12  
范围：仅 `frontend/src/features/detection/`、`frontend/src/types/api.ts`。**未修改** backend、`vite.config.ts`、`src/test/setup.ts`、其他 features，未做任何 git 提交。

---

## 1. 交付的文件

| 文件 | 说明 |
| --- | --- |
| `frontend/src/features/detection/RiskEventDetail.tsx`（新） | 详情全集视图 + 证据地址分组 + 四类关联面板挂载点 |
| `frontend/src/features/detection/ContextLinks.tsx`（新） | 四类关联跳转面板（可跳转 / 未实现显式标注，禁用无效跳转） |
| `frontend/src/features/detection/LinkedEventView.tsx`（新） | 原始事件详情：先按 `event_id` 检索，再按真实 `event_time` 读详情 |
| `frontend/src/features/detection/RiskEventsPage.tsx`（改） | 详情改用详情端点（携带复合主键），抽屉内两个视图切换 |
| `frontend/src/features/detection/query.ts`（改） | 详情/证据路径、详情归一化、IP/域名提取、格式函数、来源事件检索窗口 |
| `frontend/src/features/detection/testFixtures.ts`（新） | 测试 fixture（明确标注：确定性测试数据，非真实告警） |
| `frontend/src/features/detection/query.test.ts`（改，14 项） | 纯函数单测（node 环境） |
| `frontend/src/features/detection/RiskEventDetail.test.tsx`（新，6 项） | 详情全集渲染 + 四类关联状态 |
| `frontend/src/features/detection/LinkedEventView.test.tsx`（新，4 项） | 原始事件检索/详情/未找到/失败/缺时间 |
| `frontend/src/features/detection/RiskEventsPage.test.tsx`（改，5 项） | 列表、规则状态、空/错误、筛选、游标分页 |
| `frontend/src/features/detection/RiskEventDrawer.test.tsx`（新，1 项） | 详情抽屉全字段 + 未实现禁用 + 关闭后筛选/页码保持 |
| `frontend/src/features/detection/RiskEventLink.test.tsx`（新，1 项） | 页面级“风险事件 → 原始事件详情”真实接口链路 |
| `frontend/src/types/api.ts`（改，追加） | `RiskEventSummary.event_time?`、`RiskEventDetail` |

---

## 2. 对接的 API（只读，均经 `services/http.ts` 的 `apiGetSignal`）

| 端点 | 用途 | 前端构造 |
| --- | --- | --- |
| `GET /api/v1/risk-events?...` | 列表/筛选/游标分页 | `buildRiskEventQuery` |
| `GET /api/v1/risk-events/{event_id}?event_time=…` | 详情（含 evidence 与 source_event_ids） | `riskEventDetailPath(eventId, eventTime)` |
| `GET /api/v1/detection/rules` | 规则名称/版本/启用状态 | `DETECTION_RULES_PATH` |
| `GET /api/v1/events?event_id=…&start=…&end=…&page_size=1&order=desc` | 定位来源事件 | `linkedEventQuery` + `sourceEventWindow` |
| `GET /api/v1/events/{event_id}?event_time=…` | 来源事件详情 | 复用 `features/events/query.ts` 的 `eventDetailPath` |

### 2.1 修复的契约偏差（重要）

上一版（M5-F）调用 `GET /api/v1/risk-events/{id}/evidence` **未带 `event_time`**，并期望该端点返回 `source_event_ids` / `process_context` / `network_context`。按后端实际实现（`backend/crates/app-api/src/risk_events.rs`）：

- 详情与证据端点都以 `(event_id, event_time)` 为复合主键，`event_time` 为**必填** query 参数；
- `EvidenceResponse` 只有 `event_id` / `rule_id` / `evidence`，**不含** `source_event_ids`；
- `RiskEventDetail` 才是扁平返回摘要字段 + `device_id` / `source` / `severity` / `evidence` / `source_event_ids`。

因此本次改为调用详情端点并携带列表行里的 `event_time`，一次取全所需字段；列表响应中后端确实返回 `event_time`（keyset 所需），但 `RiskEventSummary.event_time` 在类型上仍是**可选**（避免改动他人共享 fixture）；缺失时详情抽屉明确提示"列表响应缺少 event_time（复合主键），无法读取详情"，不猜测时间。

---

## 3. 详情字段映射（全集）

| 展示项 | 来源字段 | 处理 |
| --- | --- | --- |
| 事件 ID | `event_id` | 完整展示 + 复制 |
| 风险等级 | `risk_level` | `Tag`：低 蓝 / 中 金 / 高 橙 / 严重 红；未知值原样展示 `default` |
| 命中规则名称 | `GET /api/v1/detection/rules` 中 `id == rule_id` 的 `name` | 命中则 `名称 + 规则 ID v版本 + 启用状态`；未命中显示"规则名称未加载"，不套用内置规则 |
| 规则版本 | `rule_id` + `rule_version` | 单独一行 `规则ID v版本` |
| 命中原因 | `reason` | 完整文本 |
| 置信度 | `confidence` | `formatConfidence`（两位小数，非法值 `—`） |
| 检测时间（命中） | `detected_at` | `formatTime` |
| 源事件时间 | `source_event_time` | `formatTime` |
| 事件时间（主键） | `event_time` | `formatTime` |
| 进程实例 | `process_instance_id` | 完整 UUID + 复制；缺失显示"未关联进程实例" |
| 来源设备 / 事件来源 / 严重程度 | `device_id` / `source` / `severity` | `severityMeta` 复用既有严重程度口径 |
| 原始事件 ID | `source_event_ids` | 逐条展示 + 计数 + 逐条可打开 |
| 源 / 目标 IP | `evidence` 字符串叶子 | 键名 `src/local/listen` → 源；`dst/dest/target/remote/answer` → 目标；其余 → 其他；IPv4 校验 + IPv6 校验，`formatIp` 小写去空白 |
| 域名 / DNS | `evidence` 中 `domain/qname/query_name/hostname/fqdn` 键 | `isDomainLike` 校验 + `formatDomain`（小写去末尾点） |
| 证据字段 | `evidence` | 结构化 JSON `<pre>`；空对象显示"证据载荷为空" |

IP/域名提取只读接口返回的 evidence（含 `sample_remote_addrs` / `sample_domains` / `domain` / `answer_ip` 等真实规则键名），**不做 DNS 反解、不做方向推断**；键名无法判断方向时归入"其他 IP"，并在界面说明判定依据。

---

## 4. 四类关联跳转的真实状态

| 关联 | 目标标识 | 状态 | 实现/未实现说明 |
| --- | --- | --- | --- |
| 进程详情 | `process_instance_id` | **未实现（禁用）** | 前端无进程详情页面（导航"进程监控"仍是 `NotImplemented`），后端 `routes.rs` 也未注册 `/api/v1/processes`。按钮 `disabled` + Tooltip 说明原因，ID 可复制 |
| 网络连接详情 | evidence 源/目标 IP | **未实现（禁用）** | 无网络连接详情页，后端无 `/api/v1/network` |
| DNS 查询详情 | evidence 域名/查询名 | **未实现（禁用）** | 无 DNS 查询详情页，后端无 DNS 明细端点 |
| 原始事件详情 | `source_event_ids` | **已实现（可跳转）** | 用 `source_event_time`（= 窗口内最早来源事件时间）与 `evidence.window_secs` 构造检索窗口，`GET /api/v1/events?event_id=…` 精确定位，再以其真实 `event_time` 调 `GET /api/v1/events/{id}`；抽屉内切换为"原始事件详情"，带"返回风险事件详情"按钮 |

原始事件链路的失败路径同样是显式的：窗口内检索不到 → "未找到原始事件（可能已过期/被清理/超出检索窗口），界面不构造推测事件"；接口失败 → 展示 `code + HTTP 状态 + x-request-id`；缺 `source_event_time` → 不发请求并提示无法检索；`evidence` 未给 `window_secs` → 使用 600 秒默认检索窗口并在界面注明（仅检索范围，不作为展示数据）。

三个"未实现"按钮均已禁用，不存在无效跳转或假数据；面板顶部有统一 `Alert warning` 说明。

---

## 5. UX 状态覆盖

- 列表：加载中（Table `loading`）、空（`Empty`，空结果不填充模拟行）、错误（`Alert error`，含错误码/关联编号；刷新失败时提示"列表为上一次成功查询的结果"）。
- 规则状态卡片：加载中 / 失败或空 → "规则信息未加载"（不展示内置规则冒充启用状态）。
- 详情抽屉：加载中（`Card loading`）、失败（`Alert error` with 错误码）、详情字段不完整（拒绝渲染并说明）。`data-testid="risk-event-detail"` 供定位。
- 关联视图：加载中 / 未找到 / 失败 / 缺少时间，四种状态均有独立提示。
- 分页与筛选保留：打开/关闭详情、进入来源事件详情再返回，均不影响 `level/rule/ip/domain/range/pageSize/pageNumber/cursors` 状态；测试断言关闭后仍显示"第 2 页"、筛选框仍是 `dns.tunnel.v1`。
- 格式统一：时间统一 `YYYY-MM-DD HH:mm:ss`（`lib/format.ts` 的 `formatTime`）；IP `formatIp`；域名 `formatDomain`；风险等级 `riskLevelMeta` / `RISK_LEVEL_META`；置信度两位小数。列表页沿用既有 `page-shell` / `page-heading` / `filter-bar` / `pager` 与 antd 5 暗色风格，未改全局导航、未引入新状态管理或 UI 框架。

---

## 6. 测试方法与真实结果（2026-12-12，Git Bash，`D:/Unified Security Platform/frontend`）

命令与实测（`timeout 15s` 直调 `./node_modules/.bin/vitest`，未延长 timeout）：

| 命令 | 结果 | 墙钟（多次复跑区间） |
| --- | --- | --- |
| `timeout 15s ./node_modules/.bin/vitest run -c vitest.unit.config.ts src/features/detection/query.test.ts` | 14 passed | **1.8s** |
| `timeout 15s ./node_modules/.bin/vitest run src/features/detection/RiskEventDetail.test.tsx` | 6 passed | **4.7s** |
| `timeout 15s ./node_modules/.bin/vitest run src/features/detection/LinkedEventView.test.tsx` | 4 passed | **3.9s** |
| `timeout 15s ./node_modules/.bin/vitest run src/features/detection/RiskEventsPage.test.tsx` | 5 passed | **9.3s** |
| `timeout 15s ./node_modules/.bin/vitest run src/features/detection/RiskEventDrawer.test.tsx` | 1 passed | **8.9～11.1s** |
| `timeout 15s ./node_modules/.bin/vitest run src/features/detection/RiskEventLink.test.tsx` | 1 passed | **12.8～13.3s** |

全部命令 `EXIT=0`，均 < 15 秒；`tsc --noEmit` 通过。

两条与测试环境相关的实测结论（供后续代理参考）：

1. **`vi.mock('antd')` 在本仓库不生效**：antd 由 Vite 预打包（`deps.optimizer.web.include`），mock 工厂实测从不执行（在 mock 里加日志无输出），上一版文档中"用轻量 Drawer 替身"的说法不成立。本版测试直接使用真实 antd Drawer（portal），关闭动作用点击 `.ant-drawer-close`。
2. jsdom 未实现 `getComputedStyle` 的伪元素分支，rc-util 测滚动条宽度会反复抛错并拖慢渲染，测试内保留最小替身（只影响样式查询，不影响业务断言）。
3. 页内 Drawer 内容切换（详情 → 原始事件详情 → 返回）在 jsdom 下每次约 3 秒，因此把"详情+未实现标记+上下文恢复"与"原始事件跳转链路"拆成两个文件，分别约 9～11s / 13s，避免单命令超 15 秒。断言行未删减，也未用 `skip`。
4. 纯函数用例按代理 D 的分离方案（`vitest.unit.config.ts`，node 环境）运行，1.8 秒完成。

---

## 7. 未实现清单（均显式标注，未伪造）

| 项目 | 标注位置 | 原因 |
| --- | --- | --- |
| 进程详情跳转 | 关联面板"未实现" Tag + 禁用按钮 + 原因文案 | 无页面、无 `/api/v1/processes` 端点 |
| 网络连接详情跳转 | 同上 | 无页面、无 `/api/v1/network` 端点 |
| DNS 查询详情跳转 | 同上 | 无页面、无 DNS 明细端点 |
| `process_context` / `network_context` 分区 | 已移除（后端不返回），改为 evidence 内 IP/域名分组 | 接口不提供该字段，不能凭空渲染 |
| 全局路由（`/events/:id` 等深链） | 未做 | `App.tsx` 为 `selected` 状态切换，属本代理写入范围之外 |

---

## 8. 限制与建议

1. 原始事件检索依赖 `source_event_time` + `evidence.window_secs` 推出的时间窗（默认 600 秒）；若来源事件已被保留策略清理或落在窗口外，只会明确提示"未找到"，不会回退成模糊匹配。
2. `source_event_ids` 只有 ID，没有各自时间，因此无法逐条直接命中复合主键，只能共用同一检索窗口（窗口内按 `event_id` 服务端过滤，只取 1 条）。
3. 列表 `event_time` 目前在类型上是可选字段（不影响真实后端）；若后端将来响应变更，抽屉会退化为"缺少 event_time，无法读取详情"的显式提示。
4. 若要补上进程/网络/DNS 三类跳转，需要后端先提供对应查询端点、前端补对应页面，再在 `ContextLinks.tsx` 把 `CONTEXT_LINK_STATUS` 对应项改成已实现并接上真实跳转；不建议先接通空页面。
