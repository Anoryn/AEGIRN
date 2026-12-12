# M6-F SOC 前端关联分析视图

提交：`f316ab6`
代码：`frontend/src/features/investigation/`、`frontend/src/types/api.ts`、`frontend/src/app/App.tsx`、
`frontend/src/features/{processes,network,dns}/`

---

## 1. 设计原则

1. **不生成不存在的关系**：关系图只画接口返回的 `links`；无关联时显示空状态，不画占位节点。
2. **等级只降不升**：若接口 `evidence.conclusive === false`，界面一律按"推测"展示，
   即使 `level` 字段看起来更强。
3. **缺口必须可见**：`gaps` 逐条渲染为 Partial Data 提示，不静默吞掉。
4. **状态完整**：Loading / Refreshing / Success / Empty / Error / Partial / Not Implemented。
5. **不改变既有视觉与导航**：沿用 Ant Design 深色主题与既有侧边栏结构。

---

## 2. 组成

| 文件 | 职责 |
| --- | --- |
| `query.ts` | 路径构造、窗口校验、证据/依据/缺口中文口径、游标推进、IP/域名校验 |
| `CorrelationPanel.tsx` | 通用关联面板：缺口、关系图、明细表、时间线、全状态 |
| `EvidenceGraph.tsx` | ECharts 力导向关系图；实线=确定、虚线=推测；颜色=等级 |
| `InvestigationPage.tsx` | 统一调查页：进程 / IP / 域名 / 告警四类实体 |
| `types/api.ts` | 与后端契约一一对应的类型（含 `evidence` / `gaps`） |

---

## 3. 各页面增强

### 3.1 进程详情（`ProcessesPage`）

抽屉右侧新增"关联分析"按钮，携带 `instance_id` 与当前时间窗跳转到调查页。
跳转参数全部来自真实数据（`detailRow.instance_id`），不使用 PID 猜测。

### 3.2 网络监控（`NetworkMonitor`）

操作列新增"关联分析"：以该行的 `remote_addr` 为中心打开 IP 调查。
当事件没有远端地址时按钮禁用并给出原因（`title`）。

### 3.3 DNS 监控（`DnsMonitor`）

操作列新增"关联分析"：以 `query_name` 为中心打开域名调查。
空 `query_name` 时禁用。

### 3.4 统一调查时间线（`InvestigationPage`）

实体切换（进程实例 / IP / 域名 / 告警）+ UUID/IP/域名输入 + 时间窗（默认 24h，≤7d）。
输入非法时按钮禁用并给出本地校验提示，不发必然失败的请求。

时间线支持"加载更多"（keyset 游标），追加而非替换，避免分页跳变。

### 3.5 关联关系可视化

- 节点：调查实体（根）+ 每个 `links` 目标；
- 边标签：`关系类型` + `证据等级`；
- 边样式：`conclusive` 实线、`speculative` 虚线；
- 边颜色：`exact` / `strong` / `probable` / `weak` / `unconfirmed` 五档；
- 无 canvas 环境（如测试用 jsdom）降级为显式提示，明细表与时间线仍完整可用。

---

## 4. 证据等级展示口径

| level | 标签 | 颜色 | 推测 |
| --- | --- | --- | --- |
| `exact` | 确定 | green | 否 |
| `strong` | 强证据 | cyan | 否 |
| `probable` | 较可能（推测） | gold | 是 |
| `weak` | 弱证据（推测） | orange | 是 |
| `unconfirmed` | 证据不足 | default | 是 |

`EvidenceTag` 的 tooltip 展开：摘要、全部依据的中文说明、算法版本（`m6.1`）。
每个标签带 `data-evidence-level` 与 `data-speculative` 属性，便于测试与样式钩子。

---

## 5. 状态覆盖

| 状态 | 触发 | 表现 |
| --- | --- | --- |
| Loading | 首次请求 | "正在加载关联数据…"（`data-testid=correlation-loading`） |
| Refreshing | 已有数据后再次请求 | 顶部提示，数据保留（`correlation-refreshing`） |
| Success | 有 links 或 timeline | 关系图 + 明细表 + 时间线 |
| Empty | 无 links 且无 timeline | 空状态 + 明确"没有已建立的关联"（`correlation-empty`） |
| Error | 请求失败 | 错误文案 + 重试按钮（`correlation-error`） |
| Partial Data | `gaps` 非空 | 顶部 warning 列表（`correlation-gaps`） |
| Not Implemented | 未实现的菜单项 | 沿用既有 `NotImplemented` 组件 |

---

## 6. 测试

```bash
cd frontend && npx vitest run src/features/investigation   # 28 passed
```

| 用例 | 断言 |
| --- | --- |
| 路径构造 | 进程包/事件/PID/IP/域名/告警/时间线路径参数正确；事件必须带 `event_time` |
| 窗口校验 | 默认 24h、拒绝倒序、拒绝 >7 天 |
| 游标推进 | 不修改原数组 |
| 证据口径 | exact/strong 非推测；probable/weak 必标推测 |
| 等级只降不升 | `conclusive=false` 时即使 `level=strong` 也显示推测 |
| 缺口 | 渲染标题与说明；未知代码原样透传 |
| 文案映射 | 关系/依据/实体类型中文口径；未知值原样透传 |
| 输入校验 | IPv4/IPv6/域名（含尾点、空 label） |
| Loading | 不渲染空状态 |
| Error | 显示错误并可重试 |
| Empty | 无关联时为空状态 |
| Refreshing | 保留既有数据 |
| Partial | `gaps` 显式呈现 |
| 明细表 | 关系、等级、依据、次数均渲染 |
| 时间线排序 | 与接口顺序一致（后端已稳定排序） |
| 弱关联标记 | 条目内出现 `data-evidence-level=weak` 且文案含"推测" |
| 分页按钮 | 有 `next_cursor` 才显示"加载更多" |

---

## 7. 已知问题

1. 关系图使用力导向布局，节点超过约 30 个时标签会重叠。当前 `links` 已按
   （远端地址, 端口, 协议）与域名聚合，正常规模下不超过 20 个节点。
2. 时间线条目不提供"点击跳转原始事件详情"的内联操作（需复制 `event_id`）。
   后续可复用 `RawEventView` 的路径构造器补齐。
3. 全量前端测试套件中，`SystemHealth`（2 个）与 `RiskEventLink`（1 个）用例在并行运行时失败，
   单文件运行通过，且**在本次改动前的基线同样失败**（已用 `git stash` A/B 验证），
   属既有测试隔离问题，未在本阶段修复。
