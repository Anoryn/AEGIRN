# AEGIRN UI / API 全量盘点

- 生成时间：2026-12-15 13:55:34 GMT+8
- 当前 commit / git status 摘要（只读）：
  - 分支：`main`
  - HEAD：`ade8e1083980485107f535114a8f5994aa7faca5`（`ade8e10 feat(ui): add threat board and behavior correlation graph`）
  - `git status --short`：共 38 项未提交（28 项 modified、3 项 deleted、7 项 untracked，未暂存、未提交）
  - 关键未提交项：`frontend/src/app/App.tsx`、`frontend/src/app/shell/`、`frontend/src/features/shell/`、`frontend/src/features/dashboard/DeviceScene.tsx`、`frontend/src/lib/icons.tsx`、`frontend/src/features/threatboard/ThreatBoardPage.tsx`、`frontend/src/app/presentation.tsx`、`backend/crates/app-api/src/routes.rs`、`src-tauri/capabilities/default.json`、`src-tauri/tauri.conf.json`
  - 已删除：`frontend/src/features/dashboard/Overview.tsx`、`frontend/src/features/dashboard/Overview.test.tsx`、`frontend/src/features/dashboard/overview.css`
- 盘点范围说明：
  - 前端：`frontend/src` 下全部非测试 `.tsx`（41 个，含入口 `main.tsx`、基础组件 `icons.tsx`/`ui.tsx`/`presentation.tsx`，不含测试辅助 `test/render.tsx`）与全部非测试 `.ts`（33 个，其中运行时模块 28 个、测试夹具/装配 5 个）；测试辅助 `test/render.tsx` 与上述测试夹具一并在 B.2 列出，测试文件仅用于判断“仅测试引用”。
  - 后端：`backend/crates/app-api/src/routes.rs` 中注册的全部 HTTP 路由（按“方法 + 路径”计 38 条）；测试与脚本证据来自 `backend/crates/app-api/tests`、`backend/crates/app-api/src` 内联测试、`scripts`。
  - 桌面端：`src-tauri/src/lib.rs` 注册的全部 `#[tauri::command]`（2 个）。
  - 状态口径（全表统一）：
    - `新壳使用中`：由 `main.tsx → App.tsx` 直接渲染，或在默认首页/主导航（view 0–4）及全局弹层中直接使用。
    - `弹层/高级视图可达`：需经设置弹层进入（view 5/6）、`WorkPage` 高级视图、`Insights` 页签或抽屉展开后可达。
    - `仅旧页面引用`：仅被当前新壳不可达的旧页面/旧组件引用（直接引用存在，但引用链在新壳中断开）。
    - `仅测试/运维/诊断`：仅被测试、运维脚本或未挂载的诊断组件引用。
    - `完全无引用`：非测试源码与测试中均未找到运行时引用（仅类型导出被引用的情况在备注中单列）。
    - `UI 已展示但接口缺失`：UI 已占据位置或文案明确标注，但当前后端无对应可用接口/字段。
  - 所有结论均给出 `文件:行` 证据；未检索到的证据写“未找到”，不做推测。本文件为只读盘点的落盘结果，未修改任何业务代码，未执行 Git 写操作。

## 0. 统计摘要

| 维度 | 总数 | 新壳使用中 / 新 UI 调用 | 弹层/高级视图可达 | 仅旧页面引用 | 仅测试/运维/诊断 | 无引用 / 缺失 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 页面/组件（非测试 `.tsx`，41 个） | 41 | 11 | 15 | 10 | 3 | 完全无引用 2 |
| 前端 API 封装（HTTP 原语 + service + query + mutation，48 个） | 48 | 39 | 0 | 4 | 3 | 无有效调用 2 |
| 后端 HTTP 接口（方法 + 路径，38 条） | 38 | 30 | 0 | 3 | 2 | 无引用 3；缺失路由 0 |
| Tauri IPC（自定义 command，2 个） | 2 | 1 | 0 | 0 | 1（诊断，未挂载） | 0 |

- 页面/组件可达数（新壳使用中 + 弹层/高级视图可达）：26 / 41。
- 前端 API 封装说明：使用中 39；仅旧页面引用 4（`usePipelineStatusQuery`、`useRiskEventEvidenceQuery`、`useLinkedEventQuery`、`useStorageBackendMutation`）；仅测试/诊断 3（`listQuarantine`、`fetchBackendStatus`、`useBackendStatusQuery`）；无有效调用 2（`listTrust`、`apiGet`，后者仅被 `listTrust` 与 `listQuarantine` 引用）。
- 后端 HTTP 接口说明：新 UI 调用 30；仅旧页面引用 3（`GET /api/v1/risk-events/{event_id}/evidence`、`GET /api/v1/pipeline/status`、`POST /api/v1/settings/storage-backend`）；仅测试/运维 2（`GET /api/v1/metrics`、`GET /api/v1/version`）；无引用 3（`GET /api/v1/correlation/processes`、`GET /api/v1/correlation/events/{event_id}`、`GET /api/v1/correlation/timeline`）。
- “缺失”单列：不存在的路由 0 条；UI 已展示但无接口/字段支撑的能力见 H 节，共 8 条记录（主机名、CPU/内存/磁盘资源、存储容量配额展示、保留策略读写、防护策略开关读写、事件总数聚合、DNS 关联进程名、AI 分析历史与未处理告警计数），逐条证据见 H 节。

## A. 前端可达入口图

```mermaid
flowchart TD
  MAIN["main.tsx"] --> PROV["AppProviders"]
  PROV --> APP["App.tsx（新壳根组件）"]
  APP -->|"view=0 默认 / 品牌按钮 go(0)"| HOME["HomePage 防护中心"]
  APP -->|"view=1 安全提醒 / view=2 活动追踪"| WORK["WorkPage"]
  APP -->|"view=3 隔离区 / view=4 信任"| LIB["LibraryPage"]
  APP -->|"标题栏齿轮 → 设置弹层"| MODAL["设置弹层（App.tsx 内联）"]
  MODAL -->|"go(5)"| BOARD["ThreatBoardPage 态势大屏"]
  MODAL -->|"go(6)"| SMART["SmartSecurity 智能安全"]
  MODAL --> PROTECT["ProtectModal 防护策略弹层"]
  MODAL --> HEALTH["服务与诊断弹层"]
  MODAL --> STORAGE["本地存储弹层"]
  MODAL --> PRIVACY["隐私与数据弹层"]
  APP --> WIN["WindowControls"]
  HOME --> DEVICE["DeviceScene"]
  HOME --> UI["shell/ui"]
  WORK --> UI
  LIB --> UI
  WORK -->|"高级视图按钮"| INS["Insights"]
  INS -->|"activity / files"| EVENTS["EventExplorer"]
  INS -->|"apps"| PROC["ProcessesPage"]
  INS -->|"network"| NET["NetworkMonitor"]
  INS -->|"dns"| DNS["DnsMonitor"]
  INS -->|"investigation"| INV["InvestigationPage"]
  EVENTS --> ACT["ActivityPanel"]
  PROC --> RAW["RawEventView"]
  NET --> TREND["TrendChart"]
  DNS --> TREND
  INV --> CORR["CorrelationPanel"]
  CORR --> EG["EvidenceGraph"]
  BOARD --> TG["ThreatGraph"]
  BOARD --> ND["NodeDrawer"]
```

入口列表（文字版）：

- `main.tsx:7-12` → `AppProviders`（`AppProviders.tsx:17-23`）→ `App`（`App.tsx:52`）。
- `App.tsx` 主导航 `NAV`（`App.tsx:23-29`）：0 防护中心、1 安全提醒、2 活动追踪、3 隔离区、4 信任（`App.tsx:147-166`）。
- `App.tsx:180-188` → `HomePage`；`App.tsx:189-202` → `WorkPage`（view 1/2）；`App.tsx:203` → `LibraryPage`（view 3/4）；`App.tsx:204` → `ThreatBoardPage`（view 5）；`App.tsx:205` → `SmartSecurity`（view 6）。
- 设置弹层入口：`App.tsx:172-174` 齿轮按钮 → `App.tsx:232-265`；其中 `App.tsx:254-257` 进入态势大屏，`App.tsx:259-262` 进入智能安全。
- 服务与诊断/本地存储/隐私弹层入口：标题栏及状态栏按钮 `App.tsx:172-174`、`App.tsx:209-211`、`App.tsx:217-220`、`App.tsx:223-225` → `App.tsx:269-314`；防护策略弹层 `App.tsx:234-238` → `App.tsx:267`、`App.tsx:322-372`。
- 高级视图：`WorkPage.tsx:244-249` 按钮 → `WorkPage.tsx:251-254` → `Insights`；`Insights.tsx:12-19` 六个页签 → `EventExplorer`/`ProcessesPage`/`NetworkMonitor`/`DnsMonitor`/`InvestigationPage`（`Insights.tsx:45-66`）。

## B. 页面与组件全量清单

### B.1 页面与组件（非测试 `.tsx`，41 个）

| 文件路径 | 组件/页面 | 状态 | 入口/可达路径 | 引用点（文件:行） | 备注 |
| --- | --- | --- | --- | --- | --- |
| `frontend/src/app/App.tsx` | `App`（新壳根组件，含设置/防护策略/服务与诊断/本地存储/隐私弹层） | 新壳使用中 | `main.tsx:9 → AppProviders → App`；主导航 view 0–4；设置弹层进入 view 5/6 | `frontend/src/main.tsx:3,9`；`frontend/src/app/App.tsx:52` | 视图状态机见 `App.tsx:31,53,180-205`；内联 `ProtectModal` 见 `App.tsx:322-372` |
| `frontend/src/app/AppProviders.tsx` | `AppProviders`（QueryClientProvider + `GlobalRefreshBridge`） | 新壳使用中 | `main.tsx:9` | `frontend/src/main.tsx:4,9`；`frontend/src/app/AppProviders.tsx:17-23` | 全局刷新由 `runtimeStore.refreshVersion` 驱动（`AppProviders.tsx:7-14`） |
| `frontend/src/app/presentation.tsx` | `ProductTheme`、`PageHeading`、`PanelState`、`requestFailure`、`useLocalPreference`、`decodeTheme` | 新壳使用中 | `App.tsx:143`（ProductTheme）；`ThreatBoardPage.tsx:137`（PageHeading）；`SmartSecurity.tsx:25`；`Insights.tsx:42` | `frontend/src/app/App.tsx:14`；`frontend/src/features/insights/Insights.tsx:3`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:5`；`frontend/src/features/smart/SmartSecurity.tsx:4` | 同时被旧页面 `Alerts.tsx:3`、`QuarantinePage.tsx:8`、`Settings.tsx:8` 引用 |
| `frontend/src/app/shell/WindowControls.tsx` | `WindowControls`（最小化/最大化/关闭） | 新壳使用中 | `App.tsx:176` | `frontend/src/app/App.tsx:10,176`；`WindowControls.tsx:20-25,46-54` | 仅 Tauri WebView 渲染；依赖 `src-tauri/capabilities/default.json:6-14` 窗口权限 |
| `frontend/src/components/TrendChart.tsx` | `TrendChart`（趋势图） | 弹层/高级视图可达 | `Insights → network`（`NetworkMonitor.tsx:402`）与 `Insights → dns`（`DnsMonitor.tsx:395`） | `frontend/src/features/network/NetworkMonitor.tsx:41`；`frontend/src/features/dns/DnsMonitor.tsx:32`；`frontend/src/features/pipeline/PipelineDashboard.tsx:7` | `PipelineDashboard.tsx:348` 为旧设置页引用 |
| `frontend/src/features/dashboard/AlertLevelPie.tsx` | `AlertLevelPie`（告警等级饼图） | 仅旧页面引用 | 无新壳入口；旧链 `Alerts → AlertStatsPanel` | `frontend/src/features/dashboard/AlertStatsPanel.tsx:45,650` | 父组件 `AlertStatsPanel` 仅被旧 `Alerts.tsx` 引用 |
| `frontend/src/features/dashboard/AlertStatsPanel.tsx` | `AlertStatsPanel`（旧告警统计面板） | 仅旧页面引用 | 仅 `Alerts.tsx:29` | `frontend/src/features/detection/Alerts.tsx:4,29` | 使用 `useRiskStatsQuery`（`AlertStatsPanel.tsx:382`）、`useRiskEventListQuery`（`:383`）、`useRiskEventDetailQuery`（`:170`） |
| `frontend/src/features/dashboard/DeviceScene.tsx` | `CHIP_SVG`、`useFiberScene`（首页设备芯片与光纤动画） | 新壳使用中 | `App view=0 → HomePage.tsx:244,79` | `frontend/src/features/shell/HomePage.tsx:12,79,244` | 仅被 `HomePage` 引用 |
| `frontend/src/features/detection/Alerts.tsx` | `Alerts`（旧“安全提醒”容器页） | 完全无引用 | 无；仅导出类型 `ReviewPreferences` | `frontend/src/app/App.tsx:4`（`import type`）；`frontend/src/features/shell/WorkPage.tsx:9`（`import type`） | 默认导出组件无任何渲染点；其类型仍被 `App`/`WorkPage`/`RiskEventsPage` 使用 |
| `frontend/src/features/detection/ContextLinks.tsx` | `ContextLinks`（上下文跳转面板） | 仅旧页面引用 | 仅 `RiskEventDetail.tsx:218,245` | `frontend/src/features/detection/RiskEventDetail.tsx:5,218,245` | 引用 `insights/navigation.ts` 类型（`ContextLinks.tsx:9`） |
| `frontend/src/features/detection/EvidencePanel.tsx` | `EvidencePanel`（证据完整性与载荷） | 仅旧页面引用 | 仅 `RiskEventDetail.tsx:184` | `frontend/src/features/detection/RiskEventDetail.tsx:6,184` | 依赖 `useApiQuery` 的详情/证据字段，不单独发请求 |
| `frontend/src/features/detection/LinkedEventView.tsx` | `LinkedEventView`（关联原始事件详情） | 仅旧页面引用 | 仅 `RiskEventsPage.tsx:406` | `frontend/src/features/detection/RiskEventsPage.tsx:35,406`；`frontend/src/features/detection/LinkedEventView.tsx:52` | 调用 `useLinkedEventQuery`（`queries.ts:213-231`） |
| `frontend/src/features/detection/RiskEventDetail.tsx` | `RiskEventDetail`（旧风险详情） | 仅旧页面引用 | 仅 `RiskEventsPage.tsx:437` | `frontend/src/features/detection/RiskEventsPage.tsx:33,437` | 所在 `RiskEventsPage` 仅被旧 `Alerts.tsx` 引用 |
| `frontend/src/features/detection/RiskEventsPage.tsx` | `RiskEventsPage`（旧安全提醒列表/详情分栏） | 仅旧页面引用 | 仅 `Alerts.tsx:30`；测试直接渲染 | `frontend/src/features/detection/Alerts.tsx:6,30`；`frontend/src/features/detection/RiskEventsPage.test.tsx:51` | 新壳由 `WorkPage` view=1 取代；使用证据接口（`RiskEventsPage.tsx:120`） |
| `frontend/src/features/detection/TrustAlertButton.tsx` | `TrustAlertButton`（告警一键信任） | 仅旧页面引用 | `RiskEventsPage.tsx:310`、`AlertStatsPanel.tsx:214,527` | `frontend/src/features/detection/RiskEventsPage.tsx:34,310`；`frontend/src/features/dashboard/AlertStatsPanel.tsx:46,214,527` | 父链均在旧 `Alerts` 分支 |
| `frontend/src/features/diagnostics/BackendStatusAlert.tsx` | `BackendStatusAlert`（后端离线诊断） | 仅测试/运维/诊断 | 新壳未挂载；仅测试 | `frontend/src/features/diagnostics/BackendStatusAlert.test.tsx:4,23`；`BackendStatusAlert.tsx:26` | 依赖 `useBackendStatusQuery`（`queries.ts:147-155`）与 Tauri `get_backend_status` |
| `frontend/src/features/dns/DnsMonitor.tsx` | `DnsMonitor`（DNS 查询监测页） | 弹层/高级视图可达 | `WorkPage` 高级视图 → `Insights` 页签 `dns` → `Insights.tsx:59-63` | `frontend/src/features/insights/Insights.tsx:4,59` | 使用 `TrendChart`（`DnsMonitor.tsx:395`）、`useRawEventDetailQuery`（`:172`） |
| `frontend/src/features/events/EventExplorer.tsx` | `EventExplorer`（事件浏览页，活动时间线/文件活动） | 弹层/高级视图可达 | `Insights.tsx:45`（activity）与 `:65`（files） | `frontend/src/features/insights/Insights.tsx:5,45,65` | 使用 `useEventListQuery`（`EventExplorer.tsx:62`）、`useEventDetailQuery`（`:63`） |
| `frontend/src/features/events/activity/ActivityPanel.tsx` | `ActivityPanel`/`ActivitySection`（实时活动面板） | 弹层/高级视图可达 | `Insights → EventExplorer.tsx:173 → ActivitySection`（`ActivityPanel.tsx:494-518`） | `frontend/src/features/events/EventExplorer.tsx:24,173`；`ActivityPanel.tsx:494-518` | 滚动进入视口后才激活轮询（`ActivityPanel.tsx:494-518`） |
| `frontend/src/features/health/SystemHealth.tsx` | `SystemHealth`（旧系统健康页） | 仅旧页面引用 | 仅 `Settings.tsx:105` | `frontend/src/features/settings/Settings.tsx:10,105` | `Settings.tsx` 自身无任何引用，故新壳不可达 |
| `frontend/src/features/insights/Insights.tsx` | `Insights`（高级视图页签容器） | 弹层/高级视图可达 | `App view=2 → WorkPage.tsx:244-253` | `frontend/src/features/shell/WorkPage.tsx:15,253`；`WorkPage.tsx:244-249` | 页签 `activity`/`apps`/`network`/`dns`/`files`/`investigation` 见 `Insights.tsx:12-19` |
| `frontend/src/features/investigation/CorrelationPanel.tsx` | `CorrelationPanel`（关联调查面板） | 弹层/高级视图可达 | `Insights → investigation → InvestigationPage.tsx:396` | `frontend/src/features/investigation/InvestigationPage.tsx:16,396` | 内含 `EvidenceGraph`（`CorrelationPanel.tsx:203`） |
| `frontend/src/features/investigation/EvidenceGraph.tsx` | `EvidenceGraph`（关联证据图） | 弹层/高级视图可达 | `InvestigationPage → CorrelationPanel.tsx:203` | `frontend/src/features/investigation/CorrelationPanel.tsx:10,203` | — |
| `frontend/src/features/investigation/InvestigationPage.tsx` | `InvestigationPage`（统一关联调查页） | 弹层/高级视图可达 | `Insights.tsx:66`（页签 `investigation`） | `frontend/src/features/insights/Insights.tsx:6,66` | 可按进程/IP/域名/告警发起 correlation 查询（`InvestigationPage.tsx:96-114,249`） |
| `frontend/src/features/network/NetworkMonitor.tsx` | `NetworkMonitor`（网络连接监测页） | 弹层/高级视图可达 | `Insights.tsx:48-56`（页签 `network`） | `frontend/src/features/insights/Insights.tsx:8,48` | 使用 `TrendChart`（`:402`）、`useRawEventDetailQuery`（`:186`） |
| `frontend/src/features/pipeline/PipelineDashboard.tsx` | `PipelineDashboard`（旧流水线诊断） | 仅旧页面引用 | 仅 `Settings.tsx:106`；集成测试 | `frontend/src/features/settings/Settings.tsx:11,106`；`frontend/src/test/live.integration.test.tsx:3,24` | `Settings.tsx` 无引用，新壳不可达 |
| `frontend/src/features/processes/ProcessesPage.tsx` | `ProcessesPage`（应用行为/进程页） | 弹层/高级视图可达 | `Insights.tsx:46`（页签 `apps`） | `frontend/src/features/insights/Insights.tsx:9,46` | 使用进程列表/详情与 terminate/block/unblock mutation（`ProcessesPage.tsx:127-136`） |
| `frontend/src/features/processes/RawEventView.tsx` | `RawEventView`（进程时间线原始事件详情） | 弹层/高级视图可达 | `ProcessesPage.tsx:648` | `frontend/src/features/processes/ProcessesPage.tsx:34,648`；`RawEventView.tsx:23` | 调用 `useEventDetailQuery`（`RawEventView.tsx:23`） |
| `frontend/src/features/quarantine/QuarantinePage.tsx` | `QuarantinePage`（旧独立隔离区页） | 仅测试/运维/诊断 | 新壳未挂载；仅测试 | `frontend/src/features/quarantine/QuarantinePage.test.tsx:4,58` | 新壳由 `LibraryPage` view=3 取代 |
| `frontend/src/features/settings/Settings.tsx` | `Settings`（旧设置页，preferences/health/pipeline 三页签） | 完全无引用 | 无 | 未找到（`frontend/src` 含测试均无导入） | 其子组件 `SystemHealth`/`PipelineDashboard` 因此不可达；`useStorageBackendMutation` 仅此处调用（`Settings.tsx:29`） |
| `frontend/src/features/settings/TrustManager.tsx` | `TrustManager`（旧信任管理） | 仅测试/运维/诊断 | 新壳未挂载；仅测试 | `frontend/src/features/settings/TrustManager.test.tsx:3,44` | 新壳由 `LibraryPage` view=4 取代 |
| `frontend/src/features/shell/HomePage.tsx` | `HomePage`（防护中心首页） | 新壳使用中 | `App view=0`（默认）→ `App.tsx:181`；品牌按钮 `App.tsx:147` | `frontend/src/app/App.tsx:5,181`；`App.tsx:23-24` | 五通道采样、48 桶回放、待确认标记均在页内 |
| `frontend/src/features/shell/LibraryPage.tsx` | `LibraryPage`（隔离区/信任管理） | 新壳使用中 | `App view=3/4` → `App.tsx:203` | `frontend/src/app/App.tsx:7,203`；`App.tsx:27-28` | 隔离区 CRUD 与信任 CRUD 均走真实 mutation（`LibraryPage.tsx:29-34`） |
| `frontend/src/features/shell/WorkPage.tsx` | `WorkPage`（安全提醒/活动追踪双栏页，高级视图切换） | 新壳使用中 | `App view=1/2` → `App.tsx:190` | `frontend/src/app/App.tsx:6,190`；`App.tsx:25-26` | 响应操作弹层 `RespondModal`（`WorkPage.tsx:575-614`）、添加信任弹层（`:617-652`） |
| `frontend/src/features/shell/ui.tsx` | `AegirnModal`、`ConfirmModal`、`NoticeBar`、`Btn`、`IconButton`、`kv`、`EmptyHint`、`useNotice` | 新壳使用中 | `App.tsx:233,270,286,301,316,346`；`HomePage.tsx:235`；`WorkPage.tsx:594`；`LibraryPage.tsx:158` | `frontend/src/app/App.tsx:8`；`HomePage.tsx:14`；`WorkPage.tsx:17`；`LibraryPage.tsx:10` | 新壳统一弹层/提示基座 |
| `frontend/src/features/smart/SmartSecurity.tsx` | `SmartSecurity`（智能安全：个人画像/分析历史） | 弹层/高级视图可达 | 设置弹层 `App.tsx:259-262` → `view=6` → `App.tsx:205` | `frontend/src/app/App.tsx:12,205,259` | 个人画像存 `localStorage`（`SmartSecurity.tsx:21`）；分析历史标注“服务未接入”（`:45-47`） |
| `frontend/src/features/threatboard/NodeDrawer.tsx` | `NodeDrawer`（态势大屏节点详情抽屉） | 弹层/高级视图可达 | `ThreatBoardPage.tsx:250-254` | `frontend/src/features/threatboard/ThreatBoardPage.tsx:27,250` | 抽屉内复用详情查询、响应 mutation、信任候选（`NodeDrawer.tsx:82-379`） |
| `frontend/src/features/threatboard/ThreatBoardPage.tsx` | `ThreatBoardPage`（态势大屏） | 弹层/高级视图可达 | 设置弹层 `App.tsx:254-257` → `view=5` → `App.tsx:204` | `frontend/src/app/App.tsx:11,204,254` | KPI/图谱/高危时间线/节点抽屉（`ThreatBoardPage.tsx:135-256`） |
| `frontend/src/features/threatboard/ThreatGraph.tsx` | `ThreatGraph`（ECharts 行为关联图谱） | 弹层/高级视图可达 | `ThreatBoardPage.tsx:212` | `frontend/src/features/threatboard/ThreatBoardPage.tsx:26,212` | 无 canvas 时降级为空态提示（`ThreatGraph.tsx:128-146`） |
| `frontend/src/lib/icons.tsx` | `Icon`、`BrandMark`（原型图标路径表） | 新壳使用中 | `App.tsx:148,158,173`；`HomePage`/`WorkPage`/`LibraryPage`/`WindowControls`/`ui` | `frontend/src/app/App.tsx:9`；`frontend/src/app/shell/WindowControls.tsx:2`；`frontend/src/features/shell/ui.tsx:3` | — |
| `frontend/src/main.tsx` | 前端入口（ReactDOM createRoot） | 新壳使用中 | 页面挂载点 `#root` → `main.tsx:7-12` | `frontend/src/main.tsx:3,4,9` | 引入 `styles.css`（`main.tsx:5`） |

### B.2 非组件模块与测试辅助（34 个：非测试 `.ts` 28 个 + 测试夹具/装配 5 个 + 测试渲染辅助 1 个）

| 文件路径 | 模块/职责 | 状态 | 引用点（文件:行） | 备注 |
| --- | --- | --- | --- | --- |
| `frontend/src/features/dashboard/alertStats.ts` | 风险统计/列表归一化与统计路径构造 | 新壳使用中 | `frontend/src/features/threatboard/ThreatBoardPage.tsx:23,58`；`frontend/src/features/dashboard/AlertStatsPanel.tsx:50,380,382`（旧） | 新壳态势大屏调用 `buildAlertStatsPath` |
| `frontend/src/features/detection/dropAlerts.ts` | 文件落地告警识别、展示与隔离触发 | 新壳使用中 | `frontend/src/features/shell/WorkPage.tsx:11`；`frontend/src/features/detection/RiskEventsPage.tsx:39`（旧） | `WorkPage.tsx:311-317` 调用 `requestFileDropQuarantine` |
| `frontend/src/features/detection/query.ts` | 风险事件查询路径、归一化、证据地址汇总 | 新壳使用中 | `frontend/src/app/App.tsx:2`；`frontend/src/features/shell/WorkPage.tsx:7`；`frontend/src/features/shell/HomePage.tsx:8`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:19`；`frontend/src/features/threatboard/NodeDrawer.tsx:20` | 新壳与旧页面共用 |
| `frontend/src/features/detection/review.ts` | 提醒阅览本地状态键与解码 | 新壳使用中 | `frontend/src/app/App.tsx:3`；`frontend/src/features/shell/HomePage.tsx:9`；`frontend/src/features/shell/WorkPage.tsx:8` | `REVIEW_KEY='aegirn.alert-review'`（`review.ts:3`） |
| `frontend/src/features/detection/testFixtures.ts` | 测试夹具（风险详情） | 仅测试/运维/诊断 | `frontend/src/features/detection/RiskEventDetail.test.tsx:5`；`RiskEventDrawer.test.tsx:4`；`RiskEventLink.test.tsx:4` | 无运行时引用 |
| `frontend/src/features/dns/query.ts` | DNS 查询路径构造与展示口径 | 新壳使用中 | `frontend/src/features/shell/HomePage.tsx:7`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:22`；`frontend/src/features/dns/DnsMonitor.tsx:38` | 常量 `PROCESS_NAME_UNAVAILABLE`（`dns/query.ts:42`） |
| `frontend/src/features/events/activity/query.ts` | 活动查询路径、状态机与字段解析 | 弹层/高级视图可达 | `frontend/src/features/events/activity/ActivityPanel.tsx:14,107` | 仅 `ActivityPanel` 引用 |
| `frontend/src/features/events/query.ts` | 事件列表/详情路径构造与窗口校验 | 新壳使用中 | `frontend/src/features/shell/HomePage.tsx:5`；`frontend/src/features/shell/WorkPage.tsx:6`；`frontend/src/features/events/EventExplorer.tsx:23` | — |
| `frontend/src/features/health/query.ts` | 健康态归一化与加载态判定 | 仅旧页面引用 | `frontend/src/features/health/SystemHealth.tsx:21-31` | 仅旧 `SystemHealth` 及其测试引用 |
| `frontend/src/features/health/types.ts` | 健康响应补充类型（collectors/scheduler） | 仅旧页面引用 | `frontend/src/features/health/SystemHealth.tsx:32`；`frontend/src/features/health/query.ts:2` | 仅旧健康页链路 |
| `frontend/src/features/insights/navigation.ts` | 高级视图页签与跳转上下文类型 | 弹层/高级视图可达 | `frontend/src/features/insights/Insights.tsx:10`；`frontend/src/features/detection/ContextLinks.tsx:9`（旧） | 纯类型模块 |
| `frontend/src/features/investigation/query.ts` | 关联查询路径构造、证据等级/关系/缺口文案 | 新壳使用中 | `frontend/src/features/investigation/InvestigationPage.tsx:14-28`；`frontend/src/features/threatboard/NodeDrawer.tsx:22` | `pidHistoryPath`/`eventProcessPath`/`unifiedTimelinePath` 仅测试引用，见 G 节 |
| `frontend/src/features/network/query.ts` | 网络查询路径构造与地址/端口格式化 | 新壳使用中 | `frontend/src/features/shell/HomePage.tsx:6`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:21`；`frontend/src/features/network/NetworkMonitor.tsx:45-46` | — |
| `frontend/src/features/processes/query.ts` | 进程查询路径构造与 PID/状态/命令行口径 | 新壳使用中 | `frontend/src/features/threatboard/ThreatBoardPage.tsx:20`；`frontend/src/features/processes/ProcessesPage.tsx:38` | — |
| `frontend/src/features/threatboard/graph.ts` | 态势图谱模型组装、窗口与文件事件路径 | 弹层/高级视图可达 | `frontend/src/features/threatboard/ThreatBoardPage.tsx:28-37`；`ThreatGraph.tsx:10`；`NodeDrawer.tsx:25` | 节点上限 60/边上限 120（`graph.ts:105`） |
| `frontend/src/lib/format.ts` | 时间/字节/速率/错误/严重度格式化 | 新壳使用中 | `frontend/src/app/App.tsx:17`；`frontend/src/features/shell/LibraryPage.tsx:6`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:24` | — |
| `frontend/src/services/backendStatus.ts` | Tauri 后端状态读取与白名单归一化 | 仅测试/运维/诊断 | `frontend/src/services/queries.ts:25,150` | 仅 `useBackendStatusQuery` 调用，最终仅 `BackendStatusAlert` 消费（测试） |
| `frontend/src/services/decoders.ts` | 各端点响应解码/校验 | 新壳使用中 | `frontend/src/services/queries.ts:3-24`；`frontend/src/features/shell/WorkPage.tsx:5`；`frontend/src/features/shell/HomePage.tsx:4` | — |
| `frontend/src/services/http.ts` | `fetch` 并发闸门、Token 注入、`apiGet/apiGetSignal/apiPost/apiDelete`、`ApiError` | 新壳使用中 | `frontend/src/services/queries.ts:2`；`frontend/src/services/mutations.ts:2`；`frontend/src/services/trust.ts:1`；`frontend/src/services/quarantine.ts:1`；`frontend/src/services/response.ts:1`；`frontend/src/app/presentation.tsx:6` | 并发上限 3（`http.ts:7`） |
| `frontend/src/services/mutations.ts` | 9 个 mutation hook 与缓存失效 | 新壳使用中 | `frontend/src/features/shell/WorkPage.tsx:4`；`frontend/src/features/shell/LibraryPage.tsx:4`；`frontend/src/features/threatboard/NodeDrawer.tsx:9-14`；`frontend/src/features/processes/ProcessesPage.tsx:26` | `useStorageBackendMutation` 仅旧 `Settings.tsx:29` 使用 |
| `frontend/src/services/quarantine.ts` | 隔离区 CRUD HTTP 封装与类型 | 新壳使用中 | `frontend/src/services/mutations.ts:10-15` | `listQuarantine` 仅测试调用（见 C 节） |
| `frontend/src/services/queries.ts` | 统一 query 入口与 24 个查询 hook | 新壳使用中 | `frontend/src/app/App.tsx:15`；`frontend/src/features/shell/WorkPage.tsx:3`；`frontend/src/features/shell/HomePage.tsx:3`；`frontend/src/features/shell/LibraryPage.tsx:3`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:6-16` | — |
| `frontend/src/services/queryClient.ts` | TanStack QueryClient 配置 | 新壳使用中 | `frontend/src/app/AppProviders.tsx:3` | — |
| `frontend/src/services/queryKeys.ts` | 集中式 query key | 新壳使用中 | `frontend/src/services/queries.ts:31`；`frontend/src/services/mutations.ts:3`；`frontend/src/features/threatboard/ThreatBoardPage.tsx:18` | — |
| `frontend/src/services/response.ts` | 防火墙阻断/解除与进程终止 HTTP 封装 | 新壳使用中 | `frontend/src/features/shell/WorkPage.tsx:14`；`frontend/src/features/threatboard/NodeDrawer.tsx:24`；`frontend/src/services/mutations.ts:5-9` | — |
| `frontend/src/services/trust.ts` | 信任名单 CRUD 封装、候选派生与校验常量 | 新壳使用中 | `frontend/src/features/shell/WorkPage.tsx:12`；`frontend/src/features/shell/LibraryPage.tsx:5,8`；`frontend/src/features/threatboard/NodeDrawer.tsx:23`；`frontend/src/services/mutations.ts:4` | `listTrust` 无任何调用方（见 C、G 节） |
| `frontend/src/store/appStore.ts` | 旧全局 UI 状态（侧栏/主题/全局弹窗/风险筛选/存储后端） | 仅旧页面引用 | `frontend/src/features/settings/Settings.tsx:6,30-31` | `Settings.tsx` 自身完全无引用，实际处于休眠状态 |
| `frontend/src/store/runtimeStore.ts` | 运行态（online/healthStatus/lastSampledAt/refreshVersion） | 新壳使用中 | `frontend/src/app/App.tsx:16,66-68`；`frontend/src/app/AppProviders.tsx:4,8` | 另被 `BackendStatusAlert.tsx:6` 引用（测试） |
| `frontend/src/types/api.ts` | 全部 API 响应/领域类型 | 新壳使用中 | `frontend/src/app/App.tsx:13`；`frontend/src/features/shell/WorkPage.tsx:18`；`frontend/src/services/queries.ts:32`；`frontend/src/services/decoders.ts:1-23` | — |
| `frontend/src/features/health/testFixtures.ts` | 测试夹具（健康/监控响应） | 仅测试/运维/诊断 | `frontend/src/features/health/query.test.ts:23` | 无运行时引用 |
| `frontend/src/features/processes/fixtures.ts` | 测试夹具（进程/原始事件） | 仅测试/运维/诊断 | `frontend/src/features/processes/ProcessesDetail.test.tsx:4`；`ProcessesPage.test.tsx:5` | 无运行时引用 |
| `frontend/src/test/fixtures.ts` | 通用测试数据构造 | 仅测试/运维/诊断 | `frontend/src/features/detection/RiskEventsPage.test.tsx:4`；`frontend/src/features/events/EventExplorer.test.tsx:5` | 无运行时引用 |
| `frontend/src/test/setup.ts` | Vitest 环境装配 | 仅测试/运维/诊断 | `frontend/vite.config.ts:18` | 无运行时引用 |
| `frontend/src/test/render.tsx` | 测试渲染包装（独立 QueryClient） | 仅测试/运维/诊断 | `frontend/src/app/App.test.tsx:2`；`frontend/src/features/detection/RiskEventsPage.test.tsx:2` | 无运行时引用 |

## C. 前端 API 封装 / Query / Mutation 全量清单

总数 48（HTTP 原语 4、service 封装 11、query hook 24、mutation hook 9）。

| 名称 | 类型（apiGet/apiPost/query/mutation） | 状态 | 调用点（文件:行） | 说明 |
| --- | --- | --- | --- | --- |
| `apiGet` | apiGet | 无有效调用 | `frontend/src/services/http.ts:78`；仅 `services/trust.ts:36`、`services/quarantine.ts:19` 引用 | 两个直接调用方 `listTrust` 无引用、`listQuarantine` 仅测试；无新壳业务链路走到此原语 |
| `apiGetSignal` | apiGet | 新壳使用中 | `frontend/src/services/queries.ts:56,223` | 支持 AbortSignal 与 503/E_QUERY_BUSY 重试（`http.ts:100-118`） |
| `apiPost` | apiPost | 新壳使用中 | `frontend/src/services/trust.ts:42`；`services/response.ts:29,37,53`；`services/quarantine.ts:23,30,34`；`services/mutations.ts:72`（旧设置页） | 写操作统一 Bearer + JSON |
| `apiDelete` | apiDelete | 新壳使用中 | `frontend/src/services/trust.ts:51` | 仅信任删除使用 |
| `listTrust` | apiGet | 完全无引用 | `frontend/src/services/trust.ts:35-39`；未找到调用方 | 新壳通过 `useTrustListQuery` 读取；此封装无调用 |
| `addTrust` | apiPost | 新壳使用中 | `frontend/src/services/trust.ts:41-48`；`services/mutations.ts:83`；`features/shell/WorkPage.tsx:390` | 被 `useAddTrustMutation` 与 `WorkPage` 弹层直接调用 |
| `deleteTrust` | apiDelete | 新壳使用中 | `frontend/src/services/trust.ts:50-54`；`services/mutations.ts:96` | `LibraryPage.tsx:34,148` 经 mutation 调用 |
| `blockProcessNetwork` | apiPost | 新壳使用中 | `frontend/src/services/response.ts:25-33`；`services/mutations.ts:30` | 调用方：`WorkPage.tsx:187,360`、`NodeDrawer.tsx:150,212`、`ProcessesPage.tsx:128,231`、旧 `AlertStatsPanel.tsx:237` |
| `unblockProcessNetwork` | apiPost | 新壳使用中 | `frontend/src/services/response.ts:36-40`；`services/mutations.ts:38` | 调用方：`WorkPage.tsx:188,356`、`ProcessesPage.tsx:129,265`、旧 `AlertStatsPanel.tsx:238` |
| `terminateProcess` | apiPost | 新壳使用中 | `frontend/src/services/response.ts:52-54`；`services/mutations.ts:21` | 调用方：`WorkPage.tsx:186,347`、`NodeDrawer.tsx:148,179`、`ProcessesPage.tsx:127,193`、旧 `AlertStatsPanel.tsx:239` |
| `listQuarantine` | apiGet | 仅测试/运维/诊断 | `frontend/src/services/quarantine.ts:18-20`；`features/quarantine/QuarantinePage.test.tsx:5,32` | 运行时由 `useQuarantineQuery` 取代 |
| `quarantineFile` | apiPost | 新壳使用中 | `frontend/src/services/quarantine.ts:22-27`；`services/mutations.ts:47` | 调用方：`WorkPage.tsx:189,314`、`NodeDrawer.tsx:149,195,245,284`、旧 `RiskEventsPage.tsx:109` |
| `restoreQuarantined` | apiPost | 新壳使用中 | `frontend/src/services/quarantine.ts:29-31`；`services/mutations.ts:55` | 调用方：`LibraryPage.tsx:31,122`、旧 `QuarantinePage.tsx:29` |
| `deleteQuarantined` | apiPost | 新壳使用中 | `frontend/src/services/quarantine.ts:33-35`；`services/mutations.ts:63` | 调用方：`LibraryPage.tsx:32,135`、旧 `QuarantinePage.tsx:30` |
| `fetchBackendStatus` | query | 仅测试/运维/诊断 | `frontend/src/services/backendStatus.ts:60-75`；`services/queries.ts:25,150` | 仅 `BackendStatusAlert`（测试）使用；Tauri 环境才 invoke |
| `useApiQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:48-61` | 统一 query 入口；`HomePage.tsx:82,84,90,98`、`ThreatBoardPage.tsx:77,83`、`WorkPage.tsx:78` 直接使用 |
| `useHealthQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:63-65`；`App.tsx:70,324`；`HomePage.tsx:81`；`ThreatBoardPage.tsx:57` | 旧 `SystemHealth.tsx:74` 亦引用 |
| `useMonitoringMetricsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:67-72`；`App.tsx:71` | 状态栏采集速率；旧 `SystemHealth.tsx:75`、`PipelineDashboard.tsx:43` 亦引用 |
| `usePipelineStatusQuery` | query | 仅旧页面引用 | `frontend/src/services/queries.ts:74-79`；`SystemHealth.tsx:76`；`PipelineDashboard.tsx:44` | 新壳无调用 |
| `useRiskEventListQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:81-90`；`App.tsx:87`；`HomePage.tsx:83`；`WorkPage.tsx:77`；`ThreatBoardPage.tsx:59` | 旧 `RiskEventsPage.tsx:99`、`AlertStatsPanel.tsx:383` 亦引用 |
| `useRiskStatsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:92-97`；`ThreatBoardPage.tsx:58` | 旧 `AlertStatsPanel.tsx:382` 亦引用 |
| `useRiskEventEvidenceQuery` | query | 仅旧页面引用 | `frontend/src/services/queries.ts:99-112`；`RiskEventsPage.tsx:120` | 新壳无证据端点调用 |
| `useDetectionRulesQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:114-116`；`App.tsx:325`；`WorkPage.tsx:85` | 旧 `RiskEventsPage.tsx:105` 亦引用 |
| `useProcessListQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:118-128`；`ThreatBoardPage.tsx:63`；`ProcessesPage.tsx:111` | — |
| `useStorageBackendQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:130-136`；`App.tsx:72` | 旧 `Settings.tsx:28` 亦引用 |
| `useQuarantineQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:138-140`；`LibraryPage.tsx:29`；`ThreatBoardPage.tsx:89` | 旧 `QuarantinePage.tsx:24` 亦引用 |
| `useBackendStatusQuery` | query | 仅测试/运维/诊断 | `frontend/src/services/queries.ts:147-155`；`BackendStatusAlert.tsx:26` | 仅测试引用 |
| `useEventListQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:157-167`；`EventExplorer.tsx:62`；`ActivityPanel.tsx:120` | 经 `Insights` 高级视图可达 |
| `useEventDetailQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:169-182`；`WorkPage.tsx:165`；`NodeDrawer.tsx:244`；`EventExplorer.tsx:63`；`ActivityPanel.tsx:125`；`RawEventView.tsx:23` | — |
| `useRawEventDetailQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:185-203`；`NetworkMonitor.tsx:186`；`DnsMonitor.tsx:172` | 网络/DNS 抽屉复用 `/api/v1/events/{event_id}` |
| `useLinkedEventQuery` | query | 仅旧页面引用 | `frontend/src/services/queries.ts:213-231`；`LinkedEventView.tsx:52` | 仅旧 `RiskEventsPage` 链路 |
| `useNetworkEventsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:233-243`；`NetworkMonitor.tsx:154`；`ThreatBoardPage.tsx:67` | — |
| `useNetworkStatsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:245-255`；`HomePage.tsx:96`；`NetworkMonitor.tsx:159`；`ThreatBoardPage.tsx:71` | — |
| `useDnsEventsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:257-267`；`DnsMonitor.tsx:140`；`ThreatBoardPage.tsx:72` | — |
| `useDnsStatsQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:269-279`；`HomePage.tsx:97`；`DnsMonitor.tsx:145` | — |
| `useProcessDetailQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:281-297`；`ProcessesPage.tsx:136` | — |
| `useRiskEventDetailQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:299-314`；`WorkPage.tsx:164`；`NodeDrawer.tsx:86` | 旧 `RiskEventsPage.tsx:110`、`AlertStatsPanel.tsx:170` 亦引用 |
| `useCorrelationBundleQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:316-320`；`WorkPage.tsx:171`；`InvestigationPage.tsx:249`；`NodeDrawer.tsx:318` | — |
| `useTrustListQuery` | query | 新壳使用中 | `frontend/src/services/queries.ts:322-324`；`LibraryPage.tsx:30` | 旧 `TrustManager.tsx:19` 亦引用 |
| `useTerminateProcessMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:18-24`；`WorkPage.tsx:186`；`NodeDrawer.tsx:148`；`ProcessesPage.tsx:127` | 旧 `AlertStatsPanel.tsx:239` 亦引用 |
| `useBlockProcessNetworkMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:26-33`；`WorkPage.tsx:187`；`NodeDrawer.tsx:150`；`ProcessesPage.tsx:128` | 旧 `AlertStatsPanel.tsx:237` 亦引用 |
| `useUnblockProcessNetworkMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:35-41`；`WorkPage.tsx:188`；`ProcessesPage.tsx:129` | 旧 `AlertStatsPanel.tsx:238` 亦引用 |
| `useQuarantineFileMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:43-50`；`WorkPage.tsx:189`；`NodeDrawer.tsx:149,245` | 旧 `RiskEventsPage.tsx:109` 亦引用 |
| `useRestoreQuarantineMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:52-58`；`LibraryPage.tsx:31` | 旧 `QuarantinePage.tsx:29` 亦引用 |
| `useDeleteQuarantineMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:60-66`；`LibraryPage.tsx:32` | 旧 `QuarantinePage.tsx:30` 亦引用 |
| `useStorageBackendMutation` | mutation | 仅旧页面引用 | `frontend/src/services/mutations.ts:68-78`；`Settings.tsx:29,50` | 新壳无存储后端切换入口 |
| `useAddTrustMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:80-91`；`LibraryPage.tsx:33`；`NodeDrawer.tsx:54` | 旧 `TrustAlertButton.tsx:24`、`TrustManager.tsx:20` 亦引用 |
| `useDeleteTrustMutation` | mutation | 新壳使用中 | `frontend/src/services/mutations.ts:93-104`；`LibraryPage.tsx:34` | 旧 `TrustManager.tsx:21` 亦引用 |

关联路径构造器（仅函数，不发请求，用于 D 节端点定位）：`buildRiskEventQuery`（`features/detection/query.ts:47-57`）、`buildEventQuery`（`features/events/query.ts:23-34`）、`buildActivityQuery`（`features/events/activity/query.ts:42-54`）、`buildProcessQuery`（`features/processes/query.ts:42-61`）、`processDetailPath`（`features/processes/query.ts:67-70`）、`buildNetworkEventQuery`/`buildNetworkStatsQuery`（`features/network/query.ts:20-34,37-43`）、`buildDnsEventQuery`/`buildDnsStatsQuery`（`features/dns/query.ts:62-74,77-83`）、`buildAlertStatsPath`（`features/dashboard/alertStats.ts:35-41`）、`fileEventsPath`（`features/threatboard/graph.ts:164-179`）、`processBundlePath`/`pidHistoryPath`/`eventProcessPath`/`ipBundlePath`/`domainBundlePath`/`alertBundlePath`/`unifiedTimelinePath`（`features/investigation/query.ts:33-86`）、`linkedEventQuery`（`features/detection/query.ts:341-350`）、`riskEventEvidencePath`（`features/detection/query.ts:72-75`）。

## D. 后端 HTTP 接口全量清单

路由注册证据：`backend/crates/app-api/src/routes.rs:103-219`；权限映射证据：`routes.rs:48-100`。共 38 条“方法 + 路径”。

| 方法 | 路径 | 状态 | 前端调用方（文件:行） | 仅测试/运维 | 说明 |
| --- | --- | --- | --- | --- | --- |
| GET | `/api/v1/events` | 新 UI 调用 | `HomePage.tsx:84-103`；`WorkPage.tsx:78-83`；`EventExplorer.tsx:53,62`；`ActivityPanel.tsx:107,120`；`ThreatBoardPage.tsx:77-88`（路径见 `graph.ts:164-179`）；`queries.ts:219-223`（旧 `LinkedEventView.tsx:52`） | `backend/crates/app-api/tests/m9_pipeline_query.rs:125`；`tests/rbac_security.rs:111,157` | 路由 `routes.rs:105`；首页 5 类采样、活动流、文件事件、来源事件检索共用 |
| GET | `/api/v1/events/{event_id}` | 新 UI 调用 | `WorkPage.tsx:165-169`；`NodeDrawer.tsx:244`；`EventExplorer.tsx:63`；`ActivityPanel.tsx:125`；`RawEventView.tsx:23`；`NetworkMonitor.tsx:186`；`DnsMonitor.tsx:172`（路径构造 `events/query.ts:37-39`、`queries.ts:175,193-195`） | `backend/crates/app-api/tests/m9_pipeline_query.rs:165`；`routes.rs:297-300`（内联测试） | 路由 `routes.rs:106-109`；复合主键要求 `event_time` |
| GET | `/api/v1/risk-events` | 新 UI 调用 | `App.tsx:87`；`HomePage.tsx:83`；`WorkPage.tsx:77`；`ThreatBoardPage.tsx:59-62` | `backend/crates/app-api/tests/rbac_security.rs:26,174`；`tests/risk_events_api.rs:90,183` | 路由 `routes.rs:110`；旧 `RiskEventsPage.tsx:89,99`、`AlertStatsPanel.tsx:381,383` 亦调用 |
| GET | `/api/v1/risk-events/stats` | 新 UI 调用 | `ThreatBoardPage.tsx:58`（路径 `alertStats.ts:35-41`） | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:119,133,141,221` | 路由 `routes.rs:111`；旧 `AlertStatsPanel.tsx:380-382` 亦调用 |
| GET | `/api/v1/risk-events/{event_id}` | 新 UI 调用 | `WorkPage.tsx:164`；`NodeDrawer.tsx:86-90`（`queries.ts:299-314`） | `backend/crates/app-api/tests/risk_events_api.rs:107,170`；`tests/rbac_security.rs:27` | 路由 `routes.rs:112-115`；旧 `RiskEventsPage.tsx:110`、`AlertStatsPanel.tsx:170`、`TrustAlertButton.tsx:52-53` 亦调用 |
| GET | `/api/v1/risk-events/{event_id}/evidence` | 仅旧页面引用 | `RiskEventsPage.tsx:120`（`queries.ts:99-112`；路径 `detection/query.ts:72-75`）；新壳未找到调用 | 未找到（检索 `frontend/src` 非测试源码与 `scripts` 无其他调用） | 路由 `routes.rs:116-119`；`RiskEventsPage` 仅被旧 `Alerts.tsx:30` 引用，新壳不可达 |
| GET | `/api/v1/detection/rules` | 新 UI 调用 | `App.tsx:325`；`WorkPage.tsx:85`（`queries.ts:114-116`） | `backend/crates/app-api/tests/rbac_security.rs:29,169,221`；`tests/risk_events_api.rs:93,109` | 路由 `routes.rs:120`；旧 `RiskEventsPage.tsx:105` 亦调用；只返回规则元数据，无开关写接口 |
| GET | `/api/v1/processes` | 新 UI 调用 | `ThreatBoardPage.tsx:63-66`；`ProcessesPage.tsx:102,111` | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:120,131,142-143,297` | 路由 `routes.rs:122` |
| GET | `/api/v1/processes/{instance_id}` | 新 UI 调用 | `ProcessesPage.tsx:136`（`queries.ts:281-297`；路径 `processes/query.ts:67-70`） | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:317` | 路由 `routes.rs:123-126`；调用方位于 `Insights` 高级视图 |
| GET | `/api/v1/network/events` | 新 UI 调用 | `NetworkMonitor.tsx:139,154`；`ThreatBoardPage.tsx:67-70` | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:121,144,387,486` | 路由 `routes.rs:127-130` |
| GET | `/api/v1/network/stats` | 新 UI 调用 | `HomePage.tsx:96`；`NetworkMonitor.tsx:149,159`；`ThreatBoardPage.tsx:71` | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:122,404,487` | 路由 `routes.rs:131-134` |
| GET | `/api/v1/dns/events` | 新 UI 调用 | `DnsMonitor.tsx:126,140`；`ThreatBoardPage.tsx:72-75` | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:123,145,456,488` | 路由 `routes.rs:135` |
| GET | `/api/v1/dns/stats` | 新 UI 调用 | `HomePage.tsx:97`；`DnsMonitor.tsx:135,145` | `backend/crates/app-api/tests/m5fe_monitoring_api.rs:124,146,489` | 路由 `routes.rs:136` |
| GET | `/api/v1/correlation/processes` | 无引用 | 未找到（仅 `investigation/query.ts:40-49` 定义 `pidHistoryPath`；仅 `features/investigation/query.test.ts:58,61` 调用） | `backend/crates/app-api/src/correlation.rs:2356`（RBAC/路由测试） | 路由 `routes.rs:138-141`；无页面实际发起 PID 历史查询 |
| GET | `/api/v1/correlation/processes/{instance_id}` | 新 UI 调用 | `WorkPage.tsx:171-174`；`InvestigationPage.tsx:106`（路径 `investigation/query.ts:33-37`） | `backend/crates/app-api/src/correlation.rs:2355` | 路由 `routes.rs:142-145`；告警详情进程关系与关联调查共用 |
| GET | `/api/v1/correlation/events/{event_id}` | 无引用 | 未找到（仅 `investigation/query.ts:55-58` 定义 `eventProcessPath`；仅 `features/investigation/query.test.ts:67` 调用） | `backend/crates/app-api/src/correlation.rs:2357`（RBAC/路由测试） | 路由 `routes.rs:146-149`；无页面调用 |
| GET | `/api/v1/correlation/ip/{address}` | 新 UI 调用 | `NodeDrawer.tsx:315-318`；`InvestigationPage.tsx:108` | `backend/crates/app-api/src/correlation.rs:2358` | 路由 `routes.rs:150` |
| GET | `/api/v1/correlation/domains/{domain}` | 新 UI 调用 | `NodeDrawer.tsx:317`；`InvestigationPage.tsx:110` | `backend/crates/app-api/src/correlation.rs:2359` | 路由 `routes.rs:151-154` |
| GET | `/api/v1/correlation/alerts/{event_id}` | 新 UI 调用 | `InvestigationPage.tsx:112`（`alertBundlePath`） | `backend/crates/app-api/src/correlation.rs:2360` | 路由 `routes.rs:155-158` |
| GET | `/api/v1/correlation/timeline` | 无引用 | 未找到（仅 `investigation/query.ts:78-86` 定义 `unifiedTimelinePath`；仅 `features/investigation/query.test.ts:86` 调用） | `backend/crates/app-api/tests/p11_correlation_timeline_readonly.rs:81,343-352` | 路由 `routes.rs:159-162`；无页面调用 |
| GET | `/api/v1/health` | 新 UI 调用 | `App.tsx:70,324`；`HomePage.tsx:81`；`ThreatBoardPage.tsx:57`（`queries.ts:63-65`） | `backend/crates/app-api/tests/rbac_security.rs:153`；`routes.rs:436` | 路由 `routes.rs:163`；旧 `SystemHealth.tsx:74` 亦调用 |
| GET | `/api/v1/settings/trust` | 新 UI 调用 | `LibraryPage.tsx:30`（`queries.ts:322-324`） | 未找到（检索 `scripts` 无调用；`frontend/src` 测试见 `TrustManager.test.tsx` 走 hook mock） | 路由 `routes.rs:164-169`；旧 `TrustManager.tsx:19` 亦调用 |
| POST | `/api/v1/settings/trust` | 新 UI 调用 | `LibraryPage.tsx:33,191`；`WorkPage.tsx:390`；`NodeDrawer.tsx:54,66`（`mutations.ts:83`、`trust.ts:41-48`） | `backend/crates/app-api/src/routes.rs:416-428`（权限映射单测） | 路由 `routes.rs:164-169`；需 `DeleteData` 权限（`routes.rs:61`） |
| DELETE | `/api/v1/settings/trust` | 新 UI 调用 | `LibraryPage.tsx:34,148`（`mutations.ts:96`、`trust.ts:50-54`） | `backend/crates/app-api/src/routes.rs:416-428`（权限映射单测） | 路由 `routes.rs:164-169`；无测试外脚本调用 |
| GET | `/api/v1/response/quarantine` | 新 UI 调用 | `LibraryPage.tsx:29`；`ThreatBoardPage.tsx:89`（`queries.ts:138-140`） | 未找到（以 `/api/v1/response/quarantine` 路径字符串检索测试未命中） | 路由 `routes.rs:170-173`；旧 `QuarantinePage.tsx:24` 亦调用 |
| POST | `/api/v1/response/quarantine` | 新 UI 调用 | `WorkPage.tsx:189,314`；`NodeDrawer.tsx:149,195,245,284`（`mutations.ts:47`、`quarantine.ts:22-27`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:170-173`；需 `QuarantineFile` 权限（`routes.rs:71-76`） |
| POST | `/api/v1/response/quarantine/restore` | 新 UI 调用 | `LibraryPage.tsx:31,122`（`mutations.ts:55`、`quarantine.ts:29-31`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:174-177` |
| POST | `/api/v1/response/quarantine/delete` | 新 UI 调用 | `LibraryPage.tsx:32,135`（`mutations.ts:63`、`quarantine.ts:33-35`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:178-181` |
| POST | `/api/v1/response/block` | 新 UI 调用 | `WorkPage.tsx:187,360`；`NodeDrawer.tsx:150,212`；`ProcessesPage.tsx:128,231`（`mutations.ts:30`、`response.ts:25-33`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:182`；需 `ModifyNetworkAccess` 权限（`routes.rs:63-66`） |
| POST | `/api/v1/response/unblock` | 新 UI 调用 | `WorkPage.tsx:188,356`；`ProcessesPage.tsx:129,265`（`mutations.ts:38`、`response.ts:36-40`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:183-186`；旧 `AlertStatsPanel.tsx:238` 亦调用 |
| POST | `/api/v1/response/terminate` | 新 UI 调用 | `WorkPage.tsx:186,347`；`NodeDrawer.tsx:148,179`；`ProcessesPage.tsx:127,193`（`mutations.ts:21`、`response.ts:52-54`） | 未找到（以路径字符串检索测试未命中） | 路由 `routes.rs:187-190`；需 `KillProcess` 权限（`routes.rs:78`） |
| GET | `/api/v1/metrics` | 仅测试/运维 | 未找到（`frontend/src` 全量检索无调用） | `backend/crates/app-api/src/routes.rs:467`（内联测试） | 路由 `routes.rs:191`；返回原始监控快照，前端实际使用 `/pipeline/metrics` |
| GET | `/api/v1/pipeline/status` | 仅旧页面引用 | `SystemHealth.tsx:76`；`PipelineDashboard.tsx:44`（`queries.ts:74-79`）；新壳未找到调用 | `backend/crates/app-api/src/routes.rs:682,685`（内联测试） | 路由 `routes.rs:192`；两调用页均挂在无入口的旧 `Settings.tsx:105-106` |
| GET | `/api/v1/pipeline/metrics` | 新 UI 调用 | `App.tsx:71`（`queries.ts:67-72`） | `backend/crates/app-api/src/routes.rs:690`（内联测试） | 路由 `routes.rs:193`；旧 `SystemHealth.tsx:75`、`PipelineDashboard.tsx:43` 亦调用 |
| GET | `/api/v1/version` | 仅测试/运维 | 未找到（`frontend/src` 全量检索无调用） | `scripts/install-service.ps1:73`（安装后探测）；`backend/crates/app-api/tests/rbac_security.rs:144,149,169` | 路由 `routes.rs:194`；版本信息另随 `/health` 返回（`routes.rs:45,342`） |
| GET | `/api/v1/system/status` | 新 UI 调用 | `HomePage.tsx:82` | `backend/crates/app-api/src/routes.rs:762`（内联测试） | 路由 `routes.rs:195`；`capture_enabled`/`network_block_enabled` 恒 false（`routes.rs:386-389`） |
| GET | `/api/v1/settings/storage-backend` | 新 UI 调用 | `App.tsx:72`（`queries.ts:130-136`） | 未找到（以路径字符串检索 `backend/crates/app-api/tests` 未命中） | 路由 `routes.rs:196-199`（get 分支）；旧 `Settings.tsx:28` 亦调用 |
| POST | `/api/v1/settings/storage-backend` | 仅旧页面引用 | `Settings.tsx:29,50`（`mutations.ts:68-78`）；新壳未找到调用 | 未找到（以路径字符串检索 `backend/crates/app-api/tests` 未命中） | 路由 `routes.rs:196-199`（post 分支）；需 `DeleteData` 权限（`routes.rs:59`）；新壳存储弹层只读展示 |

## E. Tauri IPC 全量清单

注册证据：`src-tauri/src/lib.rs:94` `.invoke_handler(tauri::generate_handler![get_api_token, get_backend_status])`。窗口控制（`minimize`/`toggleMaximize`/`close`）走 Tauri 内置 window API，不是自定义 command，权限见 `src-tauri/capabilities/default.json:6-14`，前端调用点 `frontend/src/app/shell/WindowControls.tsx:20-26,46-54`。

| 命令名 | 状态 | 前端 invoke 调用点 | 说明 |
| --- | --- | --- | --- |
| `get_api_token` | 新壳使用中 | `frontend/src/services/http.ts:52-53`（`invoke<string>('get_api_token')`） | 命令定义 `src-tauri/src/lib.rs:50-63`；仅主窗口且受信 origin 可调用（`lib.rs:24-43,52-54`）；令牌缺失返回可操作错误 |
| `get_backend_status` | 仅测试/运维/诊断 | `frontend/src/services/backendStatus.ts:65-66`（`invoke<unknown>('get_backend_status')`）；仅经 `useBackendStatusQuery`（`queries.ts:147-155`）由 `BackendStatusAlert.tsx:26` 消费，而该组件只被测试引用（`BackendStatusAlert.test.tsx:4`） | 命令定义 `src-tauri/src/lib.rs:67-70`；新壳 `App.tsx` 未挂载 `BackendStatusAlert`，实际运行时无 invoke 入口 |

## F. 仅旧页面/旧入口引用清单

说明：新壳 `App.tsx` 仅导入并渲染 `HomePage`、`WorkPage`、`LibraryPage`、`ThreatBoardPage`、`SmartSecurity`、`WindowControls`、`shell/ui`、`presentation`（`App.tsx:5-14`、渲染点 `App.tsx:180-205`、弹层 `App.tsx:232-314`）；以下旧页面/组件/API 封装不在该入口图中。按要求仅记录，不删除。

### F.1 旧页面与旧组件

| 对象 | 文件路径 | 直接引用点（文件:行） | 为什么新壳不可达 |
| --- | --- | --- | --- |
| `Alerts`（旧安全提醒容器） | `frontend/src/features/detection/Alerts.tsx` | 仅类型引用：`App.tsx:4`、`WorkPage.tsx:9`；组件无渲染点 | 默认导出组件未在任何 `.tsx` 中渲染；`App`/`WorkPage` 只用 `import type { ReviewPreferences }`，类型导入在运行时擦除 |
| `RiskEventsPage`（旧提醒列表页） | `frontend/src/features/detection/RiskEventsPage.tsx` | `Alerts.tsx:6,30`；`RiskEventsPage.test.tsx:51`、`RiskEventDrawer.test.tsx:58`、`RiskEventLink.test.tsx:50`、`dropAlerts.test.tsx:109` | 唯一非测试引用来自旧 `Alerts.tsx`；新壳用 `WorkPage` view=1（`App.tsx:189-202`）取代 |
| `RiskEventDetail` | `frontend/src/features/detection/RiskEventDetail.tsx` | `RiskEventsPage.tsx:33,437` | 父链锚定在旧 `Alerts → RiskEventsPage` |
| `EvidencePanel` | `frontend/src/features/detection/EvidencePanel.tsx` | `RiskEventDetail.tsx:6,184` | 父链锚定在旧 `RiskEventsPage` |
| `ContextLinks` | `frontend/src/features/detection/ContextLinks.tsx` | `RiskEventDetail.tsx:5,218,245` | 父链锚定在旧 `RiskEventsPage`；新壳 WorkPage 以“深入关联调查”按钮直接进入高级视图（`WorkPage.tsx:318-320`、`App.tsx:113-120`） |
| `LinkedEventView` | `frontend/src/features/detection/LinkedEventView.tsx` | `RiskEventsPage.tsx:35,406` | 父链锚定在旧 `RiskEventsPage` |
| `AlertStatsPanel` | `frontend/src/features/dashboard/AlertStatsPanel.tsx` | `Alerts.tsx:4,29` | 父链锚定在旧 `Alerts` |
| `AlertLevelPie` | `frontend/src/features/dashboard/AlertLevelPie.tsx` | `AlertStatsPanel.tsx:45,650` | 父链锚定在旧 `Alerts` |
| `TrustAlertButton` | `frontend/src/features/detection/TrustAlertButton.tsx` | `RiskEventsPage.tsx:34,310`；`AlertStatsPanel.tsx:46,214,527` | 两个父链均锚定在旧 `Alerts` |
| `Settings`（旧设置页） | `frontend/src/features/settings/Settings.tsx` | 未找到（`frontend/src` 含测试均无导入） | 新壳标题栏设置按钮改为打开 `App.tsx:232-265` 内联弹层，不再渲染 `Settings` |
| `SystemHealth` | `frontend/src/features/health/SystemHealth.tsx` | `Settings.tsx:10,105`；`SystemHealth.test.tsx:4` | 唯一非测试引用来自无入口的旧 `Settings` |
| `PipelineDashboard` | `frontend/src/features/pipeline/PipelineDashboard.tsx` | `Settings.tsx:11,106`；`live.integration.test.tsx:3,24` | 唯一非测试引用来自无入口的旧 `Settings` |
| `QuarantinePage` | `frontend/src/features/quarantine/QuarantinePage.tsx` | `QuarantinePage.test.tsx:4,58` | 非测试源码无导入；新壳用 `LibraryPage` view=3（`App.tsx:203`） |
| `TrustManager` | `frontend/src/features/settings/TrustManager.tsx` | `TrustManager.test.tsx:3,44` | 非测试源码无导入；新壳用 `LibraryPage` view=4（`App.tsx:203`） |
| `BackendStatusAlert` | `frontend/src/features/diagnostics/BackendStatusAlert.tsx` | `BackendStatusAlert.test.tsx:4,23` | 非测试源码无导入；新壳服务诊断改为 `App.tsx:269-283` 静态说明弹层 |
| `appStore`（旧全局 UI 状态） | `frontend/src/store/appStore.ts` | `Settings.tsx:6,30-31` | 唯一引用方 `Settings` 自身无入口 |

### F.2 仅旧页面引用的 API 封装 / 路径 / 接口

| 对象 | 类型 | 文件路径 | 引用点（文件:行） | 说明 |
| --- | --- | --- | --- | --- |
| `usePipelineStatusQuery` | query | `frontend/src/services/queries.ts` | `queries.ts:74-79`；`SystemHealth.tsx:76`；`PipelineDashboard.tsx:44` | 新壳状态栏只用 `/pipeline/metrics`、`/health`、`/system/status`，无 status 查询 |
| `useRiskEventEvidenceQuery` | query | `frontend/src/services/queries.ts` | `queries.ts:99-112`；`RiskEventsPage.tsx:120` | 新壳提醒详情用 `useRiskEventDetailQuery` 的 `detail.evidence`（`WorkPage.tsx:164,432-434`），未调用独立证据端点 |
| `useLinkedEventQuery` | query | `frontend/src/services/queries.ts` | `queries.ts:213-231`；`LinkedEventView.tsx:52` | 新壳无来源事件检索视图 |
| `useStorageBackendMutation` | mutation | `frontend/src/services/mutations.ts` | `mutations.ts:68-78`；`Settings.tsx:29,50` | 新壳存储弹层只读（`App.tsx:285-298`） |
| `listQuarantine` | apiGet | `frontend/src/services/quarantine.ts` | `quarantine.ts:18-20`；`QuarantinePage.test.tsx:5,32` | 仅测试调用 |
| `listTrust` | apiGet | `frontend/src/services/trust.ts` | `trust.ts:35-39`；未找到任何调用方 | 无引用（新壳与测试均未调用） |
| `GET /api/v1/risk-events/{event_id}/evidence` | HTTP | `backend/crates/app-api/src/routes.rs:116-119` | 仅 `RiskEventsPage.tsx:120`（旧） | 新壳无调用 |
| `GET /api/v1/pipeline/status` | HTTP | `backend/crates/app-api/src/routes.rs:192` | 仅旧 `SystemHealth.tsx:76`、`PipelineDashboard.tsx:44` | 新壳无调用 |
| `POST /api/v1/settings/storage-backend` | HTTP | `backend/crates/app-api/src/routes.rs:196-199` | 仅旧 `Settings.tsx:29,50` | 新壳无调用 |

## G. 完全无引用清单

说明：以下条目在新壳、旧页面与测试中均未找到运行时调用（或仅剩类型/路径函数测试引用），供人工判断，不删除。

### G.1 页面/组件

| 对象 | 文件路径 | 证据 | 判断 |
| --- | --- | --- | --- |
| `Alerts`（默认导出组件） | `frontend/src/features/detection/Alerts.tsx` | 仅 `App.tsx:4`、`WorkPage.tsx:9` 的 `import type`；未找到 `<Alerts` 渲染点 | 运行时无引用；类型 `ReviewPreferences` 仍被使用 |
| `Settings`（默认导出组件） | `frontend/src/features/settings/Settings.tsx` | 未找到任何导入（含测试） | 运行时与测试均无引用，连带 `SystemHealth`/`PipelineDashboard` 不可达 |

### G.2 前端 API 封装 / 路径构造器

| 对象 | 类型 | 文件路径 | 证据 | 判断 |
| --- | --- | --- | --- | --- |
| `listTrust` | apiGet | `frontend/src/services/trust.ts:35-39` | 未找到调用方 | 完全无引用 |
| `apiGet` | apiGet | `frontend/src/services/http.ts:78-98` | 仅 `trust.ts:36`（`listTrust`）与 `quarantine.ts:19`（`listQuarantine`，仅测试）引用 | 无有效业务调用 |
| `pidHistoryPath` | query 路径构造 | `frontend/src/features/investigation/query.ts:40-49` | 仅 `frontend/src/features/investigation/query.test.ts:58,61` | 仅测试引用；对应接口见 G.3 |
| `eventProcessPath` | query 路径构造 | `frontend/src/features/investigation/query.ts:55-58` | 仅 `frontend/src/features/investigation/query.test.ts:67` | 仅测试引用；对应接口见 G.3 |
| `unifiedTimelinePath` | query 路径构造 | `frontend/src/features/investigation/query.ts:78-86` | 仅 `frontend/src/features/investigation/query.test.ts:86` | 仅测试引用；对应接口见 G.4 |

### G.3 后端 HTTP 接口（无任何前端运行时调用）

| 方法 | 路径 | 注册行 | 前端证据 | 仅存测试证据 | 判断 |
| --- | --- | --- | --- | --- | --- |
| GET | `/api/v1/correlation/processes` | `backend/crates/app-api/src/routes.rs:138-141` | 未找到（`pidHistoryPath` 仅测试引用） | `backend/crates/app-api/src/correlation.rs:2356` | 无前端运行时引用 |
| GET | `/api/v1/correlation/events/{event_id}` | `backend/crates/app-api/src/routes.rs:146-149` | 未找到（`eventProcessPath` 仅测试引用） | `backend/crates/app-api/src/correlation.rs:2357` | 无前端运行时引用 |
| GET | `/api/v1/correlation/timeline` | `backend/crates/app-api/src/routes.rs:159-162` | 未找到（`unifiedTimelinePath` 仅测试引用） | `backend/crates/app-api/tests/p11_correlation_timeline_readonly.rs:81,343-352` | 无前端运行时引用 |
| GET | `/api/v1/metrics` | `backend/crates/app-api/src/routes.rs:191` | 未找到（`frontend/src` 全量检索） | `backend/crates/app-api/src/routes.rs:467` | 仅后端测试引用 |
| GET | `/api/v1/version` | `backend/crates/app-api/src/routes.rs:194` | 未找到（`frontend/src` 全量检索） | 运维：`scripts/install-service.ps1:73`；测试：`backend/crates/app-api/tests/rbac_security.rs:144,149,169` | 仅测试/运维引用（不属“完全无引用”，列此便于统一判断） |

### G.4 其它仅测试/诊断留存的入口

| 对象 | 文件路径 | 证据 | 判断 |
| --- | --- | --- | --- |
| `fetchBackendStatus`、`useBackendStatusQuery`、`BackendStatusAlert`、Tauri `get_backend_status` | `frontend/src/services/backendStatus.ts:60-75`、`frontend/src/services/queries.ts:147-155`、`frontend/src/features/diagnostics/BackendStatusAlert.tsx:22`、`src-tauri/src/lib.rs:67-70` | 仅 `BackendStatusAlert.test.tsx:4,23,54` 覆盖；新壳无挂载点（`App.tsx` 未导入） | 诊断能力留存，新壳运行时不触发；建议后续评估是否在服务离线时挂载 |
| `QuarantinePage`、`TrustManager` | `frontend/src/features/quarantine/QuarantinePage.tsx`、`frontend/src/features/settings/TrustManager.tsx` | 仅各自测试导入：`QuarantinePage.test.tsx:4,58`、`TrustManager.test.tsx:3,44` | 已被新壳 `LibraryPage` 取代，仅测试维持 |
| `appStore` | `frontend/src/store/appStore.ts` | 仅旧 `Settings.tsx:6,30-31` 引用；`Settings` 无入口 | 实际休眠；其中 `sidebarCollapsed`/`globalModal`/`riskFilters` 未被新壳接入（旧记录亦确认未接入） |

## H. UI 已展示但后端接口缺失清单

说明：以下为当前工作树中 UI 已占据位置/明确文案标注，但后端无对应可用接口或字段的项目；不修改代码，仅列证据与缺失项。

| # | UI 位置（文件:行） | 已展示内容 | 缺失项 | 现状与证据 |
| --- | --- | --- | --- | --- |
| 1 | `frontend/src/app/App.tsx:271`、`App.tsx:278`、`frontend/src/features/shell/HomePage.tsx:247` | “服务与诊断”弹层与首页设备卡：`主机名：接口未提供` | 主机名查询接口/字段 | `backend/crates/app-api/src`、`backend/crates/app/src`、`src-tauri/src` 检索 `hostname` 无命中；`/health` 响应无主机名字段（`routes.rs:39-46`） |
| 2 | `frontend/src/app/App.tsx:214`、`App.tsx:277-278`；旧 `frontend/src/features/health/SystemHealth.tsx:310-334` | 状态栏“资源占用：接口未提供”；服务与诊断“CPU / 内存：接口未提供”；旧健康页“主机资源（CPU / 内存 / 磁盘）”三项“未接入/暂不可用” | 主机 CPU / 内存 / 磁盘资源指标查询 | 后端监控快照仅覆盖事件流水线/队列/WAL/数据库等（`backend/crates/app-api/src/monitoring.rs:25-51`），无主机资源字段；旧页 `SystemHealth.tsx:317` 明示“后端未采集真实主机资源指标” |
| 3 | `frontend/src/app/App.tsx:290`、`App.tsx:293` | 本地存储弹层：`容量上限 / 已用：接口未提供容量配额查询` | 存储用量/配额查询接口（新壳未接入） | 后端 `/api/v1/pipeline/metrics` 已含 `capacity: Option<CapacityMetrics>`（`monitoring.rs:46-48`），字段含 `capacity_bytes`/`used_bytes`/`percent_used`（`monitoring.rs:59-67`），但前端 `types/api.ts:20-32,51-131` 未建模该字段，且无独立存储设置查询接口；UI 文案仍标注“接口未提供” |
| 4 | `frontend/src/app/App.tsx:291`、`App.tsx:293` | 本地存储弹层：`保留策略：接口未提供；由服务端配置管理（普通事件 1 天，重要事件与提醒 90 天）` | 保留策略读取/写入接口 | 路由表中无 retention 相关路由（`routes.rs:103-219`）；仅服务端配置与 `backend/crates/storage/src/retention.rs` 实现 |
| 5 | `frontend/src/app/App.tsx:236`、`App.tsx:321`、`App.tsx:354-366` | 防护策略弹层四个开关（行为关联检测、恶意文件落地检测、持久化监测、大文件写入与外发监测）为只读，点击仅提示；文案“缺少的接口：防护策略读写（GET /api/v1/detection/rules 仅返回规则元数据，无启用状态切换）” | 防护策略开关读写接口 | 现有 `/api/v1/detection/rules` 仅 GET（`routes.rs:120`）；`ProtectModal` 明确标注 `aria-disabled="true"` 与提示（`App.tsx:359-362,366`） |
| 6 | `frontend/src/features/shell/HomePage.tsx:208`、`HomePage.tsx:228` | 活动回放标题提示 `接口未提供事件总数；接口无总数，显示最近 100 条采样/窗口采样` | 事件总数聚合接口/字段 | `GET /api/v1/events` 为 cursor 分页（`features/events/query.ts:23-34`），前端按页内条数展示（`HomePage.tsx:123-134,207-208`） |
| 7 | `frontend/src/features/dns/DnsMonitor.tsx:259-260,586`；`frontend/src/features/dns/query.ts:41-42` | DNS 列表与详情“进程名称：进程名称不可用（后端未返回）” | DNS 事件关联进程名称字段 | 前端明示 `DnsEventRow` 未返回该字段（`dns/query.ts:41-42`） |
| 8 | `frontend/src/features/smart/SmartSecurity.tsx:45-47`；旧 `frontend/src/features/settings/Settings.tsx:80`、旧 `frontend/src/features/detection/RiskEventsPage.tsx:461`、旧 `frontend/src/features/dashboard/AlertStatsPanel.tsx:632-635` | 智能安全“AI 分析历史”标注“服务未接入”“暂无分析记录”；旧设置页“AI 服务未接入”；旧提醒页“AI 分析服务未接入”；旧统计面板“未处理：暂不可用” | AI 分析/历史接口；未处理告警真实计数（后端 `unhandled: None` 且 `unhandled_source: "not_implemented"`） | 后端 `monitoring_queries.rs:194-195,263-264` 固定返回 `unhandled: None`、`unhandled_source: "not_implemented"`；路由表无 AI 分析接口（`routes.rs:103-219`） |

## I. 后续建议

（仅建议，不修改代码）

- 哪些旧页面值得重新挂入口：
  1. `Settings` 的“应用与隐私”存储后端切换与旧存储诊断（`Settings.tsx:48-51,71-79,106`）目前只在旧页存在；新壳“本地存储”弹层（`App.tsx:285-298`）只读。若确需切换存储后端，建议在设置弹层增加入口复用 `useStorageBackendMutation`，而不是恢复整页 `Settings`。
  2. `SystemHealth`/`PipelineDashboard` 的采集器逐 lane 健康、队列/WAL/丢弃明细（`SystemHealth.tsx:336-399`、`PipelineDashboard.tsx:40-359`）对故障诊断价值高，但新壳“服务与诊断”仅展示模块数与管道状态（`App.tsx:269-283`）；若产品需要深入诊断，建议将其整理为“服务与诊断 → 详细指标”子页或弹层，并重新接入 `usePipelineStatusQuery`。
  3. `BackendStatusAlert`（`BackendStatusAlert.tsx:22-140`）依赖的 `get_backend_status` 已完整可用（`src-tauri/src/lib.rs:67-70`），但新壳未挂载；建议在健康查询报错（`runtimeStore.online === false`）时于服务与诊断弹层内嵌显示，使离线诊断链路闭环。
  4. 旧 `Alerts`/`RiskEventsPage` 的告警统计（`AlertStatsPanel`、`AlertLevelPie`）与独立的“证据/来源事件”视图（`EvidencePanel`、`LinkedEventView`）目前在新壳不可达；新壳首页已承接核心提醒流，是否重新挂入口取决于是否仍需“统计总览 + 来源事件回溯”能力。
  5. `QuarantinePage`、`TrustManager` 已被 `LibraryPage` view=3/4 完整取代（`App.tsx:203`、`LibraryPage.tsx:13-198`），不建议再挂入口；可评估后续将其移入测试专用目录或标注废弃。
- 哪些接口应优先补：
  1. 存储容量/配额与保留策略读写：后端已有 `CapacityMetrics`（`monitoring.rs:46-48,59-67`）但新壳未接线且无独立查询/写入路由（`routes.rs:103-219`）。优先把 `capacity` 字段加入前端监控类型并在“本地存储”弹层展示；若需要调整保留策略，再补读写端点与权限映射。
  2. 防护策略开关读写：当前 `ProtectModal` 为只读且提示缺接口（`App.tsx:354-366`），是用户感知最强的缺口；建议补齐策略启用状态读取与切换端点并纳入权限/审计。
  3. 主机名与 CPU/内存/磁盘资源：服务与诊断弹层已留位（`App.tsx:271,277-278`），旧健康页也有完整占位（`SystemHealth.tsx:310-334`）；若补齐，可同时点亮新壳与旧诊断页。
  4. 事件总数聚合：首页回放已标注采样口径（`HomePage.tsx:208,228`）；补一个按时间窗聚合的总数字段可消除“采样/全量”歧义。
  5. DNS 事件进程名：`DnsEventRow` 补 `process_name`（或前端改为按 `process_instance_id` 回查）可消除 `DnsMonitor.tsx:259-260,586` 的“不可用”提示。
  6. 旧关联接口：`correlation/processes`（PID 历史）、`correlation/events/{event_id}`、`correlation/timeline`（`routes.rs:138-141,146-149,159-162`）已有路径构造器但无页面调用；建议先明确产品入口（如告警详情“来源事件”、调查页“统一时间线”），再决定接线而非直接暴露。
- 哪些无引用项可后续再评估：
  1. `listTrust`（`services/trust.ts:35-39`）与 `apiGet`（`http.ts:78-98`）：前者无调用，后者仅被 `listTrust` 与 `quarantine.listQuarantine`（仅测试）引用；若确认无外部消费者，可在后续清理窗口评估合并/移除。
  2. `Settings`（整页无引用）及其专属 `appStore`（`store/appStore.ts`）：建议先确认存储后端切换的产品归属，再决定复用或删除。
  3. 旧 `Alerts` 分支组件群（`Alerts`、`RiskEventsPage`、`RiskEventDetail`、`EvidencePanel`、`ContextLinks`、`LinkedEventView`、`AlertStatsPanel`、`AlertLevelPie`、`TrustAlertButton`）：当前仅被旧链与测试引用；若产品确认新壳不再需要统计总览/来源事件回溯，可在后续版本统一归档。
  4. `QuarantinePage`、`TrustManager`、`BackendStatusAlert`：前两者已被新壳替代，建议保留测试或降级为参考；后者建议按上述“离线诊断挂载”评估，而不是直接删除。
  5. 后端 `GET /api/v1/metrics`、`GET /api/v1/version`：分别仅后端测试与安装脚本使用（`routes.rs:467`、`scripts/install-service.ps1:73`），建议保留但明确为运维/兼容端点，避免误判为死路由。

## 验证

- 本文件路径：`docs/audit/aegirn-ui-api-inventory.md`
- 写入方式：仅新增该 Markdown 文件；未修改业务代码，未删除文件，未执行 `git add`/`commit`/`push`。
- 行号核对基准：当前工作树（HEAD `ade8e1083980485107f535114a8f5994aa7faca5` + 上述 38 项未提交变更）。
