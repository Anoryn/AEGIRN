# AEGIRN V2 API 与 Windows 部署说明

本文档记录 V2 主动防御升级后的接口契约、数据模型、驱动构建部署与运行配置。
实现位于 `backend/crates/defense`（检测/防护核心）与 `backend/crates/app-api`（HTTP API/编排接入）。

## 1. 架构与模块

| 模块 | 位置 | 职责 |
| --- | --- | --- |
| 文件身份 | `defense/src/identity.rs` | SHA-256、PE 结构解析、Windows `WinVerifyTrust` Authenticode 验签、签名者/颁发者提取 |
| 信誉名单 | `defense/src/reputation.rs` | 哈希/路径/签名者白黑灰名单、YARA 误报排除、风险评分 |
| YARA 引擎 | `defense/src/yara.rs` | 基于 `yara-x` 的纯 Rust YARA，多规则集、启停、版本、文件/内存扫描 |
| 扫描引擎 | `defense/src/scan.rs` | 单文件/目录/快速/全盘/自定义扫描、取消、进度、分类、报告 |
| 行为检测 | `defense/src/behavior.rs` | JSON 配置化规则（必需+可选条件、时间窗聚合、冷却、评分、ATT&CK、回放） |
| 反勒索 | `defense/src/ransomware.rs` | 熵分析、高频写/批量重命名组合评分、合法进程降权、诱捕文件、版本化备份与校验恢复 |
| 响应编排 | `defense/src/response.rs` | 策略决策、自动/人工、高风险确认、幂等、超时、重试、回滚 |
| 自保护 | `defense/src/selfprotect.rs` | 完整性清单、Ed25519 签名更新包校验、原子安装与回滚 |
| 威胁情报 | `defense/src/intel.rs` | IOC（SHA-256/IP/域名/YARA）库、签名更新包、重放保护、增量更新、回滚 |
| WFP | `defense/src/wfp.rs` | `FwpmEngineOpen0`/`FwpmFilterAdd0`/`FwpmFilterDeleteById0` 动态阻断过滤器 |
| Minifilter 客户端 | `defense/src/minifilter.rs` | 连接 `\AegirnFilterPort` 并心跳探测驱动真实加载状态 |
| 驱动源码 | `drivers/aegirn-minifilter/` | WDK Minifilter：执行前审查、写入/重命名通知、通信端口、fail-open |
| 持久化 | `backend/migrations-sqlite/0013_v2_defense.sql` | `scan_task`、`scan_result`、`threat_event`、`response_action`、`intel_ioc`、`intel_release`、`backup_version`、`behavior_rule` |
| 前端控制台 | `frontend/src/features/security/SecurityConsole.tsx` | 主界面「安全控制台」入口，内含 17 个页面 |

统一威胁事件模型 `ThreatEvent`（`defense/src/model.rs`）字段：唯一 ID、事件时间、来源模块、威胁类型、严重程度、风险评分、文件/进程/网络身份、MITRE ATT&CK、规则 ID、证据引用、响应状态。
所有检测模块只提交 `ThreatEvent`，系统动作统一经 `ResponseOrchestrator` 决策与执行。

## 2. API 契约（在现有 45 个 API 基础上新增）

所有接口沿用既有：`Authorization: Bearer <token>`、`x-request-id` 响应头、统一错误体 `{ "code", "message" }`、全局 10s 超时。权限沿用 `aegirn-auth` RBAC，未列出路径默认拒绝。

### 2.1 文件安全与扫描

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| POST | `/api/v1/files/identify` | ReadFiles | 采集文件 SHA-256 / PE / 签名 / 信誉 |
| GET/POST | `/api/v1/reputation/list` | ReadFiles / ManagePolicies | 名单查询 / 添加 |
| POST | `/api/v1/reputation/list/remove` | ManagePolicies | 移除名单条目 |
| GET/POST | `/api/v1/yara/rules` | ReadFiles / ManagePolicies | 规则集列表 / 编译保存（版本自增） |
| POST | `/api/v1/yara/rules/toggle` | ManagePolicies | 启停规则集 |
| POST | `/api/v1/yara/rules/delete` | ManagePolicies | 删除规则集 |
| POST | `/api/v1/yara/scan` | ReadFiles | 扫描文件路径或 `data_base64` 内存数据 |
| POST | `/api/v1/scan/start` | ManagePolicies | 启动扫描（file/directory/quick/full/custom） |
| GET | `/api/v1/scan/tasks` | ReadFiles | 分页/状态/类型筛选 |
| GET | `/api/v1/scan/tasks/{task_id}` | ReadFiles | 任务详情 + 实时进度 + 结果 |
| POST | `/api/v1/scan/tasks/{task_id}/cancel` | ManagePolicies | 取消运行中任务 |
| GET | `/api/v1/scan/tasks/{task_id}/report` | ReadFiles | 导出 JSON 报告（附件） |

扫描请求体：`{ "kind": "directory", "target": "C:\\path", "roots"?: [], "extensions"?: ["exe"], "max_files"?, "max_file_bytes"?, "skip_trusted"? }`。

### 2.2 威胁事件与行为检测

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/v1/threats` | ReadAlerts | 分页、status/severity/source/时间过滤、`sort=asc|desc` |
| GET | `/api/v1/threats/{id}` | ReadAlerts | 事件详情 |
| POST | `/api/v1/threats/{id}/acknowledge` | ManageAlerts | 确认状态持久化（幂等） |
| POST | `/api/v1/threats/{id}/respond` | ManagePolicies | `{ "authorized": bool }` 触发响应编排 |
| GET | `/api/v1/behavior/rules` | ReadAlerts | 规则列表（默认 12 条覆盖 12 类行为） |
| POST | `/api/v1/behavior/rules` | ManagePolicies | 校验并新增/升级规则版本（落库） |
| POST | `/api/v1/behavior/rules/toggle` | ManagePolicies | `{ "id", "enabled" }` |
| POST | `/api/v1/behavior/rules/delete` | ManagePolicies | 删除规则 |
| POST | `/api/v1/behavior/replay` | ReadAlerts | `{ "rule"?, "events": [...] }` 规则回放测试 |
| POST | `/api/v1/behavior/evaluate` | ManagePolicies | 单条实时行为事件在线评估，命中写入统一威胁事件（幂等） |

### 2.3 反勒索

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/v1/ransomware/status` | ReadFiles | 诱捕文件/告警/参数/备份统计 |
| GET/POST | `/api/v1/ransomware/backups` | ReadFiles / QuarantineFile | 备份列表 / 创建版本化备份 |
| POST | `/api/v1/ransomware/restore` | QuarantineFile | `{ "backup_id" }` 校验 SHA-256 后恢复 |
| POST | `/api/v1/ransomware/canary/check` | QuarantineFile | 校验诱捕文件并生成威胁事件 |
| POST | `/api/v1/ransomware/observe` | ManagePolicies | 投递实时文件活动执行反勒索组合评分，恶意时生成威胁事件 |

### 2.4 自动响应、情报、自保护、WFP

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET/PUT | `/api/v1/response/policy` | ReadHealth / ManagePolicies | 响应策略（持久化） |
| GET/POST | `/api/v1/response/actions` | ReadAlerts / ManagePolicies | 动作列表 / 人工动作（高风险需 `confirmed=true`） |
| POST | `/api/v1/response/actions/{id}/rollback` | ManagePolicies | 回滚已成功动作 |
| GET | `/api/v1/intel/status` | ReadAlerts | 版本、IOC 数量、公钥、最近更新 |
| GET | `/api/v1/intel/iocs` | ReadAlerts | IOC 分页/类型/搜索 |
| POST | `/api/v1/intel/ioc/import` | ManagePolicies | `{ "csv", "version"?, "source"? }` 全量校验→签名→应用 |
| POST | `/api/v1/intel/bundle/apply` | ManagePolicies | 应用外部 `SignedIntelBundle`（Ed25519 验签+重放拒绝） |
| POST | `/api/v1/intel/rollback` | ManagePolicies | 回滚上一版本 |
| POST | `/api/v1/intel/iocs/delete` | ManagePolicies | 删除单条 IOC |
| GET | `/api/v1/self-protection/status` | ReadHealth | 完整性报告、服务二进制摘要校验、驱动真实探测 |
| POST | `/api/v1/self-protection/manifest/rebuild` | ManagePolicies | 重建完整性清单 |
| POST | `/api/v1/self-protection/verify-package` | ManagePolicies | 离线更新包签名+文件摘要校验 |
| GET | `/api/v1/network/wfp/status` | ReadNetwork | WFP 引擎/过滤器/内核事件采集状态 |
| GET | `/api/v1/network/wfp/filters` | ReadNetwork | 活动动态过滤器 |
| POST | `/api/v1/network/wfp/block` | ModifyNetworkAccess | 组合条件阻断（IP/端口/协议/进程路径） |
| POST | `/api/v1/network/wfp/unblock` | ModifyNetworkAccess | `{ "filter_id" }` 解除 |
| GET | `/api/v1/protection/status` | ReadHealth | 各模块真实状态聚合（前端总览/报告使用） |

### 2.5 系统工具与审计

| 方法 | 路径 | 权限 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/v1/tools/startup` | ReadHealth | 注册表 Run/RunOnce 与启动文件夹 |
| GET | `/api/v1/tools/services` | ReadHealth | `CurrentControlSet\Services` 枚举 |
| GET | `/api/v1/tools/scheduled-tasks` | ReadHealth | `System32\Tasks` 枚举 |
| GET | `/api/v1/tools/software` | ReadHealth | Uninstall 注册表枚举（含 UninstallString，不自动执行） |
| GET | `/api/v1/tools/disk` | ReadHealth | 各盘符容量（`GetDiskFreeSpaceExW`） |
| GET | `/api/v1/tools/windows-update` | ReadHealth | OS 构建号、上次成功更新、基础风险结论 |
| GET | `/api/v1/tools/firewall-rules` | ReadHealth | 共享访问防火墙规则注册表 |
| GET | `/api/v1/tools/privacy-permissions` | ReadHealth | 摄像头/麦克风 ConsentStore |
| GET | `/api/v1/tools/browser-extensions` | ReadHealth | Chrome/Edge/Brave 扩展 manifest |
| GET | `/api/v1/tools/junk-scan` | ReadHealth | `%TEMP%` 中 7 天前文件统计 |
| POST | `/api/v1/tools/junk-clean` | DeleteData | 必须 `{ "confirm": true }`，删除后记审计 |
| GET | `/api/v1/audit/logs` | ReadHealth | 审计日志分页/action/outcome 过滤 |

## 3. 运行配置与数据目录

- 防御数据目录：`<data_root>/defense/`
  - `reputation.json` 名单、`intel.json` 情报库、`intel_signing_key.hex` 本地签名种子、`yara_sets.json` + `yara/*.yar`、`response_policy.json`、`integrity.json` + `binary.sha256`、`canaries/` 诱捕文件、`backups/` 版本化备份
- 环境变量：
  - `AEGIRN_INTEL_SIGNING_KEY`：32 字节 hex Ed25519 种子（外部签名密钥；缺省使用本地生成）
  - `AEGIRN_INTEL_PUBLIC_KEY`：32 字节 hex 验签公钥（用于验证外部更新包；设置后覆盖本地派生公钥）
- 启动顺序：配置 → 日志 → SQLite 迁移（含 0013）→ `DefenseState::init`（失败仅降级，不阻断 V1）→ API 服务。首次启动自动生成 12 条默认行为规则并写入 `behavior_rule`，在 `defense/canaries` 创建 2 个诱捕文件。
- 前端：`npm run build --prefix frontend` 后，主界面导航「安全控制台」进入 17 页控制台。

## 4. Minifilter 驱动构建、测试签名与部署

源码：`drivers/aegirn-minifilter/`（`aegirn_minifilter.c`、`protocol.h`、`aegirn_minifilter.inf`、`build.ps1`）。

1. 环境：Windows 10/11 x64、Visual Studio 2022 Build Tools、Windows Driver Kit（含 `fltmgr.lib`）。
2. 构建：
   ```powershell
   powershell -ExecutionPolicy Bypass -File drivers\aegirn-minifilter\build.ps1 -Configuration Release
   ```
   缺少 WDK / VS 时脚本明确失败，不伪造产物。
3. 测试签名（隔离实验机）：
   - 创建代码签名测试证书 → 导入 `Cert:\LocalMachine\Root`
   - `bcdedit /set testsigning on` 并重启
   - `signtool sign /v /s My /n "AEGIRN Dev Test" /fd sha256 /tr http://timestamp.digicert.com /td sha256 build\Release\x64\aegirn_minifilter.sys`
4. 安装与加载：
   ```powershell
   pnputil /add-driver drivers\aegirn-minifilter\aegirn_minifilter.inf /install
   fltmc load AegirnMinifilter
   ```
5. 验证：调用 `GET /api/v1/self-protection/status`，`driver.loaded=true` 且 `heartbeat_ok=true` 才表示已启用；否则显示未加载。
6. 卸载：`fltmc unload AegirnMinifilter`，随后 `pnputil /delete-driver aegirn_minifilter.inf /uninstall`。
7. 生产发布：必须使用 EV 代码签名并经 Microsoft 硬件开发者门户 Attestation 签名，且需向 Microsoft 申请正式 Altitude；`385210` 仅用于测试环境。
8. 故障策略：驱动在用户态未连接/超时（执行审查 500ms）时 fail-open，通知型消息 0 超时丢弃；不会在回调内做文件读取或阻塞 I/O。

## 5. WFP 说明

- 使用动态会话（`FWPM_SESSION_FLAG_DYNAMIC`），服务退出/崩溃后内核自动清理过滤器。
- 阻断层：`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`，动作 `FWP_ACTION_BLOCK`，条件支持远程 IP（v4 主机序 u32 / v6 16 字节）、远程端口、协议、`ALE_APP_ID`（进程路径）。
- 需要管理员/SYSTEM；权限不足时 API 返回 503 并在状态中如实展示 `engine_open=false` 与错误。
- 内核网络事件采集通过 `FwpmEngineSetOption0(FWPM_ENGINE_COLLECT_NET_EVENTS)` 开启；实时连接观测继续由既有 ETW 网络采集器提供。

## 6. 边界声明

- 自保护为「可检测篡改 + 校验签名 + 可回滚」的用户态纵深防御，不等同于不可绕过的内核级保护；拥有管理员/SYSTEM 权限的攻击者仍可停止服务或卸载驱动，本产品不宣称绝对防篡改。
- 反勒索恢复只针对已成功备份且通过 SHA-256 校验的文件，不承诺回滚所有已加密文件。
- 用户态完整性清单不覆盖驱动 `.sys` 与安装包签名链，驱动加载状态以通信端口真实探测为准。
