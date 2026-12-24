# AEGIRN V2：Windows 实机功能验收报告

日期：2026-12-24
范围：Windows 实机功能验收（不新增功能、未修改生产源码、未提交 commit、未执行驱动/内核测试）

---

## 0. 测试环境与总体说明

| 项 | 值 |
|---|---|
| 主机 | Windows 10.0.26300 x64，管理员权限（`net session` 成功，用户 `anysg` 属 Administrators） |
| 构建 | `backend/target/release/aegirn-service.exe`（0.9.9，20:23 编译；第五阶段产物） |
| 生产服务 | `AegirnService`（LocalSystem，`127.0.0.1:8787`，数据目录 `D:\AEGIRN\data\runtime`，DB 1562.6 MiB） |
| 隔离测试实例 | 同一 release 二进制 `--console`，配置 `data/verify-config.json`（端口 18790，ETW 会话名加 `-VERIFY` 后缀，数据目录 `data/verify-run`，全新 SQLite） |
| WDK | **未安装内核头文件**（`C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0` 下无 `km` 目录）；仅有 Windows SDK（um/shared/ucrt）与 VS2022 BuildTools |
| 测试签名 | `bcdedit /enum {current}` 无 `testsigning` 项（未开启）；开启需重启，未执行 |
| 恢复点/快照 | 未创建：因 WDK 缺失导致驱动编译/加载测试在任何内核操作前即 BLOCKED，未执行任何驱动安装或内核测试 |
| 测试数据 | 全部使用无害文件与受控脚本（随机字节文档、测试目录 `E:\verify-ransom`、测试子进程 `python -c sleep`），未使用真实恶意软件 |

> **重要边界声明**：编译通过 ≠ 驱动可加载；单元测试通过 ≠ 内核阻断有效；API/隔离实例测试通过 ≠ 生产服务全链路在所有环境均有效。生产环境因历史数据库过大（1.56 GiB）与 ETW 事件洪峰出现启动慢与队列背压，已在 SVC 项中如实记录。

---

## 一、服务基础验证

### SVC-01 服务停止
- **环境**：生产 `AegirnService`，管理员。
- **前置条件**：服务 Running（旧进程 pid 启动于约 1h53m 前）。
- **步骤**：`sc.exe stop AegirnService`，轮询状态。
- **预期**：优雅停止，退出码 0。
- **实际**：13.2s 后 `Stopped`；日志记录 `pipeline failed to drain`（ERROR，`code=E_PIPELINE`）→ `wal shutdown complete` → `database connection pool closed` → `AEGIRN core service stopped gracefully` → `AEGIRN service stopped cleanly`。
- **原始日志/返回码**：`sc stop` 输出 `STATE: 4 RUNNING`（返回时仍为 RUNNING），13.2s 后 Stopped；`WIN32_EXIT_CODE: 0`。
- **结果**：**PASS**（停止成功；存在 `pipeline failed to drain` 告警，原因：大量积压事件在 5s 排空超时内未排完）。

### SVC-02 服务启动（新 release 构建）
- **环境**：同上。
- **前置条件**：服务 Stopped；release 二进制已更新为 0.9.9（含 V2）。
- **步骤**：`sc.exe start AegirnService`，轮询状态并查询 `/api/v1/health`。
- **预期**：启动成功，V2 子系统可用，健康检查可达。
- **实际**：`StartPending` 持续约 77s（20:27:07 启动 → 12:28:24 UTC 变 Running）；期间日志反复出现 `slow statement ... PRAGMA auto_vacuum/journal_mode ... elapsed 10.10s`、`INSERT INTO behavior_rule ... elapsed 10.12s`（10.1s = `busy_timeout_ms=10000`，大 DB 下新连接 PRAGMA 等待写锁）；随后 `wal recovery scan complete events=14062 replay=503`、`persistence scheduler started`、`DefenseState` 初始化，服务 Running；`/api/v1/health` 返回 `healthy`、version `0.9.9`、`database_ok=true`；`/api/v1/protection/status` 返回完整 V2 模块状态。
- **原始数据**：`health=healthy version=0.9.9 build=phase3-m1 db_ok=True`；V2 状态：`behavior{rules:12,enabled:12}`、`ransomware{canaries:2,canary_alerts:0}`、`response.policy.auto_respond_enabled=false`、`wfp{engine_open:false}`、`self_protection{integrity.ok:true,checked:1,driver_status:"not_loaded"}`。
- **结果**：**PASS（功能）**，但记录性能缺陷：**启动耗时约 77s，超过 SCM `START_WAIT_HINT=30s`**（实际 SCM 接受了延迟状态更新，但远超预期；与 1.56 GiB 生产 DB 写锁竞争相关，非本轮代码引入，但会影响生产可用性）。

### SVC-03 重复启动
- **步骤**：服务 Running 时执行 `sc.exe start AegirnService`。
- **预期**：返回"已在运行"，不产生第二实例或崩溃。
- **实际**：`[SC] StartService 失败 1056: 服务的实例已在运行中。`；服务保持 Running；进程数仍为 1。
- **结果**：**PASS**。

### SVC-04 异常退出与重启（隔离实例）
- **环境**：隔离实例 pid 10004（端口 18790）。
- **步骤**：`taskkill /PID 10004 /F` → 检查 API 不可达 → 以相同数据目录重新 `Start-Process --console`（新 pid 26552）→ 等待 12s 查询 health。
- **预期**：进程被杀后 API 不可达；重启后健康、无数据损坏、WAL 恢复。
- **实际**：kill 后 `api_reachable=null`；重启后 `health=healthy`；`process_instance` 等表可用；WAL 正常恢复；无崩溃循环。
- **结果**：**PASS**。

### SVC-05 DefenseState 初始化与数据目录/SQLite
- **实际**：隔离实例首次启动自动创建 `data/verify-run/var/aegirn.db`、迁移表 38 张（含 `threat_event`、`response_action`、`behavior_rule`、`backup_version`、`intel_*`、`security_event` 等）；`defense/` 下创建 `canaries/_AEGIRN_CANARY_00.docx`、`_AEGIRN_CANARY_01.docx`、`integrity.json`、`response_policy.json` 等；12 条默认行为规则落库；`integrity.ok=true`。
- **结果**：**PASS**。

### SVC-06 ETW 采集器真实运行
- **隔离实例 health（运行约 3 分钟后）**：
  - `collector-windows` healthy：`session=AEGIRN-ProcessCollector-VERIFY elevated=true decoded=401 submitted=401 etw_lost=0`
  - `collector-file` healthy：`session=AEGIRN-FileCollector-VERIFY read_write=false decoded=1,914,973 submitted=27,034 etw_lost=0 path_unresolved=1,004,105 process_unmatched=11,370 read_write_skipped=11,834,566`
  - `collector-network` healthy：`decoded=58,529 submitted=58,529`
  - `collector-dns` healthy：`decoded=1,076 submitted=538`
  - `collector-registry` healthy：`etw=true seen=607,712`
  - SQLite `security_event`：`file=29,355`、`network=51,907`、`process=445`、`dns=562`、`alert=133`；`threat_event` 14 条（含真实 ETW 触发的 `ransomware.behavior` 与 `ransomware.canary`）。
- **生产服务 health（运行约 7 分钟后）**：`status=degraded`，`degradation_reasons=[queue_backpressure, collector_event_loss, collector_event_loss]`；`collector-file degraded`（depth 20311/32768，dropped=27098）、`collector-network degraded`（depth 11047/16384，dropped=88816）；process/dns/registry/storage 健康。
- **结果**：**PASS（ETW 真实运行）**；记录生产环境背压降级（高事件量 + 1.56 GiB DB 写放大，非 V2 新引入，重启前旧进程即存在 43 万/42 万丢弃）。

### SVC-07 资源占用
- 隔离实例（启动后约 20s）：WS 99.9 MB，Handles 231。
- 生产服务 pid 27384：WS 293.7→324.5 MB，Private 328.1 MB，Handles 264→265（运行 ~7 分钟）。

---

## 二、Minifilter 实机验证

### MF-01 驱动编译（WDK）
- **步骤**：`powershell -File drivers\aegirn-minifilter\build.ps1 -Configuration Release`。
- **预期**：生成 `aegirn_minifilter.sys`。
- **实际**：退出码 1，`No WDK kernel headers found under C:\Program Files (x86)\Windows Kits\10\Include.`（`Include\10.0.26100.0` 仅有 `cppwinrt/shared/ucrt/um/winrt`，无 `km`；`Lib\...\km` 亦不存在）。
- **结果**：**BLOCKED**（环境缺 WDK 内核开发组件；未伪造编译）。

### MF-02 测试签名
- **实际**：`bcdedit /enum {current}` 输出仅 `description: Windows 11`、`hypervisorlaunchtype: Off`，无 `testsigning`（默认关闭）。开启需 `bcdedit /set testsigning on` + 重启，未执行（不可在验收中重启用户主机）。
- **结果**：**BLOCKED**。

### MF-03 驱动加载 / 端口连接 / FilterGetMessage / FilterReplyMessage / MessageId / 允许与拒绝阻断 / 策略热加载 / 取消挂起 I/O / 断线重连 / 重复启停
- **前置条件**：需已签名驱动 `.sys` + 已加载 `AegirnMinifilter` 服务。
- **实际**：`sc query AegirnMinifilter` → `1060 指定的服务未安装`；`fltmc` 列表无 AegirnMinifilter；无 `.sys` 产物。
- **结果**：**BLOCKED**（全部子项：加载、连接、真实内核消息、回复、MessageId、策略命中放行/阻断、热加载、损坏保留旧策略、停止取消 I/O、重连、重复启停均未执行；不得以单元测试替代）。

### MF-04 驱动缺失时用户态降级行为（真实 API 验证）
- **步骤**：`GET /api/v1/self-protection/status`（隔离实例）。
- **实际**：`driver: {service_name:"AegirnMinifilter", loaded:false, heartbeat_ok:false, status:"not_loaded", detail:"communication port unavailable: 系统找不到指定的文件。 (0x80070002)", receiver:{connected:false, messages:0, pre_create_queries:0, allowed:0, denied:0, malformed:0, notifications:0, reply_failures:0, connects:0, disconnects:0, cache_hits:0}, policy:{enforce:true, deny_path_prefixes:[], deny_paths:[]}}`；`protection/status` 中 `self_protection.driver_status="not_loaded"`。服务未崩溃、未误报 loaded=true。
- **结果**：**PASS**（优雅降级与真实状态上报）。

---

## 三、自动响应实机验证（隔离实例 + 真实 SQLite/worker/系统动作）

> 所有事件通过真实 `POST /api/v1/behavior/evaluate` 写入真实 `threat_event`，worker 为真实后台任务（3s 轮询），动作由真实 `AppResponseExecutor` 执行；未使用 mock。

### AR-01 `auto_respond_enabled=false` 不自动执行
- **前置**：policy `auto_respond_enabled=false`（默认）。
- **步骤**：提交 `verify_high` 事件（score 74，process_identity pid=999999）→ 等待 7s → 查 DB。
- **实际**：threat `bf00b960-a6ed-4f6f-99b8-18422ee58114` `risk_score=74 response_state=pending status=open`；`response_action` 0 行。
- **结果**：**PASS**。

### AR-02 开启后 worker 消费 pending 事件；高风险保持人工确认
- **步骤**：`PUT /response/policy` 设 `auto_respond_enabled=true`（`require_confirmation_for_high_risk=true`, `min_score_for_auto=70`）→ 等 7s → 查 DB。
- **实际**：threat `response_state=planned`；`response_action`：
  - `record_event automatic succeeded attempts=1 result="recorded:bf00b960-..."`
  - `create_alert automatic succeeded attempts=1 result="c7f3b130-9e6b-42ee-99bc-1c73e38a6aee"`
  - `terminate_process manual pending_confirmation attempts=0 error="high-risk action awaiting explicit confirmation"`
  - 时间戳 `created_at=updated_at=2026-12-24T12:31:20.628869700+00:00`。
- **结果**：**PASS**。

### AR-03 低风险事件（score 30 < 门槛 70）
- **步骤**：提交 `verify_probe` 事件命中 `verify.low`（severity low, score 30）。
- **实际**：threat `b2fc77c3-6009-45fd-be8c-b60c7a0c5cd5` `risk_score=30 response_state=planned`；`record_event`/`create_alert` succeeded；`terminate_process manual pending_confirmation`（未自动执行）；无 succeeded 的终止动作。
- **结果**：**PASS**。

### AR-04 高风险动作自动执行（显式关闭确认要求）
- **步骤**：policy 设 `require_confirmation_for_high_risk=false`；启动无害子进程 `python -c "import time; time.sleep(180)"`（pid 22192）；提交 score 74 事件（process_identity pid=22192）→ 等 9s。
- **实际**：`process_exited=true, exit_code=1`（被真实终止）；threat `2f9dcbc9-0ddc-4dea-a3f2-20024d1e8016` `response_state=responded`，`response_action_id=3b5e36e0-...`；`terminate_process automatic succeeded attempts=1 result="terminated:22192" idempotency_key=80955db3ed70bc7ce6b4aae0431bd347e28c888a0cc9212412f19662de3ec215`；`record_event`/`create_alert` succeeded。
- **结果**：**PASS**（真实进程终止，非 mock）。

### AR-05 失败动作记录
- **步骤**：`POST /api/v1/response/actions` `quarantine_file` 目标 `E:\Anoryn\AEGIRN\data\verify-run\no_such_file_verify.exe`（位于 AEGIRN 数据目录内，被保护规则拒绝）`confirmed=true`。
- **实际**：HTTP 200；outcome `status=failed attempts=3 error="system-critical or AEGIRN own files cannot be quarantined"`；DB `response_action` 行 `status=failed attempts=3` 同样错误文本。
- **结果**：**PASS**（失败如实落库，未伪装成功）。

### AR-06 worker 与人工响应并发
- **步骤**：提交 score 74 事件后 30ms 内并发 `POST /threats/{id}/respond {authorized:false}`。
- **实际**：manual HTTP 200；threat `6e66ad47-8621-468e-8b99-221fb915c778` `response_state=planned`；`response_action` 恰 3 行（record/create succeeded, terminate pending_confirmation）；`duplicate_keys=[]`（按 `idempotency_key` 分组无重复）。
- **结果**：**PASS**（单进程并发下无重复动作、无重复键）。

### AR-07 服务重启后不重复执行已成功动作
- **步骤**：将 AR-04 已成功事件 `2f9dcbc9-...` 的 `threat_event.response_state` 直接改为 `pending`（模拟"动作已成功、状态未落库"的残留场景）→ 重启隔离实例（新进程 pid 26552，内存幂等缓存为空）→ 等 8s → 查 DB。
- **实际**：`response_state=responded`；`response_action` 仍 3 行，`attempts=1`，`terminate_process result="terminated:22192"` 未变化，无新行动作、无重复执行（该 pid 已不存在，若重复执行会变为 failed/attempts=2，实际未发生）。
- **结果**：**PASS**（数据库幂等过滤生效）。

### AR-08 动作成功但 DB 写入前崩溃（at-least-once 窗口）
- **步骤**：无法在不注入故障点的情况下精确复现"execute 成功 → persist_outcomes 前进程崩溃"；代码审查确认该窗口存在。
- **实际/结论**：未实测该精确时序；风险保留：重启后 DB 无 succeeded 记录 → 同一动作会再次执行（at-least-once），**不宣称 exactly-once**。
- **结果**：**未验证 / 风险保留**。

### AR-09 诱捕文件篡改 → 威胁事件 → worker
- **步骤**：读取 canary 原始字节 → 写入 `verify-tamper` → `POST /api/v1/ransomware/canary/check` → 等 7s → 恢复原字节。
- **实际**：返回 1 条 `modified` 告警；threat `86ce944a-a1e3-4122-a546-e4a82644068a` `rule_id=ransomware.canary score=85 response_state=responded`；actions `record_event`/`create_alert` succeeded（无 process/file identity，无高风险动作）。
- **结果**：**PASS**。

---

## 四、反勒索实机验证（真实 ETW → 桥接 → Detector → ThreatEvent → worker）

测试目录 `E:\verify-ransom`；子进程 `python.exe`（路径 `C:\Users\anysg\.workbuddy\binaries\python\versions\3.13.12\python.exe`，不在 `DEFAULT_BENIGN_PROCESSES` 且不在 system32）。脚本在 0.26s 内创建 25 个 32KB 随机字节 `doc_XX.docx` 并全部重命名为 `doc_XX.docx.locked`。

### RS-01 真实 ETW 文件事件
- **实际**：`security_event` 中 `payload LIKE '%verify-ransom%'` 且时间晚于测试开始：`create=25`、`rename=25`；样本 `event_time=2026-12-24T12:32:39.360538+00:00, operation=create, path=E:\verify-ransom\doc_00.docx, raw_path=\Device\HarddiskVolume5\verify-ransom\doc_00.docx`、`operation=rename, path=E:\verify-ransom\doc_00.docx.locked, old_path=E:\verify-ransom\doc_00.docx`。
- **结果**：**PASS**（真实 ETW Create/Rename 事件落库）。

### RS-02 桥接与检测（ETW → RansomTapSink → RansomDetector → ThreatEvent）
- **实际**：控制台日志 `WARN aegirn_app::ransom_bridge: ransomware behavior detected from real-time file events threat_event_id=2431eebe-da15-4ee9-9732-fac6acee7894 pid=23820 process=pid-23820 score=85 path=E:\verify-ransom\doc_22.docx.locked`；DB threat `2431eebe-da15-4ee9-9732-fac6acee7894`：`rule_id=ransomware.behavior, risk_score=85, severity=critical, message="... pid-23820 (score 85): high_frequency_write, mass_rename, ransom_extension", dedup_key=ransomware:23820:pid-23820:59937185, evidence_refs=["file_activity:E:\\verify-ransom\\doc_19.docx"]`。
- **结果**：**PASS**（真实组合信号触发：write 30 + rename 35 + ext 20 = 85）。

### RS-03 ThreatEvent → 响应 worker
- **实际**：threat `2431eebe-...` actions：`record_event succeeded`、`create_alert succeeded`、`terminate_process pending_confirmation`；`response_state=planned`。另宿主真实进程 `WorkBuddy-app.exe` 的 threat `4dca5021-...` 同样被 worker 消费（record/alert succeeded + terminate pending_confirmation）。
- **结果**：**PASS**（ETW → ThreatEvent → worker 闭环真实工作）。

### RS-04 真实 ETW 诱捕文件命中
- **实际**：AR-09 中 python 写入 canary 文件被文件采集器真实捕获，桥接在 `12:31:50` 产生 threat `aea192fc-8222-4eff-be90-592d823adf02` `rule_id=ransomware.behavior score=70 signals="canary_touched" evidence="file_activity:E:\Anoryn\AEGIRN\data\verify-run\defense\canaries\_AEGIRN_CANARY_00.docx"`，并被 worker 消费（record/alert succeeded, terminate pending_confirmation）。
- **结果**：**PASS**（canary_touched 经真实 ETW 触发）。

### RS-05 previous_entropy 基线
- **实际**：本次真实检测的 signals 为 `high_frequency_write, mass_rename, ransom_extension`，**未出现 `entropy_change`**；内部基线表无法从外部直接观测，真实环境下未独立证明基线更新与 `entropy_jumps` 触发（仅单元逻辑覆盖）。
- **结果**：**未独立验证（部分）**。

### RS-06 进程归因降级
- **实际**：文件事件 `process_instance_id=null`；桥接日志 `process=pid-23820`（`resolve_image_path` 在消费时进程已退出/未解析成功，回退为 `pid-<pid>`）。检测仍触发，但无法应用合法进程降权，证据中进程名不可读。
- **结果**：**FAIL（归因质量缺陷，非阻断）**。

### RS-07 真实环境误报观察
- **实际**：宿主进程 `WorkBuddy-app.exe`（非测试进程）在正常读写/重命名其 `C:\Users\anysg\.workbuddy\app\memory\polling-lease-anysg.json` 等文件时，触发 `ransomware.behavior` score=65（`high_frequency_write, mass_rename`），生成 threat `4dca5021-6f26-4842-a016-7e70e3e5005a`。
- **结果**：**FAIL（真实误报风险已实证：非勒索进程 30s 内高频写+重命名即达 65 分阈值；建议后续对合法应用路径/进程增加排除或提升组合门槛，本轮不改代码）**。

### RS-08 队列满载 dropped 统计与告警
- **实际**：隔离实例桥接队列容量 2048，本次真实负载下未触发队列满，未观察到 `ransom.bridge_queue_full` 日志或 30s `ransom.bridge_stats` 日志；仅单元测试覆盖满队列丢弃计数。
- **结果**：**未验证（真实负载未复现满队列）**。

### RS-09 合法进程降权
- **实际**：未在实机用 `7z.exe` 等合法批量工具执行等价操作（仅单元测试 `benign_compressor_is_mitigated` 覆盖）；且当前归因降级（pid-N）会使降权失效。
- **结果**：**未验证**。

---

## 五、WFP 实机验证（管理员，隔离实例，真实 Windows API 返回码与 TCP 连接结果）

本机地址：IPv4 `198.18.0.1 / 192.168.85.1 / 192.168.15.1 / 192.168.1.6`；IPv6 `fe80::330b:6ebd:3f8a:592f / fe80::8319:e767:8243:a9cd`。WFP 引擎以管理员身份成功打开（无 AccessDenied）。

### WFP-01 动态会话与状态
- **实际**：`GET /api/v1/network/wfp/status` → `engine_open=true, filters=[], net_events_enabled=false, last_error=null`。
- **结果**：**PASS**。

### WFP-02 IPv4 阻断（外部地址 8.8.8.8:443）与字节序
- **步骤**：基线连接 8.8.8.8:443 → `POST /wfp/block {remote_ip:"8.8.8.8", remote_port:443, protocol:"tcp"}` → 连接测试 → `POST /wfp/unblock` → 连接测试。
- **实际**：基线 `ok=true ms=10`；block HTTP 200 `filter.id=91477, layer=ALE_AUTH_CONNECT_V4`；阻断后 `ok=false err=PermissionError:[WinError 10013] ms=0`；unblock 后 `ok=true ms=11`。
- **结果**：**PASS**（IPv4 过滤真实生效；8.8.8.8 命中说明 IPv4 字节序在本机 WFP 语义下正确）。

### WFP-03 IPv4 非目标连接不受影响 / 本机地址说明
- **实际**：阻断 `198.18.0.1:18080`（本机接口地址）时，连接本机监听端口仍 `ok=true`（本地接口回环路径不经过 ALE_AUTH_CONNECT 匹配）；同次测试非目标端口 18082 `ok=true`。以外部地址 8.8.8.8:443 的阻断/恢复验证了目标端口精确匹配；未单独测试外部非目标端口（风险低）。
- **结果**：**PASS（非目标端口）/ 记录：本机接口地址的 IPv4 ALE 过滤不适用**。

### WFP-04 IPv6 阻断（fe80::330b:6ebd:3f8a:592f:18081）
- **实际**：基线 `ok=true`；block HTTP 200 `filter.id=91475, layer=ALE_AUTH_CONNECT_V6`；阻断后 `ok=false WinError 10013`；非目标端口 18082 `ok=true`；unblock 后 `ok=true`。
- **结果**：**PASS**（IPv6 过滤真实生效）。

### WFP-05 无 `remote_ip`（仅端口/协议）策略实际覆盖范围
- **步骤**：`POST /wfp/block {remote_port:18083, protocol:"tcp"}`。
- **实际**：HTTP 200 `filter.id=91476, layer=ALE_AUTH_CONNECT_V4`（仅 V4 层）；IPv4 连接 `ok=false WinError 10013`（被阻断）；**IPv6 连接 `ok=true`（未被阻断）**。
- **结果**：**FAIL（已实证 IPv6 缺口：无 remote_ip 策略只覆盖 IPv4）**。

### WFP-06 Filter 删除与列表
- **实际**：各 unblock 返回 200 `{unblocked:true}`；`/wfp/filters` 返回 `items=[], total=0`；unblock 后连接恢复。
- **结果**：**PASS**。

### WFP-07 服务退出后动态会话清理
- **步骤**：添加 filter id=91478 阻断 8.8.8.8:443（连接 `false`）→ `taskkill /F` 终止隔离实例 → 连接 8.8.8.8:443。
- **实际**：杀进程后连接 `ok=true`（过滤器随动态会话/句柄关闭被系统清理）。
- **结果**：**PASS**。

### WFP-08 非管理员 AccessDenied 路径
- **实际**：本轮以管理员运行，未触发 `AccessDenied`；非管理员下 API 错误路径未验证（`WfpError::AccessDenied` 映射仅单元覆盖）。
- **结果**：**未验证**。

---

## 六、本轮修改文件

- **未修改任何生产源码**（遵循"默认不修改生产源码、发现缺陷先记录"）。
- 仅新增文档：`docs/V2-Windows实机功能验收报告.md`。
- 临时验证脚本/数据位于被 `.gitignore` 忽略的 `data/verify-run/`（`wfp_verify.py`、`defense_verify2.py`、`ransom_verify.py`、`wfp_lifecycle.py`、日志 `console*.log`、隔离 SQLite），未进入版本控制；测试目录 `E:\verify-ransom` 已清理，隔离实例已停止。
- 生产服务状态：已重启并保持 `Running`（`0.9.9`），响应策略未被修改（生产 `auto_respond_enabled` 仍为默认 `false`）；隔离实例的测试策略仅存在于隔离数据目录。

---

## 七、未解决问题与风险

1. **Minifilter 全部内核链路未验证**（WDK 缺失 + 未开启测试签名）：加载、FilterGetMessage/ReplyMessage、MessageId、阻断、热加载、取消 I/O、重连均 BLOCKED；不能宣称驱动可用或内核阻断有效。
2. **生产环境启动耗时约 77s**（1.56 GiB DB 下 10.1s busy timeout 慢语句），超过 30s 启动等待提示；生产运行中 file/network lane 背压降级（丢弃事件）。
3. **反勒索真实误报**：宿主正常进程 `WorkBuddy-app.exe` 触发 score 65 勒索威胁；归因降级为 `pid-N`（`resolve_image_path` 对短生命周期进程失败），导致合法进程降权无法生效；`previous_entropy`/`entropy_jumps` 真实触发未独立验证；队列满告警与合法进程降权未实机复现。
4. **WFP IPv6 缺口实证**：无 `remote_ip` 策略仅建 V4 过滤器，IPv6 未阻断（代码层确认 + 实机连接验证）。
5. **自动响应 at-least-once 崩溃窗口**未精确复现但风险保留；多进程互斥未实现；隔离实例真实执行了进程终止（无害子进程），未在实机验证 quarantine/block_network 的自动执行路径（manual quarantine 失败路径已验证）。
6. Minifilter 策略热加载/损坏保留旧策略仅单测覆盖，未在真实连接下验证。

---

## 八、明确回答

1. **Minifilter 是否真实加载并执行阻断？**
   **否（BLOCKED）**：WDK 内核头文件缺失导致驱动无法编译，测试签名未开启且需重启，驱动服务未安装；仅验证了"驱动缺失时用户态正确报告未加载并优雅降级"。**不能宣称 Minifilter 已加载或阻断有效。**

2. **自动响应是否真正端到端工作？**
   **是（隔离实例真实环境，PASS）**：真实 HTTP → 真实 `threat_event` → 真实后台 worker → 真实 `response_action` 与真实系统动作（终止无害子进程 pid 22192 成功；确认策略下高风险保持 `pending_confirmation`；低分不自动执行；失败落库；并发无重复键；重启不重复执行已成功动作）。**但崩溃窗口 at-least-once 与多进程重复风险仍存在，不宣称 exactly-once；生产实例保持默认关闭。**

3. **反勒索是否接入真实 ETW 文件事件？**
   **是（隔离实例真实 ETW，PASS）**：真实 Kernel-File Create 25 + Rename 25 事件落库 → 桥接日志与 `threat_event`（score 85，规则 `ransomware.behavior`）→ worker 消费；真实 ETW 诱捕文件命中（score 70 `canary_touched`）亦触发。**但存在真实误报（WorkBuddy-app.exe score 65）、进程归因降级（pid-N）、熵基线真实触发未独立验证。**

4. **WFP 是否真正阻断 IPv4 和 IPv6？**
   **是（带条件）**：指定 `remote_ip` 时 IPv4（8.8.8.8:443）与 IPv6（fe80::...:18081）均真实阻断（WinError 10013）且 unblock 恢复、进程退出动态清理；**但无 `remote_ip` 的端口策略仅阻断 IPv4，IPv6 未阻断（FAIL/缺口实证）**；本机接口地址的 IPv4 ALE 过滤不适用需注意。

5. **是否存在崩溃、死锁、内存泄漏或重复响应？**
   本次实机运行中：**未观察到崩溃、死锁**；隔离实例异常 kill 后可正常重启；重复响应在单进程并发与重启场景**未复现**（数据库无重复幂等键、已成功动作未重复执行）；资源占用有界（隔离 99.9MB/231 handles，生产 324.5MB/265 handles）。**不能排除**：崩溃窗口 at-least-once 重复执行、生产 DB 大导致启动慢、生产背压丢事件。

6. **哪些功能可以宣称已验证？**
   - 服务启停/重复启动/异常退出重启、DefenseState 初始化、SQLite/数据目录、ETW 采集器真实运行（隔离实例全健康；生产部分降级）；
   - 自动响应 worker 端到端（隔离实例，含真实进程终止、确认规则、失败记录、并发无重复、重启幂等）；
   - 反勒索真实 ETW 链路（Create/Rename 事件、桥接检测、ThreatEvent 落库、worker 消费、真实 canary_touched）；
   - WFP 指定 `remote_ip` 的 IPv4/IPv6 阻断、unblock、动态会话退出清理（管理员权限）；
   - Minifilter 驱动缺失时的用户态降级与状态上报。

7. **哪些功能仍不能宣称生产可用？**
   - Minifilter 驱动加载/消息接收/阻断/热加载/取消 I/O/重连（全部 BLOCKED，需 WDK + 测试签名 + 隔离可恢复环境）；
   - WFP 无 `remote_ip` 的 IPv6 覆盖（已实证缺口）；
   - 自动响应 exactly-once 与多进程安全（at-least-once 窗口、无跨进程互斥）；
   - 反勒索误报率与归因质量（真实误报、pid-N 降级、大文件/头部采样盲区、熵基线未实测）；
   - 生产环境稳定性（启动 77s 超等待提示、file/network lane 背压丢弃）；
   - Minifilter 默认放行策略下的真实阻断效果（未实测）。

---

## 九、机器可读摘要

```json
{
  "phase": "windows_real_machine_acceptance",
  "date": "2026-12-24",
  "environment": {
    "os": "Windows 10.0.26300 x64",
    "admin": true,
    "wdk_kernel_headers": false,
    "testsigning": false,
    "restore_point_created": false,
    "production_service": "AegirnService 0.9.9 running on 8787, db 1562.6MB",
    "isolated_instance": "release binary --console on 18790, fresh db, separate ETW session suffix -VERIFY"
  },
  "results": {
    "SVC-01_stop": "PASS (13.2s, pipeline failed to drain warning)",
    "SVC-02_start": "PASS (77s startup, slow SQLite statements 10.1s busy timeout)",
    "SVC-03_repeat_start": "PASS (error 1056 already running)",
    "SVC-04_abnormal_exit_restart": "PASS (isolated kill -F then healthy restart)",
    "SVC-05_defense_state_init": "PASS (12 rules, 2 canaries, integrity ok)",
    "SVC-06_etw_collectors": "PASS isolated all healthy; production file/network degraded with queue drops",
    "SVC-07_resources": "PASS (isolated 99.9MB/231 handles; prod 324.5MB/265 handles)",
    "MF-01_driver_build": "BLOCKED (No WDK kernel headers)",
    "MF-02_test_signing": "BLOCKED (testsigning off, requires reboot)",
    "MF-03_driver_load_get_reply_block_reload_cancel_reconnect": "BLOCKED",
    "MF-04_user_mode_degraded_without_driver": "PASS (loaded=false, 0x80070002, no false status)",
    "AR-01_auto_off": "PASS (pending, 0 actions)",
    "AR-02_worker_consume_confirm_required": "PASS (record/alert succeeded, terminate pending_confirmation)",
    "AR-03_low_risk": "PASS (score30 no high-risk auto)",
    "AR-04_high_risk_auto_execute": "PASS (pid 22192 terminated, result terminated:22192)",
    "AR-05_failure_recorded": "PASS (failed attempts=3 persisted)",
    "AR-06_concurrency": "PASS (3 unique idempotency keys, no duplicates)",
    "AR-07_restart_idempotency": "PASS (no re-execution, attempts stay 1)",
    "AR-08_crash_before_persist": "NOT_VERIFIED (at-least-once risk retained)",
    "AR-09_canary_check_to_worker": "PASS",
    "RS-01_real_etw_events": "PASS (25 create + 25 rename in security_event)",
    "RS-02_bridge_detection": "PASS (threat 2431eebe score 85 high_frequency_write+mass_rename+ransom_extension)",
    "RS-03_threat_to_worker": "PASS (record/alert succeeded, terminate pending_confirmation)",
    "RS-04_real_etw_canary_touched": "PASS (threat aea192fc score 70)",
    "RS-05_previous_entropy": "PARTIAL (not independently proven in real run)",
    "RS-06_process_attribution": "FAIL (pid-23820 fallback, process_instance_id null)",
    "RS-07_false_positive": "FAIL (WorkBuddy-app.exe score 65 real false positive)",
    "RS-08_queue_full": "NOT_VERIFIED in real load (unit only)",
    "RS-09_benign_mitigation": "NOT_VERIFIED real",
    "WFP-01_session": "PASS",
    "WFP-02_ipv4_block_byte_order": "PASS (8.8.8.8:443 WinError 10013, unblock restores)",
    "WFP-03_ipv4_non_target": "PASS (local-interface ALE nuance documented)",
    "WFP-04_ipv6_block": "PASS (fe80:: port 18081 WinError 10013)",
    "WFP-05_port_only_ipv6_gap": "FAIL (IPv6 not blocked when remote_ip absent)",
    "WFP-06_delete_list": "PASS",
    "WFP-07_dynamic_session_cleanup": "PASS (kill process restores 8.8.8.8:443)",
    "WFP-08_access_denied_path": "NOT_VERIFIED"
  },
  "production_source_modified": false,
  "report": "docs/V2-Windows实机功能验收报告.md",
  "answers": {
    "minifilter_loaded_and_blocking": false,
    "minifilter_status": "BLOCKED (no WDK, no testsigning)",
    "auto_response_end_to_end": true,
    "auto_response_exactly_once": false,
    "ransom_real_etw_connected": true,
    "ransom_false_positive_observed": true,
    "wfp_ipv4_block": true,
    "wfp_ipv6_block_with_remote_ip": true,
    "wfp_ipv6_gap_port_only": true,
    "crash_deadlock_observed": false,
    "production_ready_claims": ["service lifecycle", "defense init", "ETW collectors (isolated healthy, production degraded)", "auto-response (isolated)", "ransom ETW chain (isolated)", "WFP remote_ip block (admin)"],
    "not_production_ready": ["minifilter driver path", "WFP IPv6 port-only", "auto-response exactly-once/multi-process", "ransom FP & attribution", "production startup/backpressure"]
  }
}
```
