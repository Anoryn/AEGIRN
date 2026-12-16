# AEGIRN 全项目深度架构与资源治理盘点报告

- 盘点时间：2026-12-15 22:32 ~ 22:50（本地时间，UTC+8）；运行数据采样区间 22:15 ~ 22:49（UTC 14:15 ~ 14:49）
- 盘点范围：`D:\AEGIRN`、`D:\AEGIRN-cargo-cache-b903aac11dca`、`D:\AEGIRN-data`、C 盘全部 AEGIRN 开发/构建/运行关联目录
- 执行方式：只读代码审查 + SQLite 只读查询（`mode=ro`）+ 日志/运行态只读采样 + 文件系统占用统计；**未修改代码、配置、数据库，未执行删除、清理、VACUUM、构建、cargo clean、部署，未改动 Git 状态**
- 说明：盘点期间服务正在运行并持续写库，数据库体积与行数为**动态值**；文中数值标注采样时点。报告本身为本轮唯一新增文件（用户明确要求）。

## 证据等级图例

| 标记 | 含义 |
|---|---|
| 【代码】 | 已从代码确认（给出文件/函数/常量依据） |
| 【运行数据】 | 已从运行数据确认（SQLite 查询 / 日志 / 进程与磁盘实测） |
| 【测试】 | 已通过既有测试或自动化断言确认（本轮未重新执行测试，仅引用仓库内测试） |
| 【尚未验证】 | 需要压测、长稳运行或额外实验才能确认 |
| 【设计建议】 | 基于以上证据提出的改造方案，尚未实施 |

---

## 0. 执行摘要（结论先行）

1. **当前系统处于真实的容量保护事故中。** 服务自 22:27:59 启动，约 15 分钟内数据库从 0 增长到 1.71 GB（页面内容 1.63 GB），于 22:43:29 触达 `storage capacity limit reached; ordinary event writes are protected`（已用 1,801,336,022 B / 预算 1,610,612,736 B = 111.84%），进入 `Protect` 态后普通事件全部被丢弃（`persisted=0`）。【运行数据】
2. **随后出现 WAL 配额震荡。** 22:45:38 起应用级 WAL 目录达到约 128 MB 配额上限（`used=107,978,879 / quota=134,217,728`），出现 `wal stage failed ... E_DATABASE` 重试风暴（退避 200ms→5s），采集落库间歇性完全停滞。【运行数据】
3. **根因不是单一缺陷，而是三条叠加：**
   - **File Open 事件洪泛**：28 分钟内 845,207 条事件中 711,148 条（84.1%）为 `file`，其中 707,535 条是 `open` 摘要，对应 2,235,456 次真实 Open。**代码确认没有任何检测规则消费 Open 事件**（规则仅覆盖 Network/DNS/Process；行为链只用 FileWrite）。这些数据主要来自 `D:\AEGIRN-data\rustup-home`（183k 行 / 154.5 MB payload）、`D:\AEGIRN-data\cargo-home`（107k 行 / 86.3 MB）、`C:\Users\anysg\AppData` 下 Python/浏览器/办公软件等（350k 行 / 284.2 MB）。现有 `excluded_paths` 只匹配 `\.cargo\`、`\.rustup\`、`\target\debug\` 等，**匹配不到迁移后的 `D:\AEGIRN-data\cargo-home`、`rustup-home`、`D:\AEGIRN-cargo-cache-...\src-tauri-target\debug`**，也覆盖不了 AppData 下海量普通应用。【代码 + 运行数据】
   - **高写入放大 + 无界索引/证据保留**：`security_event` 单表 1,009.8 MB（占页内容 62.0%），其 8 个二级索引 + 主键共 553.8 MB（34.0%）；每行写入要维护 11 棵 B 树并复制到 WAL。`alert_evidence_index` 另有 52.5 MB（1,110,718 行，仅服务 2,891 条告警，平均 394 条/告警）。【运行数据】
   - **保留策略存在“永久豁免”漏洞**：`retention.rs` 清理 `security_event` 时用 `NOT EXISTS (SELECT 1 FROM evidence_id_map WHERE evidence_id = security_event.event_id)` 永久豁免所有曾作为告警证据的事件，而 `evidence_id_map` **从不删除**、告警删除后也不回收；同时证据表没有独立保留清理。1 小时普通保留期对这批事件永远不生效，数据库长期只增不减。【代码 + 运行数据】
4. **告警风暴同时存在。** 28 分钟内 2,891 条告警，`net.high_conn_rate` 1,881 条（65.1%）、`net.suspicious_combo` 706 条（24.4%），两者合计 89.5%；多数由本机代理/内网 DNS/网关流量触发。`net.high_conn_rate` 一旦窗口内计数 ≥100，**同一窗口内每个后续网络事件都会再次命中规则**（实测单条聚合告警承载 13,778 个 trigger，最大 20,783），造成大量规则计算与证据引用写入。【代码 + 运行数据】
5. **磁盘占用（采样时点 22:47）：**
   - D 盘：`D:\AEGIRN` 9.3 GB + `D:\AEGIRN-cargo-cache-b903aac11dca` 1.8 GB + `D:\AEGIRN-data` 5.6 GB ≈ **16.7 GB**
   - C 盘：AEGIRN 专属约 **680 MB** + AEGIRN 开发使用的共享工具缓存约 **4.6 GB** ≈ **5.3 GB**
   - 合计约 **22 GB**；其中可再生成构建/工具缓存约 19 GB，必要运行数据约 1.8 GB（主要是膨胀中的 1.71 GB 数据库），历史残留/测试临时数据约 1.1 GB。
6. **安全与审计缺口**：`identity_user`、`device_registry`、`audit_log`、`system_ingest_stat` 在实际运行库中均为 0 行；`audit` crate 是骨架，审计只写 tracing 日志不落库；API 使用单一静态令牌 + 进程内固定 `Role::Administrator`，令牌文件对本地普通用户可读（安装脚本授予 Users R），任一本地用户可调用进程终止、文件隔离、防火墙处置等高风险接口。【代码 + 运行数据】

---

## 1. 项目架构

### 1.1 Workspace 与 crate 职责【代码】

`backend/Cargo.toml` 定义 17 个 workspace 成员（目录名不带前缀，crate 名统一 `aegirn-*`）：

| crate | 目录 | 职责 | 内部依赖 |
|---|---|---|---|
| aegirn-app-common | crates/app-common | 错误类型、ID、通用指标（无内部依赖） | — |
| aegirn-app-core | crates/app-core | `Module` trait、模块健康状态 | app-common |
| aegirn-event-model | crates/event-model | `UnifiedEvent`、事件类型、Payload 模型、Severity | app-common |
| aegirn-config | crates/config | `AppConfig`、加载器、默认模板、路径解析、device.id | app-common、collector-core、event-pipeline |
| aegirn-auth | crates/auth | 令牌校验、角色/权限矩阵、保护器 | app-common |
| aegirn-diagnostics | crates/diagnostics | tracing 初始化、日志清理、健康聚合 | app-common、app-core |
| aegirn-collector-core | crates/collector-core | Raw/Resolved 事件模型、桥接队列、归一化器、Sink 适配、采集指标 | app-common、event-model、event-pipeline |
| aegirn-collector-windows | crates/collector-windows | Windows ETW 采集器：Process/File/Network/DNS/Registry + TDH 解码 + 持久化扫描 | app-common、app-core、collector-core |
| aegirn-event-pipeline | crates/event-pipeline | 隔离队列/背压、批调度、预处理（过滤/去重/规范化）、检测阶段、行为阶段、告警聚合、持久化调度 | app-common、event-model、detection、correlation |
| aegirn-detection | crates/detection | 有界检测上下文与规则引擎（Network/DNS/Process 规则） | app-common、event-model |
| aegirn-correlation | crates/correlation | 进程谱系、归因、时间关联、行为链、证据模型 | app-common |
| aegirn-storage | crates/storage | SQLite 连接/PRAGMA/迁移、BatchWriter、WAL 管理器、仓储、保留清理、证据字典/固定集合 | app-common、event-model |
| aegirn-app-api | crates/app-api | Axum 路由、认证/权限中间件、事件/风险/监控/关联/信任/隔离/处置 API | app-common、auth、config、diagnostics、storage、event-model、event-pipeline、detection、correlation |
| aegirn-app | crates/app | 二进制入口（console/service）、bootstrap、RuntimeMonitor 采样、保留清理任务、服务环境文件 | 上述主要业务 crate |
| aegirn-audit | crates/audit | **空骨架**（仅一行注释，无任何实现，无内部依赖） | — |
| aegirn-plugin-runtime | crates/plugin-runtime | **空骨架** | — |
| aegirn-response | crates/response | **空骨架**（响应处置实际在 app-api 的 process_kill/quarantine/firewall 中） | — |

**依赖关系要点**

- 唯一后端二进制：`aegirn-service.exe`（`backend/target/release/aegirn-service.exe`），由 `aegirn-app` 产出；Windows 服务名 `AegirnService`（LocalSystem，自动启动，SCM 失败恢复重启）。【代码 + 运行数据】
- `src-tauri` 是独立的桌面壳（`com.aegirn.desktop`），**不启动/不托管后端**，只做单实例保护、从 `%ProgramData%\AEGIRN Security\service.env` 或机器环境读取令牌、探测 `127.0.0.1:8787` 状态；前后端只通过环回 HTTP API 通信。【代码】
- 前端为 React + TypeScript + Vite + TanStack Query；`frontend/dist` 由 Tauri 作为 `frontendDist` 打包。【代码】
- 架构耦合问题：
  - `aegirn-config` 反向依赖 `collector-core` 与 `event-pipeline` 以复用其配置结构，配置层与采集/管道实现绑死，单独演进困难。【代码】
  - `collector-core` 依赖 `event-pipeline` 仅为使用 `CollectorLane` 等入队类型，采集抽象被管道实现渗透。【代码】
  - `audit`、`plugin-runtime`、`response` 三个成员为空 crate，占用 workspace 编译与认知成本，属冗余结构。【代码】
  - 旧 MySQL 迁移目录已删除、方言层仅剩 `DbInner::Sqlite`，但 `dialect.rs` 仍保留双后端抽象分支（`_dialect` 参数/宏式实现），属历史残留。【代码】

### 1.2 调用链与进程模型

```
Tauri 桌面壳 (com.aegirn.desktop, 普通用户)
   │  HTTP + Bearer Token (127.0.0.1:8787)
   ▼
Axum API (aegirn-app-api) ──► SQLite (read/write via sqlx pool, max 4 conns)
   ▲                              ▲
   │ 状态/指标                     │ BatchWriter (INSERT OR IGNORE)
   │                              │
aegirn-service.exe (Windows 服务 LocalSystem)
   ├─ RuntimeMonitor：采样(1s)、WAL 回收(30s)、保留清理(300s，启动延迟 30s)
   ├─ IsolatedPipeline：4 lane 有界队列 → PersistenceScheduler → 预处理 → DetectionStage/BehaviorStage → WAL → SQLite
   └─ 5 个 ETW 采集器：Process / File / Network / DNS / Registry
         每采集器：ETW 回调线程 → bridge(有界 channel) → dispatch 任务 → Sink → lane producer
```

### 1.3 启动、退出、重启与故障恢复【代码】

- **服务启动顺序**（`app/src/main.rs` → `service.rs` → `bootstrap.rs`）：
  1. `apply_bootstrap_env()` 读取 `%ProgramData%\AEGIRN Security\service.env`（白名单键：`AEGIRN_CONFIG_PATH`、`AEGIRN_DATA_DIR`、`AEGIRN_API_TOKEN`、`AEGIRN_DEV_CORS`），**覆盖同名环境变量**；仅 service 模式读取，console 模式不读。
  2. 加载配置；配置不存在时 console 模式写默认模板，service 模式直接失败。
  3. 解析数据根目录并创建/预检 `log_dir`、`wal_dir`；若路径落在系统盘输出告警但继续（不阻断）。
  4. 读取/生成令牌；service 模式令牌为空直接失败退出。
  5. 注册健康模块；`Database::connect_sqlite`（WAL、synchronous=NORMAL、foreign_keys=ON、auto_vacuum=INCREMENTAL、journal_size_limit=64MB、池 4 连接）→ 可选迁移 → 启动时 WAL checkpoint → `health_check`。
  6. `load_or_create_device_id`（`<data_root>/var/device.id`）。
  7. `RuntimeMonitor::start`：打开应用级 WAL（16MB 段 / 128MB 配额 / EveryRecord 刷盘）并恢复扫描；构造容量保护 `CapacityGuard`；从近 48h、最多 2,000 条告警回读证据固定集合（超过则 WARN truncated）；构造并启动隔离管道、BatchWriter、检测/行为阶段；启动 WAL 回收任务、保留清理任务、采样任务、WAL 重放任务。
  8. `AppState::new(... Role::Administrator)`（整个服务只有一个硬编码管理员角色）→ 依次启动 Process/File/Network/DNS/Registry 采集器；每个采集器失败默认降级继续（`required=false`），`required=true` 时才中止启动。
  9. 启动 API 服务。
- **退出**（`Runtime::shutdown`）：广播关闭 → 依次停止各采集器（ETW 会话 stop 放阻塞池）→ `monitor.shutdown()` → abort API task → 关闭数据库；PersistenceScheduler 关闭时若仍有未落盘批次会显式报错/计数，WAL 保留待下次重放。
- **崩溃恢复**：下次启动扫描 WAL 段并重放未确认事件；SQLite 写入依赖 `(event_id,event_time)` 主键 + `INSERT OR IGNORE` 幂等；WAL 段在确认前缀推进后由 30s 周期任务回收。
- **单实例**：桌面壳用 `ensure_single_instance()`；服务端由 SCM 保证单实例。
- **已知恢复缺口**：
  - 证据固定集合为进程内状态，重启后仅从最近 2,000 条告警补种（实测启动日志：`alerts=2000, pinned=3197, "alert evidence hydration hit the row limit; older references are not pinned"`）。虽然当前 `evidence_id_map` 永久豁免掩盖了缺口，但一旦修复豁免逻辑，旧告警证据会丢失保护。【运行数据 + 代码】
  - WAL 配额不足时 `stage_with_retry` 无限退避重试（上限 5s），期间新批次无法进入 WAL，调度器被阻塞；恢复依赖回收任务释放段文件，导致 22:45 起反复“失败—恢复—再失败”。【运行数据】

### 1.4 配置体系与兼容性【代码 + 运行数据】

- 路径优先级：`AEGIRN_CONFIG_PATH` → 默认路径；数据根：`paths.data_root`（配置）> `AEGIRN_DATA_DIR` > 平台默认；SQLite、日志、WAL 均相对 data_root 解析。
- 生效配置：`backend/config.json`（经 `service.env` 指向），含 `isolation` 块；模板 `backend/config/default.json` **缺少 `isolation` 块**，两份配置已出现漂移（`config.json` 独有 `isolation`）。两者均被 Git 标记为已修改（工作区既有改动，本轮未触碰）。【运行数据】
- 默认值（`config/src/model.rs`）：`event_retention_days` 默认 3 天、`protected/process_retention_days` 默认 90 天；但生效配置已覆盖为：`event_retention_hours=1`、`protected_retention_days=1`、`process_retention_days=1`、`stat_retention_days=1`、`log_max_total_bytes=50MB`、`db_capacity_bytes=1.5GB`、`db_warning_pct=80`、清理周期 300s、删除批 500、每轮最多 200 批、`disk_free_floor` 默认 5GB、单轮时间预算默认 120s。【代码 + 运行数据】
- 配置结构体使用 `#[serde(default, deny_unknown_fields)]`：缺字段可兼容，但**多出未知字段会拒绝启动**，跨版本升级时新配置被旧二进制读取会失败；`event_retention_hours` 等字段存在“0 非法/缺省回退 days”的兼容测试。风险等级：中，升级需保证配置与二进制同步。【代码】
- `file_collector.persist_open_summary_only=true`，`include_read_write=false`；`network_collector.include_send_recv=false`；`collection.queue_capacity=100000`、`batch_interval_ms=200` 与实际生效的 `isolation` 容量/权重、调度器 `batch_size=500`、`max_wait_ms=100` 并存，存在两套容量参数语义重叠，`collection.*` 中部分字段实际未被调度器消费（`RuntimeMonitor` 用 `config.isolation` 与 `PipelineConfig::default()` 构造管道）。【代码，部分字段是否被下游消费尚未逐一验证】

---

## 2. 数据获取与采集

### 2.1 各采集器实际采集内容与价值

| 采集器 | ETW Provider / 事件 | 实际生成事件 | 数量（28min） | 占总量 | 检测/业务用途 | 价值结论 |
|---|---|---|---|---|---|---|
| Process | Microsoft-Windows-Kernel-Process | Start / Exit（含 pid、parent_pid、image_path、command_line/user 常为 null、exit_status） | 4,882 | 0.58% | 进程谱系、父子进程爆发、异常退出、行为链 exec 锚点、进程归因 | **必须保留**，量低价值高 |
| File | Microsoft-Windows-Kernel-File | Create(12)→Open、CreateNew(30)→Create、Rename、Delete；NameCreate/NameDelete 仅做对象→路径关联；Close/Cleanup/Read 被抑制；Write 仅在采集器内聚合大文件写入告警，不逐条落库 | 711,148（open 707,535；create 1,667；delete 839；rename 1,107） | 84.1% | Open **不被任何规则消费**，只用于 OpenTracker 汇总后写历史；Create 用于高危落地查杀；Rename/Delete 供关联/行为链 | **Open 落库应大幅削减或按目录白名单保留**；Create/Rename/Delete 保留 |
| Network | Microsoft-Windows-Kernel-Network | TCP connect/accept/closed、UDP datagram send/recv；SEND/RECV 字节流抑制 | 123,733（accept 116,250=94%；closed 2,935；observed 2,458；connect 2,090） | 14.6% | net.high_conn_rate / many_unique_ips / suspicious_combo / dns.query_then_connect / 行为链 | 规则依赖，**不可直接删**；但 accept 洪泛与内网/环回收敛是重点治理对象 |
| DNS | Microsoft-Windows-DNS-Client | 查询开始/完成配对（超时降级），域名、类型、应答 IP、状态、耗时 | 2,553 | 0.30% | dns.* 规则与域名关联、query_then_connect | **必须保留** |
| Registry/Persistence | Registry + 启动目录扫描 | Run 键/启动项/计划任务，重复 10s 抑制 | 仅 3 条 registry 持久化事件（另有 6 条 `collector.file.write-monitor`、3 条 `collector.registry`） | <0.1% | 持久化驻留检测 | **必须保留**，量低 |

> 说明：`security_event` 中 `source` 分布额外出现 `detection.engine`（2,798+）、`collector.file.write-monitor`（6）、`collector.registry`（3），对应告警与采集器内部告警事件。【运行数据】

### 2.2 四环节拆解：采集 → 解析 → 内存处理 → 持久化

**Process**
- 采集：Kernel-Process 回调（ETW 会话 `AEGIRN-ProcessCollector`），bridge 容量 8,192，最多跟踪 100,000 实例。【代码】
- 解析：TDH 按属性名取值；缺失字段记入 completeness，不猜值；`image_path` 经路径解析/身份解析（`resolve_image_path/resolve_identity`）。【代码】
- 内存：`InstanceTracker` 共享给 File/DNS/Registry 做归因；`process_instance` 投影按 instance_id 幂等 upsert（本次启动后 2,449 行）。【代码 + 运行数据】
- 持久化：`security_event`（type=process） + `process_instance`。Payload 均 569B；`command_line`/`file_hash`/`signer` 实际列全为 NULL（`process_instance` 样本 2,449 行中 command_line=0）。

**File**
- 采集：Kernel-File 回调，`FILE_KEYWORDS_DEFAULT`；`include_read_write=false` 时 Read 在解码层跳过（计数 `read_write_skipped`），Write **不落事件**只进入 `WriteTracker`（阈值：固定盘 60s 内 50MB / 可移动盘 10MB，容量 2,000，越限发 `large_file_write` 告警）。【代码】
- 解析：NameCreate/NameDelete 写入 `FilePathCache`（16,384 项，TTL 120s）以还原对象→路径；解码在 FFI 边界 catch_unwind；路径经 InstanceTracker 实时归因；未匹配路径/进程计数但不阻断。Payload 含 `path` 与 `raw_path`（平均 119 / 140 字符，**重复存储**）、`collector` 元数据、`completeness`、`object_id`、`sha256:null`、`size:null`、`risk_tags:[]` 等固定开销，平均 852 B/条。【代码 + 运行数据】
- 内存处理：
  - `excluded_paths` 子串匹配（大小写不敏感）：命中即丢弃并计 `path_filtered`。**当前 17 条规则匹配不到实际热点路径**（`D:\AEGIRN-data\cargo-home`、`rustup-home`、`D:\AEGIRN-cargo-cache-*\src-tauri-target\debug`、`AppData\Local\Programs\Python`、浏览器/办公软件缓存等）。【代码 + 运行数据】
  - Open 聚合：`OpenTracker` 以 `(instance, path)` 为键、60s 窗口、容量 4,096；`count >= 128` 提前刷出，定时 1s 刷到期项；`persist_open_summary_only=true` 时仅 `count>=2` 落库。【代码】
  - 其他 op 直接落库；Create 且命中高危目录+后缀触发 `suspicious_file_drop` 告警并异步计算 SHA-256 对比黑名单（不阻塞回调）。【代码】
- 持久化：`security_event`（type=file）。**28 分钟 608 MB payload，占全部 payload 的 91.6%**；707,535 条 Open 摘要对应 2,235,456 次 Open（avg count=3.16）。【运行数据】

**Network**
- 采集：Kernel-Network；仅按事件 ID 抑制 SEND(10)/RECV(11) 数据面（不按方向，否则会误杀 connect/accept）；bridge 8,192；连接字节缓存 16,384（`include_send_recv=false` 时只累计不展示）。【代码】
- 解析：TDH 读取 IPv4 saddr/daddr/sport/dport；IPv6 不猜属性，缺失标记。`conn_id` 恒为 "0"（样本可见），连接级关联能力有限。【代码 + 运行数据】
- 内存处理：连接缓存（accept 计连接、closed 清理）；归因 Live Instance。**无 Loopback/私网/本机代理过滤**，accept 占 94%。【代码 + 运行数据】
- 持久化：`security_event`（type=network），352 B/条。**背压丢包实测：当前日志 3,137 条 `network event dropped by pipeline backpressure`**（约占网络事件 2.5%）。【运行数据】

**DNS**
- 采集：DNS-Client 事件配对（pair_timeout 5s，待配对 4,096）；未完成查询按 timeout 吐出；bridge 4,096。【代码】
- 解析/归一化：query_name、query_type、answer_ips、response_code、query_status（success/no_records/failure/timeout）、duration_ms；归因实例。【代码】
- 持久化：`security_event`（type=dns），317 B/条；仅 0.30%，无治理压力。

**Registry/Persistence**
- ETW + 30s 周期扫描启动目录/计划任务（扫描读错误会出现 `persistence scan completed with read errors`，如 systemprofile 启动目录不存在，属正常噪声）；10s 重复抑制容量 4,096。【代码 + 运行数据】

### 2.3 采集层问题清单

| 问题 | 证据 | 影响 |
|---|---|---|
| `excluded_paths` 未覆盖迁移后的 Cargo/Rustup 目录与 `src-tauri-target` | 配置 + 运行数据：rustup-home 183,118 行/154.5 MB、cargo-home 106,915 行/86.3 MB、cargo-cache 6,789 行/5.4 MB | 占 file payload 约 40% 的纯构建噪声落库 |
| Open 摘要仍以“count>=2”落库，普通应用重复打开（Python 93,612 行/76.5 MB、WPS/浏览器/微信/Steam 等约 350k 行/284 MB） | 运行数据 top path | 无任何规则消费 Open，纯存储/IO 浪费 |
| File payload 同时保存 `path` 与 `raw_path`，并带大量 null/固定元数据 | 代码 + 运行数据：平均 852 B/条，raw_path 平均 140 字符 | 每条约可无损裁剪 200~300 B（保留 `raw_path` 仅在需要解析时） |
| Network `accept` 未聚合/未过滤内网代理，94% 事件为 accept | 运行数据 | 事件量与 net.high_conn_rate 规则命中同时被放大 |
| File Open 仍逐 (instance,path) 摘要落库；`OpenTracker` 命中上限 4,096 时淘汰最旧并**直接输出**（不是丢弃），容量压力下仍写库 | 代码 | 突发高基数路径时输出放大 |
| 未读取文件内容（仅高危落地异步算 SHA-256），无“大文件整读”行为 | 代码 | 符合预期，无需整改 |
| 归因字段缺失：process `command_line`/`user_name`/`sha256`/`signer` 实际全空 | 运行数据：`process_instance` 列计数为 0 | 降低行为链与取证价值，属能力缺口而非资源问题 |

---

## 3. 事件流水线

### 3.1 流向

```
Collector dispatch → ResolvedEvent → (normalize) → PipelineEventSink → LaneProducer(有界队列)
  → PersistenceScheduler (加权轮询 quantum=64, fill 到 batch_size=500 或 max_wait=100ms)
  → EventPreprocessor: FilterEngine → DedupEngine → Normalize
  → DetectionStage::scan (规则评估 + AlertAggregator + flush_due)
  → BehaviorStage::scan (跨维度行为链)
  → WalBatchSink::stage (WAL append_batch, 16MB 段, 128MB 配额, EveryRecord)
  → BatchWriter::write_batch (SQLite 单事务: INSERT OR IGNORE security_event + 证据字典/引用/索引 + trust/cooldown 过滤)
  → WalBatchSink::commit ack(prefix) → WAL 回收任务(30s) 删除已确认旧段
```

### 3.2 容量、背压与吞吐【代码 + 运行数据】

- 隔离队列：process 16,384（权重 3）、file 32,768（权重 2）、network 16,384（权重 3）、dns 8,192（权重 2）；调度器 quantum 64、batch 500、max_wait 100ms、重试退避 200ms→5,000ms；检测每批最多 64 告警、行为每批 32。
- 运行时背压实证：日志 3,137 条网络丢弃；文件丢弃日志累计 54,052（22:40:24 一条汇总即 54k+），说明高负载时**file lane 长时间满载**；进入 Protect 后 22:44:30 一分钟内 `dropped=118,476`（406 批），随后持续 `persisted=0`。
- 批写入延迟：日志样本 `batch persisted events=258 elapsed_ms=254`、`events=500` 批量 INSERT 触发 243 条 `slow statement` 告警；WAL 写入与 SQLite 提交串行在同一条调度任务内，写入变慢会直接反压整个管道。
- 重复序列化/复制点：
  1. 事件在 WAL 编码一次（序列化）、SQLite 写入再序列化一次 payload（`serde_json`），属于设计必需的两份持久化，但 WAL 仅短期缓冲，开销可接受；真正放大在索引与证据 blob。
  2. `compact_alert_payloads` 对超 64 引用的告警会 **clone 整个批次事件**（`events.to_vec()`），并在聚合器/检测层多次 clone payload/evidence 数组；在告警风暴下放大 CPU/内存分配。【代码】
  3. 去重引擎对 enabled 类型每次 `check()` 都执行全表 `cache.retain()`（O(n)，上限 100k）；当前 file/network/dns 已禁用去重，仅 process/alert 启用，暂未构成主要 CPU 热点，但若重新启用高流量类型会退化为 O(n²) 级开销。【代码】
- 丢弃与死信：
  - 队列满：`Dropped` / `ProtectionFailed` 计数（不阻断生产）；
  - 不可重试写库错误：逐条隔离到 `runtime/var/wal/dead_letter/events.jsonl`（现存 165 KB，12-13 旧文件）；
  - WAL 配额满：`E_DATABASE` 退避重试（当前 22:45 起反复发生，**不是丢弃但等价于采集暂停**）；
  - 检测命中超 `max_alerts_per_batch`：计数丢弃（防告警风暴的硬上限）。
- 结论：流水线结构本身是有界、分 lane、带背压与 WAL 的合理设计；当前瓶颈不是队列容量配置，而是**上游写入速率（尤其 File Open）远超 SQLite 单事务 10 倍索引写的吞吐**，以及 Protect 状态下的语义副作用（WAL 持续 stage 但 0 落库 → 段回收与配额赛跑）。

---

## 4. 检测与关联

### 4.1 规则清单与实际触发【代码 + 运行数据】

规则仅覆盖 `EventType::Network / Dns / Process`（`rules.rs` 顶部常量 `NETWORK_TYPES/DNS_TYPES/PROCESS_TYPES`，**无 File 规则**）。

| 规则 ID | 阈值/窗口（`thresholds.rs`） | 28min 实际告警数 | 说明 |
|---|---|---|---|
| net.high_conn_rate | 同一实例 60s 网络事件数 ≥100；conf 0.65 | **1,881 (65.1%)** | 每次后续网络事件都重复命中，进入聚合器 |
| net.suspicious_combo | ≥2 信号，conn ratio≥0.8 / ip ratio≥0.8 / 端口多样性≥20；conf 0.72 | **706 (24.4%)** | 同样反复命中 |
| dns.high_failure_ratio | 窗口≥20 样本且失败率≥0.6；conf 0.55 | 118 | 实测 failure_ratio 0.7 等（大量 codexradar 失败查询） |
| beh.file_then_connect.v1 | 写文件后 30s 内连接非本地地址 | 50 | 行为链 |
| dns.query_then_connect | DNS 后 30s 内连接应答 IP/外部地址 | 41 | 行为链 |
| beh.multi_vector_burst.v1 | 多向量突发 | 37 | 行为链 |
| proc.parent_child_combo | 父子组合 | 22 | 进程规则 |
| beh.dns_then_connect.v1 | 18 | 行为链 |
| large_file_write | 采集器 WriteTracker 触发 | 6 | 采集器内置告警 |
| beh.exec_file_connect.v1 | 6 | 行为链 |
| detect.persistence_registry_run | 3 | 持久化 |
| proc.burst_children | 30 子进程/10s | 2 | |
| proc.abnormal_exit_cluster | 10 次异常退出/30s | 1 | |
| net.many_unique_ips / dns.many_unique_domains / dns.high_query_rate | 未触发 | 0 | 阈值较高或场景未出现 |

### 4.2 关键缺陷

1. **阈值规则“每事件重复命中”**：`HighConnRateRule::evaluate` 对每条网络事件统计窗口内所有观测，只要 `count >= 100` 就返回 hit，并携带窗口内全部 `Obs.event_id`（最多 512）。实测 `net.high_conn_rate` 单条聚合告警 `triggers` 平均 3,072、最大 20,783；告警载荷里 `evidence_total` 可达 13,778 且 `evidence_truncated=true`。这意味着一次持续网络活动期间，**每条网络事件都要构造一份含数百 UUID 的证据 JSON、计算 SHA-256/去重、进入聚合器合并与抑制**，CPU 与内存分配主要消耗在这里，而最终只产出 1,881 条低置信度告警。修复方向：规则改为“窗口状态机边沿触发”（跨越阈值时只产出 1 次，或按冷却周期重置），聚合器负责追加证据计数而非让规则对每个事件重复命中。【代码 + 运行数据】
2. **告警风暴与低价值告警**：2 条网络阈值规则贡献 89.5% 告警，且样本证据为 `192.168.1.6`、`223.5.5.5/223.6.6.6/120.53.53.53` 等常见内网/公共 DNS，属正常代理/上网流量；`low/medium` 告警在聚合器窗口 `window_secs=0` 时立即外发、仅靠 180s/300s 冷却抑制同键重复，导致大量即时告警。需做本机/私网/代理流量白名单与告警降噪，而不是依赖存储层 `apply_alert_cooldown`（仅 180s 同 rule+subject 抑制，且发生在证据固定之后）。【代码 + 运行数据】
3. **状态有界性总体合格**：检测窗口每主体 512 事件 / 4,096 主体；行为每主体 64 观测 / 4,096 主体；告警聚合 open buckets 1,024、emitted_ids 2,048；证据固定集合 8,192（TTL 7 天）；去重 100,000；storage 告警冷却 4,096；file OpenTracker 4,096、WriteTracker 2,000、PathCache 16,384、Network 连接缓存 16,384、DNS 待配对 4,096、Registry 重复抑制 4,096。**没有发现无界内存状态**；但 `compact_alert_payloads`/聚合器在单批内对 payload 的克隆与 `evidence` 数组可短时放大内存。【代码】
4. **证据完整性风险**：
   - Protect 态下，若 WAL stage 失败（当前正在发生），连高危告警/证据也无法写入；即使暂存 WAL，重启后仍要重放。
   - 重启后证据固定只回读最近 2,000 条告警（已出现 truncated warn），与“告警保护 1 天”的权益不一致。
   - `alert_evidence_ref_v2` 载荷截断到 64 条 `source_event_ids` 但完整引用在字典 blob（最多 512 pin，2048 B）；`source_event_ids_total` 与 `truncated` 如实标注，未伪装完整。【代码】
5. **关联能力评估**：进程归因依赖 `InstanceTracker` 实时映射（File/DNS/Registry 共用）；重启后历史进程归因依赖 `process_instance` 表；由于 process payload 的 command_line/user 字段缺失，`process_bundle`/`unified_timeline` 能给出的进程画像有限。`security_event.correlation_id` 在 845,299 行中仅 550 个不同值，说明关联大多停留在“实例级”，跨进程谱系与跨主机证据能力有限（单机场景可接受）。【代码 + 运行数据】

---

## 5. SQLite 存储专项

### 5.1 运行库状态（采样 22:49，只读连接）【运行数据】

- 文件：`D:\AEGIRN-data\runtime\var\aegirn.db` = 1,709,940,736 B（1.71 GB）；`-wal` = 64 MiB（触顶 journal_size_limit）；`-shm` = 512 KB。
- PRAGMA：`page_size=4096`、`page_count=417,524`、`freelist_count=0`、`journal_mode=wal`、`auto_vacuum=2 (incremental)`、`wal_autocheckpoint=1000`；连接层 `foreign_keys=ON`、`synchronous=NORMAL`、池 4 连接。
- 采样时间线：22:36 741 MB → 22:38 967 MB → 22:41 1.35 GB → 22:43 1.71 GB（触达 111.84% 预算进入 Protect，之后写入停止增长）。峰值增长约 **40~60 MB/分钟**。
- 表行数：

| 表 | 行数 | 说明 |
|---|---:|---|
| security_event | 845,299 | file 711,148 / network 123,733 / process 4,882 / alert 2,891 / dns 2,553；时间范围仅 2026-12-15T14:15Z ~ 14:4xZ |
| process_instance | 2,449 | image_path 全有；command_line/file_hash/signer 全 0 |
| alert_evidence_ref_v2 | 2,891 | 平均 blob 约 2,048 B（上限 512 pin，实测平均 394 pin/告警） |
| alert_evidence_index | 1,110,718 | 52.5 MB，`(pin_id, alert_id)` WITHOUT ROWID |
| evidence_id_map | 16,222 | 1.5 MB（含唯一索引） |
| security_alert | 0 | **历史遗留表，代码中已无写入/读取路径**（告警改存 `security_event(type=alert)`） |
| file_event / network_connection / network_dns_event | 0 | 早期规范化表，当前事件统一存 `security_event`，这些表为空 |
| audit_log / system_ingest_stat / device_registry / identity_user / system_setting / trust_list / quarantine_record / retention_evidence_pin | 0 | 见第 8 章；`retention_evidence_pin` 运行时创建但无写入 |
| _sqlx_migrations | 7 | 0001~0007 全部应用 |

### 5.2 空间构成（dbstat，总 1,628.96 MB 页内容）【运行数据】

| 对象 | 大小 | 占页内容 | 说明 |
|---|---:|---:|---|
| `security_event` 表数据 | 1,009.8 MB | 62.0% | payload 总计约 664 MB（file 608.2 / network 43.5 / alert 8.8 / process 2.8 / dns 0.8）+ 行头/列 |
| `security_event` 全部索引（9 个，含 PK 自动索引） | 553.8 MB | 34.0% | 见下表 |
| `alert_evidence_index` | 52.5 MB | 3.2% | 反向索引，1.11M 行 |
| `alert_evidence_ref_v2` | 10.4 MB | 0.64% | 2,891 行压缩 pin 列表 |
| `evidence_id_map`（表+唯一索引） | 1.5 MB | 0.09% | 16,222 证据 ID |
| `process_instance` 及索引 | ~0.9 MB | 0.06% | |
| 其余（schema、空表、sqlite_sequence 等） | <0.1 MB | | |

索引明细（TOP）：`idx_device_event_time` 104.6 MB、`sqlite_autoindex_security_event_1`（PK）71.1 MB、`idx_process` 71.1 MB、`idx_event_time_id` 70.6 MB、`idx_correlation` 69.9 MB、`idx_source_time` 50.8 MB、`idx_type_time` 40.2 MB、`idx_dedup` 37.6 MB、`idx_severity_time` 37.5 MB。

**索引有效性评估（基于列基数 + 查询路径）**

| 索引 | 基数/选择性 | 判断 |
|---|---|---|
| idx_event_time_id | 时间+ID，keyset 分页主索引 | 保留（核心） |
| idx_device_event_time | device_id 实际仅 1 个 | 单机设备下几乎等价 event_time，**可评估删除或与 event_time 索引合并** |
| idx_source_time | source 仅 7 个值 | 低选择性；仅按来源过滤时有用，可评估删除 |
| idx_type_time | event_type 5 个值，但按类型列表很常用 | 保留（必要，但可与 event_time 组合评估） |
| idx_severity_time | severity=0 占 99.65% | 低价值，可评估删除 |
| idx_correlation | correlation_id 仅 550 个不同值、空值极少 | 低选择性且关联查询多走 `process_instance_id`/时间窗口，**建议评估删除** |
| idx_dedup | dedup_key 仅 2,896 个非空（0.34%） | **几乎纯浪费**：仅告警有 dedup_key，却为全部行建索引，建议删除或改 partial index（仅 alert） |
| idx_process | process_instance_id 2,541 个值，归因/关联查询核心 | 保留 |

> 索引层合计 553.8 MB，是当前除 payload 外的第二大空间项；**删除低价值索引不影响检测能力（只影响少数查询性能）**，需以真实查询计划验证后再执行。

### 5.3 增长根因与占比

1. **File Open 洪泛（最大根因）**：file 事件占行数 84.1%、payload 91.6%，其中 open 707,535 行；按路径前缀（28min）：`C: AppData other` 350,362 行 / 284.2 MB（Python 93,612 行 / 76.5 MB，WPS 22,485 / 18.9 MB，Edge 13,658 / 10.9 MB，Chrome 13,399 / 11.5 MB 等）、`D:\AEGIRN-data\rustup-home` 183,118 行 / 154.5 MB、`D:\AEGIRN-data\cargo-home` 106,915 行（含 registry 102,193 行 / 82.7 MB）、CodeBuddyExtension 15,112、D:\AEGIRN 项目 8,314、cargo-cache 6,789。**其中约 99% 与安全检测无关**，且 Open 不被规则消费。【代码 + 运行数据】
2. **索引放大**：每行 1 个表 + 9 个索引（含 PK）写，共 553.8 MB（34.0%），导致单批 258 行 INSERT 耗时约 254 ms（日志样本），并触发 243 条 slow statement。
3. **证据反向索引与引用**：65.5 MB（4.0%）—— `alert_evidence_index` 52.5 MB 由 `net.high_conn_rate`/`net.suspicious_combo` 高证据数告警驱动（平均 394 pin/告警、最大 512）。【运行数据】
4. **告警载荷与告警事件**：2,891 条 × 3.0 KB = 8.8 MB（0.5%），当前不是空间主因，但驱动了证据索引与重组 CPU。
5. **无界保留漏洞（时间维度根因）**：`retention.rs` 普通事件清理 SQL 带 `AND NOT EXISTS (SELECT 1 FROM evidence_id_map WHERE evidence_id = security_event.event_id)`；`evidence_id_map` 没有删除路径，告警事件 1 天后被“重要数据”清理时只级联删除 `alert_evidence_ref_v2` 与 `alert_evidence_index`，**字典条目保留，原事件永久被豁免**。证据表本身无独立保留任务。按当前证据增长速度（16,222 ID / 28min，且大量为网络事件），1 小时后普通事件删除会被这批“永久证据”抵扣，DB 无法回落到稳态。【代码 + 运行数据】

### 5.4 保留与空间回收机制评估【代码 + 运行数据】

- 任务：`spawn_retention_task` 启动延迟 30s，此后每 `interval_sec=300s` 执行：容量刷新 → 普通事件（event_type in process/file/network/dns 且 severity<3，time 超过 1h）→ 重要数据（其余类型或 severity>=3，超过 1 天）→ process_instance（1 天）→ system_ingest_stat（1 天）→ 若删除>0 且未超时，调用 `reclaim_free_pages()`（incremental vacuum）。
- 删除批：每批 500 行、每轮最多 200 批（最多 10 万行/轮）、批间 sleep 50ms、单轮预算 120s；DELET 子查询按 `(time_col, rowid)` 有序并排除豁免。按当前 800k+ 行/小时的事件量，**1 小时只清 500~800 轮? 实际每 5 分钟一轮最多 10 万行，30 分钟~1 小时才能追平，删除速率上限低于写入速率**，即使没有永久豁免也存在追赶失败风险（需实测验证）。【代码 + 尚未验证：真实删除吞吐】
- 实测：22:28~22:43 各轮 `retention cycle done` 显示 `ordinary=0`（数据都未满 1 小时），`elapsed_ms=6~10`；`evidence_exempted` 从 3,917 增至 8,192（**固定集合容量 8,192 已打满**，`evidence_exempt_truncated=0` 是因为快照正好截到容量），`reclaimed_bytes=0`。等到 23:15 后才能观察第一轮真实删除。【运行数据】
- WAL 行为：
  - SQLite WAL 限制 64 MiB（`journal_size_limit=64MB`），已顶满 64 MiB；autocheckpoint 1000 页；长事务/大事务会推高 WAL 并可能阻塞读。
  - 应用 WAL：16 MiB/段、128 MiB 配额、EveryRecord 刷盘、30s 回收；当前目录 128 MB（8 个满段 + 1 个约 2.8MB 段），已出现配额告警与 stage 失败重试（22:45:38 起）。回收任务周期 30s 与“16MB 段在数秒内写满”的写入速度不匹配，且写入失败重试期间新事件无法 stage，导致事件处理暂停；需缩短回收频率、在配额拒绝前主动回收已确认段或增大配额留有 1~2 段余量。【代码 + 运行数据】
- 删除后空间回收：`auto_vacuum=INCREMENTAL` + `reclaim_free_pages` 设计正确，但实测 `freelist=0` 说明保护态下尚未发生删除回收；incremental vacuum 会释放页给文件系统（需依赖 OS 截断，SQLite 支持）。**长事务期间只读 API/统计查询会与 checkpoint 争锁**，当前已有 slow statement，需关注。

### 5.5 证据 ID 字典方案（0007 migration）评估【代码 + 运行数据 + 设计建议】

当前实现：`evidence_id_map(pin_id INTEGER PK, evidence_id TEXT UNIQUE)`；`alert_evidence_ref_v2(alert_id PK, alert_time, evidence_ids BLOB 大端 u32 序列)`；`alert_evidence_index(pin_id, alert_id PK)` 反向索引；三条路径靠 `ON DELETE CASCADE` 维护，字典不随告警删除。旧 `alert_evidence_ref` 已在 0007 中 DROP。

- **收益**：相比旧“逐引用三列大表（alert_id, alert_time, evidence_id）”，当前 2,891 条告警的引用存储仅 10.4 MB（约 394 pin × 4B = 1.6 KB/告警 + 2,891 行头），比逐行文本 UUID（约 36+ 字节/引用）节省约 80%~90% 的引用本体空间；字典本身仅 1.5 MB。**方向正确。**
- **但当前总成本反而被反向索引主导**：`alert_evidence_index` 52.5 MB，是 ref_v2 的 5 倍；且 `alerts_for_evidence()` 在 `app-api` 与 `runtime` 路径中没有任何生产调用（仅 storage 测试使用），**该索引目前没有实际查询消费者**。1.1M 行的写入成本（每个 pin 一次 INSERT OR IGNORE）直接加剧批写延迟。
- **一致性/清理问题**：字典只增不减（注释明确“不随告警删除”），导致 `retention.rs` 的永久豁免漏洞；`alert_evidence_ref_v2` 用 `INSERT OR REPLACE` 更新时依赖 FK 级联清理旧索引行（需注意 `recursive_triggers` 设置，当前连接未启用；SQLite 中 REPLACE 会触发 FK ON DELETE CASCADE，行为可用但隐含依赖）。
- **查询性能问题**：`alert_evidence_ids()` 读取一个告警需 **1 次 blob 查询 + 最多 512 次逐 pin `SELECT evidence_id` 查询**（N+1），在 API 证据详情、完整性核对时会被放大；应改为 `WHERE pin_id IN (...)` 单次批量查询或解码后 JOIN。
- **迁移成本**：已完成 0007 迁移（旧表已 DROP），无历史数据回填负担；如改为“按需证据 + 定量采样”，只需新增迁移扩表/清理作业，不涉及大规模 SQLite 重写（**低迁移成本**）。
- **结论（设计建议）**：保留字典 + 压缩 blob 方案，但需：① 取消永久豁免，改为“告警存续期 + 固定 TTL”豁免（告警删除后回收字典孤儿）；② 删除或降级反向索引（无消费者则移除，必要时改为按需重建/诊断索引）；③ 证据引用上限从 512 降至与 `MAX_PERSISTED_ALERT_REFERENCES=64` 一致；④ 批量解码查询；⑤ 将 `evidence_id_map` 纳入周期性 GC（`DELETE ... WHERE NOT EXISTS (SELECT 1 FROM alert_evidence_index/ref)`）。

---

## 6. API 与前端

### 6.1 API 有界性核验【代码】

- 所有列表接口统一 `limit` 上限 100、默认 50；时间窗口强制 `from<to`、微秒对齐、最长 7 天；keyset cursor（`after`）分页；查询超时 2s（事件/统计）或状态默认 10s；路由经 `authenticate` 中间件：Bearer Token → 路由权限映射 → 审计日志（仅 tracing）。
- 未见“无时间范围全表扫描”的接口；但 `risk_stats / network_stats / dns_stats` 采用 `GROUP BY json_extract(payload, ...)` 在时间窗内聚合，无索引支撑，代码注释已承认“真实大库上单次可达数秒”。以当前 43 万事件/小时、7 天窗口估算，命中 2s 超时概率高（当前 28 分钟数据已产生 243 条 slow statement，多为批量 INSERT；统计查询的超时风险属**设计推断/尚未压测验证**）。【代码 + 尚未验证】
- 关联查询（`correlation.rs`）：`process_bundle` 等对多个集合各取最多 `LINK_SAMPLE_LIMIT=100` 行；`pid_history` 等按窗口分页；总体有界。但一次 `process_bundle` 会串行执行多个子查询（进程谱系、事件、网络、DNS、告警、文件），每次返回至多 100 行，仍可能达到数百毫秒；属可接受，需压测验证。【代码】
- 证据读取：`risk_events::evidence` 若走 `alert_evidence_ids`，会出现上文的 N+1（每告警最多 512 次点查）。【代码】

### 6.2 前端请求行为【代码】

- QueryClient 默认 `staleTime=30s`、`gcTime=5min`、`retry=1`、`refetchOnWindowFocus=false`；轮询：`useHealthQuery` 60s、`useMonitoringMetricsQuery` / `usePipelineStatusQuery` 5s（内存指标，不查库）、`ThreatBoardPage` 60s（健康/统计/告警/进程/网络/网络统计/DNS/文件/隔离共约 9 个查询同时轮询）、`WorkPage` 30s（非告警态）、`HomePage` 60s。
- 列表页分页 25/50/100；无“把历史数据全部加载进内存”的实现；详情/证据按需加载。主要问题不是前端过度请求，而是后端统计查询在窗口拉长后的成本，以及 60s 态势大屏并发 9 个查询对 SQLite 的叠加压力（5s 的指标/状态查询为纯内存快照，无 DB 压力）。

---

## 7. 系统资源与稳定性

### 7.1 实测运行态（22:38 采样）【运行数据】

| 指标 | 数值 |
|---|---|
| 进程 | `D:\AEGIRN\backend\target\release\aegirn-service.exe`（PID 2784，服务 `AegirnService`，Running/Auto） |
| CPU 时间 | 149.56 s（启动后约 10 分钟，约 0.23 个逻辑核心平均；主要在检测 + 批量写库） |
| 工作集 / 私有内存 | 247.9 MB / 278.6 MB |
| 句柄 / 线程 | 223 / 38 |
| SQLite 连接 | 池上限 4 |
| 日志 | `runtime/var/log/aegirn-service.log` 启动后 ~28 分钟约 15 MB（≈0.5 MB/min，含 3,400+ WARN）；日滚动文件另存 7.5 KB |
| 应用 WAL | 128 MB 目录 / 配额 128 MiB（22:45 起触顶震荡）；SQLite WAL 64 MiB |
| 背压丢弃 | network 3,137 条；file 累计 >54,000（22:40 汇总）；Protect 首分钟 118,476 条普通事件被容量保护丢弃 |

- 内存是否泄漏：启动 28 分钟内各项有界缓存（见 4.2）并按容量淘汰，未见持续单调增长证据；**长稳（>24h）未验证**。CPU 热点从日志/代码判断为：① 阈值规则对每个网络事件的重复评估与证据数组构造；② 每条事件 10+ 棵索引的 SQLite 写入与 WAL 两阶段落盘；③ 高告警率下聚合器/证据字典写入。
- 资源泄漏/衰退风险：`evidence collected` 的固定集合满 8,192 后按重要度/TTL 淘汰，健康；`alert_evidence_index` 数据库级只增；WAL 配额拒绝会阻塞调度器（已实证）；日志文件达到 50MB 上限后由 `cleanup_logs` 清理（当前未超限）。
- 停止/重启/异常恢复：WAL 重放 + 幂等写入设计合理；但 Protect 态下 `stage` 失败期间事件不会进入 WAL，重试只在内存批次中；若此时进程被强杀，正在重试的批次丢失（`pending_batches` 计数会提示）。证据补种限 2,000 行是恢复完整性缺口。**未执行重启演练（只读限制），标记尚未验证。**

---

## 8. 安全与数据保护

| 项目 | 现状 | 证据 | 风险/建议 |
|---|---|---|---|
| API 监听 | 仅 `127.0.0.1:8787`，Bearer Token 校验（`TokenVerifier`，constant_time_eq），路由级权限映射 | 代码 | 边界合理；CORS 仅开发态 `AEGIRN_DEV_CORS` 放开 localhost:1420 |
| 认证/账户 | 无真实用户体系：`identity_user` 0 行；服务进程固定 `Role::Administrator`，所有请求同一角色；`auth` 的 Role/Permission 仅用于单元测试与中间件判定 | 代码 + 运行数据 | **必须修复**（若产品需要多用户/审计）：实现账户、角色绑定、登录；否则明确单机单用户威胁模型 |
| 令牌存储 | `%ProgramData%\AEGIRN Security\service.env`，ACL 由脚本设置：SYSTEM/Administrators 完全控制，Users **读取** | 脚本 + 文件存在 | **本地普通用户可读令牌 → 可调用终止进程、文件隔离、防火墙阻断、信任名单修改等全部管理员 API**。建议收紧为仅 SYSTEM/Administrators（桌面 UI 如需令牌应通过受控 IPC/受限接口获取，而非全权令牌） |
| 审计 | `audit` crate 为空骨架；`audit_log` 表 0 行；API 审计仅通过 tracing 写 JSON 日志（`aegirn::audit` target），随日志 1 天/50MB 清理 | 代码 + 运行数据 | **审计不可追溯且留存仅 1 天**；建议审计写库（独立保留期、只增不改）或至少受控日志留存 |
| 设备注册 | `device_registry` 0 行；设备身份仅 `<data_root>/var/device.id` 文件 | 代码 + 运行数据 | 单机场景可用；若需多设备管理需补齐写入与心跳 |
| 采集统计 | `system_ingest_stat` 表 0 行（仓储有 `record()` 实现，但运行时未调用） | 代码 + 运行数据 | 指标只在内存/日志，重启丢失；建议接入或删除死表 |
| 配置保护 | `config.json` 与 `default.json` 双份并存且漂移；`service.env` 含令牌；旧配置备份 `runtime/aegirn-config.pre-capacity-...json` | 运行数据 | 令牌不进配置文件（好）；但配置双份易漂移，建议模板生成而非手工维护 |
| 数据完整性 | 告警证据字典 + FK 级联（外键已开启）；trust list 过滤告警在落库前执行，读写失败保守放行 | 代码 | 永久豁免漏洞是完整性/可用性主要风险；证据反查 N+1 |
| 升级兼容 | sqlx 迁移 0001~0007 顺序执行；0007 DROP 旧表；配置 `deny_unknown_fields` | 代码 | 0007 一旦回滚旧二进制会缺表（不可逆）；升级前需备份 DB；新配置旧二进制无法读取 |
| 数据保护范围 | `identity_user`（空表，无数据）、`device_registry`（空）、`audit_log`（空）在本次清理逻辑中均不在删除范围（`audit_log` 明确不清理；空表无风险） | 代码 | 一旦启用审计/账户，需确保清理逻辑不含它们；当前 `retention.rs` 只清理 security_event/process_instance/system_ingest_stat，**安全** |

---

## 9. 磁盘资源全量统计（保存后完整覆盖项目 + 两个数据目录 + C 盘关联目录）

> 采样时间 2026-12-15 22:47~22:48（本地）。D 盘运行库仍在增长，`D:\AEGIRN-data` 采样值随 DB 波动；其余目录静态。

### 9.1 D 盘 — 项目目录 `D:\AEGIRN`（9.3 GB）

| 路径 | 占用 | 分类 | 可再生成 |
|---|---:|---|---|
| `backend/target/debug` | 8.1 GB | Rust dev 构建产物：deps 3.9 GB、incremental 4.1 GB、build 62 MB、其余 | 是（`cargo clean` / 重建） |
| `backend/target/release` | 847 MB | Release 构建产物：deps 771 MB、build 52 MB、`aegirn-service.exe` 16 MB、pdb 7.8 MB | 大部分是；**exe 为运行必需** |
| `frontend/node_modules` | 401 MB | npm 依赖（当前仅 3.2 MB 顶层 node_modules 之外的 frontend 依赖树） | 是（`npm ci`） |
| `frontend/dist` | 2.4 MB | 前端构建产物（Tauri 内嵌） | 是 |
| `frontend/src` + 配置 | ~1.1 MB | 源码 | 否（源码） |
| `backend/crates` | 2.8 MB | Rust 源码（46,607 行 .rs） | 否（源码） |
| `.git` | 13 MB | 仓库元数据 | 否（但可由远端重建；保留） |
| `var/` | 33 KB | 测试临时记录（test-instances、selftest 输出） | 历史残留 |
| `docs/ scripts/ src-tauri/` | <1 MB | 文档/脚本/桌面壳源码（`src-tauri/gen` 313 KB、icons 364 KB） | 源码 |
| 合计 | **9.3 GB** | 其中约 9.35 GB 中可再生成构建缓存 ≈ 9.35 GB（除 exe 16 MB、源码/配置/Git 约 18 MB） | |

### 9.2 D 盘 — 桌面构建缓存 `D:\AEGIRN-cargo-cache-b903aac11dca`（1.8 GB）

`du` 计 1.8 GB；`find` 精确文件合计 2,969 个、2,196.1 MB（du 的 GiB 显示 1.8G）。

| 子目录/文件 | 占用 | 文件类型/说明 | 分类 |
|---|---:|---|---|
| `src-tauri-target/debug/deps` | 1.3 GB | .rlib/.rmeta/.o/.d/.exe/.pdb 等 Tauri 依赖编译产物 | Cargo 编译缓存（可再生成） |
| `src-tauri-target/debug/incremental` | 312 MB | rustc 增量编译缓存 | Cargo 编译缓存（可再生成） |
| `src-tauri-target/debug/build` | 126 MB | 构建脚本输出（bindgen/tauri 等） | Cargo 编译缓存（可再生成） |
| `src-tauri-target/debug/aegirn_desktop.pdb` | 44 MB | 桌面壳调试符号 | 可归档/再生成 |
| `src-tauri-target/debug/aegirn-desktop.exe` | 13 MB | 桌面壳 debug 二进制 | 可再生成（非服务必需） |
| 其他（.fingerprint、examples、d 文件等） | 余量 | 指纹/依赖描述 | 可再生成 |

文件类型：json 343、timestamp 340、d 306、o 269、rmeta 250、rlib 249、toml 182、pdb 93、exe 74、lib 27、dll 22、exp 19 等。**该类目无运行必需数据，属可再生成缓存；排查发现其与 `backend/target` 不共享（独立 target 目录），重复缓存风险存在（同一依赖在 backend/target/debug 与 src-tauri-target/debug 各编一份）。**

### 9.3 D 盘 — 数据与工具目录 `D:\AEGIRN-data`（5.6 GB，随 DB 波动）

| 子目录 | 占用 | 内容 | 分类 |
|---|---:|---|---|
| `rustup-home/` | 2.1 GB | Rust 工具链（stable-x86_64-pc-windows-msvc 等，toolchains 2.1 GB；downloads/tmp 为 0） | 工具链（可重新安装；离线构建需要） |
| `cargo-home/` | 1.3 GB | `registry` 1.1 GB（cache 186 MB + index 62 MB + src 616 MB…）+ `git` 156 MB | Cargo 下载/源码缓存（可再生成，离线开发需要） |
| `temp/` | 517 MB | `rehearsal/aegirn.db` **507 MB**（旧演练库）、`rehearsal/aegirn2.db` 264 KB、26 个 `.tmp*` 目录内多个 `events.db`（约 0.3 MB/个）与 WAL、若干 diag/verify `.py` 脚本 | **历史残留/测试临时数据**（非运行必需） |
| `runtime/` | 1.8 GB | 运行时数据，详见下表 | 混合 |
| `npm-cache/` | 26 MB | 迁移过来的 npm 缓存副本 | 可再生成（但与 C 盘 1.5 GB npm-cache 重复） |
| `capacity-build/` | 5 KB | 容量演练构建输出 | 历史残留 |
| `dev-desktop-migration6.log` | 8 KB | 迁移日志 | 历史日志 |

`runtime/` 细分（22:47）：

| 路径 | 占用 | 分类 |
|---|---:|---|
| `var/aegirn.db` | 1.6 GB（1,709,940,736 B） | **运行必需（异常膨胀中）** |
| `var/aegirn.db-wal` | 64 MiB | SQLite WAL（运行必需，当前顶上限） |
| `var/wal/`（应用 WAL） | 128 MB（8×16MB 段 + 2.8MB 段；dead_letter 165 KB 为 12-13 旧文件） | 运行必需/短期缓冲；当前配额告警 |
| `var/log/` | 15 MB（aegirn-service.log 及单日滚动） | 运行日志（按 1 天/50MB 保留） |
| `var/aegirn.capacity-pins-20261215-v2.db` | 4.8 MB | 容量演练产物（历史残留） |
| `db-backup/usp-before-rename-20261214-112831.sql` | 16 MB | 重命名前 SQL 备份（历史残留，建议归档而非留运行目录） |
| `aegirn-service.pre-capacity-...exe` / `pre-opt-...exe` | 各 15 MB | 旧版本二进制备份（历史残留） |
| `testtmp/` | 1.3 MB | 测试临时数据 | 残留 |
| `cleanup-run*.out`、`console-run.out`、`largefile-test-out.log`、`smoke*` | ~1.5 MB | 测试输出 | 残留 |
| 其余脚本/探针文件 | <50 KB | 容量治理脚本（`aegirn-capacity-*.py/ps1` 等，非服务运行必需但属运维资产） | 保留/归档由负责人决定 |

> 注意：`runtime/var/aegirn.db` 的 1.6 GB 中有 711,148 条 file 事件（608 MB payload）及 554 MB 索引为主要构成；这不是“必要的安全数据”，而是被采集噪声与保留缺陷放大的结果。

### 9.4 C 盘 — AEGIRN 关联存储

**A. AEGIRN 专属目录（约 680 MB）**

| 路径 | 占用 | 内容/来源 | 分类 |
|---|---:|---|---|
| `C:\Users\anysg\AppData\Local\com.aegirn.desktop` | 171 MB | Tauri/WebView2 用户数据（EBWebView 缓存、IndexedDB 等） | 运行必需（客户端缓存，可清后重建） |
| `C:\Users\anysg\AppData\Local\Temp\aegirn*` | 501 MB（24+ 项） | 历次开发/自测残留：`aegirn-p5-log` 161 MB、`aegirn-final` 145 MB、`aegirn-cap` 82 MB、`aegirn-accept` 70 MB、`aegirn-p4-runtime` 45 MB、`aegirn-cleanup-lists` 876 KB、多个 `.log` 等 | **历史残留/测试临时数据**（非运行必需） |
| `C:\Users\anysg\AppData\Local\AEGIRN` | 7.6 MB | 迁移前 C 盘运行目录残留：`var/log/aegirn-service.log.2026-12-14`、`var/wal` 旧段、`device.id` | **历史残留**（已迁移到 D:\AEGIRN-data\runtime） |
| `C:\ProgramData\AEGIRN Security` | 1 KB | `service.env`（令牌/配置路径/数据目录） | **运行必需**（权限应加固） |
| `C:\Users\anysg\.dsh\sessions\--D-AEGIRN--` | 0.8 MB | 会话记录（与 AEGIRN 工作区名相关，非服务数据） | 工具数据，非必需 |

**B. AEGIRN 开发/构建使用的共享工具缓存（约 4.6 GB，非 AEGIRN 独占）**

| 路径 | 占用 | 内容 | 与 D 盘重复情况 |
|---|---:|---|---|
| `C:\Users\anysg\.cargo` | 1.1 GB（1,137 MB） | `registry` 864 MB（src 616 + cache 186 + index 62）、`git` 156 MB、`bin` 13 MB | 与 `D:\AEGIRN-data\cargo-home`（1.3 GB）**重复**：项目脚本设置 `CARGO_HOME` 到 D 盘，C 盘为默认旧缓存 |
| `C:\Users\anysg\.rustup` | 2.1 GB（1,939 MB） | toolchains：`stable-x86_64-pc-windows-msvc` 1.5 GB + `1.95.0-x86_64-pc-windows-msvc` 610 MB | 与 `D:\AEGIRN-data\rustup-home`（2.1 GB）**重复**：D 盘至少包含一份 stable；C 盘多出的 1.95.0 为旧工具链 |
| `C:\Users\anysg\AppData\Local\npm-cache` | 1.5 GB（1,327 MB） | npm 全局缓存（60,148 文件） | D 盘 `AEGIRN-data\npm-cache` 26 MB 为局部副本；共享工具缓存 |
| `C:\Users\anysg\AppData\Local\pnpm-cache` | 142 MB（141 MB） | pnpm store 缓存 | 与 npm-cache 可能部分重复（不同包管理器） |
| `C:\Users\anysg\AppData\Local\tauri` | 125 MB（123 MB） | Tauri 打包工具：`WixTools314` 117 MB、`NSIS` 7.9 MB | 仅打包时使用，可再下载 |
| `C:\Users\anysg\AppData\Local\Temp` 其余 | 905 MB（总计）− 501 MB（aegirn*）= 404 MB | 其他软件临时文件 | 非 AEGIRN |

**C 盘全盘对照（只读测量）**：`C:\Users\anysg\AppData\Local` 39.1 GB、`C:\Users\anysg\AppData\Roaming` 20.9 GB，绝大多数为其他应用/游戏/浏览器数据，与 AEGIRN 无关；AEGIRN 专属仅约 680 MB。

### 9.5 汇总与分类

| 口径 | 占用 |
|---|---:|
| D 盘 `D:\AEGIRN` | 9.3 GB |
| D 盘 `D:\AEGIRN-cargo-cache-b903aac11dca` | 1.8 GB |
| D 盘 `D:\AEGIRN-data` | 5.6 GB |
| **D 盘 AEGIRN 合计** | **≈ 16.7 GB** |
| C 盘 AEGIRN 专属（com.aegirn.desktop + Local\AEGIRN + Temp\aegirn* + ProgramData） | ≈ 0.68 GB |
| C 盘 AEGIRN 使用的共享工具缓存（.cargo/.rustup/npm-cache/pnpm-cache/tauri） | ≈ 4.6 GB |
| **C 盘 AEGIRN 关联合计** | **≈ 5.3 GB** |
| **全项目 + 缓存 + 运行数据总计** | **≈ 22.0 GB** |

| 性质 | 估算 | 内容 |
|---|---:|---|
| 运行必需（当前） | ~1.8 GB | 运行库 1.71 GB + SQLite WAL 64 MB + 应用 WAL 128 MB（暂态）+ 服务 exe 16 MB + 配置/日志/device.id/服务环境文件/WebView2 客户端数据 171 MB |
| 可再生成缓存/构建产物 | ~19 GB | backend/target（8.95 GB）、src-tauri-target（1.8 GB）、node_modules（0.4 GB）、cargo-home/rustup-home（3.4 GB）、C 盘 .cargo/.rustup（3.1 GB）、C 盘 npm/pnpm/tauri（2.9 GB）、D 盘 npm-cache 26 MB |
| 历史残留/测试临时数据 | ~1.1 GB | AEGIRN-data/temp 517 MB（含 507 MB 演练库）、AEGIRN-data/runtime 旧 exe/备份/脚本/旧库 ~70 MB、C 盘 Temp\aegirn* 501 MB、C 盘 Local\AEGIRN 7.6 MB |

**是否“必要数据”判断**：
- 必要：`runtime/var/aegirn.db`（其中仅最近 1h 内且无保留缺陷的正常数据为必要；当前 1.71 GB 中绝大部分来自 File Open 噪声与永久豁免）、`-wal/-shm`、应用 WAL 当前段、日志、`service.env`、服务 exe、`frontend/dist`（桌面壳复用）。
- 可再生成：两个 target、cargo/rustup/npm/pnpm/tauri 缓存、node_modules、dot-caches。
- 历史残留：`AEGIRN-data/temp/rehearsal`（507 MB）、`AEGIRN-data/temp/.tmp*`、旧版本 exe、`db-backup` SQL、旧容量演练 DB、C 盘 Temp `aegirn-*`、C 盘 `AppData\Local\AEGIRN` 旧运行目录、`AEGIRN-data/npm-cache`（与 C 盘重复）。

**是否存在不必要的 C 盘写入**：
- **服务运行期**：数据根在 `D:\AEGIRN-data\runtime`，日志/WAL/DB 均写 D 盘；C 盘仅 `ProgramData\AEGIRN Security\service.env`（配置）与 WebView2 客户端缓存（桌面壳按需）——**无运行期不必要写入**。
- **开发/构建/测试期**：存在明显不必要写入：① `%TEMP%\aegirn-*` 残留 501 MB（历次测试把 DB/日志/自测输出写到默认 C 临时目录，尽管 `backend/.cargo/config.toml` 已设 `TMP/TEMP=D:/AEGIRN-data/temp`，但直接运行的 Python/PowerShell/脚本或未继承配置的进程仍写了 C 盘 Temp）；② C 盘 `AppData\Local\AEGIRN` 迁移前残留 7.6 MB 未清理；③ 项目脚本已把 `CARGO_HOME/RUSTUP_HOME` 指向 D 盘，但 C 盘仍保留旧 `.cargo`/`.rustup` 3.1 GB（含 1.95.0 旧工具链），属于历史默认路径遗留，不是当前脚本主动写入；④ `AEGIRN-data/npm-cache` 26 MB 与 C 盘 npm-cache 重复。
- 这些均属**可清理的历史/测试残留**，但按本轮只读限制未执行任何删除。

---

## 10. 问题清单与分类

### 必须修复（P0）

| # | 问题 | 证据等级 | 影响 |
|---|---|---|---|
| 1 | File Open 洪泛（Open 不被任何规则消费却占 84% 事件 / 91.6% payload，日均 >1.4 亿行量级） | 【代码】【运行数据】 | DB 1.71 GB / 28min，触发容量保护，采集停摆 |
| 2 | `excluded_paths` 未覆盖 D 盘 cargo-home/rustup-home/src-tauri-target 与常用构建目录 | 【代码】【运行数据】 | 构建噪声持续占库 |
| 3 | 证据永久豁免漏洞（`evidence_id_map` 不清理 + retention `NOT EXISTS` 永久豁免原事件） | 【代码】【运行数据】 | 1 小时后仍无法回收，长期无界增长 |
| 4 | 容量 Protect 触发后 WAL 配额震荡，`wal stage failed E_DATABASE` 重试循环，事件处理暂停 | 【运行数据】 | 当前（22:45 起）采集与告警落库不可用 |
| 5 | 阈值规则每事件重复命中 + 网络 accept/内网流量未过滤导致告警风暴（89.5% 告警来自 2 条 net 规则，单告警 trigger 最大 20,783） | 【代码】【运行数据】 | CPU/证据表爆炸、低质量告警 |
| 6 | `alert_evidence_index` 52.5 MB 无生产消费者却随每告警 394~512 pin 写入；证据读取 N+1（最多 512 次点查） | 【代码】【运行数据】 | 写放大 + API 延迟 |
| 7 | 单批次 INSERT 触发 10+ 索引写、254 ms 慢语句，索引 `idx_dedup`（37.6 MB，非空 0.34%）、`idx_correlation`（69.9 MB，550 基数）等低价值 | 【代码】【运行数据】 | 写吞吐不足，反压丢事件 |

### 建议优化（P1）

| # | 问题 | 证据等级 |
|---|---|---|
| 8 | File payload 重复 `path`/`raw_path` 与固定元数据（平均 852 B/条，可无损裁剪 200~300 B） | 【代码】【运行数据】 |
| 9 | 重启证据补种仅 2,000 条告警（已有 truncated WARN），与 1 天告警保留不匹配 | 【运行数据】 |
| 10 | 双配置漂移（`config.json` 有 `isolation`，`default.json` 无）；`collection.*` 与 `isolation.*` 两套参数并存 | 【运行数据】【代码】 |
| 11 | 统计 API 基于 `json_extract` 全窗口 GROUP BY，7 天窗口在 43 万事件/小时规模下会超 2s（当前 28min 已 243 条 slow statement） | 【代码】【运行数据，长窗口超时尚未压测验证】 |
| 12 | 阈值/容量删除速率上限（每 5 分钟最多 10 万行）可能追不上 1 小时 80 万+ 行写入 | 【代码】【尚未验证：真实删除吞吐】 |
| 13 | 日志 15 MB/28min、3,400+ WARN；批量提交通常逐批 INFO 日志（每批 2 行：wal committed + batch persisted），持续运行时日志压力大 | 【运行数据】 |
| 14 | 内存态去重 `retain` 每次 O(n)；当前仅 process/alert 启用，重新启用高流量类型前需改哈希分桶/过期队列 | 【代码】 |
| 15 | `aegirn-config` 反向依赖采集/管道 crate；`collector-core` 依赖 `event-pipeline`；`audit/plugin-runtime/response` 空 crate；方言层保留 MySQL 遗留分支 | 【代码】 |
| 16 | `security_alert`、`file_event`、`network_connection`、`network_dns_event`、`retention_evidence_pin` 等空表/旧表与运行时建表逻辑并存（schema 债务） | 【代码】【运行数据】 |

### 保持不动（明确不需要改）

| 项 | 依据 |
|---|---|
| 5 条采集通道与 ETW 事件分类策略（Close/Read 抑制、Write 内存聚合、文件内容不读取、DNS 配对、持久化扫描） | 代码设计与运行数据均显示有效且必要 |
| 检测主体/窗口/聚合器/固定集合/状态缓存的有界容量设计 | 代码确认均有硬上限，无内存无界路径 |
| WAL→SQLite 两阶段 + 幂等主键 + 启动重放 + 死信隔离协议 | 代码与测试齐备，方向正确（仅需修配额/回收时序） |
| SQLite PRAGMA 组合（WAL、NORMAL、foreign_keys=ON、incremental auto_vacuum、64MB journal limit、4 连接池） | 合理，保留 |
| API 环回绑定、Token 校验、limit/window/keyset 分页、查询超时 | 代码确认有界，无无界返回 |
| 前端 TanStack Query 默认配置与页面分页（25/50/100） | 未发现全量加载/重复请求 |
| 告警证据“字典 + 压缩 blob”方向（0007） | 引用本体节省约 80%~90%，只需配套 GC/索引裁剪 |
| `audit_log`/`identity_user`/`device_registry` 空表不做清理删除（保留将来启用） | 现有 retention 未涉及这些表，数据保护正确 |

---

## 11. 整体整改方案（优先级、顺序、验收指标）

> 以下均为设计建议，本轮未实施。每一项都应单独提交、单独验证，遵循“不削弱必要检测能力”的约束。

### Phase 0（当天，止血：容量与采集恢复）

**S0-1 File 采集降噪（最大收益）**
- 在 `excluded_paths` 增补：`D:\AEGIRN-data\cargo-home`、`rustup-home`、`temp`；`D:\AEGIRN-cargo-cache-*`、`src-tauri-target`、`\backend\target\`；`%LOCALAPPDATA%\Programs\Python`、常见浏览器/IM/办公/游戏缓存根（Edge/Chrome/Doubao/WeChat/WPS/Steam 等按实际名单）；对不可枚举的用户应用目录，改为 **Open 仅对白名单高价值目录（System32 之外的启动项/下载/临时/用户文档/可执行落地目录等）持久化**，或直接不落 Open（仅保留 Create/Delete/Rename）。
- 验收：运行 10 分钟 `file` 事件速率相对基线（≈25k 条/min）下降 ≥90%；`rename/delete/create` 计数不下降；`suspicious_file_drop`/`large_file_write` 测试用例仍通过；`net`/`dns`/`proc` 检测结果无变化。

**S0-2 修复证据永久豁免与证据索引**
- 修改 `retention.rs` 普通事件豁免条件：仅豁免“仍存在对应告警事件（1 天保留期内）或被 `EvidencePinSet` 固定”的事件，删除/修正 `NOT EXISTS evidence_id_map` 的永久语义；增加证据 GC：告警删除后级联清理 ref_v2/index，周期清理 `evidence_id_map` 中无引用条目。
- 暂停/移除无消费者的 `alert_evidence_index` 写入（或转为诊断按需重建）；证据引用上限从 512 降至 64（与载荷截断一致）。
- 验收：48 小时内（跨过 1 小时保留 + 1 天重要保留）数据库体积在低写入下不再因旧证据单调增长；`alert_evidence_index` 行数 ≤ 告警数 × 64；`evidence_id_map` 无孤儿（`NOT EXISTS ref_v2` = 0）；告警详情证据返回与 `source_event_ids_total` 一致。

**S0-3 WAL/容量稳定性修复**
- 应用 WAL：`total_quota_bytes` 至少留 2 个满段余量（如 192 MiB）或回收周期从 30s 降到 5s；在 `check_space` 拒绝前触发一次同步回收；`stage_with_retry` 区分“可回收的配额满”与真正 IO 错误，避免无限重试阻塞调度器。
- 容量保护：在 Protect 态下确认 `write_batch` 返回的 0 行仍推进 WAL ack（当前代码路径会 ack，但需压测验证 WAL 段确实可回收）；并在进入 Protect 时输出一次明确诊断/健康状态到 API。
- 验收：压测 1 小时（模拟 5 万事件/分钟）无 `wal stage failed E_DATABASE`；`Protect` 触发/退出有明确指标；WAL 目录占用稳定在 ≤ 配额 80%。

**S0-4 告警风暴治理（不削弱真实检测）**
- 规则层：阈值规则改为“状态机边沿触发/窗口去重”——窗口内首次越阈值产出一个 hit，同一主体+规则在窗口内只产出一次（或按聚合周期重置），不再每条事件重复 hit 与携带 512 条证据。
- 采集层/规则层：对 `127.0.0.1`/环回、本机代理虚拟网卡（如 `198.18.0.0/15`）、常见私网/网关 DNS 流量做“仅聚合不触发阈值告警”或提高阈值/置信度；`net.high_conn_rate` 与 `net.suspicious_combo` 默认风险级别/去重策略与真实外联行为绑定（如仅计 outbound connect，不把 inbound accept 计入高连接率）。
- 验收：在相同工作负载下 30 分钟告警量由 ~2,800 条降至 ≤ 200 条（≥90% 降幅），同时 `net.high_conn_rate`/`suspicious_combo` 合成测试用例仍能触发；单条告警 `triggers` 均值从 3,000+ 降到 ≤ 聚合周期内真实越限次数（<100）。

### Phase 1（本周：写放大与查询性能）

**S1-1 索引治理（至少删 2 个）**
- 先 `EXPLAIN QUERY PLAN` 核对 `idx_dedup`（几乎全 NULL/仅 alert）、`idx_correlation`（550 基数）无核心查询依赖 → 删除或改 partial index（`WHERE event_type='alert'`）；评估 `idx_severity_time`、`idx_source_time`、`idx_device_event_time`（单设备）。
- 预期 `security_event` 索引空间 554 MB → ≤ 350 MB，每行索引写从 9 降到 5~6，批写延迟下降 ≥30%。
- 验收：典型 7 天 keyset 分页与按类型/进程/严重度过滤 `EXPLAIN` 仍走索引；`batch persisted elapsed_ms` P95 ≤ 100ms（当前样本 254ms）。

**S1-2 Payload 裁剪**
- File Open 摘要不再写 `raw_path`（或仅异常时写）、移除 null 字段/空数组、`collector` 元数据精简为必要字段；告警载荷保持 `source_event_ids`（上限 64）+ 聚合摘要。
- 验收：file payload 平均 852 B → ≤ 600 B；告警平均 3.0 KB → ≤ 2 KB；检测/关联字段（path、process_instance_id、operation、open_summary、risk_tags、evidence 关键字段）零缺失。

**S1-3 证据读取与服务端统计优化**
- `alert_evidence_ids` 改批量 `WHERE pin_id IN (...)` 或 JOIN；`risk_stats` 等统计改为预聚合（复用 `system_ingest_stat` 或 1 分钟物化桶表）或只允许 ≤24h 窗口 + 缓存；`process_bundle` 串行子查询并行化。
- 验收：告警详情接口 P95 ≤ 200ms（当前 N+1 最坏 512 次查询）；统计接口在 7 天窗口内 P95 ≤ 500ms 且不再 408 超时。

**S1-4 保留吞吐与观测**
- 将普通事件删除从“每 5 分钟一轮”改为持续小批/更高轮次上限，或按类型分队列（file 优先）；`system_ingest_stat` 接入或删除空表；确保重启补种覆盖 1 天告警保留（或按 48h 窗口分页补种直到完整）。
- 验收：在 20k 事件/分钟写入下，1 小时保留稳态 DB 大小 ≤ 150 MB（当前 28 分钟 1.71 GB）；`retention cycle done` 每轮均能追平过期量（`deleted` 后剩余过期行=0）；重启后 `evidence_exempt_truncated=0`。

### Phase 2（后续：安全与架构债）

- **S2-1 令牌与权限**：`service.env` ACL 收紧至 SYSTEM/Admins；桌面 UI 令牌获取走受限通道或引入用户级认证；启用真实账户（`identity_user`）/RBAC 或明确单用户威胁模型文档化。
- **S2-2 审计落库**：实现 `audit` crate 或 API 审计写库（只增不删，独立保留策略），覆盖登录/处置（kill/quarantine/firewall/trust）操作。
- **S2-3 配置与 schema 收敛**：`default.json` 补 `isolation` 或从模板生成激活配置；移除 `security_alert`/旧事件表/空 crate/方言遗留分支（需评估 API 与迁移兼容性）；`collection.*` 与 `isolation.*` 统一。
- **S2-4 日志降噪**：批量提交日志降为 DEBUG 或按分钟汇总；WARN 限流；避免 15 MB/28min。
- **S2-5 清理历史残留（需负责人确认后执行）**：`AEGIRN-data/temp/rehearsal` 507 MB、C 盘 Temp\aegirn* 501 MB、C 盘 AppData\Local\AEGIRN 7.6 MB、旧 exe/备份 SQL/旧工具链等（本轮只读，未执行任何删除）。

### 验收指标总表

| 指标 | 现状（实测） | 目标 |
|---|---|---|
| DB 稳态体积（1h 保留，常规办公负载） | 1.71 GB / 28 min（触发 Protect） | ≤ 150 MB，24h 无 Protect 触发 |
| 事件写入速率 | ~30k 条/min（峰值） | ≤ 3k 条/min（降噪后） |
| File 事件占比 | 84.1% | ≤ 30%（仅保留 Create/Delete/Rename + 必要 Open 摘要） |
| 批提交 P95 | 样本 254 ms（慢语句 243 条/28min） | ≤ 100 ms；0 条 slow statement |
| 告警量（30 min） | ~2,900 条，89.5% 来自 2 条 net 规则 | ≤ 200 条，真实高风险告警不丢失 |
| 单告警证据 pin 数 | 平均 394 / 最大 512 | ≤ 64（与载荷截断一致） |
| WAL stage 失败 | 22:45 起持续出现 | 0 次；WAL 目录 ≤ 配额 80% |
| 证据表孤儿/残留 | 无清理机制 | 48h 后 `evidence_id_map` 孤儿=0 |
| 证据详情 API P95 | 最坏 512 次点查（未压测） | ≤ 200 ms |
| 审计落库 | 0 行（仅日志） | 关键操作 100% 落库 |
| 长稳 24h | 尚未验证 | RSS 无单调增长、句柄/线程稳定 |
| 磁盘：项目+缓存+运行数据 | ≈ 22 GB | 数据目录 ≤ 1.5 GB 稳态；残留清理另行确认 |

---

## 12. 最终回答（对应任务书问题）

### 12.1 AEGIRN 在 C 盘实际占用了多少空间？
- **AEGIRN 专属**：约 **680 MB**（`AppData\Local\com.aegirn.desktop` 171 MB + `Temp\aegirn*` 501 MB + `AppData\Local\AEGIRN` 7.6 MB + `ProgramData\AEGIRN Security` ~1 KB）。
- **AEGIRN 开发构建使用的共享工具缓存**：约 **4.6 GB**（`.cargo` 1.1 GB、`.rustup` 2.1 GB、`npm-cache` 1.5 GB、`pnpm-cache` 142 MB、`tauri` 125 MB）。
- **C 盘关联合计：约 5.3 GB**（其中 ~5.0 GB 是共享缓存/残留，非 AEGIRN 运行时必需）。

### 12.2 在 D 盘实际占用了多少空间？
- `D:\AEGIRN` **9.3 GB**（其中 `backend/target` 8.95 GB：debug 8.1 GB + release 847 MB；`frontend/node_modules` 401 MB；`.git` 13 MB）
- `D:\AEGIRN-cargo-cache-b903aac11dca` **1.8 GB**
- `D:\AEGIRN-data` **5.6 GB**（runtime 1.8 GB 含 1.71 GB DB；rustup-home 2.1 GB；cargo-home 1.3 GB；temp 517 MB；npm-cache 26 MB）
- **D 盘合计：约 16.7 GB**

### 12.3 全项目及相关缓存、运行数据总共占用多少空间？
- **约 22.0 GB**（D 盘 ≈16.7 GB + C 盘关联 ≈5.3 GB）。
- 其中：可再生成缓存/构建产物 ≈ **19 GB**；必要运行数据 ≈ **1.8 GB**（数据库为异常膨胀后的 1.71 GB，非合理基准）；历史残留/测试临时 ≈ **1.1 GB**。

### 12.4 哪些属于必要数据、可再生成缓存、历史残留？
- **必要**：运行中的服务二进制 `backend/target/release/aegirn-service.exe`（16 MB）、`backend/config.json` 与 `frontend/dist`、`D:\AEGIRN-data\runtime\var\aegirn.db` 中的有效 1 小时数据、SQLite `-wal/-shm`、应用 WAL 当前段、日志、`device.id`、`ProgramData\AEGIRN Security\service.env`、WebView2 客户端数据（可重建但运行期需要）。**保留期内的 `security_alert`/`identity_user`/`device_registry`/`audit_log` 语义数据受保护（当前为空/无实现）。**
- **可再生成**：`backend/target`（debug/release 除 exe）、`D:\AEGIRN-cargo-cache-...`、`frontend/node_modules`、`D:\AEGIRN-data\cargo-home`、`rustup-home`、C 盘 `.cargo`/`.rustup`（含重复工具链与旧 1.95.0）、C 盘与 D 盘 npm/pnpm/tauri 缓存。
- **历史残留**：`D:\AEGIRN-data\temp\rehearsal`（507 MB 演练 DB）与 `.tmp*` 测试库、旧版本 exe（30 MB）、`db-backup` SQL（16 MB）、旧容量演练 DB（4.8 MB）、`C:\Users\anysg\AppData\Local\Temp\aegirn*`（501 MB）、`C:\Users\anysg\AppData\Local\AEGIRN`（7.6 MB）、`D:\AEGIRN-data\npm-cache`（26 MB，与 C 盘重复）。

### 12.5 是否存在不必要的 C 盘写入？
- **运行期不存在**（服务数据根已指向 D 盘，日志/WAL/DB 均写 D 盘；C 盘仅 `service.env` 与 WebView2 客户端数据）。
- **开发/构建/测试期存在**：`%TEMP%\aegirn-*` 累计 501 MB 历史测试输出、迁移前 `AppData\Local\AEGIRN` 7.6 MB、C 盘旧 `.cargo`/`.rustup` 与 D 盘重复（3.1 GB）及 `npm-cache` 重复（D 盘 26 MB）。这些属于开发/测试遗留而非服务运行时写入；本轮只读，未做任何清理。

---

## 13. 盘点限制与未验证项

- 本轮严格遵守只读约束：未运行测试、未构建、未执行 cargo clean、未清理数据库/文件、未 VACUUM、未修改 Git。
- 因当前服务正处于 Protect/WAL 配额失败态，**1 小时保留首次真实删除、删除吞吐、incremental vacuum 回收效果**尚无法观察，标记为【尚未验证】；`retention` 删除速率上限对 1 小时高写入的追平能力也属【尚未验证】。
- API 统计查询在 7 天窗口的真实超时率、证据详情接口 P95、长稳 24h 的 RSS/句柄曲线、重启演练均未执行，标记【尚未验证/设计建议】。
- 本报告新增的唯一文件为本文件；SQLite 只读查询通过 Python `mode=ro` 进行，未创建持久对象。采样期间数据库大小、行数持续变化，引用数值已标注采样时点。
