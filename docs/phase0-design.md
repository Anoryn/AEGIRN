# Unified Security Platform (USP) — 阶段 0 设计文档

> 版本：v0.1（设计草案，待确认）
> 日期：2026-12-10
> 状态：**设计已确认，作为第一版正式架构基线**。六项决策（D1/D2/D3/R1/R2/R3）于 2026-12-10 获用户确认，已进入阶段 1（基础工程）。
> 适用范围：第一版仅 Windows 本机单机部署。所有监控/响应能力仅用于用户拥有或明确授权的设备。

---

## 0. 架构决策基线（2026-12-10 正式确认）

以下六项决策构成第一版**正式架构基线**，未经用户明确确认不得变更。完整决策记录见 `docs/adr/0001-phase1-architecture-baseline.md`。

| # | 决策 | 已确认的基线方案 | 理由 | 落地约束 |
|---|------|------------------|------|----------|
| D1 | 核心服务的运行形态 | Rust 核心编译为 **Windows 服务**常驻运行；Tauri 桌面端为独立进程；Axum API **仅监听 `127.0.0.1`**，使用安装期生成的**高熵随机令牌**认证，令牌由 **Windows DPAPI** 保护；实施请求权限校验、超时、审计与安全 IPC | 满足"一个本机核心服务 + 一个桌面控制台"；采集不随控制台关闭而停止 | 安装程序需注册服务；IPC 需要令牌分发与访问控制 |
| D2 | 事件流水线的落盘边界 | **只有 `storage` crate 持有 SQLx 连接池**；其他模块通过统一 Storage API / Repository 操作数据；采集器与检测引擎**不得直接访问数据库**；告警必须作为标准事件进入统一流水线 | 落实"采集器不直接写数据库"和"所有事件走统一流水线" | 必须实现 DB 不可用、队列满载、重试、背压与数据丢失统计 |
| D3 | 进程实例标识 | 使用 `instance_id = UUIDv4`，进程创建时生成；PID 仅作辅助属性；**父子进程关联必须使用进程实例标识**；考虑进程事件丢失与服务重启场景 | PID 会被系统复用，仅靠 PID 关联历史事件会产生错误归因 | 采集器输出、关联引擎、DB _schema 均须携带实例标识 |
| R1 | 抓包后端 | V1 **只实现 WFP 流级网络元数据与 DNS 监控**；不引入 Npcap，不开发自有网络驱动；完整数据包捕获不列入 MVP，未来作为可选采集后端独立评估 | 与"不写内核驱动"约束一致 | 抓包 UI 必须标注未启用，不伪造抓包结果 |
| R2 | MySQL 分发 | 确认使用 **MySQL 8.4 LTS**；发布前**必须核验官方再分发许可**；无法确认合规性则安装程序改为引导用户下载官方安装包，不擅自捆绑分发 | 规避再分发法律风险 | 安装程序需实现"引导下载"降级路径 |
| R3 | 主动网络阻断 | V1 **不实现主动阻断**；只建立策略接口、数据模型与审计接口；UI 明确显示该能力尚未启用，**不允许模拟实际阻断结果** | 阻断需 WFP callout 驱动，超出 V1 范围 | 接口存在但标记 `not_implemented`，审计仅记录策略变更 |

**目录结构补充确认**：新增 `backend/crates/app` 作为 Windows 服务入口，`backend/crates/app-common` 作为共享错误类型与基础类型模块。

---

## 1. 第一版完整模块清单

按五层划分，共 **36 个一级模块**。

### L1 桌面应用层（前端 + Tauri Shell）
| 编号 | 模块 | 所属层 |
|------|------|--------|
| M01 | App Shell / 导航 / 主题 | frontend + src-tauri |
| M02 | Dashboard（Overview / System Health） | frontend |
| M03 | 进程监控页 | frontend |
| M04 | 文件监控页 / 文件事件页 | frontend |
| M05 | 网络监控页 / 网络活动可视化 | frontend |
| M06 | DNS 查询页 | frontend |
| M07 | 系统事件页 | frontend |
| M08 | 告警中心（Alerts） | frontend |
| M09 | 事件管理（Incidents / Investigation） | frontend |
| M10 | 审计页（Audit） | frontend |
| M11 | 工具与集成页（Tools / Integrations） | frontend |
| M12 | 策略页（采集 / 检测规则 / 保留） | frontend |
| M13 | 设置页（数据库 / 服务 / 存储 / 备份 / 系统） | frontend |
| M14 | 共享 UI 组件库与 API 客户端 | frontend |
| M15 | Tauri IPC 桥接层 | src-tauri |

### L2 Rust 核心层（backend/crates）
| 编号 | 模块（crate） | 说明 |
|------|--------------|------|
| M16 | `app-core` | 服务生命周期、模块注册、定时任务、优雅关闭 |
| M17 | `app-api` | Axum 路由、DTO、鉴权中间件、请求校验、Tauri 命令适配 |
| M18 | `auth` | 本地用户、会话令牌、权限/能力检查、高风险操作二次确认 |
| M19 | `config` | 配置模型、文件加载、热更新通知、配置审计 |
| M20 | `collector-core` | Collector trait、采集调度、采集状态上报、采集策略执行 |
| M21 | `collector-windows` | Windows 各数据源采集实现（见第 8 节） |
| M22 | `event-model` | 统一事件结构、类型枚举、Schema 版本、载荷定义 |
| M23 | `event-pipeline` | 有界队列、过滤、标准化、去重、批量写入、丢弃统计 |
| M24 | `correlation` | 关联键生成、事件分组、时间线构建 |
| M25 | `detection` | 规则引擎、条件求值、告警生成、冷却窗口 |
| M26 | `response` | 受控响应动作接口（终止进程 / 隔离文件 / 恢复），含授权与审计 |
| M27 | `storage` | SQLx 连接池、仓储实现、迁移执行、保留/清理策略、批量插入 |
| M28 | `plugin-runtime` | Wasmtime 沙箱、独立进程插件、能力清单、调用审计 |
| M29 | `audit` | 操作审计写入、审计策略、不可抵赖字段 |
| M30 | `diagnostics` | 健康检查、运行指标、日志、诊断报告 |

### L3 Windows 集成层（归属 collector-windows，接口独立）
| 编号 | 模块 |
|------|------|
| M31 | ETW 采集适配器 |
| M32 | Windows Event Log 适配器 |
| M33 | WFP / 网络连接适配器 |
| M34 | Win32 API 适配器（系统信息 / 进程 / 签名 / 哈希） |
| M35 | 文件系统通知适配器（ReadDirectoryChangesW） |

### L4 数据与存储层
| 编号 | 模块 |
|------|------|
| M36 | MySQL 8.4 数据库 + 本地文件存储（pcap / 隔离区 / 证据 / 日志 / 备份） |

> L3 五个适配器是 `collector-windows` 的内部子模块，通过 trait 与上层解耦，未来 Linux/macOS 可在 `collector-core` 下新增平行 crate，不改 L2 以上代码。

---

## 2. 每个模块的职责与边界

### 2.1 职责定义

| 模块 | 职责 | 明确不做（边界） |
|------|------|------------------|
| `app-core` | 启动/关闭编排、依赖注入、后台任务生命周期 | 不含业务逻辑；不直接访问 DB |
| `app-api` | HTTP 路由、DTO 转换、输入校验、统一错误码、分页封装 | 不含业务规则；不拼接 SQL |
| `auth` | 身份认证、会话、RBAC、高风险操作授权 | 不存储业务数据；不自行写 HTTP |
| `config` | 配置读取/校验/变更通知 | 不执行配置对应的动作（由订阅方执行） |
| `collector-core` | 定义 Collector trait、调度、上报采集健康度 | 不实现具体采集；不写 DB |
| `collector-windows` | 调用 Windows API 产出标准事件并投递到流水线 | **不写 DB、不做检测、不做告警** |
| `event-model` | 纯数据结构与枚举，无 I/O | 不含任何行为逻辑 |
| `event-pipeline` | 队列、过滤、标准化、去重、批量落盘调度 | 不解析 Windows 结构；不做规则判断 |
| `correlation` | 按 correlation_id / 进程实例 / 时间窗关联事件 | 不产生告警 |
| `detection` | 规则匹配、生成 Alert 事件 | 不直接操作设备（不 kill/隔离） |
| `response` | 执行已授权的响应动作，结果写回审计 | 不自行决定触发条件（由告警/用户触发） |
| `storage` | 唯一 DB 访问点、迁移、批量插入、查询仓储、保留策略 | 不解释业务语义；不主动采集 |
| `plugin-runtime` | 隔离执行第三方插件，能力受限 | 默认不授予 DB / 系统全部权限 |
| `audit` | 记录"谁在何时对什么做了什么、结果如何" | 不判断权限（由 auth 判断） |
| `diagnostics` | 健康检查、指标暴露、日志检索 | 不修改系统状态 |

### 2.2 三条不可逾越的边界规则

1. **采集 → 事件流水线 → 存储** 单向流动。采集器只持有 `EventSender`（`tokio::sync::mpsc::Sender<UnifiedEvent>` 的封装），无法获得存储句柄。
2. **前端 → app-api → storage** 单向流动。前端仅通过 HTTP/IPC 调用，Tauri 配置中不开放任意文件系统/SQL 能力。
3. **检测 → 告警事件 → 流水线**（而非检测直写告警表）。告警作为一种 `event_type = alert` 的事件回流，保证审计与时间线完整。

---

## 3. 模块依赖关系图

依赖方向：**上层依赖下层的 trait/接口，不依赖下层的具体实现**。以下为 Mermaid 表达，可直接粘贴到支持 Mermaid 的 Markdown 渲染器。

```mermaid
flowchart TB
    subgraph UI["L1 桌面应用层"]
        FE["React + Ant Design + ECharts"]
        TA["Tauri 2 Shell"]
        FE --> TA
    end

    subgraph CORE["L2 Rust 核心层"]
        API["app-api"]
        AC["app-core"]
        AUTH["auth"]
        CFG["config"]
        CC["collector-core"]
        EM["event-model"]
        EP["event-pipeline"]
        COR["correlation"]
        DET["detection"]
        RESP["response"]
        ST["storage"]
        PL["plugin-runtime"]
        AUD["audit"]
        DIAG["diagnostics"]
    end

    subgraph WIN["L3 Windows 集成层"]
        CW["collector-windows"]
        ETW["ETW"]
        EVL["Event Log"]
        WFP["WFP / Win32"]
        FS["Filesystem Notify"]
    end

    subgraph DATA["L4 数据与存储"]
        DB[("MySQL 8.4")]
        FS2[("本地文件存储")]
    end

    TA -->|"HTTP 127.0.0.1 + token"| API
    API --> AUTH
    API --> AC
    API --> ST
    API --> RESP
    API --> DIAG
    AC --> CFG
    AC --> CC
    AC --> EP
    AC --> DET
    AUTH --> AUD
    RESP --> AUD
    PL --> AUD

    CC --> EM
    CW -.实现.-> CC
    CW --> ETW
    CW --> EVL
    CW --> WFP
    CW --> FS
    CW -->|"EventSender"| EP

    EP --> EM
    EP --> COR
    COR --> DET
    DET -->|"alert 事件"| EP
    EP -->|"批量写入 (唯一入口)"| ST
    ST --> DB
    ST --> FS2
    PL --> API
    DIAG --> EP
```

**关键依赖说明**：
- `detection` 产生告警后**回流到 `event-pipeline`**，形成受控闭环，而不是旁路写库。
- `collector-windows` 与 `collector-core` 之间是 trait 依赖，编译期可替换。
- `storage` 是唯一访问 MySQL 的 crate，其他 crate 在 Cargo.toml 中不引入 `sqlx`。

---

## 4. 完整项目目录结构

在原始建议结构基础上补充了具体文件与职责说明。**调整点**：新增 `backend/crates/app/src/main.rs`（Windows 服务入口）与 `backend/crates/app-common`（共享错误/类型），原因是需要一个独立的服务二进制入口，并避免各 crate 重复定义错误类型。

```text
unified-security-platform/
├── README.md
├── docs/
│   ├── phase0-design.md              # 本文档
│   ├── architecture.md               # 阶段1补全：详细架构
│   ├── database-schema.md
│   ├── api-contract.md
│   ├── windows-collection.md
│   └── testing-guide.md
├── frontend/
│   ├── package.json
│   ├── vite.config.ts
│   ├── tsconfig.json
│   ├── index.html
│   └── src/
│       ├── app/                      # App 根、Provider、主题
│       ├── routes/                   # 路由定义
│       ├── layouts/                  # MainLayout / BlankLayout
│       ├── components/               # 通用组件
│       │   ├── severity-tag.tsx
│       │   ├── status-tag.tsx
│       │   ├── event-table.tsx
│       │   ├── filter-bar.tsx
│       │   └── empty-state.tsx
│       ├── features/
│       │   ├── dashboard/
│       │   ├── processes/
│       │   ├── files/
│       │   ├── network/
│       │   ├── dns/
│       │   ├── system-events/
│       │   ├── alerts/
│       │   ├── incidents/
│       │   ├── investigation/
│       │   ├── audit/
│       │   ├── tools/
│       │   ├── policies/
│       │   └── settings/
│       ├── services/                 # 类型化 API 客户端
│       │   ├── http.ts
│       │   ├── events.ts
│       │   └── system.ts
│       ├── hooks/
│       └── types/                    # 与后端 DTO 对应的 TS 类型
├── src-tauri/
│   ├── Cargo.toml
│   ├── build.rs
│   ├── tauri.conf.json
│   ├── capabilities/
│   │   └── default.json              # 最小权限能力声明
│   ├── icons/
│   └── src/
│       ├── main.rs
│       ├── lib.rs
│       ├── commands.rs               # Tauri invoke 命令
│       └── client.rs                 # 调用本地核心服务
├── backend/
│   ├── Cargo.toml                    # Workspace 根
│   ├── crates/
│   │   ├── app/                      # 新增：Windows 服务二进制入口
│   │   ├── app-common/               # 新增：错误类型/共享常量
│   │   ├── app-core/
│   │   ├── app-api/
│   │   ├── auth/
│   │   ├── config/
│   │   ├── collector-core/
│   │   ├── collector-windows/
│   │   │   └── src/
│   │   │       ├── system.rs
│   │   │       ├── process.rs
│   │   │       ├── file.rs
│   │   │       ├── network.rs
│   │   │       ├── dns.rs
│   │   │       └── etw/
│   │   ├── event-model/
│   │   ├── event-pipeline/
│   │   ├── correlation/
│   │   ├── detection/
│   │   ├── response/
│   │   ├── storage/
│   │   ├── plugin-runtime/
│   │   ├── audit/
│   │   └── diagnostics/
│   ├── migrations/                   # SQLx 迁移文件
│   │   └── 0001_init.sql ...
│   └── tests/                        # 集成测试
├── installer/
│   ├── src/                          # WiX / MSI 工程
│   ├── scripts/                      # MySQL 安装、DB 初始化、服务注册
│   └── resources/
├── scripts/                          # 开发辅助脚本
├── resources/                        # 图标、规则模板
└── tests/e2e/                        # Playwright 测试
```

> **目录调整说明**：原始结构未包含"核心服务二进制"和"共享错误类型"的落点，故新增 `crates/app` 与 `crates/app-common`。其余结构保持原建议。

---

## 5. 核心技术栈及具体用途

| 技术 | 层次 | 具体用途 | 第一版深度 |
|------|------|----------|-----------|
| Rust 2021 | 后端 | 唯一核心业务语言；服务、采集、检测、存储 | 全部模块 |
| Tokio | 后端 | 异步运行时、有界队列、定时任务、优雅关闭 | 多 worker 线程 |
| Axum | 后端 | 核心服务本地 HTTP API（127.0.0.1） | 完整 REST 接口 |
| Serde / serde_json | 全栈 | DTO、配置、事件 payload 序列化 | 全量使用 |
| SQLx | 后端 | 编译期检查查询、迁移、批量插入、连接池 | MySQL 8.4 |
| Tracing | 后端 | 结构化日志、Span 关联、诊断 | 全模块埋点 |
| windows-rs | 后端 | Win32 API、ETW、Event Log、WFP、WinVerifyTrust | Windows 专属 crate |
| Tauri 2 | 桌面 | 桌面壳、系统托盘、安全 IPC | 生产构建 |
| React 18 + TypeScript | 前端 | UI 实现 | 全页面 |
| Vite | 前端 | 开发服务器与构建 | 生产构建 |
| Ant Design 5 | 前端 | 表格、表单、筛选器、状态标签、暗色主题 | 统一组件规范 |
| ECharts | 前端 | 趋势图、网络拓扑、仪表盘 | 5 类图表 |
| Wasmtime | 插件 | WASM 插件沙箱 | 接口 + 最小可运行示例 |
| 独立进程 | 插件 | 第三方工具集成 | 进程隔离 + 能力清单 |
| Cargo Test | 测试 | 单元测试、集成测试 | 全 crate |
| Playwright | 测试 | 前端 E2E 与页面真实接口联调 | 关键路径 |
| MySQL 8.4 LTS (InnoDB) | 数据 | 全部结构化数据 | 仅本机监听 |

**明确不引入**：Go、Python/C#/C/C++（核心业务）、PostgreSQL/SQLite/ClickHouse、Kafka/RabbitMQ、Kubernetes。

---

## 6. 数据库初步表结构规划

### 6.1 数据域划分

| 域 | 表 | 特征 |
|----|-----|------|
| `system_*` | `system_setting`、`system_health_sample`、`system_migration_meta`、`system_ingest_stat` | 配置与运行指标 |
| `device_*` | `device_registry` | 设备身份 |
| `identity_*` | `identity_user`、`identity_role`、`identity_user_role`、`identity_session` | 本地身份与权限 |
| `process_*` | `process_instance`、`process_snapshot` | 进程实例（UUID 主键） |
| `file_*` | `file_event`、`file_monitor_policy`、`file_quarantine`、`file_scan_task` | 文件事件与策略 |
| `network_*` | `network_connection`、`network_dns_event`、`network_flow_stat`、`network_capture_task`、`network_capture_index` | 网络元数据；抓包文件只存路径 |
| `api_*` | `api_event` | 系统 API 行为事件 |
| `security_*` | `security_event`、`security_alert`、`security_incident`、`security_detection_rule`、`security_correlation`、`security_evidence` | 高频事件与 SOC 对象 |
| `audit_*` | `audit_log` | 追加写，不更新 |
| `plugin_*` | `plugin_registry`、`plugin_permission`、`plugin_execution_log` | 插件元数据 |

### 6.2 关键表结构（初稿）

#### `device_registry`
```sql
device_id        CHAR(36) PRIMARY KEY,       -- UUID
hostname         VARCHAR(255) NOT NULL,
os_name          VARCHAR(64),
os_version       VARCHAR(64),
os_build         VARCHAR(64),
architecture     VARCHAR(32),
cpu_model        VARCHAR(255),
cpu_cores        SMALLINT,
memory_total     BIGINT,
machine_guid     VARCHAR(128),
first_seen       DATETIME(6) NOT NULL,
last_seen        DATETIME(6) NOT NULL,
schema_version   SMALLINT NOT NULL DEFAULT 1,
INDEX idx_last_seen (last_seen)
```

#### `identity_user`
```sql
user_id          CHAR(36) PRIMARY KEY,
username         VARCHAR(64) NOT NULL UNIQUE,
display_name     VARCHAR(128),
password_hash    VARCHAR(255) NOT NULL,      -- Argon2id
status           TINYINT NOT NULL DEFAULT 1,
failed_attempts  INT NOT NULL DEFAULT 0,
locked_until     DATETIME(6) NULL,
created_at       DATETIME(6) NOT NULL,
last_login_at    DATETIME(6) NULL
```

#### `process_instance`（PID 复用问题的核心表）
```sql
instance_id      CHAR(36) PRIMARY KEY,       -- UUIDv4，由采集器生成
device_id        CHAR(36) NOT NULL,
pid              INT UNSIGNED NOT NULL,
parent_instance_id CHAR(36) NULL,
parent_pid       INT UNSIGNED NULL,
process_name     VARCHAR(255) NOT NULL,
image_path       VARCHAR(1024),
command_line     TEXT,                       -- 受隐私策略控制，可脱敏
user_name        VARCHAR(255),
signer           VARCHAR(512),
signature_status TINYINT NOT NULL DEFAULT 0,
file_hash        CHAR(64),
create_time      DATETIME(6) NOT NULL,
exit_time        DATETIME(6) NULL,
INDEX idx_pid_time (device_id, pid, create_time),
INDEX idx_parent (parent_instance_id),
INDEX idx_hash (file_hash)
```

#### `security_event`（高频事件主表）
```sql
event_id         CHAR(36) NOT NULL,
device_id        CHAR(36) NOT NULL,
event_type       VARCHAR(32) NOT NULL,
event_time       DATETIME(6) NOT NULL,
ingest_time      DATETIME(6) NOT NULL,
source           VARCHAR(64) NOT NULL,
process_instance_id CHAR(36) NULL,
severity         TINYINT NOT NULL,
correlation_id   CHAR(36) NULL,
schema_version   SMALLINT NOT NULL,
payload          JSON NOT NULL,
dedup_key        VARCHAR(128) NULL,
PRIMARY KEY (event_id, event_time),           -- 复合主键满足 MySQL 分区约束
INDEX idx_type_time (event_type, event_time),
INDEX idx_severity_time (severity, event_time),
INDEX idx_correlation (correlation_id, event_time),
INDEX idx_process (process_instance_id, event_time),
INDEX idx_dedup (dedup_key, event_time)
PARTITION BY RANGE COLUMNS(event_time) (...)  -- 按月分区，保留期滚动删分区
```

#### `security_alert`
```sql
alert_id         CHAR(36) PRIMARY KEY,
rule_id          CHAR(36) NOT NULL,
severity         TINYINT NOT NULL,
status           TINYINT NOT NULL DEFAULT 0,  -- 0新 1已确认 2已解决 3已关闭
title            VARCHAR(255) NOT NULL,
description      TEXT,
device_id        CHAR(36) NOT NULL,
correlation_id   CHAR(36) NULL,
trigger_event_id CHAR(36) NOT NULL,
evidence_json    JSON,
note             TEXT,
created_at       DATETIME(6) NOT NULL,
ack_by           CHAR(36) NULL,
ack_at           DATETIME(6) NULL,
resolved_at      DATETIME(6) NULL,
INDEX idx_status_time (status, created_at),
INDEX idx_severity_time (severity, created_at)
```

#### `file_quarantine`
```sql
quarantine_id    CHAR(36) PRIMARY KEY,
original_path    VARCHAR(2048) NOT NULL,
quarantine_path  VARCHAR(2048) NOT NULL,
sha256           CHAR(64) NOT NULL,
size_bytes       BIGINT NOT NULL,
reason           VARCHAR(512),
status           TINYINT NOT NULL DEFAULT 1,  -- 1隔离中 2已恢复
operator_id      CHAR(36) NOT NULL,
created_at       DATETIME(6) NOT NULL,
restored_at      DATETIME(6) NULL
```

#### `network_capture_task`
```sql
task_id          CHAR(36) PRIMARY KEY,
device_id        CHAR(36) NOT NULL,
trigger_type     TINYINT NOT NULL,           -- 1手动 2规则自动
policy_json      JSON NOT NULL,
output_path      VARCHAR(2048),
max_duration_sec INT NOT NULL,
max_size_bytes   BIGINT NOT NULL,
disk_quota_bytes BIGINT NOT NULL,
retention_days   INT NOT NULL,
status           TINYINT NOT NULL,
started_at       DATETIME(6),
stopped_at       DATETIME(6),
sha256           CHAR(64),
requested_by     CHAR(36) NOT NULL
```

#### `audit_log`
```sql
audit_id         BIGINT AUTO_INCREMENT PRIMARY KEY,
actor_type       VARCHAR(32) NOT NULL,
actor_id         CHAR(36) NOT NULL,
actor_name       VARCHAR(128),
action           VARCHAR(128) NOT NULL,
target_type      VARCHAR(64),
target_id        VARCHAR(128),
result           TINYINT NOT NULL,
detail_json      JSON,
client_addr      VARCHAR(64),
created_at       DATETIME(6) NOT NULL,
INDEX idx_created (created_at),
INDEX idx_actor_action (actor_id, action, created_at)
```

### 6.3 数据库通用设计原则

1. **不使用外键约束**：所有关联通过逻辑 ID + 索引维护，便于分区与批量写入。
2. **高频与低频分离**：`security_event` 按月分区，业务表不分区；保留策略通过删分区实现。
3. **批量插入**：流水线按 500 条或 200ms 触发 `sqlx::QueryBuilder` 批量写。
4. **大文件不入库**：抓包、隔离文件、证据仅存路径 + SHA256 + 大小 + 元数据。
5. **应用账户**：创建 `usp_app` 账户，仅授予 USP 库 DML/DDL(迁移期) 权限，**禁止使用 root 运行**。
6. **凭据保护**：密码保存在安装期生成的文件中，ACL 仅限 SYSTEM 与管理员；不写入源码或日志。
7. **迁移**：SQLx migrate，版本化、可回滚校验；升级前自动备份。

---

## 7. 统一事件数据结构

### 7.1 结构定义（接口草案，阶段 1 落地）

```rust
// backend/crates/event-model/src/lib.rs（设计草案）
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Process, File, Network, Dns, System, Api, Security, Alert, Audit,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Info, Low, Medium, High, Critical }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedEvent {
    pub event_id: Uuid,
    pub device_id: Uuid,
    pub event_type: EventType,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub source: String,                    // 如 "etw.kernel_process"
    pub process_instance_id: Option<Uuid>,
    pub severity: Severity,
    pub correlation_id: Option<Uuid>,
    pub schema_version: u16,
    pub payload: serde_json::Value,        // 按 event_type 对应子结构
}
```

### 7.2 Payload 子结构约定

| event_type | payload 关键字段 |
|-----------|------------------|
| `process` | `pid`、`parent_pid`、`image_path`、`command_line`、`user`、`signature_status`、`sha256`、`action`(start/exit) |
| `file` | `operation`、`path`、`old_path`、`sha256`、`size`、`signature_status`、`process_instance_id` |
| `network` | `protocol`、`local_addr/port`、`remote_addr/port`、`direction`、`bytes_sent/recv`、`state` |
| `dns` | `query_name`、`query_type`、`answer_ips`、`response_code`、`duration_ms` |
| `system` | `metric`、`value`、`unit` |
| `api` | `provider`、`api_name`、`operation`、`target`、`redacted_params` |
| `security` | `finding_type`、`detail` |
| `alert` | `rule_id`、`title`、`trigger_event_id`、`evidence` |
| `audit` | `actor`、`action`、`target`、`result` |

### 7.3 流水线与可靠性设计

```text
Windows 数据源
   ↓ 采集器输出 UnifiedEvent
Filtering（采集策略：目录/扩展名/事件类型过滤）
   ↓
Normalization（补齐 device_id、instance_id、correlation_id、schema_version）
   ↓
Bounded Queue（tokio::sync::mpsc，容量可配置，默认 100_000）
   ├─ 满时：按 severity 丢弃低危事件，并递增 dropped_queue_full 计数
   ↓
Correlation Engine（生成/更新 correlation_id，构建时间线）
   ↓
Detection Engine（规则匹配 → 生成 alert 事件回流队列）
   ↓
Batcher（500 条 / 200ms 双触发）
   ↓
Storage（SQLx 事务批量写 + 失败重试 + 死信计数）
   ↓
Dashboard / API 查询
```

**必须实现的可靠性机制**：
- 高并发：采集器与写入器分离，队列削峰。
- 背压：队列满时按严重度分级丢弃，绝不阻塞采集线程影响系统。
- 数据丢失统计：`system_ingest_stat` 按分钟记录 received / filtered / dropped / persisted / deduped。
- 去重：`dedup_key = hash(source + event_type + 关键字段 + 时间窗)`，窗口内去重。
- 异常恢复：写入失败重试 3 次，仍失败写入本地 WAL 文件，恢复后补传。
- 数据库断开：连接池健康检查 + 指数退避重连；断开期间事件落 WAL。
- Schema 兼容：`schema_version` 字段 + 标准化阶段做版本适配。

---

## 8. Windows 数据采集技术方案

### 8.1 数据源与 API 映射

| 采集项 | Windows 机制 | 实现方式 | 频率/触发 | 关键约束 |
|--------|-------------|----------|-----------|----------|
| 系统信息 | Win32 API | `GetSystemInfo`、`GlobalMemoryStatusEx`、`GetDiskFreeSpaceEx` | 周期 5–15s | 无需管理员 |
| 进程快照 | Toolhelp32 / NtQuerySystemInformation | `CreateToolhelp32Snapshot` | 周期 + 按需 | 命令行读取需 `PROCESS_VM_READ` |
| 进程创建/退出 | ETW Kernel-Process Provider | `Microsoft-Windows-Kernel-Process` (GUID `22FB2CD6-...`) | 事件驱动 | 需解析 TDH 事件结构 |
| 命令行 | PEB ProcessParameters / WMI | `NtQueryInformationProcess` + 读 PEB | 进程创建时 | 受保护进程可能失败；受隐私策略控制 |
| 数字签名 | Authenticode | `WinVerifyTrust` | 缓存（路径+哈希+mtime） | 全量校验开销大，必须缓存 |
| 文件哈希 | SHA-256 | Rust `sha2` 流式读取 | 新建/变更/按需 | 大文件限制大小阈值 |
| 文件变更 | 文件系统通知 | `ReadDirectoryChangesW` + IOCP | 事件驱动 | 支持创建/修改/删除/重命名/属性 |
| 文件读写访问 | ETW Kernel-File Provider | `Microsoft-Windows-Kernel-File` | 事件驱动 + 策略过滤 | **高数据量，必须严格按策略过滤** |
| 网络连接 | iphlpapi | `GetExtendedTcpTable` / `GetExtendedUdpTable`（含 OwnerPid） | 周期 5s + WFP 事件 | 需区分 IPv4/IPv6 |
| 网络流事件 | WFP | ALE 层 `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4/V6` | 事件驱动 | 见 8.2 风险 |
| DNS | ETW DNS Client Provider | `Microsoft-Windows-DNS-Client` | 事件驱动 | 需适配 Windows 版本差异 |
| 系统事件 | Windows Event Log | `EvtQuery` / `EvtNext` / `EvtRender` | 周期拉取 + bookmark | Security 日志需管理员 |
| 数据包捕获 | 见 8.2 | 策略驱动的捕获后端 | 手动/自动 | 第一版有明确限制 |

### 8.2 数据包捕获的实现边界（重要）

原需求要求"按策略进行数据包捕获"。Windows 上实现**全量报文捕获**通常需要 NDIS 层过滤驱动或第三方 Npcap 驱动，而第一版明确"不自行开发内核驱动"。因此提出如下**分阶段方案**：

| 阶段 | 能力 | 依赖 | 说明 |
|------|------|------|------|
| V1 默认 | WFP 流级元数据（五元组、方向、字节数、进程） | windows-rs | 不抓包内容，满足网络行为分析的主要需求 |
| V1 可选（**待确认**） | 接入 Npcap 作为 `PacketCaptureBackend` 实现 | 第三方驱动 + 许可核验 | 需用户确认引入外部依赖；需核验其分发许可 |
| V2+ | 自研 NDIS 过滤驱动 | WDK | 第一版明确不做 |

**接口预留**：`collector-core` 定义 `PacketCaptureBackend` trait，含 `start/stop/trigger/policy` 方法，V1 至少提供 WFP 元数据实现与一个明确标注"未实现"的占位实现，不伪造抓包数据。

**TLS 限制**：普通抓包不解密 HTTPS/TLS 正文，不绕过加密，不获取未授权应用数据。UI 中明确标注该限制。

**网络访问控制**：V1 仅提供策略接口与审计记录，**不主动阻断连接**；实际阻断需要 WFP callout 驱动或 Windows 防火墙配置，列为 V2 或需单独授权确认。

### 8.3 采集性能与隐私控制

- 所有采集器实现 `Collector` trait：`name()`、`start(ctx)`、`stop()`、`health()`。
- 采集策略支持：目录白名单/黑名单、扩展名过滤、事件类型过滤、每秒事件上限、文件大小阈值。
- 命令行、路径中可能含敏感信息，日志输出前统一脱敏。
- ETW 会话使用独立 session，异常时自动重启；会话状态进入 diagnostics。

---

## 9. 前端页面和导航结构

### 9.1 导航树

```text
Dashboard
├── Overview            /dashboard/overview
└── System Health       /dashboard/health

Monitoring
├── Processes           /monitor/processes
├── Files               /monitor/files
├── Network             /monitor/network
├── DNS                 /monitor/dns
└── System Events       /monitor/system-events

SOC
├── Alerts              /soc/alerts
├── Incidents           /soc/incidents
├── Investigation       /soc/investigation
└── Audit               /soc/audit

Tools
├── Security Tools      /tools/security
└── Integrations        /tools/integrations

Policies
├── Collection          /policies/collection
├── Detection Rules     /policies/detection
└── Retention           /policies/retention

Settings
├── Database            /settings/database
├── Services            /settings/services
├── Storage             /settings/storage
├── Backup              /settings/backup
└── System              /settings/system
```

### 9.2 页面数据来源与实现状态标注

| 页面 | 主要组件 | 后端接口（阶段 1–5 逐步实现） | 第一版状态 |
|------|---------|------------------------------|-----------|
| Overview | 指标卡、趋势图、最近事件表 | `GET /api/v1/dashboard/overview` | 阶段 4 实现 |
| System Health | 服务/采集器/DB 状态表 | `GET /api/v1/system/health` | 阶段 4 实现 |
| Processes | 进程表、进程树、详情抽屉 | `GET /api/v1/processes`、`/processes/:id` | 阶段 4 实现 |
| Files | 文件事件表、策略配置 | `GET /api/v1/file-events`、`/policies/files` | 阶段 4 实现 |
| Network | 连接表、流量图、抓包任务 | `GET /api/v1/network/connections` | 阶段 4 实现 |
| DNS | DNS 查询表 | `GET /api/v1/dns-events` | 阶段 4 实现 |
| Alerts | 告警表、确认/解决操作 | `GET /api/v1/alerts`、`POST /alerts/:id/ack` | 阶段 4–5 实现 |
| Incidents | 事件列表、时间线、关联 | `GET /api/v1/incidents` | 阶段 4–5 实现 |
| Investigation | 事件关联视图 | `GET /api/v1/investigation/:correlation_id` | 阶段 5 实现 |
| Audit | 审计日志表 | `GET /api/v1/audit` | 阶段 5 实现 |
| Tools/Integrations | 插件与工具列表 | `GET /api/v1/plugins` | 阶段 5 提供接口占位，明确标注未实现 |
| Policies | 策略 CRUD 表单 | `GET/PUT /api/v1/policies/*` | 阶段 5 实现 |
| Settings | 状态、配置、备份 | `GET /api/v1/system/*` | 阶段 4–6 实现 |

### 9.3 前端硬性规则

1. 所有页面通过 `services/` 中的类型化 API 客户端取数，**不直接访问数据库、不直连 Tauri 文件系统 API**。
2. 未实现功能必须显示明确的"未实现"状态标签，**禁止虚构监控数据**。开发期 Mock 数据必须通过 `VITE_ENABLE_MOCK=true` 显式开启并在 UI 角标标明 "MOCK"。
3. 统一组件：严重度标签、状态标签、事件表格、筛选栏、空状态，保证 SOC 风格一致。
4. 暗色主题为默认，主题变量集中定义，为明暗切换预留架构。

---

## 10. MVP 开发顺序

严格按阶段推进，**每阶段验收通过后**才进入下一阶段。

```text
阶段 0  项目设计（本文档）                ← 当前位置
   ↓
阶段 1  基础工程
   ├─ 1.1 Rust Workspace + 17 个 crate 骨架
   ├─ 1.2 Tauri 2 + React + TS + Vite + Ant Design + ECharts
   ├─ 1.3 MySQL 连接 + SQLx 迁移框架 + 首个迁移
   ├─ 1.4 基础配置 + Tracing 日志 + 健康检查接口
   └─ 1.5 编译、启动、接口冒烟验证
   ↓
阶段 2  事件与存储基础
   ├─ 2.1 event-model 完整定义
   ├─ 2.2 有界队列 + 过滤 + 标准化 + 去重
   ├─ 2.3 批量写入 + 查询仓储 + 保留策略
   └─ 2.4 采集状态监控 + 丢失统计
   ↓
阶段 3  Windows 监控（严格顺序）
   ├─ 3.1 系统信息采集
   ├─ 3.2 进程监控（含 instance_id）
   ├─ 3.3 文件监控
   ├─ 3.4 网络连接监控
   ├─ 3.5 DNS 监控
   └─ 3.6 Windows 系统事件监控
   ↓
阶段 4  SOC 页面（接真实接口）
   ├─ 4.1 Dashboard + System Health
   ├─ 4.2 进程/文件/网络/DNS/系统事件页
   └─ 4.3 告警中心 + 事件页 + 系统管理页
   ↓
阶段 5  检测与响应
   ├─ 5.1 规则引擎 + 基础规则集
   ├─ 5.2 告警生成 + 状态管理 + 审计
   ├─ 5.3 关联引擎 + 事件时间线
   └─ 5.4 受控响应动作 + 插件接口占位
   ↓
阶段 6  安装与发布
   ├─ 6.1 MSI 安装包
   ├─ 6.2 MySQL 自动安装/配置/迁移
   ├─ 6.3 服务注册 + 升级 + 卸载
   └─ 6.4 备份恢复 + 发布签名
```

---

## 11. 每个阶段的验收标准

### 阶段 0（设计）
- [ ] 12 项交付物齐全并获用户确认
- [ ] 三项关键决策（D1/D2/D3）获确认
- [ ] 技术风险清单（第 12 节）中需确认项已明确处理路径

### 阶段 1（基础工程）
- [ ] `cargo build --workspace` 成功（提供实际输出）
- [ ] `cargo test --workspace` 通过（含至少 1 个集成测试）
- [ ] `npm run build` 成功，`npm run dev` 可打开页面
- [ ] `sqlx migrate run` 成功，MySQL 中可见表
- [ ] `GET /api/v1/health` 返回数据库与服务状态
- [ ] Tauri 应用可启动并加载前端

### 阶段 2（事件与存储基础）
- [ ] 统一事件结构序列化/反序列化测试通过
- [ ] 队列满载时丢弃计数正确递增，低危事件优先丢弃
- [ ] 批量写入测试：10,000 条事件落库无丢失
- [ ] 数据库断开模拟：事件进入 WAL，恢复后补传成功
- [ ] 查询接口返回正确分页与过滤结果

### 阶段 3（Windows 监控）
- [ ] 每个采集器提供独立运行验证步骤与实际输出截图/日志
- [ ] 系统信息与任务管理器数据一致
- [ ] 进程创建/退出事件可捕获，`instance_id` 稳定且 PID 复用不串号
- [ ] 文件增删改移重命名事件均可触发
- [ ] 网络连接与 `netstat -ano` 交叉验证一致
- [ ] DNS 事件与 `ipconfig /displaydns` 交叉验证
- [ ] Windows 事件日志可按 bookmark 增量读取

### 阶段 4（SOC 页面）
- [ ] 所有页面连接真实接口，无硬编码数据
- [ ] Playwright E2E 覆盖：导航、筛选、详情、分页
- [ ] 未实现功能明确标注，不显示模拟数据为真实结果
- [ ] 暗色主题下表格与图表可读

### 阶段 5（检测与响应）
- [ ] 至少 5 条可验证的基础检测规则
- [ ] 构造测试事件可稳定触发告警，告警关联原始事件
- [ ] 告警确认/解决/备注操作写入审计
- [ ] 关联时间线可展示同一 `correlation_id` 的多类型事件
- [ ] 响应动作需授权确认，未授权时拒绝且写审计

### 阶段 6（安装与发布）
- [ ] 全新 Windows 环境安装包安装成功
- [ ] MySQL 仅监听 127.0.0.1，应用账户非 root
- [ ] 迁移自动执行，数据目录权限正确
- [ ] 升级前备份，升级后数据完整
- [ ] 卸载默认保留用户数据
- [ ] 安装失败提供可定位的诊断日志
- [ ] MySQL 分发许可与再分发条件书面核验

---

## 12. 当前尚未解决的技术风险

| # | 风险 | 影响 | 建议处理 | 是否需用户确认 |
|---|------|------|----------|---------------|
| R1 | 全量抓包需要 NDIS/Npcap 驱动，与第一版"不写内核驱动"冲突 | 网络模块的报文捕获能力受限 | **已确认**：V1 仅 WFP 流级元数据 + DNS；不引入 Npcap；完整抓包移出 MVP，未来独立评估 | 已关闭 |
| R2 | MySQL 8.4 Windows 分发与 MSI 再分发许可 | 安装程序法律风险 | **已确认**：发布前核验官方许可；无法确认则改为引导下载官方安装包，不捆绑分发 | 已关闭（核验动作留至阶段 6） |
| R3 | WFP 主动阻断需要 callout 驱动 | "网络访问控制接口"在 V1 只能提供接口与审计 | **已确认**：V1 不实现阻断；只建策略接口/数据模型/审计接口；UI 显式标注未启用，禁止模拟结果 | 已关闭 |
| R4 | ETW 事件解析依赖 TDH，Windows 版本间结构差异 | 采集器兼容性维护成本 | 抽象 provider 版本适配层；限定支持的 Windows 版本范围 | 否（设计层缓解） |
| R5 | 读取进程命令行在受保护进程上失败 | 部分进程信息缺失 | 失败时降级为名称+路径，明确标注采集受限 | 否 |
| R6 | ETW Kernel-File 事件量极高 | 性能与存储压力 | 默认关闭细粒度文件访问采集，按策略显式开启 | 否 |
| R7 | 进程 PID 复用导致历史事件错关联 | 调查结论错误 | 已通过 `instance_id` 设计解决；需在每个采集器中严格执行 | 否 |
| R8 | Windows 服务与 Tauri 桌面的本地通信安全 | 本地提权/伪造请求风险 | 安装期生成随机令牌 + 仅 loopback + Origin 校验 + 文件 ACL | 否 |
| R9 | 文件隔离/恢复操作误用风险 | 用户数据丢失 | 需显式确认 + 权限校验 + 审计 + 可恢复设计 | 否 |
| R10 | 插件能力边界 | 插件越权访问系统/DB | 默认最小能力清单，WASM 沙箱，进程插件独立账户/ Jobs 限制 | 否 |
| R11 | 数据库连接断开期间数据丢失 | 事件不完整 | WAL 落盘 + 补传 + 丢失统计可见 | 否 |
| R12 | Tauri 2 依赖 WebView2 运行时 | 安装环境前置条件 | 安装程序检测并引导安装 | 否 |
| R13 | 代码签名证书 | 安装程序被 SmartScreen 拦截 | 发布阶段获取有效签名证书，V1 开发阶段不做签名 | 否 |

---

## 13. 下一步（已更新：进入阶段 1）

六项决策已于 2026-12-10 全部确认，本文档转为正式架构基线。后续变更必须通过 ADR 记录并获得用户确认。

当前进入 **阶段 1：基础工程**，按以下模块顺序逐模块交付：

1. M1：Rust Workspace 骨架 + `app-common` + `app-core` 雏形
2. M2：`config` + `diagnostics`（配置系统 + Tracing 日志）
3. M3：`event-model` + `storage`（SQLx 连接池 + 迁移 + 仓储接口）
4. M4：`app-api`（Axum 本地 API + 令牌认证中间件 + 健康检查）
5. M5：`app` Windows 服务入口 + 服务生命周期
6. M6：Tauri 2 + React + TypeScript + Vite + Ant Design + ECharts 桌面壳

每个模块严格按 **文件路径 → 完整代码 → 编译命令 → 测试命令 → 运行步骤** 组织；每个模块完成后先在本环境实际验证，再继续下一模块。无法验证的环节必须明确标注并给出用户可执行步骤。
