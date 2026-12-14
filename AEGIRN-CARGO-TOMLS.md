# AEGIRN 品牌替换：全部 Cargo.toml 完整内容

共 19 个文件。crate 目录名原本就不含 usp 前缀，因此未重命名目录，仅变更包名/依赖名/二进制名。

## `backend/Cargo.toml`

```toml
[workspace]
resolver = "2"
members = [
    "crates/app",
    "crates/app-common",
    "crates/app-core",
    "crates/app-api",
    "crates/auth",
    "crates/config",
    "crates/collector-core",
    "crates/collector-windows",
    "crates/event-model",
    "crates/event-pipeline",
    "crates/correlation",
    "crates/detection",
    "crates/response",
    "crates/storage",
    "crates/plugin-runtime",
    "crates/audit",
    "crates/diagnostics",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.82"
license = "PROPRIETARY"
publish = false

[workspace.dependencies]
# 内部 crate（统一使用 aegirn- 前缀，目录名保持设计文档命名）
aegirn-app = { path = "crates/app" }
aegirn-app-common = { path = "crates/app-common" }
aegirn-app-core = { path = "crates/app-core" }
aegirn-app-api = { path = "crates/app-api" }
aegirn-auth = { path = "crates/auth" }
aegirn-config = { path = "crates/config" }
aegirn-collector-core = { path = "crates/collector-core" }
aegirn-collector-windows = { path = "crates/collector-windows" }
aegirn-event-model = { path = "crates/event-model" }
aegirn-event-pipeline = { path = "crates/event-pipeline" }
aegirn-correlation = { path = "crates/correlation" }
aegirn-detection = { path = "crates/detection" }
aegirn-response = { path = "crates/response" }
aegirn-storage = { path = "crates/storage" }
aegirn-plugin-runtime = { path = "crates/plugin-runtime" }
aegirn-audit = { path = "crates/audit" }
aegirn-diagnostics = { path = "crates/diagnostics" }

# 外部依赖
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
tracing-appender = "0.2"
uuid = { version = "1", features = ["v4", "v5", "serde"] }
chrono = { version = "0.4", features = ["serde"] }
async-trait = "0.1"
sqlx = { version = "0.8", features = ["runtime-tokio", "mysql", "macros", "chrono", "uuid", "json"] }
sha2 = "0.10"
crc32fast = "1"
fs2 = "0.4"
axum = "0.8"
tower = { version = "0.5", features = ["util"] }
tower-http = { version = "0.6", features = ["timeout", "trace", "cors"] }
rand = "0.8"
base64 = "0.22"
constant_time_eq = "0.3"
windows-sys = { version = "0.101", features = [
    "Win32_Security_Cryptography",
    "Win32_Foundation",
    "Win32_System_Memory",
    # 阶段 3 / M1：ETW 实时会话、TDH 解码、进程路径解析与令牌权限检查。
    "Win32_System_Time",
    "Win32_System_Diagnostics_Etw",
    "Win32_System_Threading",
    "Win32_Security",
    "Win32_Security_Authorization",
    "Win32_Storage_FileSystem",
    "Win32_Globalization",
] }

# Prefer a modest Release binary over maximal link-time optimization.
[profile.release]
lto = "thin"

# --- debug 构建体积控制 ----------------------------------------------------
# 依赖库不产出调试符号：debug 构建下占 target\debug\deps 体积的绝大部分。
# 本仓库自身的 crate 仍保留完整调试信息，断点、行号、变量查看不受影响。
# 需要进一步瘦身时，可另加 [profile.dev] 段设 debug = false（会失去变量查看能力）。
[profile.dev.package."*"]
debug = false
```

## `backend/crates/app/Cargo.toml`

```toml
[package]
name = "aegirn-app"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[[bin]]
name = "aegirn-service"
path = "src/main.rs"

[dependencies]
aegirn-app-common.workspace = true
aegirn-app-core.workspace = true
aegirn-app-api.workspace = true
aegirn-auth.workspace = true
aegirn-config.workspace = true
aegirn-diagnostics.workspace = true
aegirn-storage.workspace = true
aegirn-event-pipeline.workspace = true
aegirn-event-model.workspace = true
aegirn-collector-core.workspace = true
aegirn-collector-windows.workspace = true
tokio.workspace = true
tracing.workspace = true
serde_json.workspace = true
chrono.workspace = true

[target.'cfg(windows)'.dependencies]
windows-service = "0.8"

[dev-dependencies]
tempfile = "3"
uuid.workspace = true
serde.workspace = true
criterion = "0.5.1"
async-trait.workspace = true

[[bench]]
name = "wal"
harness = false

[[bench]]
name = "pipeline"
harness = false
```

## `backend/crates/app-api/Cargo.toml`

```toml
[package]
name = "aegirn-app-api"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-auth.workspace = true
aegirn-config.workspace = true
aegirn-diagnostics.workspace = true
aegirn-storage.workspace = true
aegirn-event-model.workspace = true
aegirn-event-pipeline.workspace = true
aegirn-detection.workspace = true
aegirn-correlation.workspace = true
axum.workspace = true
tokio.workspace = true
tower.workspace = true
tower-http.workspace = true
serde.workspace = true
serde_json.workspace = true
tracing.workspace = true
chrono.workspace = true
uuid.workspace = true

[dev-dependencies]
tower.workspace = true
aegirn-app-core.workspace = true
sqlx.workspace = true
# M5-H-C：RBAC 测试需捕获 `aegirn::audit` 结构化审计事件。
tracing-subscriber.workspace = true
```

## `backend/crates/app-common/Cargo.toml`

```toml
[package]
name = "aegirn-app-common"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
thiserror.workspace = true
serde.workspace = true
uuid.workspace = true

[dev-dependencies]
serde_json.workspace = true
```

## `backend/crates/app-core/Cargo.toml`

```toml
[package]
name = "aegirn-app-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
async-trait.workspace = true
serde.workspace = true
tracing.workspace = true

[dev-dependencies]
tokio.workspace = true
serde_json.workspace = true
```

## `backend/crates/audit/Cargo.toml`

```toml
[package]
name = "aegirn-audit"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
```

## `backend/crates/auth/Cargo.toml`

```toml
[package]
name = "aegirn-auth"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
tracing.workspace = true
serde.workspace = true
sha2.workspace = true
rand.workspace = true
base64.workspace = true
constant_time_eq.workspace = true
windows-sys.workspace = true

[dev-dependencies]
serde_json.workspace = true
```

## `backend/crates/collector-core/Cargo.toml`

```toml
[package]
name = "aegirn-collector-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-event-model.workspace = true
aegirn-event-pipeline.workspace = true
async-trait.workspace = true
serde.workspace = true
serde_json.workspace = true
chrono.workspace = true
uuid.workspace = true
tokio.workspace = true
tracing.workspace = true
```

## `backend/crates/collector-windows/Cargo.toml`

```toml
[package]
name = "aegirn-collector-windows"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-app-core.workspace = true
aegirn-collector-core.workspace = true
async-trait.workspace = true
serde.workspace = true
serde_json.workspace = true
chrono.workspace = true
tokio.workspace = true
tracing.workspace = true

[dev-dependencies]
tracing-subscriber.workspace = true

[target.'cfg(windows)'.dependencies]
windows-sys.workspace = true
```

## `backend/crates/config/Cargo.toml`

```toml
[package]
name = "aegirn-config"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-collector-core.workspace = true
aegirn-event-pipeline.workspace = true
uuid.workspace = true
serde.workspace = true
serde_json.workspace = true
tracing.workspace = true
fs2.workspace = true

[dev-dependencies]
tempfile = "3"
```

## `backend/crates/correlation/Cargo.toml`

```toml
[package]
name = "aegirn-correlation"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
serde.workspace = true
serde_json.workspace = true
chrono.workspace = true
uuid.workspace = true
```

## `backend/crates/detection/Cargo.toml`

```toml
[package]
name = "aegirn-detection"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common = { workspace = true }
aegirn-event-model = { workspace = true }
serde = { workspace = true }
serde_json = { workspace = true }
chrono = { workspace = true }
sha2 = { workspace = true }
tracing = { workspace = true }
uuid = { workspace = true }
```

## `backend/crates/diagnostics/Cargo.toml`

```toml
[package]
name = "aegirn-diagnostics"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-app-core.workspace = true
tracing.workspace = true
tracing-subscriber.workspace = true
tracing-appender.workspace = true
serde.workspace = true
chrono.workspace = true

[dev-dependencies]
serde_json.workspace = true
tempfile = "3"
```

## `backend/crates/event-model/Cargo.toml`

```toml
[package]
name = "aegirn-event-model"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
serde.workspace = true
async-trait.workspace = true
serde_json.workspace = true
uuid.workspace = true
chrono.workspace = true
sha2.workspace = true

[dev-dependencies]
serde_json.workspace = true
```

## `backend/crates/event-pipeline/Cargo.toml`

```toml
[package]
name = "aegirn-event-pipeline"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-event-model.workspace = true
aegirn-detection.workspace = true
aegirn-correlation.workspace = true
tokio.workspace = true
tracing.workspace = true
serde.workspace = true
serde_json.workspace = true
async-trait.workspace = true
chrono.workspace = true
uuid.workspace = true
sha2.workspace = true

[dev-dependencies]
tokio.workspace = true
# P3 真实数据回放探针（只读 SELECT）：需要直连数据库读取历史告警行。
sqlx.workspace = true

# M4-F 探针需要读取自身 CPU 时间与峰值工作集，用于场景间资源占用对比。
[target.'cfg(windows)'.dev-dependencies]
windows-sys = { version = "0.101", features = [
    "Win32_Foundation",
    "Win32_System_ProcessStatus",
    "Win32_System_Threading",
] }
```

## `backend/crates/plugin-runtime/Cargo.toml`

```toml
[package]
name = "aegirn-plugin-runtime"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
```

## `backend/crates/response/Cargo.toml`

```toml
[package]
name = "aegirn-response"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
```

## `backend/crates/storage/Cargo.toml`

```toml
[package]
name = "aegirn-storage"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[dependencies]
aegirn-app-common.workspace = true
aegirn-event-model.workspace = true
sqlx.workspace = true
serde.workspace = true
serde_json.workspace = true
chrono.workspace = true
uuid.workspace = true
tracing.workspace = true
tokio.workspace = true
crc32fast.workspace = true
fs2.workspace = true
async-trait.workspace = true

[dev-dependencies]
tempfile = "3"
tokio.workspace = true
```

## `src-tauri/Cargo.toml`

```toml
[package]
name = "aegirn-desktop"
version = "0.1.0"
description = "AEGIRN personal security desktop app"
edition = "2021"
rust-version = "1.82"
publish = false

[build-dependencies]
tauri-build = { version = "2", features = [] }

[dependencies]
tauri = { version = "2", features = [] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tracing = "0.1"
is_elevated = "0.1"
runas = "1.2"
# 复用后端令牌生成（CSPRNG 256bit + URL-safe Base64），避免重复实现随机数逻辑。
aegirn-auth = { path = "../backend/crates/auth" }
# Job Object（防孤儿进程）、单实例互斥体、消息框。
windows-sys = { version = "0.101", features = [
    "Win32_Foundation",
    "Win32_System_JobObjects",
    "Win32_System_Threading",
    "Win32_UI_WindowsAndMessaging",
] }

# Keep desktop Release artifacts compact without stripping diagnostic symbols.
[profile.release]
lto = "thin"

# --- debug 构建体积控制 ----------------------------------------------------
# Tauri 是独立 package，不继承 backend 工作区的 profile，需在此单独声明。
# 依赖（tauri、windows 等）不产出调试符号，本包自身保留完整调试信息。
[profile.dev.package."*"]
debug = false
```

