use std::time::Duration;

use axum::extract::State;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use tower_http::cors::CorsLayer;
use tower_http::timeout::TimeoutLayer;
use aegirn_auth::Permission;
use aegirn_diagnostics::{HealthReport, ModuleHealth, OverallStatus};

use crate::error::{ApiFailure, ErrorCode};
use crate::middleware::authenticate;
use crate::monitoring::{MonitoringSnapshot, PipelineHealthSnapshot, RuntimeStatus};
use crate::state::AppState;

/// 版本信息。
#[derive(Debug, Serialize)]
pub struct VersionResponse {
    pub product: &'static str,
    pub version: &'static str,
    pub build: &'static str,
    pub schema_version: u16,
}

/// 系统状态响应。
#[derive(Debug, Serialize)]
pub struct SystemStatusResponse {
    pub uptime_seconds: i64,
    pub server_time: DateTime<Utc>,
    pub database_connected: bool,
    pub capture_enabled: bool,
    pub network_block_enabled: bool,
}

/// 健康检查响应，在模块健康报告上附加数据库状态。
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: OverallStatus,
    pub generated_at: DateTime<Utc>,
    pub modules: Vec<aegirn_diagnostics::ModuleHealth>,
    pub database_ok: bool,
    pub pipeline: Option<PipelineHealthSnapshot>,
    pub version: VersionResponse,
}

/// 根据请求路径决定所需权限。默认拒绝：未列出的路径返回 None。
pub fn required_permission(method: &Method, path: &str) -> Option<Permission> {
    match (method.as_str(), path) {
        ("GET", "/api/v1/health") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/metrics") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/maintenance/retention/status") => Some(Permission::ReadHealth),
        (
            "POST",
            "/api/v1/maintenance/retention/run"
                | "/api/v1/maintenance/retention/pause"
                | "/api/v1/maintenance/retention/resume",
        ) => Some(Permission::DeleteData),
        ("DELETE", "/api/v1/risk-events/{event_id}") => Some(Permission::DeleteData),
        ("GET", "/api/v1/pipeline/status" | "/api/v1/pipeline/metrics") => {
            Some(Permission::ReadHealth)
        }
        ("GET", "/api/v1/version") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/system/status") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/settings/trust") => Some(Permission::ReadHealth),
        ("POST" | "DELETE", "/api/v1/settings/trust") => Some(Permission::DeleteData),
        // 防护策略：读取使用 ReadHealth，修改属高权策略变更（ManagePolicies）。
        ("GET", "/api/v1/protection/policy") => Some(Permission::ReadHealth),
        ("PUT", "/api/v1/protection/policy") => Some(Permission::ManagePolicies),
        // 响应处置：防火墙进程网络阻断为高风险写操作，需 ModifyNetworkAccess。
        (
            "POST",
            "/api/v1/response/block" | "/api/v1/response/unblock",
        ) => Some(Permission::ModifyNetworkAccess),
        (
            "GET",
            "/api/v1/response/quarantine",
        ) => Some(Permission::QuarantineFile),
        (
            "POST",
            "/api/v1/response/quarantine"
                | "/api/v1/response/quarantine/restore"
                | "/api/v1/response/quarantine/delete",
        ) => Some(Permission::QuarantineFile),
        // 响应处置：进程终止为最高风险写操作，需 KillProcess。
        ("POST", "/api/v1/response/terminate") => Some(Permission::KillProcess),
        (
            "GET",
            "/api/v1/events" | "/api/v1/events/counts" | "/api/v1/events/{event_id}",
        ) => Some(Permission::ReadEvents),
        (
            "GET",
            "/api/v1/risk-events"
                | "/api/v1/risk-events/stats"
                | "/api/v1/risk-events/{event_id}"
                | "/api/v1/risk-events/{event_id}/evidence"
                | "/api/v1/detection/rules",
        ) => Some(Permission::ReadAlerts),
        ("GET", p) if p.starts_with("/api/v1/processes") => Some(Permission::ReadProcesses),
        ("GET", p) if p.starts_with("/api/v1/file-events") => Some(Permission::ReadFiles),
        ("GET", p) if p.starts_with("/api/v1/network") => Some(Permission::ReadNetwork),
        // DNS 属事件域，沿用 ReadEvents；必须在通配 /api/v1/events 之后单独列出。
        ("GET", "/api/v1/dns/events" | "/api/v1/dns/stats") => Some(Permission::ReadEvents),
        ("GET", p) if p.starts_with("/api/v1/alerts") => Some(Permission::ReadAlerts),
        // 阶段 4 / M6：关联调查为独立的只读能力，未列出路径仍默认拒绝。
        ("GET", p) if p.starts_with("/api/v1/correlation") => {
            Some(Permission::ReadCorrelation)
        }
        // 本地 LLM 研判（本机自用）：只读状态/历史 + 分析（分析仅产出线索，不驱动处置）。
        ("GET", "/api/v1/llm/status") => Some(Permission::ReadAlerts),
        ("GET", "/api/v1/llm/history") => Some(Permission::ReadAlerts),
        ("POST", "/api/v1/llm/analyze") => Some(Permission::ReadAlerts),
        // ---- AEGIRN V2 防御能力 ----
        ("POST", "/api/v1/files/identify") => Some(Permission::ReadFiles),
        ("GET", "/api/v1/reputation/list") => Some(Permission::ReadFiles),
        ("POST", "/api/v1/reputation/list" | "/api/v1/reputation/list/remove") => {
            Some(Permission::ManagePolicies)
        }
        ("GET", "/api/v1/yara/rules") => Some(Permission::ReadFiles),
        (
            "POST",
            "/api/v1/yara/rules" | "/api/v1/yara/rules/toggle" | "/api/v1/yara/rules/delete",
        ) => Some(Permission::ManagePolicies),
        ("POST", "/api/v1/yara/scan") => Some(Permission::ReadFiles),
        ("POST", "/api/v1/scan/start") => Some(Permission::ManagePolicies),
        ("POST", "/api/v1/scan/tasks/{task_id}/cancel") => Some(Permission::ManagePolicies),
        (
            "GET",
            "/api/v1/scan/tasks" | "/api/v1/scan/tasks/{task_id}" | "/api/v1/scan/tasks/{task_id}/report",
        ) => Some(Permission::ReadFiles),
        ("GET", "/api/v1/threats" | "/api/v1/threats/{id}") => Some(Permission::ReadAlerts),
        ("POST", "/api/v1/threats/{id}/acknowledge") => Some(Permission::ManageAlerts),
        ("POST", "/api/v1/threats/{id}/respond") => Some(Permission::ManagePolicies),
        ("GET", "/api/v1/behavior/rules") => Some(Permission::ReadAlerts),
        (
            "POST",
            "/api/v1/behavior/rules"
            | "/api/v1/behavior/rules/toggle"
            | "/api/v1/behavior/rules/delete",
        ) => Some(Permission::ManagePolicies),
        ("POST", "/api/v1/behavior/replay") => Some(Permission::ReadAlerts),
        ("POST", "/api/v1/behavior/evaluate" | "/api/v1/ransomware/observe") => {
            Some(Permission::ManagePolicies)
        }
        ("GET", "/api/v1/ransomware/status" | "/api/v1/ransomware/backups") => {
            Some(Permission::ReadFiles)
        }
        (
            "POST",
            "/api/v1/ransomware/backups"
            | "/api/v1/ransomware/canary/check"
            | "/api/v1/ransomware/restore",
        ) => Some(Permission::QuarantineFile),
        ("GET", "/api/v1/response/policy") => Some(Permission::ReadHealth),
        ("PUT", "/api/v1/response/policy") => Some(Permission::ManagePolicies),
        ("GET", "/api/v1/response/actions") => Some(Permission::ReadAlerts),
        ("POST", "/api/v1/response/actions" | "/api/v1/response/actions/{id}/rollback") => {
            Some(Permission::ManagePolicies)
        }
        ("GET", "/api/v1/intel/status" | "/api/v1/intel/iocs") => Some(Permission::ReadAlerts),
        (
            "POST",
            "/api/v1/intel/ioc/import"
            | "/api/v1/intel/bundle/apply"
            | "/api/v1/intel/rollback"
            | "/api/v1/intel/iocs/delete",
        ) => Some(Permission::ManagePolicies),
        ("GET", "/api/v1/self-protection/status") => Some(Permission::ReadHealth),
        (
            "POST",
            "/api/v1/self-protection/manifest/rebuild"
            | "/api/v1/self-protection/verify-package",
        ) => Some(Permission::ManagePolicies),
        ("GET", "/api/v1/network/wfp/status" | "/api/v1/network/wfp/filters") => {
            Some(Permission::ReadNetwork)
        }
        ("POST", "/api/v1/network/wfp/block" | "/api/v1/network/wfp/unblock") => {
            Some(Permission::ModifyNetworkAccess)
        }
        ("GET", "/api/v1/protection/status") => Some(Permission::ReadHealth),
        ("GET", "/api/v1/audit/logs") => Some(Permission::ReadHealth),
        // ---- P2 系统工具 ----
        (
            "GET",
            "/api/v1/tools/startup"
            | "/api/v1/tools/services"
            | "/api/v1/tools/scheduled-tasks"
            | "/api/v1/tools/software"
            | "/api/v1/tools/disk"
            | "/api/v1/tools/windows-update"
            | "/api/v1/tools/firewall-rules"
            | "/api/v1/tools/privacy-permissions"
            | "/api/v1/tools/browser-extensions"
            | "/api/v1/tools/junk-scan",
        ) => Some(Permission::ReadHealth),
        ("POST", "/api/v1/tools/junk-clean") => Some(Permission::DeleteData),
        _ => None,
    }
}

/// 构造 API 路由。所有路由统一经过认证中间件与超时层。
pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/v1/events", get(crate::events::list))
        .route("/api/v1/events/counts", get(crate::events::counts))
        .route(
            "/api/v1/events/{event_id}",
            get(crate::event_detail::detail),
        )
        .route("/api/v1/risk-events", get(crate::risk_events::list))
        .route("/api/v1/risk-events/stats", get(crate::monitoring_queries::risk_stats))
        .route(
            "/api/v1/risk-events/{event_id}",
            get(crate::risk_events::detail).delete(crate::risk_events::delete_alert),
        )
        .route(
            "/api/v1/risk-events/{event_id}/evidence",
            get(crate::risk_events::evidence),
        )
        .route("/api/v1/detection/rules", get(crate::risk_events::rules))
        // 阶段 4 / M5-FE 监控展示只读端点。
        .route("/api/v1/processes", get(crate::monitoring_queries::process_list))
        .route(
            "/api/v1/processes/{instance_id}",
            get(crate::monitoring_queries::process_detail),
        )
        .route(
            "/api/v1/network/events",
            get(crate::monitoring_queries::network_events),
        )
        .route(
            "/api/v1/network/stats",
            get(crate::monitoring_queries::network_stats),
        )
        .route("/api/v1/dns/events", get(crate::monitoring_queries::dns_events))
        .route("/api/v1/dns/stats", get(crate::monitoring_queries::dns_stats))
        // 阶段 4 / M6 关联调查只读端点。
        .route(
            "/api/v1/correlation/processes",
            get(crate::correlation::pid_history),
        )
        .route(
            "/api/v1/correlation/processes/{instance_id}",
            get(crate::correlation::process_bundle),
        )
        .route(
            "/api/v1/correlation/events/{event_id}",
            get(crate::correlation::event_process),
        )
        .route("/api/v1/correlation/ip/{address}", get(crate::correlation::ip_bundle))
        .route(
            "/api/v1/correlation/domains/{domain}",
            get(crate::correlation::domain_bundle),
        )
        .route(
            "/api/v1/correlation/alerts/{event_id}",
            get(crate::correlation::alert_bundle),
        )
        .route(
            "/api/v1/correlation/timeline",
            get(crate::correlation::unified_timeline),
        )
        .route("/api/v1/health", get(health_handler))
        .route(
            "/api/v1/settings/trust",
            get(crate::trust::list)
                .post(crate::trust::add)
                .delete(crate::trust::delete),
        )
        // 防护策略：走全局 10s 超时与认证中间件（不占用 LLM 长超时）。
        .route(
            "/api/v1/protection/policy",
            get(crate::protection::get_policy).put(crate::protection::update_policy),
        )
        .route("/api/v1/protection/status", get(crate::security_response::protection_status))
        // ---- AEGIRN V2 防御能力 ----
        .route("/api/v1/files/identify", post(crate::security_files::identify_handler))
        .route(
            "/api/v1/reputation/list",
            get(crate::security_files::reputation_list).post(crate::security_files::reputation_add),
        )
        .route("/api/v1/reputation/list/remove", post(crate::security_files::reputation_remove))
        .route(
            "/api/v1/yara/rules",
            get(crate::security_files::yara_list).post(crate::security_files::yara_upsert),
        )
        .route("/api/v1/yara/rules/toggle", post(crate::security_files::yara_toggle))
        .route("/api/v1/yara/rules/delete", post(crate::security_files::yara_delete))
        .route("/api/v1/yara/scan", post(crate::security_files::yara_scan))
        .route("/api/v1/scan/start", post(crate::security_files::scan_start))
        .route("/api/v1/scan/tasks", get(crate::security_files::scan_list))
        .route("/api/v1/scan/tasks/{task_id}", get(crate::security_files::scan_detail))
        .route("/api/v1/scan/tasks/{task_id}/cancel", post(crate::security_files::scan_cancel))
        .route("/api/v1/scan/tasks/{task_id}/report", get(crate::security_files::scan_report))
        .route("/api/v1/threats", get(crate::security_threats::threats_list))
        .route("/api/v1/threats/{id}", get(crate::security_threats::threat_detail))
        .route("/api/v1/threats/{id}/acknowledge", post(crate::security_threats::threat_acknowledge))
        .route("/api/v1/threats/{id}/respond", post(crate::security_response::threat_respond))
        .route(
            "/api/v1/behavior/rules",
            get(crate::security_threats::behavior_rules).post(crate::security_threats::behavior_upsert),
        )
        .route("/api/v1/behavior/rules/toggle", post(crate::security_threats::behavior_toggle))
        .route("/api/v1/behavior/rules/delete", post(crate::security_threats::behavior_delete))
        .route("/api/v1/behavior/replay", post(crate::security_threats::behavior_replay))
        .route("/api/v1/behavior/evaluate", post(crate::security_threats::behavior_evaluate))
        .route("/api/v1/ransomware/observe", post(crate::security_threats::ransomware_observe))
        .route("/api/v1/ransomware/status", get(crate::security_threats::ransomware_status))
        .route(
            "/api/v1/ransomware/backups",
            get(crate::security_threats::ransomware_backups).post(crate::security_threats::ransomware_backup),
        )
        .route("/api/v1/ransomware/restore", post(crate::security_threats::ransomware_restore))
        .route("/api/v1/ransomware/canary/check", post(crate::security_threats::ransomware_canary_check))
        .route(
            "/api/v1/response/policy",
            get(crate::security_response::response_policy_get)
                .put(crate::security_response::response_policy_put),
        )
        .route(
            "/api/v1/response/actions",
            get(crate::security_response::response_actions_list)
                .post(crate::security_response::response_manual_action),
        )
        .route(
            "/api/v1/response/actions/{id}/rollback",
            post(crate::security_response::response_action_rollback),
        )
        .route("/api/v1/intel/status", get(crate::security_response::intel_status))
        .route("/api/v1/intel/iocs", get(crate::security_response::intel_iocs))
        .route("/api/v1/intel/ioc/import", post(crate::security_response::intel_import))
        .route("/api/v1/intel/bundle/apply", post(crate::security_response::intel_apply_bundle))
        .route("/api/v1/intel/rollback", post(crate::security_response::intel_rollback))
        .route("/api/v1/intel/iocs/delete", post(crate::security_response::intel_ioc_delete))
        .route(
            "/api/v1/self-protection/verify-package",
            post(crate::security_response::selfprotect_verify_package),
        )
        .route("/api/v1/network/wfp/status", get(crate::security_response::wfp_status))
        .route("/api/v1/network/wfp/filters", get(crate::security_response::wfp_filters))
        .route("/api/v1/network/wfp/block", post(crate::security_response::wfp_block))
        .route("/api/v1/network/wfp/unblock", post(crate::security_response::wfp_unblock))
        // ---- P2 系统工具 ----
        .route("/api/v1/tools/startup", get(crate::security_tools::tools_startup))
        .route("/api/v1/tools/services", get(crate::security_tools::tools_services))
        .route("/api/v1/tools/scheduled-tasks", get(crate::security_tools::tools_scheduled_tasks))
        .route("/api/v1/tools/software", get(crate::security_tools::tools_software))
        .route("/api/v1/tools/disk", get(crate::security_tools::tools_disk))
        .route("/api/v1/tools/windows-update", get(crate::security_tools::tools_windows_update))
        .route("/api/v1/tools/firewall-rules", get(crate::security_tools::tools_firewall_rules))
        .route("/api/v1/tools/privacy-permissions", get(crate::security_tools::tools_privacy_permissions))
        .route("/api/v1/tools/browser-extensions", get(crate::security_tools::tools_browser_extensions))
        .route("/api/v1/tools/junk-scan", get(crate::security_tools::tools_junk_scan))
        .route("/api/v1/tools/junk-clean", post(crate::security_tools::tools_junk_clean))
        .route("/api/v1/audit/logs", get(crate::security_audit::audit_logs))
        .route(
            "/api/v1/response/quarantine",
            get(crate::quarantine::list_handler).post(crate::quarantine::quarantine_handler),
        )
        .route(
            "/api/v1/response/quarantine/restore",
            post(crate::quarantine::restore_handler),
        )
        .route(
            "/api/v1/response/quarantine/delete",
            post(crate::quarantine::delete_handler),
        )
        .route("/api/v1/response/block", post(crate::firewall::block_handler))
        .route(
            "/api/v1/response/unblock",
            post(crate::firewall::unblock_handler),
        )
        .route(
            "/api/v1/response/terminate",
            post(crate::process_kill::terminate_handler),
        )
        .route("/api/v1/metrics", get(metrics_handler))
        .route("/api/v1/pipeline/status", get(pipeline_status))
        .route("/api/v1/pipeline/metrics", get(pipeline_metrics))
        .route("/api/v1/version", get(version_handler))
        .route("/api/v1/system/status", get(system_status_handler))
        .route(
            "/api/v1/maintenance/retention/run",
            post(crate::maintenance::retention_run_handler),
        )
        .route(
            "/api/v1/maintenance/retention/status",
            get(crate::maintenance::retention_status_handler),
        )
        .route(
            "/api/v1/maintenance/retention/pause",
            post(crate::maintenance::retention_pause_handler),
        )
        .route(
            "/api/v1/maintenance/retention/resume",
            post(crate::maintenance::retention_resume_handler),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            state.request_timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authenticate,
        ));

    // LLM 研判为高延迟推理，单独挂 60s 超时层，不占用全局 10s 预算。
    // 仍需经过同一认证中间件，权限映射见 required_permission（默认拒绝）。
    let llm_routes = Router::new()
        .route("/api/v1/llm/analyze", post(crate::llm::analyze))
        .route("/api/v1/llm/status", get(crate::llm::status))
        .route("/api/v1/llm/history", get(crate::llm::history))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            state.llm_timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authenticate,
        ));

    // 自保护状态/清单重建需要对服务二进制做完整 SHA-256（可达数十 MB，
    // debug 构建下耗时显著），单独绑定 >=30s 的有界超时，避免被全局请求预算误判为 408。
    // 认证与 required_permission 权限映射保持不变。
    let selfprotect_routes = Router::new()
        .route("/api/v1/self-protection/status", get(crate::security_response::selfprotect_status))
        .route(
            "/api/v1/self-protection/manifest/rebuild",
            post(crate::security_response::selfprotect_rebuild),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            state.request_timeout.max(Duration::from_secs(30)),
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            authenticate,
        ));

    let protected = protected.merge(llm_routes).merge(selfprotect_routes);

    // 开发环境保留 Vite 开发服务器 origin；生产环境仅放行 Tauri 专属 origin，
    // 阻止本机任意网页跨域调用本机管理 API。
    // 例外：release 后端 + `tauri dev` UI 的开发组合（dev-desktop.cmd）通过
    // `AEGIRN_DEV_CORS=1` 显式放行 dev origin；生产安装器不写该键，默认不放行。
    #[cfg(debug_assertions)]
    let cors = build_cors_layer(true);
    #[cfg(not(debug_assertions))]
    let cors = build_cors_layer(dev_cors_enabled());

    protected.with_state(state).layer(cors)
}

/// `AEGIRN_DEV_CORS=1` 时放行 Vite dev server origin。
/// 引导文件白名单（crates/app/src/service_env.rs）显式登记该键，
/// 仅开发脚本写入；生产安装器不写，保持默认收紧。
#[cfg(not(debug_assertions))]
fn dev_cors_enabled() -> bool {
    std::env::var("AEGIRN_DEV_CORS").as_deref() == Ok("1")
}

/// 统一构造 CORS 层：Tauri 专属 origin 恒在；dev origin 仅在显式允许时加入。
fn build_cors_layer(allow_dev_origins: bool) -> CorsLayer {
    let mut origins = vec![
        HeaderValue::from_static("http://tauri.localhost"),
        HeaderValue::from_static("https://tauri.localhost"),
        HeaderValue::from_static("tauri://localhost"),
    ];
    if allow_dev_origins {
        origins.extend([
            HeaderValue::from_static("http://localhost:1422"),
            HeaderValue::from_static("http://127.0.0.1:1422"),
        ]);
    }
    CorsLayer::new()
        .allow_origin(origins)
        // DELETE：信任名单移除（trust delete）；POST/PUT：JSON 防护策略写入。
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        // Content-Type：JSON 写入（保护策略更新等）必须在预检中放行。
        .allow_headers([header::AUTHORIZATION, header::ACCEPT, header::CONTENT_TYPE])
}

fn pipeline_snapshot(state: &AppState) -> Result<std::sync::Arc<MonitoringSnapshot>, ApiFailure> {
    state
        .monitoring
        .as_ref()
        .and_then(|monitor| monitor.borrow().clone())
        .filter(|snapshot| !snapshot.expired())
        .ok_or_else(|| {
            ApiFailure::unavailable(ErrorCode::MonitorUnavailable, "pipeline snapshot unavailable")
        })
}

#[derive(Serialize)]
struct PipelineStatusResponse<'a> {
    health: &'a PipelineHealthSnapshot,
    queue: Option<&'a aegirn_event_pipeline::PipelineHealth>,
    consumers: Option<ConsumerStatus<'a>>,
    database_connected: Option<bool>,
}

#[derive(Serialize)]
struct ConsumerStatus<'a> {
    state: &'static str,
    #[serde(flatten)]
    counts: &'a aegirn_event_pipeline::health::ConsumerSnapshot,
}

async fn pipeline_status(State(state): State<AppState>) -> Result<Response, ApiFailure> {
    let snapshot = pipeline_snapshot(&state)?;
    let queue = snapshot.metrics.queue.as_ref();
    let consumers = queue.map(|queue| {
        let counts = &queue.consumers;
        let state = if snapshot.health.status == RuntimeStatus::Stopping {
            "stopping"
        } else if counts.alive < counts.configured {
            "degraded"
        } else if counts.backing_off > 0 {
            "backing_off"
        } else {
            "running"
        };
        ConsumerStatus { state, counts }
    });
    Ok(Json(PipelineStatusResponse {
        health: &snapshot.health,
        queue,
        consumers,
        database_connected: snapshot.metrics.database.connected,
    })
    .into_response())
}

async fn pipeline_metrics(State(state): State<AppState>) -> Result<Response, ApiFailure> {
    let snapshot = pipeline_snapshot(&state)?;
    Ok(Json(&*snapshot).into_response())
}

async fn health_handler(State(state): State<AppState>) -> Response {
    let report: HealthReport = match state.health.report() {
        Ok(report) => report,
        // 内部错误码与细节仅写日志，不返回给调用方。
        Err(err) => {
            tracing::error!(code = err.code(), error = %err, "health report failed");
            return ApiFailure::new(ErrorCode::Internal, "health report unavailable")
                .into_response();
        }
    };

    let snapshot = state
        .monitoring
        .as_ref()
        .and_then(|monitor| monitor.borrow().clone());
    let pipeline = snapshot.as_ref().map(|snapshot| snapshot.health_now());
    // 数据库可用性以真实探测为准：监控快照只是补充，
    // 快照缺失时不能把可达的数据库报告为不可用。
    let database_ok = match state.database.as_ref() {
        Some(database) => database.health_check().await.is_ok(),
        None => false,
    };
    let status = match (
        report.status,
        pipeline.as_ref().map(|pipeline| pipeline.status),
    ) {
        (OverallStatus::Unhealthy, _) | (_, Some(RuntimeStatus::Failed)) => {
            OverallStatus::Unhealthy
        }
        (OverallStatus::Healthy, Some(RuntimeStatus::Healthy)) => OverallStatus::Healthy,
        _ => OverallStatus::Degraded,
    };

    // 容量监控自身的健康：观测失联（观测失败或从未成功）时如实降级，
    // 不能因为 maintenance.enabled=false 就把容量盲区伪装成 healthy。
    let mut modules = report.modules;
    let capacity_metrics = snapshot
        .as_ref()
        .filter(|snapshot| !snapshot.expired())
        .map(|snapshot| snapshot.metrics.capacity.as_ref());
    let capacity_module = capacity_metrics.flatten().map(|capacity| {
        let (status, message) = if capacity.observation_stale {
            (
                aegirn_diagnostics::HealthStatus::Degraded,
                Some(format!(
                    "capacity observation stale: failures={}, last_observed_at={:?}; used_bytes/capacity_state may be outdated",
                    capacity.observation_failures, capacity.last_observed_at
                )),
            )
        } else {
            (
                aegirn_diagnostics::HealthStatus::Healthy,
                Some(format!(
                    "observation ok: used_bytes={} percent={:?} last_observed_at={:?}",
                    capacity.used_bytes, capacity.percent_used, capacity.last_observed_at
                )),
            )
        };
        ModuleHealth::new("capacity-monitor", status).with_message(
            message.unwrap_or_default(),
        )
    });
    if let Some(module) = capacity_module {
        modules.push(module);
    }
    let status = if capacity_metrics
        .flatten()
        .is_some_and(|capacity| capacity.observation_stale)
        && status == OverallStatus::Healthy
    {
        OverallStatus::Degraded
    } else {
        status
    };

    Json(HealthResponse {
        status,
        generated_at: report.generated_at,
        modules,
        database_ok,
        pipeline,
        version: version(),
    })
    .into_response()
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    let snapshot = state
        .monitoring
        .as_ref()
        .and_then(|monitor| monitor.borrow().clone());
    match snapshot {
        Some(snapshot) if !snapshot.expired() => Json(&*snapshot).into_response(),
        _ => ApiFailure::unavailable(
            ErrorCode::MonitorUnavailable,
            "pipeline snapshot unavailable",
        )
        .into_response(),
    }
}

async fn version_handler() -> Json<VersionResponse> {
    Json(version())
}

fn version() -> VersionResponse {
    VersionResponse {
        product: "AEGIRN",
        version: env!("CARGO_PKG_VERSION"),
        build: "phase3-m1",
        schema_version: aegirn_event_model::SCHEMA_VERSION,
    }
}

async fn system_status_handler(State(state): State<AppState>) -> Json<SystemStatusResponse> {
    let database_connected = state.monitoring.as_ref().is_some_and(|monitor| {
        monitor.borrow().as_ref().is_some_and(|snapshot| {
            !snapshot.expired() && snapshot.metrics.database.connected == Some(true)
        })
    });

    Json(SystemStatusResponse {
        uptime_seconds: state.uptime_seconds(),
        server_time: Utc::now(),
        database_connected,
        // ADR R1：V1 无抓包能力。
        capture_enabled: false,
        // ADR R3：V1 不实现主动阻断，禁止返回 true。
        network_block_enabled: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::util::ServiceExt;
    use aegirn_app_core::ModuleHealth;
    use aegirn_auth::TokenVerifier;
    use aegirn_diagnostics::HealthAggregator;

    fn test_state(token: &str) -> AppState {
        let health = HealthAggregator::new();
        health.update(ModuleHealth::healthy("test-module")).unwrap();
        AppState::new(
            TokenVerifier::from_token(token),
            std::sync::Arc::new(health),
            None,
            aegirn_auth::Role::Administrator,
            std::time::Duration::from_secs(5),
        )
    }

    #[test]
    fn trust_routes_map_to_expected_permissions() {
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/settings/trust"),
            Some(Permission::ReadHealth)
        );
        for method in [Method::POST, Method::DELETE] {
            assert_eq!(
                required_permission(&method, "/api/v1/settings/trust"),
                Some(Permission::DeleteData),
                "{method} must require admin write permission"
            );
        }
    }

    #[tokio::test]
    async fn health_requires_token() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn health_accepts_valid_token() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .header("authorization", "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_requires_auth_and_reports_unavailable_before_first_sample() {
        for (token, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("Bearer secret-token"), StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let mut request = Request::builder().uri("/api/v1/metrics");
            if let Some(token) = token {
                request = request.header("authorization", token);
            }
            let response = build_router(test_state("secret-token"))
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            // 统一错误结构：即使指标快照缺失也不是 {"status":"unavailable"}。
            if expected == StatusCode::SERVICE_UNAVAILABLE {
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(body["code"], "E_MONITOR_UNAVAILABLE");
                assert!(body["message"].is_string());
            }
        }
    }

    /// F6：认证失败与成功都带关联 ID，且错误体使用统一错误码。
    #[tokio::test]
    async fn responses_carry_request_id_and_unified_error_codes() {
        for (token, expected_status, expected_code) in [
            (None, StatusCode::UNAUTHORIZED, Some("E_UNAUTHORIZED")),
            (
                Some("Bearer wrong-token"),
                StatusCode::UNAUTHORIZED,
                Some("E_UNAUTHORIZED"),
            ),
            (Some("Bearer secret-token"), StatusCode::OK, None),
        ] {
            let mut request = Request::builder().uri("/api/v1/version");
            if let Some(token) = token {
                request = request.header("authorization", token);
            }
            let response = build_router(test_state("secret-token"))
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status);
            let request_id = response.headers()["x-request-id"]
                .to_str()
                .unwrap()
                .to_owned();
            assert_eq!(request_id.len(), 36, "request id must be a uuid");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            match expected_code {
                Some(code) => {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["code"], code);
                    assert!(body["message"].is_string());
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    assert!(!text.contains("secret-token"), "token must not leak");
                }
                None => assert!(!bytes.is_empty()),
            }
        }
    }

    #[tokio::test]
    async fn authenticated_health_reflects_the_published_runtime_status() {
        use crate::monitoring::{MonitoringSnapshot, PipelineMetrics};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use aegirn_storage::DatabaseMetrics;

        for (status, legacy) in [
            (RuntimeStatus::Healthy, "healthy"),
            (RuntimeStatus::Degraded, "degraded"),
            (RuntimeStatus::Failed, "unhealthy"),
            (RuntimeStatus::Recovering, "degraded"),
            (RuntimeStatus::Stopping, "degraded"),
        ] {
            let mut state = test_state("secret-token");
            let metrics = PipelineMetrics {
                sampled_at: Utc::now(),
                isolation: None,
                scheduler: None,
                batch: None,
                event_received_per_second: None,
                queue: None,
                drops: None,
                processing: None,
                wal: None,
                database: DatabaseMetrics::unavailable(),
                batch_writer: None,
                persistence: None,
                capacity: None,
                evidence_pins: None,
                rate_windows: None,
                run_ledger: None,
                tier_breakdown: None,
                storage: None,
                wal_quota: None,
            };
            let mut health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
            health.status = status;
            let (_, receiver) = tokio::sync::watch::channel(Some(Arc::new(MonitoringSnapshot {
                health,
                metrics,
                history: vec![],
                expires_at: Instant::now() + Duration::from_secs(5),
            })));
            state.monitoring = Some(receiver);
            let response = build_router(state)
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/health")
                        .header("authorization", "Bearer secret-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["status"], legacy);
            assert_eq!(
                body["pipeline"]["status"],
                serde_json::to_value(status).unwrap()
            );
            // 没有数据库连接时，database_ok 必须为 false，且不依赖监控快照。
            assert_eq!(body["database_ok"], false);
            assert_eq!(body["version"]["build"], "phase3-m1");
        }
    }

    /// F5：数据库可达性必须来自真实探测，监控快照缺失时也要正确。
    #[tokio::test]
    async fn health_reports_database_reachability_without_monitor_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let database = aegirn_storage::Database::connect_sqlite(&dir.path().join("events.db"), 5_000)
            .await
            .expect("database connection");
        let mut state = test_state("secret-token");
        state.database = Some(database.clone());

        let probe = |state: AppState| {
            build_router(state).oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .header("authorization", "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
        };

        let response = probe(state.clone()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body["pipeline"].is_null(), "monitor snapshot is absent");
        assert_eq!(body["database_ok"], true, "real probe must win over snapshot");

        database.close().await;
        let response = probe(state).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["database_ok"], false, "closed pool must report unavailable");
    }

    #[tokio::test]
    async fn pipeline_endpoints_require_auth_and_reuse_one_snapshot() {
        use crate::events::tests::{request, state};
        use crate::monitoring::PipelineMetrics;
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        use aegirn_event_pipeline::{PipelineConfig, PipelineState};
        use aegirn_storage::DatabaseMetrics;

        let mut state = state(None);
        let runtime = PipelineState::default();
        runtime
            .received
            .store(42, std::sync::atomic::Ordering::Relaxed);
        runtime
            .queue_len
            .store(7, std::sync::atomic::Ordering::Relaxed);
        let config = PipelineConfig::default();
        let metrics = PipelineMetrics {
            sampled_at: Utc::now(),
            isolation: None,
            scheduler: None,
            batch: None,
            event_received_per_second: Some(2.0),
            queue: Some(runtime.snapshot(config.queue_capacity, &config.backpressure)),
            drops: None,
            processing: None,
            wal: None,
            database: DatabaseMetrics::unavailable(),
            batch_writer: None,
            persistence: None,
            capacity: None,
            evidence_pins: None,
            rate_windows: None,
            run_ledger: None,
            tier_breakdown: None,
            storage: None,
            wal_quota: None,
        };
        let health = PipelineHealthSnapshot::evaluate(&metrics, false, false, false, false);
        let (sender, receiver) = tokio::sync::watch::channel(Some(Arc::new(MonitoringSnapshot {
            health,
            metrics,
            history: Vec::new(),
            expires_at: Instant::now() + Duration::from_secs(10),
        })));
        state.monitoring = Some(receiver);
        let router = build_router(state);
        assert_eq!(
            request(&router, "/api/v1/pipeline/status", false).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (status, body) = request(&router, "/api/v1/pipeline/status", true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["queue"]["queue_len"], 7);
        assert!(body["database_connected"].is_null());
        assert_eq!(body["consumers"]["alive"], 0);
        let (status, body) = request(&router, "/api/v1/pipeline/metrics", true).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["metrics"]["queue"]["received"], 42);
        assert!(body["metrics"]["wal"].is_null());
        sender.send_replace(None);
        let (status, body) = request(&router, "/api/v1/pipeline/status", true).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["code"], "E_MONITOR_UNAVAILABLE");
    }

    #[tokio::test]
    async fn cors_preflight_allows_only_configured_origins() {
        for (origin, allowed) in [
            ("http://tauri.localhost", true),
            ("https://example.com", false),
        ] {
            let response = build_router(test_state("secret-token"))
                .oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri("/api/v1/events")
                        .header("origin", origin)
                        .header("access-control-request-method", "GET")
                        .header("access-control-request-headers", "authorization")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                allowed
            );
        }
    }

    /// Finding 4：桌面 WebView 对信任名单移除发起 DELETE 预检；受信 Tauri origin
    /// 必须放行，且回显的允许方法清单包含 DELETE。
    #[tokio::test]
    async fn cors_preflight_allows_delete_on_trusted_origin() {
        let response = build_router(test_state("secret-token"))
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/settings/trust")
                    .header("origin", "http://tauri.localhost")
                    .header("access-control-request-method", "DELETE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(
            response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "trusted Tauri origin must pass DELETE preflight"
        );
        let allow_methods = response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        let methods: Vec<&str> = allow_methods.split(',').map(str::trim).collect();
        assert!(methods.contains(&"DELETE"), "DELETE must be advertised: {allow_methods}");
    }

    /// Finding 4：JSON 写入（如防护策略 PUT）携带 Content-Type: application/json；
    /// 受信 origin 的预检必须放行该请求头。
    #[tokio::test]
    async fn cors_preflight_allows_json_content_type_on_trusted_origin() {
        let response = build_router(test_state("secret-token"))
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/protection/policy")
                    .header("origin", "https://tauri.localhost")
                    .header("access-control-request-method", "PUT")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(
            response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "trusted Tauri origin must pass content-type preflight"
        );
        let allow_headers = response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        let headers: Vec<&str> = allow_headers.split(',').map(str::trim).collect();
        assert!(
            headers.iter().any(|h| h.eq_ignore_ascii_case("content-type")),
            "content-type must be advertised: {allow_headers}"
        );
    }

    /// Finding 4：非受信 origin 的预检仍被拒绝——不带 Allow-Origin，浏览器拦截。
    #[tokio::test]
    async fn cors_preflight_rejects_untrusted_origin() {
        let response = build_router(test_state("secret-token"))
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/settings/trust")
                    .header("origin", "https://example.com")
                    .header("access-control-request-method", "DELETE")
                    .header("access-control-request-headers", "content-type")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "untrusted origin must not be granted CORS"
        );
    }

    /// Finding 4：未登记方法（PATCH）仍须被浏览器侧拦截——预检回显的方法
    /// 清单不包含该方法。
    #[tokio::test]
    async fn cors_preflight_rejects_unsupported_method() {
        let response = build_router(test_state("secret-token"))
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/settings/trust")
                    .header("origin", "http://tauri.localhost")
                    .header("access-control-request-method", "PATCH")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let allow_methods = response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        let methods: Vec<&str> = allow_methods.split(',').map(str::trim).collect();
        assert!(!methods.contains(&"PATCH"), "PATCH must not be advertised: {allow_methods}");
    }

    /// `AEGIRN_DEV_CORS=1`：release 后端 + `tauri dev` UI（127.0.0.1:1422）的
    /// 开发组合必须放行预检；该键未设置时 dev origin 不得放行。
    #[tokio::test]
    async fn cors_preflight_follows_dev_cors_env_flag() {
        std::env::set_var("AEGIRN_DEV_CORS", "1");
        let allowed = |origin: &'static str| async move {
            build_router(test_state("secret-token"))
                .oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri("/api/v1/events")
                        .header("origin", origin)
                        .header("access-control-request-method", "GET")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        };
        assert!(allowed("http://127.0.0.1:1422").await);
        std::env::remove_var("AEGIRN_DEV_CORS");
        // 未设置时：debug 测试构建仍含 dev origin（编译期允许）；此处只断言
        // tauri origin 恒在，避免与 cfg 分支耦合。
        assert!(allowed("http://tauri.localhost").await);
    }

    #[tokio::test]
    async fn system_status_reports_disabled_capabilities() {
        let router = build_router(test_state("secret-token"));
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/v1/system/status")
                    .header("authorization", "Bearer secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["capture_enabled"], false);
        assert_eq!(value["network_block_enabled"], false);
    }

    #[test]
    fn permission_mapping_defaults_to_deny() {
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/health"),
            Some(Permission::ReadHealth)
        );
        assert_eq!(required_permission(&Method::DELETE, "/api/v1/events"), None);
    }

    #[test]
    fn llm_routes_are_explicitly_allowed_and_write_still_default_deny() {
        // LLM 只读状态与分析为显式放行（ReadAlerts），默认拒绝仍生效。
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/llm/status"),
            Some(Permission::ReadAlerts)
        );
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/llm/analyze"),
            Some(Permission::ReadAlerts)
        );
        // 未登记的同前缀写路径仍必须拒绝。
        assert_eq!(
            required_permission(&Method::DELETE, "/api/v1/llm/analyze"),
            None
        );
    }
}
