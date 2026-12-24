//! 手动 Retention 触发入口。
//!
//! 设计约束：
//! - **每次触发最多 3 轮**（`MANUAL_RETENTION_MAX_ROUNDS`），第 3 轮结束后必须
//!   停止，不允许自动第 4 轮；每轮内部受 `MAX_ROWS_PER_CYCLE`（100,000 行）与
//!   单轮时间预算约束；
//! - 串行执行：同一时刻只允许一个触发在跑，重复触发直接拒绝（不排队、不重试）；
//! - 触发为异步执行（HTTP 请求立即返回 202），结果写入状态供 `/status` 查询；
//!   这样不受 10s 请求超时影响，也不会因请求断开而中断清理；
//! - 无定时器、无后台重试、无补跑：本模块只在收到显式 POST 时执行；
//! - 自动调度（`maintenance.enabled=true` 的周期任务）与本入口相互独立，
//!   且共享同一套 RetentionParams 与保护规则（告警/证据/信任/隔离数据不受影响）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use aegirn_config::ResolvedPaths;
use aegirn_storage::{
    CapacityGuard, EvidencePinSet, RetentionControl, RetentionParams, MAX_ROWS_PER_CYCLE,
    MANUAL_RETENTION_MAX_ROUNDS,
};

use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

/// 每次人工触发的轮数硬上限（与 storage 层常量保持一致，双保险）。
pub const MANUAL_RUN_MAX_ROUNDS: u32 = MANUAL_RETENTION_MAX_ROUNDS;

/// 计算除主库外纳入容量预算的其他存储目录总大小（WAL 应用日志 + 运行日志 + 隔离区）。
pub type OtherStorageProbe = Arc<dyn Fn() -> Result<u64, String> + Send + Sync>;

/// 手动 Retention 控制块：bootstrap 阶段注入 AppState，API 层通过它触发清理。
#[derive(Clone)]
pub struct ManualRetentionControl {
    pub db: Arc<aegirn_storage::Database>,
    pub guard: Arc<CapacityGuard>,
    pub pins: Arc<EvidencePinSet>,
    pub params: RetentionParams,
    pub paths: ResolvedPaths,
    pub other_storage_probe: OtherStorageProbe,
    /// 与自动周期任务共享的暂停/恢复控制块。
    pub retention_control: Arc<RetentionControl>,
    /// 串行标志：true 表示已有触发在执行。
    pub running: Arc<AtomicBool>,
    /// 最近一次触发结果（JSON 序列化的报告，含 rounds/cycles/total_deleted）。
    pub last_report: Arc<tokio::sync::Mutex<Option<serde_json::Value>>>,
}

impl ManualRetentionControl {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<aegirn_storage::Database>,
        guard: Arc<CapacityGuard>,
        pins: Arc<EvidencePinSet>,
        params: RetentionParams,
        paths: ResolvedPaths,
        other_storage_probe: OtherStorageProbe,
        retention_control: Arc<RetentionControl>,
    ) -> Self {
        Self {
            db,
            guard,
            pins,
            params,
            paths,
            other_storage_probe,
            retention_control,
            running: Arc::new(AtomicBool::new(false)),
            last_report: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }
}

#[derive(Serialize)]
struct RunAccepted {
    accepted: bool,
    max_rounds: u32,
    max_rows_per_round: u64,
    message: &'static str,
}

/// POST /api/v1/maintenance/retention/run
///
/// 触发一次人工保留清理：最多 3 轮、每轮最多 100,000 行。已在执行中时拒绝。
pub async fn retention_run_handler(State(state): State<AppState>) -> Response {
    let Some(control) = state.manual_retention.clone() else {
        return ApiFailure::unavailable(
            ErrorCode::MonitorUnavailable,
            "manual retention control is not configured",
        )
        .into_response();
    };
    // 串行入口：已在运行时直接拒绝，不排队（避免请求方误以为触发被累积）。
    if control
        .running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return ApiFailure::new(ErrorCode::Internal, "manual retention is already running")
            .into_response();
    }
    tokio::spawn(async move {
        // Drop 守卫：无论正常结束还是 panic，都必须复位 running 标志。
        struct ResetFlag(Arc<AtomicBool>);
        impl Drop for ResetFlag {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = ResetFlag(control.running.clone());
        // 物理磁盘探测：失败不伪造数值（None），清理轮内只按逻辑预算判定。
        let disk_free = match control.db.data_volume_free_bytes().await {
            Ok(free) => Some(free),
            Err(error) => {
                tracing::warn!(%error, "manual retention: disk free-space probe failed");
                None
            }
        };
        let other_bytes = (control.other_storage_probe)();
        let report = aegirn_storage::run_manual_retention_with_control(
            &control.db,
            &control.guard,
            &control.params,
            Some(control.pins.as_ref()),
            disk_free,
            other_bytes,
            MANUAL_RUN_MAX_ROUNDS,
            Some(control.retention_control.as_ref()),
        )
        .await;
        tracing::info!(
            rounds = report.rounds,
            total_deleted = report.total_deleted,
            "manual retention API trigger finished (hard limit: 3 rounds / 100000 rows per round)"
        );
        match serde_json::to_value(&report) {
            Ok(value) => *control.last_report.lock().await = Some(value),
            Err(error) => {
                tracing::error!(%error, "manual retention report serialization failed")
            }
        }
    });
    (
        axum::http::StatusCode::ACCEPTED,
        Json(RunAccepted {
            accepted: true,
            max_rounds: MANUAL_RUN_MAX_ROUNDS,
            max_rows_per_round: MAX_ROWS_PER_CYCLE,
            message: "manual retention started; poll /api/v1/maintenance/retention/status",
        }),
    )
        .into_response()
}

/// GET /api/v1/maintenance/retention/status
///
/// 返回人工触发是否在执行与最近一次触发的报告。
#[derive(Serialize)]
struct RetentionStatusResponse {
    running: bool,
    paused: bool,
    max_rounds_per_trigger: u32,
    max_rows_per_round: u64,
    max_delete_tx_rows: u32,
    control_stats: aegirn_storage::RetentionControlSnapshot,
    last_report: Option<serde_json::Value>,
}

pub async fn retention_status_handler(State(state): State<AppState>) -> Response {
    let Some(control) = state.manual_retention.clone() else {
        return ApiFailure::unavailable(
            ErrorCode::MonitorUnavailable,
            "manual retention control is not configured",
        )
        .into_response();
    };
    let last_report = control.last_report.lock().await.clone();
    Json(RetentionStatusResponse {
        running: control.running.load(Ordering::Acquire),
        paused: control.retention_control.is_paused(),
        max_rounds_per_trigger: MANUAL_RUN_MAX_ROUNDS,
        max_rows_per_round: MAX_ROWS_PER_CYCLE,
        max_delete_tx_rows: aegirn_storage::MAX_DELETE_TX_ROWS,
        control_stats: control.retention_control.snapshot(),
        last_report,
    })
    .into_response()
}

#[derive(Serialize)]
struct RetentionControlResponse {
    paused: bool,
    message: &'static str,
}

/// POST /api/v1/maintenance/retention/pause
/// 暂停自动与人工保留清理（当前有界写事务提交后生效，不持有写锁等待）。
pub async fn retention_pause_handler(State(state): State<AppState>) -> Response {
    let Some(control) = state.manual_retention.clone() else {
        return ApiFailure::unavailable(
            ErrorCode::MonitorUnavailable,
            "manual retention control is not configured",
        )
        .into_response();
    };
    control.retention_control.pause();
    Json(RetentionControlResponse {
        paused: true,
        message: "retention paused at the next batch boundary",
    })
    .into_response()
}

/// POST /api/v1/maintenance/retention/resume
/// 恢复自动与人工保留清理，从暂停时的游标/预算继续。
pub async fn retention_resume_handler(State(state): State<AppState>) -> Response {
    let Some(control) = state.manual_retention.clone() else {
        return ApiFailure::unavailable(
            ErrorCode::MonitorUnavailable,
            "manual retention control is not configured",
        )
        .into_response();
    };
    control.retention_control.resume();
    Json(RetentionControlResponse {
        paused: false,
        message: "retention resumed",
    })
    .into_response()
}
