//! 存储后端设置接口。设置保存在数据库之外的本地文件，切换后重启生效。

use std::time::Duration;

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use aegirn_auth::Permission;
use aegirn_config::{
    load_storage_backend, save_storage_backend, DatabaseBackend,
};

use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct StorageBackendResponse {
    /// 当前生效的后端（来自运行中数据库）。
    pub active_backend: Option<&'static str>,
    /// 已保存、将在重启后生效的后端。
    pub configured_backend: &'static str,
    pub connected: bool,
    pub mysql_configured: bool,
    pub restart_required: bool,
    pub sqlite_path_hint: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct StorageBackendRequest {
    pub backend: String,
}

fn settings_path(state: &AppState) -> Result<std::path::PathBuf, ApiFailure> {
    state.storage_settings_path.clone().ok_or_else(|| {
        ApiFailure::new(
            ErrorCode::Internal,
            "storage backend settings path is not configured",
        )
    })
}

fn backend_of(request: &StorageBackendRequest) -> Result<DatabaseBackend, ApiFailure> {
    DatabaseBackend::parse(&request.backend)
        .map_err(|_| ApiFailure::invalid("backend must be sqlite or mysql"))
}

fn mysql_url() -> Option<String> {
    std::env::var("AEGIRN_DATABASE_URL")
        .ok()
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
}

pub async fn get(State(state): State<AppState>) -> Result<Json<StorageBackendResponse>, ApiFailure> {
    let configured = match load_storage_backend(&settings_path(&state)?) {
        Ok(Some(settings)) => settings.backend,
        Ok(None) => state.configured_backend,
        Err(_) => {
            return Err(ApiFailure::new(
                ErrorCode::Internal,
                "storage backend settings file is unreadable",
            ))
        }
    };
    let active = state.database.as_ref().map(|db| match db.backend() {
        aegirn_storage::dialect::Backend::Sqlite => DatabaseBackend::Sqlite,
        aegirn_storage::dialect::Backend::MySql => DatabaseBackend::MySql,
    });
    Ok(Json(StorageBackendResponse {
        active_backend: active.map(|backend| backend.as_str()),
        configured_backend: configured.as_str(),
        connected: state.database.is_some(),
        mysql_configured: mysql_url().is_some(),
        restart_required: active.is_some_and(|active| active != configured),
        sqlite_path_hint: "<data_root>/var/aegirn.db",
    }))
}

pub async fn set(
    State(state): State<AppState>,
    Json(request): Json<StorageBackendRequest>,
) -> Result<Json<StorageBackendResponse>, ApiFailure> {
    if !state.role.has(Permission::DeleteData) {
        return Err(ApiFailure::new(
            ErrorCode::Forbidden,
            "administrator role is required to change storage backend",
        ));
    }
    let backend = backend_of(&request)?;
    if backend == DatabaseBackend::MySql {
        let Some(url) = mysql_url() else {
            return Err(ApiFailure::new(
                ErrorCode::InvalidInput,
                "MySQL is not configured: set AEGIRN_DATABASE_URL before switching",
            ));
        };
        let probe = tokio::time::timeout(
            Duration::from_secs(5),
            aegirn_storage::Database::connect_mysql(&url, 1, Duration::from_secs(3)),
        )
        .await;
        match probe {
            Ok(Ok(db)) => {
                if let Err(error) = db.health_check().await {
                    tracing::warn!(error = %error, "mysql health check failed during backend switch");
                    return Err(ApiFailure::new(
                        ErrorCode::Database,
                        "MySQL connection failed; backend was not changed",
                    ));
                }
                db.close().await;
            }
            _ => {
                return Err(ApiFailure::new(
                    ErrorCode::Database,
                    "MySQL connection timed out; backend was not changed",
                ))
            }
        }
    }
    save_storage_backend(&settings_path(&state)?, backend).map_err(|error| {
        tracing::error!(error = %error, "failed to persist storage backend selection");
        ApiFailure::new(
            ErrorCode::Internal,
            "could not save storage backend setting",
        )
    })?;
    get(State(state)).await
}
