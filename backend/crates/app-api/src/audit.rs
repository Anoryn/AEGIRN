//! 高权操作持久审计辅助。


use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

fn pool_of(state: &AppState) -> Result<&sqlx::SqlitePool, ApiFailure> {
    state
        .database
        .as_ref()
        .and_then(|db| db.sqlite_pool())
        .ok_or_else(|| {
            ApiFailure::new(
                ErrorCode::Database,
                "audit storage unavailable; high-risk action refused",
            )
        })
}

pub(crate) async fn begin(
    state: &AppState,
    request_id: &str,
    action: &str,
    target: &str,
) -> Result<(), ApiFailure> {
    let pool = pool_of(state)?;
    aegirn_audit::record_intent(pool, request_id, action, target)
        .await
        .map_err(|error| {
            tracing::error!(%error, action, target, "high-risk intent audit failed; action refused");
            ApiFailure::new(
                ErrorCode::Database,
                "audit unavailable; high-risk action refused",
            )
        })
}

pub(crate) async fn finish(
    state: &AppState,
    request_id: &str,
    action: &str,
    target: &str,
    outcome: &str,
) -> Result<(), ApiFailure> {
    let pool = pool_of(state)?;
    match aegirn_audit::record_result(pool, request_id, action, target, outcome).await {
        Ok(()) => Ok(()),
        Err(error) => {
            tracing::error!(%error, action, target, outcome, "high-risk result audit failed");
            let _ = aegirn_audit::record_unknown(
                pool,
                request_id,
                action,
                target,
                &format!("result audit failed after outcome={outcome}: {}", error.code()),
            )
            .await;
            Err(ApiFailure::new(
                ErrorCode::Database,
                "high-risk action outcome could not be durably audited",
            ))
        }
    }
}

pub(crate) async fn finish_failure(
    state: &AppState,
    request_id: &str,
    action: &str,
    target: &str,
    outcome: &str,
) {
    let pool = match pool_of(state) {
        Ok(pool) => pool,
        Err(_) => return,
    };
    if let Err(error) = aegirn_audit::record_result(pool, request_id, action, target, outcome).await {
        tracing::error!(%error, action, target, "high-risk failure result audit failed");
        let _ = aegirn_audit::record_unknown(pool, request_id, action, target, outcome).await;
    }
}



#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use aegirn_auth::{Role, TokenVerifier};
    use aegirn_diagnostics::HealthAggregator;
    use aegirn_storage::Database;

    fn state_with_db(db: Option<Database>) -> AppState {
        AppState::new(
            TokenVerifier::from_token("admin-token"),
            Arc::new(HealthAggregator::new()),
            db,
            Role::Administrator,
            Duration::from_secs(2),
        )
    }

    #[tokio::test]
    async fn audit_unavailable_refuses_high_risk_action() {
        let state = state_with_db(None);
        let error = begin(&state, "req-1", "quarantine.file", "C:\\x")
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Database));
    }

    #[tokio::test]
    async fn intent_and_result_are_persisted_per_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::connect_sqlite(&dir.path().join("audit.db"), 5_000)
            .await
            .unwrap();
        aegirn_storage::run_migrations(&db).await.unwrap();
        let state = state_with_db(Some(db.clone()));
        begin(&state, "req-2", "quarantine.file", "C:\\x")
            .await
            .unwrap();
        finish(&state, "req-2", "quarantine.file", "C:\\x", "success")
            .await
            .unwrap();
        let records = aegirn_audit::records_for_request(db.sqlite_pool().unwrap(), "req-2")
            .await
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, "intent");
        assert_eq!(records[1].0, "result");
        assert_eq!(records[1].2.as_deref(), Some("success"));
        db.close().await;
    }

    #[tokio::test]
    async fn result_audit_failure_preserves_unknown_record() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::connect_sqlite(&dir.path().join("audit_unknown.db"), 5_000)
            .await
            .unwrap();
        aegirn_storage::run_migrations(&db).await.unwrap();
        let pool = db.sqlite_pool().unwrap();
        sqlx::query(
            "CREATE TRIGGER fail_result_audit BEFORE INSERT ON audit_log \
             WHEN NEW.phase = 'result' BEGIN SELECT RAISE(ABORT, 'forced result failure'); END",
        )
        .execute(pool)
        .await
        .unwrap();
        let state = state_with_db(Some(db.clone()));
        begin(&state, "req-unknown", "quarantine.delete", "id-1")
            .await
            .unwrap();
        let error = finish(
            &state,
            "req-unknown",
            "quarantine.delete",
            "id-1",
            "success",
        )
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Database));
        let records = aegirn_audit::records_for_request(pool, "req-unknown")
            .await
            .unwrap();
        let phases: Vec<String> = records.into_iter().map(|row| row.0).collect();
        assert_eq!(phases, vec!["intent".to_string(), "unknown".to_string()]);
        db.close().await;
    }
}
