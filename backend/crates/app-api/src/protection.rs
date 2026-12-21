//! 防护策略 API：读取与原子更新运行时保护开关。
//!
//! 契约：
//! - `GET  /api/v1/protection/policy`：`ReadHealth`，返回运行时策略快照
//!   （5 个布尔字段扁平 JSON，不含嵌套）；
//! - `PUT  /api/v1/protection/policy`：`ManagePolicies`，请求体必须是完整的 5 个布尔字段。
//!   流程：审计 intent → 互斥锁内读取磁盘最新完整配置 → 替换 `protection` → 原子保存 →
//!   保存成功后替换运行时策略 → 审计 result `success`。任何一步失败都记录 `failed`，
//!   且运行时策略保持不变（绝不让内存先于磁盘生效）。
//! - 策略存储/配置路径未注入时返回 503 `E_IO`，不伪造默认策略。
//!
//! 审计 action = `protection.policy.update`，target = `protection-policy`。

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::Json;

use aegirn_app_common::{ProtectionFlags, RuntimePolicy};

use crate::audit::{begin, finish, finish_failure, RequestId};
use crate::error::{ApiFailure, ErrorCode};
use crate::state::AppState;

/// 审计动作：高权策略变更。
pub(crate) const AUDIT_ACTION: &str = "protection.policy.update";
/// 审计目标：策略对象（不把本机配置路径写入审计目标）。
pub(crate) const AUDIT_TARGET: &str = "protection-policy";

fn unavailable() -> ApiFailure {
    ApiFailure::unavailable(ErrorCode::Io, "protection policy is not available")
}

fn policy_of(state: &AppState) -> Result<&Arc<RuntimePolicy>, ApiFailure> {
    state.protection.as_ref().ok_or_else(unavailable)
}

/// GET /api/v1/protection/policy
pub(crate) async fn get_policy(
    State(state): State<AppState>,
) -> Result<Json<ProtectionFlags>, ApiFailure> {
    Ok(Json(policy_of(&state)?.snapshot()))
}

/// PUT /api/v1/protection/policy
pub(crate) async fn update_policy(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    payload: Result<Json<ProtectionFlags>, JsonRejection>,
) -> Result<Json<ProtectionFlags>, ApiFailure> {
    // 非对象、未知字段、缺失字段、非法 JSON 一律 400 统一错误体，且不写审计、不改状态。
    let Json(flags) = payload.map_err(|_| {
        ApiFailure::invalid(
            "protection policy body must be a JSON object with all five boolean fields",
        )
    })?;

    // 高权操作先落 intent；审计不可用时拒绝执行（与 risk_events::delete_alert 一致）。
    begin(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET).await?;

    let (Some(policy), Some(config_path)) = (state.protection.clone(), state.config_path.clone())
    else {
        tracing::error!(
            action = AUDIT_ACTION,
            "protection policy update refused: runtime policy or config path not injected"
        );
        finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "failed").await;
        return Err(unavailable());
    };

    // 串行化写操作，避免并发 PUT 以旧配置互相覆盖。
    let _guard = state.protection_write_lock.lock().await;

    // 1) 读取磁盘上的最新完整配置，只替换 protection，保留其余字段与未提交的运维修改。
    let load_path = config_path.clone();
    let loaded = match tokio::task::spawn_blocking(move || aegirn_config::load_from_path(&load_path))
        .await
    {
        Ok(result) => result,
        Err(join_error) => {
            tracing::error!(
                %join_error,
                action = AUDIT_ACTION,
                "protection policy load task failed"
            );
            finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "failed").await;
            return Err(unavailable());
        }
    };
    let mut config = match loaded {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(
                code = error.code(),
                action = AUDIT_ACTION,
                "protection policy update failed: latest config could not be loaded"
            );
            finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "failed").await;
            return Err(unavailable());
        }
    };
    config.protection = flags;

    // 2) 原子保存并自检；失败时运行时策略绝不改变。
    let save_path = config_path.clone();
    let saved =
        tokio::task::spawn_blocking(move || aegirn_config::save_to_path(&save_path, &config)).await;
    let save_result = match saved {
        Ok(result) => result,
        Err(join_error) => {
            tracing::error!(
                %join_error,
                action = AUDIT_ACTION,
                "protection policy save task failed"
            );
            finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "failed").await;
            return Err(ApiFailure::unavailable(
                ErrorCode::Io,
                "protection policy could not be persisted",
            ));
        }
    };
    if let Err(error) = save_result {
        tracing::warn!(
            code = error.code(),
            action = AUDIT_ACTION,
            "protection policy update failed to persist; runtime policy unchanged"
        );
        finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "failed").await;
        return Err(ApiFailure::unavailable(
            ErrorCode::Io,
            "protection policy could not be persisted",
        ));
    }

    // 3) 落盘成功后才切换运行时策略（与检测/行为阶段、采集器共享同一实例）。
    let previous = policy.replace(flags);
    tracing::info!(
        paused = flags.paused,
        behavior_correlation = flags.behavior_correlation,
        malicious_file_drop = flags.malicious_file_drop,
        persistence_monitoring = flags.persistence_monitoring,
        large_file_monitoring = flags.large_file_monitoring,
        previous_paused = previous.paused,
        previous_behavior_correlation = previous.behavior_correlation,
        previous_malicious_file_drop = previous.malicious_file_drop,
        previous_persistence_monitoring = previous.persistence_monitoring,
        previous_large_file_monitoring = previous.large_file_monitoring,
        action = AUDIT_ACTION,
        "protection policy updated"
    );

    if let Err(error) = finish(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "success").await {
        finish_failure(&state, &request_id.0, AUDIT_ACTION, AUDIT_TARGET, "audit_failed").await;
        return Err(error);
    }

    Ok(Json(policy.snapshot()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::http::{header, HeaderMap, Method, Request, StatusCode};
    use axum::Router;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    use aegirn_auth::{Role, TokenVerifier};
    use aegirn_config::AppConfig;
    use aegirn_diagnostics::HealthAggregator;
    use aegirn_storage::Database;

    use crate::routes::build_router;

    const TOKEN: &str = "protection-api-test-token";

    struct Fixture {
        _dir: tempfile::TempDir,
        path: PathBuf,
        policy: Arc<RuntimePolicy>,
        db: Database,
    }

    async fn fixture(initial: ProtectionFlags) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut config = AppConfig::default();
        config.protection = initial;
        aegirn_config::save_to_path(&path, &config).unwrap();
        let db = Database::connect_sqlite(&dir.path().join("audit.db"), 5_000)
            .await
            .unwrap();
        aegirn_storage::run_migrations(&db).await.unwrap();
        Fixture {
            _dir: dir,
            path,
            policy: Arc::new(RuntimePolicy::new(initial)),
            db,
        }
    }

    fn state_with(
        role: Role,
        db: Database,
        policy: Option<Arc<RuntimePolicy>>,
        path: Option<PathBuf>,
    ) -> AppState {
        let state = AppState::new(
            TokenVerifier::from_token(TOKEN),
            Arc::new(HealthAggregator::new()),
            Some(db),
            role,
            Duration::from_secs(5),
        );
        match (policy, path) {
            (Some(policy), Some(path)) => state.with_protection(policy, path),
            _ => state,
        }
    }

    async fn send(
        router: &Router,
        method: Method,
        path: &str,
        authorization: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(value) = authorization {
            builder = builder.header("authorization", value);
        }
        let body = match body {
            Some(body) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = router
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, headers, bytes)
    }

    fn json_body(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).expect("response body must be JSON")
    }

    fn request_id(headers: &HeaderMap) -> String {
        headers["x-request-id"].to_str().unwrap().to_owned()
    }

    async fn audit_rows(
        db: &Database,
        request_id: &str,
    ) -> Vec<(String, String, String, Option<String>)> {
        let pool = db.sqlite_pool().expect("sqlite pool");
        sqlx::query_as::<_, (String, String, String, Option<String>)>(
            "SELECT phase, action, target_id, outcome FROM audit_log \
             WHERE request_id = ? ORDER BY audit_id",
        )
        .bind(request_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    fn policy_body(flags: ProtectionFlags) -> String {
        serde_json::to_string(&flags).unwrap()
    }

    #[test]
    fn protection_routes_map_to_expected_permissions() {
        assert_eq!(
            crate::routes::required_permission(&Method::GET, "/api/v1/protection/policy"),
            Some(aegirn_auth::Permission::ReadHealth)
        );
        assert_eq!(
            crate::routes::required_permission(&Method::PUT, "/api/v1/protection/policy"),
            Some(aegirn_auth::Permission::ManagePolicies)
        );
        // 未登记的方法仍默认拒绝。
        for method in [Method::POST, Method::PATCH, Method::DELETE] {
            assert_eq!(
                crate::routes::required_permission(&method, "/api/v1/protection/policy"),
                None,
                "{method} must stay denied by default"
            );
        }
    }

    #[tokio::test]
    async fn get_returns_flat_snapshot_and_unavailable_without_injection() {
        let stored = ProtectionFlags {
            paused: true,
            behavior_correlation: false,
            malicious_file_drop: true,
            persistence_monitoring: false,
            large_file_monitoring: true,
        };
        let fixture = fixture(stored).await;
        let router = build_router(state_with(
            Role::Administrator,
            fixture.db.clone(),
            Some(fixture.policy.clone()),
            Some(fixture.path.clone()),
        ));
        let auth = format!("Bearer {TOKEN}");

        let (status, _, bytes) = send(
            &router,
            Method::GET,
            "/api/v1/protection/policy",
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let body = json_body(&bytes);
        let object = body.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "behavior_correlation",
                "large_file_monitoring",
                "malicious_file_drop",
                "paused",
                "persistence_monitoring",
            ],
            "snapshot must be a flat object with only the five policy switches"
        );
        assert_eq!(body, serde_json::to_value(stored).unwrap());

        // 未携带令牌：401（认证在权限与处理器之前）。
        let (status, _, _) = send(&router, Method::GET, "/api/v1/protection/policy", None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // 未注入策略：503 且不伪造默认策略。
        let bare = build_router(state_with(
            Role::Administrator,
            fixture.db.clone(),
            None,
            None,
        ));
        let (status, _, bytes) = send(
            &bare,
            Method::GET,
            "/api/v1/protection/policy",
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let body = json_body(&bytes);
        assert_eq!(body["code"], "E_IO");
        assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
    }

    #[tokio::test]
    async fn put_persists_config_updates_runtime_and_audits_intent_and_success() {
        let fixture = fixture(ProtectionFlags::default()).await;
        let router = build_router(state_with(
            Role::Administrator,
            fixture.db.clone(),
            Some(fixture.policy.clone()),
            Some(fixture.path.clone()),
        ));
        let auth = format!("Bearer {TOKEN}");
        let updated = ProtectionFlags {
            paused: false,
            behavior_correlation: false,
            malicious_file_drop: false,
            persistence_monitoring: true,
            large_file_monitoring: false,
        };

        let (status, headers, bytes) = send(
            &router,
            Method::PUT,
            "/api/v1/protection/policy",
            Some(&auth),
            Some(&policy_body(updated)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(json_body(&bytes), serde_json::to_value(updated).unwrap());

        // 运行时策略与磁盘配置都已更新。
        assert_eq!(fixture.policy.snapshot(), updated);
        let persisted = aegirn_config::load_from_path(&fixture.path).unwrap();
        assert_eq!(persisted.protection, updated);

        // 审计：intent + result(success)，action/target 固定。
        let rows = audit_rows(&fixture.db, &request_id(&headers)).await;
        assert_eq!(
            rows,
            vec![
                (
                    "intent".to_string(),
                    AUDIT_ACTION.to_string(),
                    AUDIT_TARGET.to_string(),
                    None,
                ),
                (
                    "result".to_string(),
                    AUDIT_ACTION.to_string(),
                    AUDIT_TARGET.to_string(),
                    Some("success".to_string()),
                ),
            ]
        );

        // GET 反映最新运行时策略。
        let (status, _, bytes) = send(
            &router,
            Method::GET,
            "/api/v1/protection/policy",
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_body(&bytes), serde_json::to_value(updated).unwrap());

        fixture.db.close().await;
    }

    #[tokio::test]
    async fn put_failure_when_config_missing_or_save_fails_keeps_runtime_and_audits_failed() {
        let auth = format!("Bearer {TOKEN}");
        let attempted = ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        };
        let attempted_body = policy_body(attempted);

        // 情形 A：配置文件不存在（读取最新配置失败）→ 503，运行时不变，审计 failed。
        let fixture_a = fixture(ProtectionFlags::default()).await;
        let missing = fixture_a._dir.path().join("absent.json");
        let router = build_router(state_with(
            Role::Administrator,
            fixture_a.db.clone(),
            Some(fixture_a.policy.clone()),
            Some(missing),
        ));
        let (status, headers, bytes) = send(
            &router,
            Method::PUT,
            "/api/v1/protection/policy",
            Some(&auth),
            Some(&attempted_body),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&bytes)["code"], "E_IO");
        assert_eq!(
            fixture_a.policy.snapshot(),
            ProtectionFlags::default(),
            "runtime policy must not change when config cannot be read"
        );
        let rows = audit_rows(&fixture_a.db, &request_id(&headers)).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "intent");
        assert_eq!(rows[1].0, "result");
        assert_eq!(rows[1].3.as_deref(), Some("failed"));
        fixture_a.db.close().await;

        // 情形 B：配置可读但无法保存（锁文件路径被目录占用）→ 503，运行时与磁盘均不变。
        let fixture_b = fixture(ProtectionFlags::default()).await;
        let lock_path = fixture_b.path.with_file_name(".config.json.lock");
        // 夹具保存时已生成锁文件；替换成同名目录使后续保存无法获取锁。
        if lock_path.exists() {
            std::fs::remove_file(&lock_path).unwrap();
        }
        std::fs::create_dir(&lock_path).unwrap();
        let router = build_router(state_with(
            Role::Administrator,
            fixture_b.db.clone(),
            Some(fixture_b.policy.clone()),
            Some(fixture_b.path.clone()),
        ));
        let (status, headers, bytes) = send(
            &router,
            Method::PUT,
            "/api/v1/protection/policy",
            Some(&auth),
            Some(&attempted_body),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&bytes)["code"], "E_IO");
        assert_eq!(
            fixture_b.policy.snapshot(),
            ProtectionFlags::default(),
            "runtime policy must not change when persistence fails"
        );
        let persisted = aegirn_config::load_from_path(&fixture_b.path).unwrap();
        assert_eq!(persisted.protection, ProtectionFlags::default());
        let rows = audit_rows(&fixture_b.db, &request_id(&headers)).await;
        assert_eq!(rows.len(), 2, "intent + failed result expected: {rows:?}");
        assert_eq!(rows[1].0, "result");
        assert_eq!(rows[1].3.as_deref(), Some("failed"));
        fixture_b.db.close().await;

        // 情形 C：未注入运行时策略/配置路径（但审计可用）→ 503 且记录 failed。
        let fixture_c = fixture(ProtectionFlags::default()).await;
        let router = build_router(state_with(
            Role::Administrator,
            fixture_c.db.clone(),
            None,
            None,
        ));
        let (status, headers, bytes) = send(
            &router,
            Method::PUT,
            "/api/v1/protection/policy",
            Some(&auth),
            Some(&attempted_body),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&bytes)["code"], "E_IO");
        let rows = audit_rows(&fixture_c.db, &request_id(&headers)).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "intent");
        assert_eq!(rows[1].3.as_deref(), Some("failed"));
        fixture_c.db.close().await;
    }

    #[tokio::test]
    async fn put_failure_when_audit_unavailable_refuses_action() {
        // 数据库缺失：begin 失败 → 503 E_DATABASE，运行时策略与磁盘配置均不变。
        let fixture = fixture(ProtectionFlags::default()).await;
        let no_db = AppState::new(
            TokenVerifier::from_token(TOKEN),
            Arc::new(HealthAggregator::new()),
            None,
            Role::Administrator,
            Duration::from_secs(5),
        )
        .with_protection(fixture.policy.clone(), fixture.path.clone());
        let router = build_router(no_db);
        let attempted = policy_body(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });
        let (status, _, bytes) = send(
            &router,
            Method::PUT,
            "/api/v1/protection/policy",
            Some(&format!("Bearer {TOKEN}")),
            Some(&attempted),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json_body(&bytes)["code"], "E_DATABASE");
        assert_eq!(fixture.policy.snapshot(), ProtectionFlags::default());
        assert_eq!(
            aegirn_config::load_from_path(&fixture.path)
                .unwrap()
                .protection,
            ProtectionFlags::default()
        );
        fixture.db.close().await;
    }

    #[tokio::test]
    async fn put_rejects_unknown_missing_and_malformed_payloads_without_side_effects() {
        let fixture = fixture(ProtectionFlags::default()).await;
        let router = build_router(state_with(
            Role::Administrator,
            fixture.db.clone(),
            Some(fixture.policy.clone()),
            Some(fixture.path.clone()),
        ));
        let auth = format!("Bearer {TOKEN}");

        for (label, body) in [
            (
                "unknown field",
                r#"{"paused":true,"behavior_correlation":true,"malicious_file_drop":true,"persistence_monitoring":true,"large_file_monitoring":true,"unknown":false}"#,
            ),
            ("missing fields", r#"{"paused":true}"#),
            ("empty object", r#"{}"#),
            ("malformed json", r#"{"paused":true"#),
            ("wrong field type", r#"{"paused":"yes","behavior_correlation":true,"malicious_file_drop":true,"persistence_monitoring":true,"large_file_monitoring":true}"#),
            ("truncated sequence", r#"[true,true]"#),
        ] {
            let (status, headers, bytes) = send(
                &router,
                Method::PUT,
                "/api/v1/protection/policy",
                Some(&auth),
                Some(body),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {:?}", json_body(&bytes));
            let parsed = json_body(&bytes);
            assert_eq!(parsed["code"], "E_INVALID_INPUT", "{label}");
            assert!(parsed["message"].as_str().is_some_and(|m| !m.is_empty()), "{label}");
            // 非法请求在校验层被拒：无审计、无状态变更。
            assert!(
                audit_rows(&fixture.db, &request_id(&headers)).await.is_empty(),
                "{label}: invalid payload must not be audited as a high-risk action"
            );
        }

        assert_eq!(fixture.policy.snapshot(), ProtectionFlags::default());
        assert_eq!(
            aegirn_config::load_from_path(&fixture.path)
                .unwrap()
                .protection,
            ProtectionFlags::default()
        );
        assert_eq!(
            serde_json::to_value(ProtectionFlags::default()).unwrap(),
            json!({
                "paused": false,
                "behavior_correlation": true,
                "malicious_file_drop": true,
                "persistence_monitoring": true,
                "large_file_monitoring": true
            })
        );
        fixture.db.close().await;
    }

    #[tokio::test]
    async fn restricted_roles_are_forbidden_from_updating_policy() {
        let fixture = fixture(ProtectionFlags::default()).await;
        let auth = format!("Bearer {TOKEN}");
        let attempted = policy_body(ProtectionFlags {
            paused: true,
            ..ProtectionFlags::default()
        });

        for role in [Role::Observer, Role::Auditor] {
            let router = build_router(state_with(
                role,
                fixture.db.clone(),
                Some(fixture.policy.clone()),
                Some(fixture.path.clone()),
            ));
            let (status, headers, bytes) = send(
                &router,
                Method::PUT,
                "/api/v1/protection/policy",
                Some(&auth),
                Some(&attempted),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{role:?}");
            let body = json_body(&bytes);
            assert_eq!(body["code"], "E_FORBIDDEN", "{role:?}");
            let object = body.as_object().unwrap();
            let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(keys, vec!["code", "message"], "{role:?}");
            assert!(
                audit_rows(&fixture.db, &request_id(&headers)).await.is_empty(),
                "{role:?}: denied request must not reach the audited handler"
            );

            // ReadHealth 仍允许读取。
            let (status, _, _) = send(
                &router,
                Method::GET,
                "/api/v1/protection/policy",
                Some(&auth),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{role:?}");
        }

        assert_eq!(fixture.policy.snapshot(), ProtectionFlags::default());
        assert_eq!(
            aegirn_config::load_from_path(&fixture.path)
                .unwrap()
                .protection,
            ProtectionFlags::default()
        );
        fixture.db.close().await;
    }
}
