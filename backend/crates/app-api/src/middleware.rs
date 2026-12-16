use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::warn;

use crate::error::{ApiFailure, ErrorCode};
use crate::routes::required_permission;
use crate::state::AppState;

/// 关联 ID 响应头，与审计日志中的 `request_id` 对应。
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// 从请求头提取 Bearer 令牌。
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let value = value.trim();
    let token = value.strip_prefix("Bearer ")?;
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// 将 Bearer 令牌解析为本次请求的角色：全权令牌使用 `state.role`，
/// 桌面受限令牌使用 `state.desktop_role`，其余返回 None。
pub(crate) fn resolve_role(state: &AppState, token: &str) -> Option<aegirn_auth::Role> {
    if state.verifier.verify(token) {
        Some(state.role)
    } else if state
        .desktop_verifier
        .as_ref()
        .is_some_and(|verifier| verifier.verify(token))
    {
        Some(state.desktop_role)
    } else {
        None
    }
}

/// 全局认证中间件：校验令牌 → 校验基础读权限 → 关联 ID → 审计。
pub async fn authenticate(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request<Body>,
    next: Next,
) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or(request.uri().path())
        .to_owned();
    let request_id = uuid::Uuid::new_v4().to_string();

    let token = match bearer_token(&headers) {
        Some(value) => value,
        None => {
            warn!(path = %path, "rejected request without bearer token");
            return finish(
                ApiFailure::new(ErrorCode::Unauthorized, "valid bearer token required")
                    .into_response(),
                &request_id,
                &path,
            );
        }
    };

    let Some(role) = resolve_role(&state, token) else {
        warn!(path = %path, "rejected request with invalid token");
        return finish(
            ApiFailure::new(ErrorCode::Unauthorized, "valid bearer token required").into_response(),
            &request_id,
            &path,
        );
    };

    let permission = required_permission(request.method(), &path);
    if !permission.is_some_and(|permission| role.has(permission)) {
        warn!(path = %path, "authenticated role lacks route permission");
        return finish(
            ApiFailure::new(ErrorCode::Forbidden, "role lacks the required capability")
                .into_response(),
            &request_id,
            &path,
        );
    }

    let mut request = request;
    request
        .extensions_mut()
        .insert(crate::audit::RequestId(request_id.clone()));
    let response = next.run(request).await;
    // 超时层返回空响应体；这里补成统一错误结构，避免前端拿到没有 body 的 408。
    let response = if response.status() == StatusCode::REQUEST_TIMEOUT
        && !response.headers().contains_key(header::CONTENT_TYPE)
    {
        ApiFailure::new(ErrorCode::RequestTimeout, "request timed out").into_response()
    } else {
        response
    };
    finish(response, &request_id, &path)
}

/// 统一附加关联 ID 并记录审计日志（不记录令牌与查询串）。
fn finish(mut response: Response, request_id: &str, path: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    tracing::info!(
        target: "aegirn::audit",
        event = "api_request",
        request_id = %request_id,
        path = %path,
        status = response.status().as_u16()
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extracts_bearer_token() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer abc.def"));
        assert_eq!(bearer_token(&headers), Some("abc.def"));
    }

    #[test]
    fn rejects_malformed_authorization() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn rejects_empty_bearer() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer "));
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn resolves_admin_and_desktop_tokens_to_distinct_roles() {
        use std::sync::Arc;
        use std::time::Duration;
        use aegirn_auth::{Role, TokenVerifier};
        use crate::state::AppState;
        let state = AppState::new(
            TokenVerifier::from_token("admin-token"),
            Arc::new(aegirn_diagnostics::HealthAggregator::new()),
            None,
            Role::Administrator,
            Duration::from_secs(2),
        )
        .with_desktop_verifier(TokenVerifier::from_token("desktop-token"));
        assert_eq!(resolve_role(&state, "admin-token"), Some(Role::Administrator));
        assert_eq!(resolve_role(&state, "desktop-token"), Some(Role::DesktopOperator));
        assert_eq!(resolve_role(&state, "other-token"), None);
    }
}
