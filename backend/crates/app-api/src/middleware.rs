use axum::body::Body;
use axum::extract::{MatchedPath, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use tracing::warn;

use crate::routes::required_permission;
use crate::state::AppState;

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

/// 全局认证中间件：校验令牌 → 校验基础读权限 → 审计。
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

    let token = match bearer_token(&headers) {
        Some(value) => value,
        None => {
            warn!(path = %path, "rejected request without bearer token");
            return unauthorized();
        }
    };

    if !state.verifier.verify(token) {
        warn!(path = %path, "rejected request with invalid token");
        return unauthorized();
    }

    let permission = required_permission(request.method(), &path);
    if !permission.is_some_and(|permission| state.role.has(permission)) {
        warn!(path = %path, "authenticated role lacks route permission");
        return forbidden();
    }

    let response = next.run(request).await;
    tracing::info!(
        target: "usp::audit",
        event = "api_request",
        path = %path,
        status = response.status().as_u16()
    );

    response
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"code": "E_AUTH", "message": "valid bearer token required"})),
    )
        .into_response()
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"code": "E_PERMISSION", "message": "permission denied"})),
    )
        .into_response()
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
}
