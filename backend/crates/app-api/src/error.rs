//! 统一错误契约。
//!
//! 所有 HTTP 错误响应都使用 `{ "code": "...", "message": "..." }`，其中：
//! - `code` 稳定、唯一、可被前端分支判断；新增错误码必须在此登记；
//! - `message` 是面向使用者的简短说明，**不得**包含 SQL、连接串、令牌或堆栈；
//! - 请求级关联信息通过响应头 `x-request-id` 与审计日志关联，不进入响应体。

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// 稳定错误码与 HTTP 状态的唯一映射表。
///
/// | code | HTTP | 语义 |
/// | --- | --- | --- |
/// | `E_UNAUTHORIZED` | 401 | 缺少或无效的 Bearer 令牌 |
/// | `E_FORBIDDEN` | 403 | 令牌有效但角色缺少该路由能力 |
/// | `E_INVALID_INPUT` | 400 | 参数、时间窗口、游标非法 |
/// | `E_EVENT_NOT_FOUND` | 404 | 复合主键未命中 |
/// | `E_DATABASE` | 503 | 数据库不可用或查询失败 |
/// | `E_QUERY_BUSY` | 503 | 事件查询并发已满 |
/// | `E_QUERY_TIMEOUT` | 504 | 查询超过截止时间 |
/// | `E_MONITOR_UNAVAILABLE` | 503 | 监控快照缺失或过期 |
/// | `E_REQUEST_TIMEOUT` | 408 | 请求整体超时 |
/// | `E_INTERNAL` | 500 | 未分类的内部失败 |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorCode {
    Unauthorized,
    Forbidden,
    InvalidInput,
    EventNotFound,
    Database,
    /// 契约预留：当前没有路由构造该错误，但前端 `http.ts` 已按
    /// `E_QUERY_BUSY` 做重试分支，删除会破坏错误码契约。
    #[allow(dead_code)]
    QueryBusy,
    NotFound,
    Conflict,
    Io,
    QueryTimeout,
    MonitorUnavailable,
    /// LLM 服务未接入、超时或推理不可用（本机自用，优雅降级）。
    LlmUnavailable,
    /// LLM 输出未通过 JSON schema 强校验，整条丢弃。
    LlmInvalidOutput,
    RequestTimeout,
    Internal,
}

impl ErrorCode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "E_UNAUTHORIZED",
            Self::Forbidden => "E_FORBIDDEN",
            Self::InvalidInput => "E_INVALID_INPUT",
            Self::EventNotFound => "E_EVENT_NOT_FOUND",
            Self::Database => "E_DATABASE",
            Self::QueryBusy => "E_QUERY_BUSY",
            Self::NotFound => "E_NOT_FOUND",
            Self::Conflict => "E_CONFLICT",
            Self::Io => "E_IO",
            Self::QueryTimeout => "E_QUERY_TIMEOUT",
            Self::MonitorUnavailable => "E_MONITOR_UNAVAILABLE",
            Self::LlmUnavailable => "E_LLM_UNAVAILABLE",
            Self::LlmInvalidOutput => "E_LLM_INVALID_OUTPUT",
            Self::RequestTimeout => "E_REQUEST_TIMEOUT",
            Self::Internal => "E_INTERNAL",
        }
    }

    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::InvalidInput => StatusCode::BAD_REQUEST,
            Self::EventNotFound => StatusCode::NOT_FOUND,
            Self::Database | Self::QueryBusy | Self::MonitorUnavailable | Self::Io
            | Self::LlmUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::LlmInvalidOutput => StatusCode::BAD_GATEWAY,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::QueryTimeout => StatusCode::GATEWAY_TIMEOUT,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// 统一的 API 失败响应。
#[derive(Debug)]
pub(crate) struct ApiFailure {
    pub(crate) code: ErrorCode,
    pub(crate) message: &'static str,
}

impl ApiFailure {
    pub(crate) fn new(code: ErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }

    pub(crate) fn invalid(message: &'static str) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    pub(crate) fn unavailable(code: ErrorCode, message: &'static str) -> Self {
        Self::new(code, message)
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        let body = json!({ "code": self.code.as_str(), "message": self.message });
        (self.code.status(), Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_map_to_expected_status() {
        let cases = [
            (ErrorCode::Unauthorized, 401, "E_UNAUTHORIZED"),
            (ErrorCode::Forbidden, 403, "E_FORBIDDEN"),
            (ErrorCode::InvalidInput, 400, "E_INVALID_INPUT"),
            (ErrorCode::EventNotFound, 404, "E_EVENT_NOT_FOUND"),
            (ErrorCode::Database, 503, "E_DATABASE"),
            (ErrorCode::QueryBusy, 503, "E_QUERY_BUSY"),
            (ErrorCode::NotFound, 404, "E_NOT_FOUND"),
            (ErrorCode::Conflict, 409, "E_CONFLICT"),
            (ErrorCode::Io, 503, "E_IO"),
            (ErrorCode::QueryTimeout, 504, "E_QUERY_TIMEOUT"),
            (ErrorCode::MonitorUnavailable, 503, "E_MONITOR_UNAVAILABLE"),
            (ErrorCode::LlmUnavailable, 503, "E_LLM_UNAVAILABLE"),
            (ErrorCode::LlmInvalidOutput, 502, "E_LLM_INVALID_OUTPUT"),
            (ErrorCode::RequestTimeout, 408, "E_REQUEST_TIMEOUT"),
            (ErrorCode::Internal, 500, "E_INTERNAL"),
        ];
        for (code, status, text) in cases {
            assert_eq!(code.as_str(), text);
            assert_eq!(code.status().as_u16(), status, "{text}");
        }
    }
}
