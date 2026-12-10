use axum::extract::{
    rejection::{PathRejection, QueryRejection},
    Path, Query, State,
};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use usp_storage::repositories::EventSummary;
use usp_storage::EventRepository;
use uuid::Uuid;

use crate::error::{ApiFailure, ErrorCode};
use crate::events::{event_query, valid_time};
use crate::state::AppState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DetailParams {
    event_time: DateTime<Utc>,
}

#[derive(Serialize)]
pub(crate) struct EventDetail {
    #[serde(flatten)]
    event: EventSummary,
    processing_status: &'static str,
    payload_status: &'static str,
    payload: Option<Map<String, Value>>,
}

pub(crate) async fn detail(
    State(state): State<AppState>,
    id: Result<Path<Uuid>, PathRejection>,
    params: Result<Query<DetailParams>, QueryRejection>,
) -> Result<Json<EventDetail>, ApiFailure> {
    let Path(id) = id.map_err(|_| ApiFailure::invalid("event_id must be a UUID"))?;
    let Query(params) = params.map_err(|_| ApiFailure::invalid("event_time is required"))?;
    if !valid_time(params.event_time) {
        return Err(ApiFailure::invalid(
            "event_time must be microsecond-aligned",
        ));
    }
    let row = event_query(&state, |db| {
        EventRepository::detail(db, id, params.event_time)
    })
    .await?
    .ok_or(ApiFailure::new(ErrorCode::EventNotFound, "event not found"))?;
    let payload = row
        .payload
        .as_ref()
        .map(|payload| redact(&row.event.event_type, &payload.0));
    let payload_status = match payload.as_ref() {
        None => "unavailable",
        Some(fields) if fields.is_empty() => "withheld",
        Some(_) => "redacted",
    };
    Ok(Json(EventDetail {
        event: row.event,
        processing_status: "persisted",
        payload_status,
        payload: payload.filter(|fields| !fields.is_empty()),
    }))
}

/// 完整性标记上限，防止异常载荷放大响应体。
const MAX_COMPLETENESS_TOKENS: usize = 16;

/// 完整性标记只允许"小写字段名"形态，杜绝把任意字符串写进响应。
fn is_completeness_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 32
        && token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// Copy only bounded scalar fields whose types and meanings are known.
fn redact(event_type: &str, payload: &Value) -> Map<String, Value> {
    let (numeric, enums): (&[&str], &[(&str, &[&str])]) = match event_type {
        "process" => (
            &["pid", "parent_pid", "signature_status", "session_id"],
            &[("action", &["start", "exit"])],
        ),
        "file" => (
            &["size", "signature_status"],
            &[(
                "operation",
                &[
                    "create",
                    "modify",
                    "delete",
                    "move",
                    "rename",
                    "access",
                    "attribute_change",
                ],
            )],
        ),
        "network" => (
            &["local_port", "remote_port", "bytes_sent", "bytes_recv"],
            &[
                ("protocol", &["tcp", "udp", "icmp", "icmpv6"]),
                ("direction", &["inbound", "outbound"]),
            ],
        ),
        "dns" => (
            &["response_code", "duration_ms"],
            &[(
                "query_type",
                &["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"],
            )],
        ),
        "audit" => (
            &[],
            &[("result", &["success", "failure", "allowed", "denied"])],
        ),
        _ => (&[], &[]),
    };
    let mut fields = Map::new();
    for &key in numeric {
        if let Some(value) = payload.get(key).and_then(Value::as_u64) {
            fields.insert(key.to_owned(), Value::from(value));
        }
    }
    // 进程事件：退出码可能为负数，单独按 64 位有符号整数暴露。
    if event_type == "process" {
        if let Some(exit_status) = payload.get("exit_status").and_then(Value::as_i64) {
            fields.insert("exit_status".to_owned(), Value::from(exit_status));
        }
        if let Some(completeness) = payload.get("completeness").and_then(Value::as_array) {
            let tokens: Vec<Value> = completeness
                .iter()
                .filter_map(Value::as_str)
                .filter(|token| is_completeness_token(token))
                .take(MAX_COMPLETENESS_TOKENS)
                .map(Value::from)
                .collect();
            // 空数组本身也是有效信息：表示字段完整。
            fields.insert("completeness".to_owned(), Value::Array(tokens));
        }
    }
    for &(key, allowed) in enums {
        if let Some(value) = payload
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| allowed.contains(value))
        {
            fields.insert(key.to_owned(), Value::from(value));
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use chrono::TimeDelta;
    use serde_json::json;
    use usp_app_common::DeviceId;
    use usp_event_model::{EventType, Severity, UnifiedEvent};
    use usp_storage::BatchWriter;

    use crate::events::tests::{database, request, state, test_time, url_encode};
    use crate::routes::build_router;

    #[tokio::test]
    async fn requires_uuid_time_and_read_token() {
        let router = build_router(state(None));
        for (path, token, expected) in [
            ("/api/v1/events/invalid", false, StatusCode::UNAUTHORIZED),
            ("/api/v1/events/invalid", true, StatusCode::BAD_REQUEST),
            (
                "/api/v1/events/00000000-0000-0000-0000-000000000000",
                true,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(request(&router, path, token).await.0, expected);
        }
    }

    #[tokio::test]
    async fn mysql_detail_uses_composite_key_and_limits_payload() {
        let Some(db) = database().await else { return };
        let router = build_router(state(Some(db.clone())));
        let time = test_time();
        let first = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            time,
            "m9-detail",
            Severity::High,
            json!({"action": "start", "pid": 1234, "command_line": "secret", "parent_pid": {"nested": "hidden"}}),
        );
        let mut second = first.clone();
        second.event_time += TimeDelta::microseconds(1);
        second.payload = json!({"command_line": "x".repeat(70_000)});
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[first.clone(), second.clone()])
            .await
            .unwrap();
        let path = |offset| {
            let time = url_encode(&(time + TimeDelta::microseconds(offset)).to_rfc3339());
            format!("/api/v1/events/{}?event_time={time}", first.event_id)
        };
        let (status, body) = request(&router, &path(0), true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["payload"], json!({"action": "start", "pid": 1234}));
        assert_eq!(body["processing_status"], "persisted");
        assert_eq!(body["device_id"], first.device_id.to_string());
        let (status, body) = request(&router, &path(1), true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["payload_status"], "unavailable");
        assert!(body["payload"].is_null());
        let (status, body) = request(&router, &path(2), true).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], "E_EVENT_NOT_FOUND");
    }

    /// 阶段 3 / M1：详情必须能展示事件来源与字段完整性，且不泄露敏感内容。
    #[tokio::test]
    async fn mysql_detail_exposes_completeness_and_exit_status_only() {
        let Some(db) = database().await else { return };
        let router = build_router(state(Some(db.clone())));
        let time = test_time();
        let event = UnifiedEvent::new(
            DeviceId::new(),
            EventType::Process,
            time,
            "etw.kernel_process",
            Severity::Info,
            json!({
                "action": "exit",
                "pid": 4321,
                "parent_pid": 4,
                "image_path": "C:\\Windows\\System32\\sample.exe",
                "process_name": "sample.exe",
                "command_line": "sample.exe /c secret-token",
                "session_id": 1,
                "exit_status": -1073741510i64,
                "completeness": ["command_line", "user_sid", "INVALID-TOKEN"],
                "collector": {"provider": "Microsoft-Windows-Kernel-Process"}
            }),
        );
        BatchWriter::new(Default::default())
            .unwrap()
            .write_batch(&db, &[event.clone()])
            .await
            .unwrap();
        let path = format!(
            "/api/v1/events/{}?event_time={}",
            event.event_id,
            url_encode(&time.to_rfc3339())
        );
        let (status, body) = request(&router, &path, true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["source"], "etw.kernel_process");
        assert_eq!(body["payload"]["exit_status"], -1073741510i64);
        assert_eq!(body["payload"]["session_id"], 1);
        // 非法标记被过滤，合法标记保留。
        assert_eq!(
            body["payload"]["completeness"],
            json!(["command_line", "user_sid"])
        );
        assert!(
            !serde_json::to_string(&body).unwrap().contains("secret-token"),
            "详情不得泄露命令行: {body}"
        );
    }
}
