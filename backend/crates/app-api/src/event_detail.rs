use axum::extract::{
    rejection::{PathRejection, QueryRejection},
    Path, Query, State,
};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use usp_storage::repositories::EventSummary;
use usp_storage::EventRepository;
use uuid::Uuid;

use crate::events::{event_query, valid_time, ApiFailure};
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
    .ok_or(ApiFailure(
        StatusCode::NOT_FOUND,
        "E_EVENT_NOT_FOUND",
        "event not found",
    ))?;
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

/// Copy only bounded scalar fields whose types and meanings are known.
fn redact(event_type: &str, payload: &Value) -> Map<String, Value> {
    let (numeric, enums): (&[&str], &[(&str, &[&str])]) = match event_type {
        "process" => (
            &["pid", "parent_pid", "signature_status"],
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
}
