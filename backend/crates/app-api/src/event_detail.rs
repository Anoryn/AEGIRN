use axum::extract::{
    rejection::{PathRejection, QueryRejection},
    Path, Query, State,
};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use aegirn_storage::repositories::EventSummary;
use aegirn_storage::EventRepository;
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

/// 路径字段的最大字符数。超长路径截断（列表摘要同样截断，口径一致）。
const MAX_PATH_CHARS: usize = 1024;

/// 网络地址字段的最大字符数（IPv6 最长 45 字符，留出作用域后缀余量）。
const MAX_ADDRESS_CHARS: usize = 64;

/// DNS 名最大字符数（FQDN 上限 253）。
const MAX_DNS_NAME_CHARS: usize = 253;

/// DNS 应答地址条数上限，防止异常载荷放大响应体。
const MAX_ANSWER_IPS: usize = 16;

/// 网络连接状态白名单（与 `NetworkPayload.state` 的稳定口径一致）。
const NETWORK_STATES: &[&str] = &["connect", "accept", "closed", "observed"];

/// 文件事件允许出现在详情里的文本字段（白名单）。
const FILE_TEXT_FIELDS: &[&str] = &["path", "raw_path", "old_path", "object_id"];

/// 进程关联状态白名单。
const PROCESS_ATTRIBUTIONS: &[&str] = &["live_instance", "recent_exit", "unmatched", "mismatch"];

/// 路径来源白名单。
const PATH_SOURCES: &[&str] = &["event", "file_object", "file_key"];

/// 文件操作类型白名单（与 `FileOperation::as_str` 一致）。
const FILE_OPERATIONS: &[&str] = &[
    "create",
    "modify",
    "delete",
    "move",
    "rename",
    "access",
    "open",
    "read",
    "write",
    "close",
    "attribute_change",
];

/// 只复制长度受限的标量文本字段。
fn copy_text(fields: &mut Map<String, Value>, payload: &Value, key: &str, max_chars: usize) {
    if let Some(value) = payload.get(key).and_then(Value::as_str) {
        let text: String = value.chars().take(max_chars).collect();
        if !text.is_empty() {
            fields.insert(key.to_owned(), Value::from(text));
        }
    }
}

/// 只复制白名单内的枚举文本。
fn copy_enum(fields: &mut Map<String, Value>, value: Option<&str>, allowed: &[&str], key: &str) {
    if let Some(value) = value.filter(|value| allowed.contains(value)) {
        fields.insert(key.to_owned(), Value::from(value));
    }
}

/// 完整性标记只允许"小写字段名"形态，杜绝把任意字符串写进响应。
fn is_completeness_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 32
        && token
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// 枚举型状态标记（DNS 查询状态等）：字母数字与 `_`/`-`，长度受限。
fn is_status_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 32
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// 只复制长度受限、无空白无控制字符的地址列表（DNS 应答地址）。
fn copy_addresses(fields: &mut Map<String, Value>, payload: &Value, key: &str) {
    if let Some(values) = payload.get(key).and_then(Value::as_array) {
        let addresses: Vec<Value> = values
            .iter()
            .filter_map(Value::as_str)
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= MAX_ADDRESS_CHARS
                    && value.bytes().all(|byte| byte.is_ascii_graphic())
            })
            .take(MAX_ANSWER_IPS)
            .map(Value::from)
            .collect();
        if !addresses.is_empty() {
            fields.insert(key.to_owned(), Value::Array(addresses));
        }
    }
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
            &[("operation", FILE_OPERATIONS)],
        ),
        "network" => (
            &["local_port", "remote_port", "bytes_sent", "bytes_recv"],
            &[
                ("protocol", &["tcp", "udp", "icmp", "icmpv6", "unknown"]),
                ("direction", &["inbound", "outbound"]),
                ("state", NETWORK_STATES),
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
    }
    // 文件事件（阶段 3 / M2）：标准化路径、原始路径、重命名前路径、文件对象标识、
    // 路径来源与进程关联状态。全部为白名单枚举或有长度上限的文本。
    if event_type == "file" {
        for key in FILE_TEXT_FIELDS {
            let max = if *key == "object_id" { 24 } else { MAX_PATH_CHARS };
            copy_text(&mut fields, payload, key, max);
        }
        if let Some(collector) = payload.get("collector") {
            copy_enum(
                &mut fields,
                collector.get("process_attribution").and_then(Value::as_str),
                PROCESS_ATTRIBUTIONS,
                "process_attribution",
            );
            copy_enum(
                &mut fields,
                collector.get("path_source").and_then(Value::as_str),
                PATH_SOURCES,
                "path_source",
            );
        }
    }
    // 网络连接事件（阶段 3 / M3）：地址属于元数据，可放行；采集器字段只放行
    // 既有枚举口径的进程归因状态，不透出 provider / event_id / conn_id。
    if event_type == "network" {
        for key in ["local_addr", "remote_addr"] {
            copy_text(&mut fields, payload, key, MAX_ADDRESS_CHARS);
        }
        if let Some(collector) = payload.get("collector") {
            copy_enum(
                &mut fields,
                collector.get("attribution").and_then(Value::as_str),
                PROCESS_ATTRIBUTIONS,
                "attribution",
            );
        }
    }
    // DNS 事件（阶段 3 / M3）：查询名与应答地址属于元数据，可放行。
    if event_type == "dns" {
        copy_text(&mut fields, payload, "query_name", MAX_DNS_NAME_CHARS);
        copy_addresses(&mut fields, payload, "answer_ips");
        if let Some(status) = payload
            .get("query_status")
            .and_then(Value::as_str)
            .filter(|status| is_status_token(status))
        {
            fields.insert("query_status".to_owned(), Value::from(status));
        }
    }
    if matches!(event_type, "process" | "file" | "network" | "dns") {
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
    use aegirn_app_common::DeviceId;
    use aegirn_event_model::{EventType, Severity, UnifiedEvent};
    use aegirn_storage::BatchWriter;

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
