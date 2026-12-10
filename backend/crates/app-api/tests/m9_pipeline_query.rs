//! M9 端到端集成测试：真实流水线写入 MySQL，再通过 HTTP 查询接口读取。
//!
//! 需要真实 MySQL 8.4，通过 `USP_M9_DATABASE_URL` 启用；未设置时自动跳过。

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::{DateTime, TimeDelta, Timelike, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use usp_app_api::routes::build_router;
use usp_app_api::state::AppState;
use usp_app_common::DeviceId;
use usp_auth::{Role, TokenVerifier};
use usp_diagnostics::HealthAggregator;
use usp_event_model::{EventType, Severity, UnifiedEvent};
use usp_event_pipeline::processing::ProcessingSink;
use usp_event_pipeline::{PipelineConfig, PipelineManager};
use usp_storage::wal::{BatchSink, WalManager, WalSink};
use usp_storage::{BatchWriter, Database, FlushPolicy, WalConfig};

const TOKEN: &str = "m9-integration-token";

async fn get(router: &axum::Router, path: &str, authorized: bool) -> (StatusCode, Value) {
    let mut builder = Request::builder().uri(path);
    if authorized {
        builder = builder.header("authorization", format!("Bearer {TOKEN}"));
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn micros(time: DateTime<Utc>) -> DateTime<Utc> {
    time.with_nanosecond(time.nanosecond() / 1000 * 1000).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipeline_events_are_queryable_through_the_api() {
    let Ok(url) = std::env::var("USP_M9_DATABASE_URL") else {
        eprintln!("SKIP: USP_M9_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 8, Duration::from_secs(5))
        .await
        .expect("database connection");
    usp_storage::run_migrations(&db).await.expect("migrations");

    let wal_dir = std::env::temp_dir().join(format!("usp-m9-e2e-{}", uuid::Uuid::new_v4()));
    let wal_config = WalConfig {
        dir: wal_dir.clone(),
        flush: FlushPolicy::EveryRecord,
        ..WalConfig::default()
    };
    let (wal, _report) = tokio::task::spawn_blocking(move || WalManager::open(wal_config))
        .await
        .expect("wal join")
        .expect("wal open");
    let wal = Arc::new(wal);

    let writer = Arc::new(BatchWriter::new(Default::default()).expect("batch writer"));
    let batch_sink = Arc::new(BatchSink::new(Arc::new(db.clone()), writer, wal.clone()));
    let sink = WalSink::with_next(wal.clone(), Arc::new(AtomicU64::new(0)), batch_sink);
    let processing = Arc::new(
        ProcessingSink::new(
            Default::default(),
            Default::default(),
            Default::default(),
            Arc::new(sink),
        )
        .expect("processing sink"),
    );
    let mut manager = PipelineManager::new(PipelineConfig::default(), processing).expect("manager");
    let producer = manager.start().await.expect("pipeline start").producer;

    let base = micros(Utc::now());
    let device = DeviceId::new();
    let fixtures = [
        (
            EventType::Process,
            json!({"action": "start", "pid": 4242, "image_path": "C:\\Windows\\System32\\cmd.exe", "command_line": "cmd.exe /c whoami"}),
            "C:\\Windows\\System32\\cmd.exe",
        ),
        (
            EventType::File,
            json!({"operation": "write", "path": "C:\\Temp\\m9.txt"}),
            "C:\\Temp\\m9.txt",
        ),
        (
            EventType::Network,
            json!({"protocol": "tcp", "local_addr": "10.0.0.5", "local_port": 50123, "remote_addr": "203.0.113.9", "remote_port": 443}),
            "203.0.113.9:443",
        ),
    ];
    for (index, (kind, payload, _)) in fixtures.iter().enumerate() {
        let event = UnifiedEvent::new(
            device,
            *kind,
            base + TimeDelta::microseconds(index as i64),
            "m9-e2e",
            Severity::High,
            payload.clone(),
        );
        let _ = producer.send(event).await;
    }

    let router = build_router(AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db.clone()),
        Role::Observer,
        Duration::from_secs(5),
    ));

    let start = (base - TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let end = (base + TimeDelta::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let list_path = format!("/api/v1/events?start={start}&end={end}&device_id={device}");

    // 等待消费者把事件经 WAL 与批写器落到 MySQL，再通过 API 读回。
    let mut items = Vec::new();
    for _ in 0..60 {
        let (status, body) = get(&router, &list_path, true).await;
        if status == StatusCode::OK {
            items = body["items"].as_array().cloned().unwrap_or_default();
            if items.len() == fixtures.len() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(items.len(), fixtures.len(), "pipeline events must reach MySQL");

    // 默认按事件时间倒序，且摘要只暴露标识字段。
    assert_eq!(items[0]["event_type"], "network");
    assert_eq!(items[2]["event_type"], "process");
    for (row, (kind, _, summary)) in items.iter().rev().zip(fixtures.iter()) {
        assert_eq!(row["event_type"], kind.as_str());
        assert_eq!(row["summary"], *summary);
    }
    assert!(
        !serde_json::to_string(&items).unwrap().contains("whoami"),
        "list projection must not contain command lines"
    );
    assert!(items[0].get("payload").is_none());

    // 类型与严重程度筛选。
    let (status, body) = get(&router, &format!("{list_path}&event_type=file"), true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    let (status, body) = get(&router, &format!("{list_path}&severity=1"), true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 0);

    // 复合主键详情：event_id + event_time。
    let first = &items[2];
    let detail_path = format!(
        "/api/v1/events/{}?event_time={}",
        first["event_id"].as_str().unwrap(),
        first["event_time"].as_str().unwrap()
    );
    let (status, body) = get(&router, &detail_path, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["processing_status"], "persisted");
    assert_eq!(body["payload"]["action"], "start");
    assert!(body["payload"].get("command_line").is_none());

    // 认证与权限仍然生效。
    assert_eq!(
        get(&router, &list_path, false).await.0,
        StatusCode::UNAUTHORIZED
    );

    manager.shutdown().await.expect("pipeline shutdown");
    drop(wal);
    db.close().await;
    let _ = std::fs::remove_dir_all(&wal_dir);
}
