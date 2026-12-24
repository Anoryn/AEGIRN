//! AEGIRN V2 防御能力端到端 API 测试（真实 SQLite + 真实防御引擎，无 mock）。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use serde_json::{json, Value};
use tower::ServiceExt;

use aegirn_app_api::defense::DefenseState;
use aegirn_app_api::routes::{build_router, required_permission};
use aegirn_app_api::state::AppState;
use aegirn_auth::{Permission, Role, TokenVerifier};
use aegirn_diagnostics::HealthAggregator;
use aegirn_storage::Database;

const TOKEN: &str = "v2-defense-test-token";

async fn make_app() -> (axum::Router, tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.sqlite");
    let db = Database::connect_sqlite(&db_path, 5000).await.unwrap();
    aegirn_storage::run_migrations(&db).await.unwrap();
    let report = DefenseState::init(dir.path().to_path_buf(), Some(&db)).await.unwrap();
    assert!(report.warnings.is_empty(), "unexpected init warnings: {:?}", report.warnings);
    let defense = Arc::new(report.state);
    defense.rebuild_integrity_manifest("v1").unwrap();
    let state = AppState::new(
        TokenVerifier::from_token(TOKEN),
        Arc::new(HealthAggregator::new()),
        Some(db.clone()),
        Role::Administrator,
        Duration::from_secs(5),
    )
    .with_data_root(dir.path().to_path_buf())
    .with_defense(defense);
    (build_router(state), dir, db)
}

async fn request(
    router: &axum::Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = router.clone().oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn get(router: &axum::Router, path: &str) -> (StatusCode, Value) {
    request(router, Method::GET, path, None, Some(TOKEN)).await
}

async fn post(router: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    request(router, Method::POST, path, Some(body), Some(TOKEN)).await
}

async fn put(router: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    request(router, Method::PUT, path, Some(body), Some(TOKEN)).await
}

#[test]
fn v2_routes_have_explicit_permission_mapping() {
    let cases = [
        (Method::GET, "/api/v1/protection/status", Permission::ReadHealth),
        (Method::POST, "/api/v1/files/identify", Permission::ReadFiles),
        (Method::POST, "/api/v1/scan/start", Permission::ManagePolicies),
        (Method::GET, "/api/v1/scan/tasks/{task_id}", Permission::ReadFiles),
        (Method::GET, "/api/v1/threats", Permission::ReadAlerts),
        (Method::POST, "/api/v1/threats/{id}/acknowledge", Permission::ManageAlerts),
        (Method::POST, "/api/v1/threats/{id}/respond", Permission::ManagePolicies),
        (Method::PUT, "/api/v1/response/policy", Permission::ManagePolicies),
        (Method::POST, "/api/v1/network/wfp/block", Permission::ModifyNetworkAccess),
        (Method::GET, "/api/v1/network/wfp/status", Permission::ReadNetwork),
        (Method::POST, "/api/v1/intel/ioc/import", Permission::ManagePolicies),
        (Method::GET, "/api/v1/intel/status", Permission::ReadAlerts),
        (Method::POST, "/api/v1/ransomware/restore", Permission::QuarantineFile),
        (Method::GET, "/api/v1/self-protection/status", Permission::ReadHealth),
    ];
    for (method, path, permission) in cases {
        assert_eq!(required_permission(&method, path), Some(permission), "{method} {path}");
    }
    assert_eq!(required_permission(&Method::POST, "/api/v1/threats"), None);
    assert_eq!(required_permission(&Method::DELETE, "/api/v1/intel/status"), None);
}

#[tokio::test]
async fn v2_endpoints_require_authentication() {
    let (router, _dir, _db) = make_app().await;
    for path in [
        "/api/v1/protection/status",
        "/api/v1/threats",
        "/api/v1/yara/rules",
        "/api/v1/response/policy",
        "/api/v1/self-protection/status",
    ] {
        let (status, body) = request(&router, Method::GET, path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["code"], "E_UNAUTHORIZED");
    }
}

#[tokio::test]
async fn file_identity_reputation_and_yara_flow() {
    let (router, dir, _db) = make_app().await;
    let sample = dir.path().join("sample.exe");
    std::fs::write(&sample, b"hello AEGIRN_TEST_MARKER world").unwrap();

    let (status, body) = post(
        &router,
        "/api/v1/files/identify",
        json!({ "path": sample.to_string_lossy() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(body["verdict"], "unknown");
    assert_eq!(body["signature"]["status"], "not_signed");
    let sha = body["sha256"].as_str().unwrap().to_string();

    // 非法路径必须 400。
    let (status, _) = post(&router, "/api/v1/files/identify", json!({ "path": "Z:\\none\\nope.exe" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 加入可信白名单后识别为 trusted。
    let (status, _) = post(
        &router,
        "/api/v1/reputation/list",
        json!({ "kind": "hash_white", "value": sha, "note": "unit test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = post(
        &router,
        "/api/v1/files/identify",
        json!({ "path": sample.to_string_lossy() }),
    )
    .await;
    assert_eq!(body["verdict"], "trusted");

    // YARA 规则集：编译失败 400 且不破坏已有规则集。
    let rule = r#"rule V2_Marker : test { strings: $a = "AEGIRN_TEST_MARKER" condition: $a }"#;
    let (status, body) = post(
        &router,
        "/api/v1/yara/rules",
        json!({ "id": "v2test", "name": "V2 Test", "enabled": true, "source": rule }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rule_set"]["version"], "1.0.0");
    let (status, _) = post(
        &router,
        "/api/v1/yara/rules",
        json!({ "id": "broken", "name": "Broken", "source": "rule Broken { condition: $missing }" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 内存扫描命中 YARA。
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"prefix AEGIRN_TEST_MARKER suffix");
    let (status, body) = post(&router, "/api/v1/yara/scan", json!({ "data_base64": encoded })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 1);
    assert_eq!(body["matches"][0]["rule_id"], "V2_Marker");

    // 禁用规则集后不再命中。
    let (status, _) = post(
        &router,
        "/api/v1/yara/rules/toggle",
        json!({ "id": "v2test", "enabled": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = post(&router, "/api/v1/yara/scan", json!({ "data_base64": encoded })).await;
    assert_eq!(body["count"], 0);
}

#[tokio::test]
async fn scan_task_creates_threat_event_and_can_be_acknowledged() {
    let (router, dir, _db) = make_app().await;
    let rule = r#"rule Scan_Marker { strings: $a = "SCAN_EVIL_MARKER" condition: $a }"#;
    let (status, _) = post(
        &router,
        "/api/v1/yara/rules",
        json!({ "id": "scanrule", "name": "Scan Rule", "enabled": true, "source": rule }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let scan_dir = dir.path().join("scan_target");
    std::fs::create_dir_all(&scan_dir).unwrap();
    std::fs::write(scan_dir.join("bad.bin"), b"SCAN_EVIL_MARKER").unwrap();
    std::fs::write(scan_dir.join("good.txt"), b"harmless content").unwrap();

    let (status, body) = post(
        &router,
        "/api/v1/scan/start",
        json!({ "kind": "directory", "target": scan_dir.to_string_lossy(), "skip_trusted": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let task_id = body["task_id"].as_str().unwrap().to_string();

    let mut detail = Value::Null;
    for _ in 0..100 {
        let (status, body) = get(&router, &format!("/api/v1/scan/tasks/{task_id}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        detail = body;
        if matches!(detail["status"].as_str(), Some("completed") | Some("failed") | Some("cancelled")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(detail["status"], "completed", "{detail}");
    assert_eq!(detail["scanned_files"], 2);
    assert_eq!(detail["threat_count"], 1);
    assert_eq!(detail["results"].as_array().unwrap().len(), 1);
    assert_eq!(detail["results"][0]["verdict"], "malicious");
    assert_eq!(detail["results"][0]["rule_id"], "Scan_Marker");

    // 报告导出。
    let (status, report) = get(&router, &format!("/api/v1/scan/tasks/{task_id}/report")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["task"]["id"], task_id.as_str());
    assert_eq!(report["results"].as_array().unwrap().len(), 1);

    // 扫描生成的威胁事件可检索、可持久化确认。
    let (status, threats) = get(&router, "/api/v1/threats?limit=10").await;
    assert_eq!(status, StatusCode::OK, "{threats}");
    let items = threats["items"].as_array().unwrap();
    assert!(!items.is_empty());
    let threat = &items[0];
    assert_eq!(threat["source_module"], "scan");
    assert_eq!(threat["status"], "open");
    let threat_id = threat["id"].as_str().unwrap().to_string();

    let (status, acked) = post(&router, &format!("/api/v1/threats/{threat_id}/acknowledge"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{acked}");
    assert_eq!(acked["status"], "acknowledged");
    assert!(acked["acknowledged_at"].is_string());

    let (status, detail) = get(&router, &format!("/api/v1/threats/{threat_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], "acknowledged");

    // 无效任务与非法参数。
    let (status, _) = get(&router, "/api/v1/scan/tasks/not-a-task").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post(&router, "/api/v1/scan/start", json!({ "kind": "directory", "target": "Z:\\missing" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn behavior_rules_replay_and_protection_status() {
    let (router, _dir, _db) = make_app().await;
    let (status, rules) = get(&router, "/api/v1/behavior/rules").await;
    assert_eq!(status, StatusCode::OK, "{rules}");
    assert_eq!(rules["total"], 12, "default 12 behavior rules must be loaded");

    // 默认 PowerShell 规则：多信号命中。
    let now = chrono::Utc::now().to_rfc3339();
    let events = vec![
        json!({
            "event_id": "evt-1",
            "timestamp": now,
            "kind": "process_start",
            "process": { "pid": 1000, "name": "powershell.exe", "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "command_line": "powershell.exe -enc AAAA -w hidden", "parent_pid": 500, "parent_path": "C:\\Windows\\System32\\cmd.exe", "user": "test" },
            "target": null, "action": null, "command_line": "powershell.exe -enc AAAA -w hidden", "extra": {}
        }),
        json!({
            "event_id": "evt-2",
            "timestamp": now,
            "kind": "process_start",
            "process": { "pid": 1001, "name": "powershell.exe", "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "command_line": "powershell.exe -encodedcommand BBBB", "parent_pid": 500, "parent_path": "C:\\Windows\\System32\\cmd.exe", "user": "test" },
            "target": null, "action": null, "command_line": "powershell.exe -encodedcommand BBBB", "extra": {}
        }),
    ];
    let (status, replay) = post(&router, "/api/v1/behavior/replay", json!({ "events": events })).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let items = replay["items"].as_array().unwrap();
    assert!(items.iter().any(|h| h["rule_id"] == "beh.powershell_abuse"), "{replay}");
    let hit = items.iter().find(|h| h["rule_id"] == "beh.powershell_abuse").unwrap();
    assert_eq!(hit["risk_score"], 74);
    assert!(hit["mitre_attack"].as_array().unwrap().contains(&json!("T1059.001")));

    // 新增 / 启停 / 删除自定义规则。
    let custom = json!({
        "id": "beh.test_custom",
        "name": "Custom Test",
        "version": "1.0.0",
        "enabled": true,
        "severity": "high",
        "score": 70,
        "mitre_attack": ["T1059"],
        "conditions": [
            { "field": "event_kind", "op": "equals", "values": ["process_start"], "required": true },
            { "field": "process_name", "op": "equals", "values": ["evil.exe"], "required": true }
        ],
        "min_optional_matches": 1,
        "aggregation": null,
        "cooldown_secs": 0,
        "exclude_processes": []
    });
    let (status, body) = post(&router, "/api/v1/behavior/rules", custom.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = post(&router, "/api/v1/behavior/rules/toggle", json!({ "id": "beh.test_custom", "enabled": false })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(&router, "/api/v1/behavior/rules/delete", json!({ "id": "beh.test_custom" })).await;
    assert_eq!(status, StatusCode::OK);

    // 无效规则被拒绝。
    let (status, _) = post(&router, "/api/v1/behavior/rules", json!({ "id": "bad", "name": "bad", "version": "1", "severity": "high", "score": 50, "conditions": [] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 统一防护状态来自真实模块。
    let (status, status_body) = get(&router, "/api/v1/protection/status").await;
    assert_eq!(status, StatusCode::OK, "{status_body}");
    assert_eq!(status_body["modules"]["behavior"]["rules"], 12);
    assert_eq!(status_body["modules"]["ransomware"]["canaries"], 2);
    let _ = custom;
}

#[tokio::test]
async fn ransomware_backup_restore_and_canary_check() {
    let (router, dir, _db) = make_app().await;
    let file = dir.path().join("important.txt");
    std::fs::write(&file, b"important data").unwrap();

    let (status, body) = post(
        &router,
        "/api/v1/ransomware/backups",
        json!({ "path": file.to_string_lossy(), "trigger_event": "unit-test" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let backup_id = body["backup"]["id"].as_str().unwrap().to_string();

    std::fs::write(&file, b"encrypted by fake ransomware").unwrap();
    let (status, restored) = post(&router, "/api/v1/ransomware/restore", json!({ "backup_id": backup_id })).await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_eq!(std::fs::read(&file).unwrap(), b"important data");

    let (status, backups) = get(&router, "/api/v1/ransomware/backups").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(backups["total"], 1);

    let (status, canary) = post(&router, "/api/v1/ransomware/canary/check", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{canary}");
    assert_eq!(canary["alerts"].as_array().unwrap().len(), 0);

    let (status, status_body) = get(&router, "/api/v1/ransomware/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["canaries"].as_array().unwrap().len(), 2);
    assert_eq!(status_body["canary_alerts"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn response_policy_manual_action_requires_confirmation_and_audits() {
    let (router, dir, db) = make_app().await;
    let (status, policy) = get(&router, "/api/v1/response/policy").await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["require_confirmation_for_high_risk"], true);

    let mut updated = policy.clone();
    updated["min_score_for_auto"] = json!(80);
    let (status, body) = put(&router, "/api/v1/response/policy", updated).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["min_score_for_auto"], 80);
    let (status, _) = put(&router, "/api/v1/response/policy", json!({ "min_score_for_auto": 500 })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 高风险手动动作未确认必须 400。
    // 目标文件位于数据目录之外（隔离区禁止隔离 AEGIRN 自身数据目录内文件）。
    let target_dir = tempfile::tempdir().unwrap();
    let target = target_dir.path().join("threat.exe");
    std::fs::write(&target, b"harmless test file").unwrap();
    let (status, body) = post(
        &router,
        "/api/v1/response/actions",
        json!({ "action_type": "quarantine_file", "target": target.to_string_lossy(), "confirmed": false }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // 确认后真实隔离文件，并写入 response_action 记录。
    let (status, body) = post(
        &router,
        "/api/v1/response/actions",
        json!({ "action_type": "quarantine_file", "target": target.to_string_lossy(), "confirmed": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["outcomes"][0]["status"], "succeeded");
    assert!(!target.exists(), "file should be moved into quarantine");

    let (status, actions) = get(&router, "/api/v1/response/actions").await;
    assert_eq!(status, StatusCode::OK, "{actions}");
    let items = actions["items"].as_array().unwrap();
    assert!(items.iter().any(|a| a["action_type"] == "quarantine_file" && a["status"] == "succeeded"));

    // 审计日志落库（intent + result）。
    let pool = db.sqlite_pool().unwrap();
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'response.manual'")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(audit_count >= 1);
}

#[tokio::test]
async fn intel_import_list_and_rollback() {
    let (router, _dir, _db) = make_app().await;
    let (status, status_body) = get(&router, "/api/v1/intel/status").await;
    assert_eq!(status, StatusCode::OK, "{status_body}");
    assert_eq!(status_body["version"], "local-1");
    assert_eq!(status_body["ioc_count"], 0);

    let csv = "domain,evil.example,high,test domain\nip,203.0.113.44,medium\nsha256,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    let (status, body) = post(&router, "/api/v1/intel/ioc/import", json!({ "csv": csv, "version": "test-v1" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["report"]["added"], 3);

    let (status, iocs) = get(&router, "/api/v1/intel/iocs").await;
    assert_eq!(status, StatusCode::OK, "{iocs}");
    assert_eq!(iocs["total"], 3);

    // 重放相同版本被拒绝。
    let (status, _) = post(&router, "/api/v1/intel/ioc/import", json!({ "csv": csv, "version": "test-v1" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 回滚恢复上一版本。
    let (status, body) = post(&router, "/api/v1/intel/rollback", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["restored_version"], "local-1");
    let (_, iocs) = get(&router, "/api/v1/intel/iocs").await;
    assert_eq!(iocs["total"], 0);

    // 非法 CSV 整包拒绝，不污染情报库。
    let (status, _) = post(&router, "/api/v1/intel/ioc/import", json!({ "csv": "bogus-line" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn self_protection_integrity_and_wfp_status_are_real() {
    let (router, _dir, _db) = make_app().await;
    let (status, body) = get(&router, "/api/v1/self-protection/status").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["integrity"]["initialized"], true);
    assert_eq!(body["integrity"]["report"]["ok"], true);

    let (status, rebuilt) = post(&router, "/api/v1/self-protection/manifest/rebuild", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{rebuilt}");
    assert_eq!(rebuilt["report"]["ok"], true);

    // 校验不存在的更新包目录必须 400。
    let (status, _) = post(&router, "/api/v1/self-protection/verify-package", json!({ "package_dir": "Z:\\no\\such\\dir" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, wfp) = get(&router, "/api/v1/network/wfp/status").await;
    assert_eq!(status, StatusCode::OK, "{wfp}");
    assert!(wfp["engine_open"].is_boolean());
    let (status, filters) = get(&router, "/api/v1/network/wfp/filters").await;
    assert_eq!(status, StatusCode::OK, "{filters}");

    // 无任何条件的 WFP 阻断请求被拒绝。
    let (status, _) = post(&router, "/api/v1/network/wfp/block", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn system_tools_and_audit_return_real_windows_data() {
    let (router, _dir, _db) = make_app().await;
    let (status, services) = get(&router, "/api/v1/tools/services").await;
    assert_eq!(status, StatusCode::OK, "{services}");
    assert!(services["total"].as_u64().unwrap() > 0, "real services must be enumerated");
    let (status, disks) = get(&router, "/api/v1/tools/disk").await;
    assert_eq!(status, StatusCode::OK, "{disks}");
    assert!(disks["total"].as_u64().unwrap() > 0, "real disks must be enumerated");
    let (status, update) = get(&router, "/api/v1/tools/windows-update").await;
    assert_eq!(status, StatusCode::OK, "{update}");
    assert!(update["current_build"].is_string() || update["os_name"].is_string());
    for path in [
        "/api/v1/tools/startup",
        "/api/v1/tools/scheduled-tasks",
        "/api/v1/tools/software",
        "/api/v1/tools/firewall-rules",
        "/api/v1/tools/privacy-permissions",
        "/api/v1/tools/browser-extensions",
        "/api/v1/tools/junk-scan",
        "/api/v1/audit/logs",
    ] {
        let (status, body) = get(&router, path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, _) = post(&router, "/api/v1/tools/junk-clean", json!({ "confirm": false })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "cleanup must require explicit confirm");
}

#[tokio::test]
async fn online_behavior_and_ransomware_evaluation_persist_threat_events() {
    let (router, _dir, _db) = make_app().await;
    // 行为在线评估：多信号 PowerShell 事件触发并落库。
    let now = chrono::Utc::now().to_rfc3339();
    let event = json!({
        "event_id": "live-1",
        "timestamp": now,
        "kind": "process_start",
        "process": {
            "pid": 2222, "name": "powershell.exe",
            "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe -enc AAAA -w hidden",
            "parent_pid": 1111, "parent_path": "C:\\Windows\\System32\\cmd.exe", "user": "live"
        },
        "target": null, "action": null,
        "command_line": "powershell.exe -enc AAAA -w hidden",
        "extra": {}
    });
    let (status, body) = post(&router, "/api/v1/behavior/evaluate", json!({ "event": event })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["hits"].as_array().unwrap().iter().any(|h| h["rule_id"] == "beh.powershell_abuse"), "{body}");
    assert_eq!(body["threat_event_ids"].as_array().unwrap().len(), 1);

    // 相同事件在冷却期内重放：不会再次触发告警，威胁事件记录保持 1 条。
    let (status, body) = post(&router, "/api/v1/behavior/evaluate", json!({ "event": event })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["threat_event_ids"].as_array().unwrap().len() <= 1);
    let (_, threats) = get(&router, "/api/v1/threats?source=behavior").await;
    assert_eq!(threats["total"], 1, "duplicate event must be deduped: {threats}");

    // 反勒索在线观察：单次写入不判定；连续高熵写入多信号触发。
    let ts = chrono::Utc::now();
    let mut last = Value::Null;
    for i in 0..20 {
        let activity = json!({
            "timestamp": (ts + chrono::Duration::milliseconds(i * 100)).to_rfc3339(),
            "pid": 3333, "process_name": "encryptor.exe",
            "process_path": "C:\\Users\\Public\\encryptor.exe",
            "path": format!("C:\\docs\\doc{i}.docx"),
            "op": "write", "entropy": 7.95, "previous_entropy": 3.0, "bytes": 4096
        });
        let (status, body) = post(&router, "/api/v1/ransomware/observe", json!({ "activity": activity })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if i == 0 {
            assert_eq!(body["verdict"]["malicious"], false, "single write must not trigger");
        }
        last = body;
    }
    assert_eq!(last["verdict"]["malicious"], true, "combined signals must trigger: {last}");
    assert_eq!(last["threat_event_ids"].as_array().unwrap().len(), 1);
    let (_, ransomware_threats) = get(&router, "/api/v1/threats?source=ransomware").await;
    assert_eq!(ransomware_threats["total"], 1, "{ransomware_threats}");
}
