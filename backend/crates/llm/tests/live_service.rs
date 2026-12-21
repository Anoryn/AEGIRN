//! 真实推理服务端到端测试（手动运行，默认 ignore）。
//!
//! 前置：本机 llama.cpp 服务在 127.0.0.1:9931 运行且 gemma-4-12b-it 已加载。
//! 运行：`cargo test -p aegirn-llm --test live_service -- --ignored --nocapture`
//!
//! 该测试验证：固定 system prompt + 脱敏证据 → 真实模型 → JSON schema 强校验 →
//! 复核标记的完整链路，以及推理服务不可用时优雅降级。

use aegirn_config::LlmConfig;
use aegirn_llm::{AnalyzeInput, EvidenceItem, LlmClient};

fn test_config() -> LlmConfig {
    LlmConfig {
        enabled: true,
        endpoint: "http://127.0.0.1:9931/v1".to_string(),
        model: "google/gemma-4-12B-it-qat-q4_0-gguf:Q4_0".to_string(),
        timeout_secs: 60,
        max_concurrency: 1,
        max_queue: 8,
        num_ctx: 8192,
        model_path: None,
        model_sha256: None,
    }
}

#[tokio::test]
#[ignore = "requires live llama.cpp service on 127.0.0.1:9931"]
async fn live_analyze_returns_schema_valid_verdict() {
    let client = LlmClient::from_config(&test_config()).expect("client init");
    let status = client.probe().await;
    assert!(status.available, "推理服务未在线: {}", status.detail);

    let input = AnalyzeInput {
        evidence: vec![EvidenceItem {
            event_id: "evt-live-1".to_string(),
            event_type: "network".to_string(),
            summary: "进程在短时间内连接多个外部域名".to_string(),
            process_path: Some("C:\\Users\\alice\\AppData\\Local\\suspicious.exe".to_string()),
            command_line: Some("suspicious.exe -c secret-token".to_string()),
            identity: Some("S-1-5-21-123".to_string()),
            domain: Some("8.8.8.8".to_string()),
        }],
        profile_note: None,
    };

    let (validated, summary) = client.analyze(input).await.expect("analyze should succeed");
    println!(
        "risk={} confidence={} needs_review={} duration={}ms refs={:?}",
        validated.verdict.risk_level.as_str(),
        validated.verdict.confidence,
        validated.needs_review,
        summary.duration_ms,
        validated.verdict.evidence_refs,
    );

    // evidence_refs 必须是白名单中的 evt-live-1，且不得编造。
    assert!(
        validated
            .verdict
            .evidence_refs
            .iter()
            .all(|id| id == "evt-live-1"),
        "模型返回了非白名单证据引用: {:?}",
        validated.verdict.evidence_refs
    );
    assert!(!validated.review_flags.contains(
        &aegirn_llm::ReviewFlag::FabricatedEvidenceRef
    ));
}

#[tokio::test]
async fn unreachable_service_degrades_without_panic() {
    let mut config = test_config();
    config.endpoint = "http://127.0.0.1:59999/v1".to_string();
    config.timeout_secs = 2;
    let client = LlmClient::from_config(&config).expect("client init");

    let status = client.probe().await;
    assert!(!status.available, "不存在的端口应判定为不可用");

    let input = AnalyzeInput {
        evidence: vec![EvidenceItem {
            event_id: "evt-1".to_string(),
            event_type: "test".to_string(),
            summary: "test".to_string(),
            process_path: None,
            command_line: None,
            identity: None,
            domain: None,
        }],
        profile_note: None,
    };
    // 服务不可用时必须返回 Err（由 API 层映射为 E_LLM_UNAVAILABLE 优雅降级），不得 panic。
    assert!(client.analyze(input).await.is_err());
}
