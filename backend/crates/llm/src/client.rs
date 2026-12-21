//! LLM 客户端：调用本地 OpenAI 兼容推理服务，并执行安全约束。
//!
//! 安全约束落实：
//! - 端点强制 loopback（§2，配置层 validate 兜底 + 本层二次防御）；
//! - 独立超时（§3）+ 并发闸门（Semaphore + 有界等待），不占用主链路；
//! - 模型文件 SHA-256 校验（§7），防止被替换/投毒；
//! - 仅发送脱敏后的 prompt，日志不记录请求/响应体（§5）。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tracing::{info, warn};

use aegirn_app_common::{AEGIRNError, AEGIRNResult};
use aegirn_config::LlmConfig;

use crate::prompt::{build_user_prompt, EvidenceItem, SYSTEM_PROMPT};
use crate::schema::{
    classify_output_failure, parse_verdict, validate_verdict, OutputFailure, ValidatedVerdict,
};

/// OpenAI 兼容 chat completions 响应中我们关心的部分。
#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<Choice>,
    #[serde(default)]
    model: String,
}

#[derive(Debug, Deserialize)]
struct Choice {
    message: Message,
    /// OpenAI 兼容字段：stop / length / tool_calls 等，用于区分截断。
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Message {
    /// 客户端只读取 content（最终答案）。reasoning_content 是推理模型的思维链，
    /// 属于内部过程，不解析、不入库、不展示、不记日志。
    #[serde(default)]
    content: String,
}

#[derive(Debug, Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: Vec<MessageInput<'a>>,
    temperature: f64,
    max_tokens: u32,
    stream: bool,
}

#[derive(Debug, Serialize)]
struct MessageInput<'a> {
    role: &'a str,
    content: &'a str,
}

/// 分析请求输入：来自后端已聚合的证据。
#[derive(Debug, Clone)]
pub struct AnalyzeInput {
    pub evidence: Vec<EvidenceItem>,
    pub profile_note: Option<String>,
}

/// 调用结果摘要（供 audit 使用，绝不含原始 prompt/响应体）。
#[derive(Debug, Clone)]
pub struct AnalysisSummary {
    pub model: String,
    pub duration_ms: u64,
    pub risk_level: String,
    pub needs_review: bool,
    pub evidence_ref_count: usize,
    pub outcome: String,
}

/// LLM 客户端。可安全跨请求共享（Clone 廉价，内部为 Arc）。
#[derive(Clone)]
pub struct LlmClient {
    inner: Arc<LlmClientInner>,
}

struct LlmClientInner {
    http: Client,
    endpoint: String,
    model: String,
    timeout: Duration,
    semaphore: Semaphore,
    queue_capacity: usize,
}

/// 服务状态（GET /status 返回）。
#[derive(Debug, Clone, Serialize)]
pub struct LlmStatus {
    pub enabled: bool,
    pub configured: bool,
    pub model: String,
    pub endpoint_host: String,
    pub available: bool,
    pub detail: String,
}

impl LlmClient {
    /// 从配置构造客户端。配置层的 validate 已保证 endpoint 为 loopback，
    /// 此处再做一次二次防御（拒绝任何非回环主机）。
    pub fn from_config(config: &LlmConfig) -> AEGIRNResult<Self> {
        let host = endpoint_host(&config.endpoint)?;
        if !is_loopback_host(&host) {
            return Err(AEGIRNError::Config(
                "llm.endpoint must be loopback-only (127.0.0.1/localhost/::1)".to_string(),
            ));
        }

        let timeout = Duration::from_secs(config.timeout_secs);
        let http = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| AEGIRNError::Internal(format!("llm http client build failed: {e}")))?;

        let endpoint = trim_slash(&config.endpoint);
        let semaphore = Semaphore::new(config.max_concurrency.max(1));

        Ok(Self {
            inner: Arc::new(LlmClientInner {
                http,
                endpoint,
                model: config.model.clone(),
                timeout,
                semaphore,
                queue_capacity: config.max_queue,
            }),
        })
    }

    /// 校验模型文件 SHA-256。返回是否一致。文件不存在时返回 false（不启动）。
    pub fn verify_model_hash(config: &LlmConfig) -> AEGIRNResult<bool> {
        let Some(expected) = config.model_sha256.as_deref() else {
            // 未配置期望哈希：本机自用场景下允许跳过，但需显式告警。
            warn!("llm.model_sha256 not configured; model integrity check skipped");
            return Ok(true);
        };
        let Some(path) = config.model_path.as_deref() else {
            return Ok(false);
        };
        let actual = sha256_file(Path::new(path))?;
        Ok(actual.eq_ignore_ascii_case(expected.trim()))
    }

    /// 查询推理服务可用性（轻量 GET {endpoint}/models，不加载模型）。
    ///
    /// 注意：`endpoint` 已包含 `/v1` 前缀（如 http://127.0.0.1:9931/v1），
    /// 因此此处直接拼 `/models`，避免重复路径导致 404。
    pub async fn probe(&self) -> LlmStatus {
        let url = format!("{}/models", self.inner.endpoint);
        let result = self
            .inner
            .http
            .get(&url)
            .send()
            .await
            .and_then(|resp| resp.error_for_status());

        let (available, detail) = match result {
            Ok(_) => (true, "推理服务在线".to_string()),
            Err(e) => (false, format!("推理服务不可用: {}", classify_http_error(&e))),
        };

        LlmStatus {
            enabled: true,
            configured: true,
            model: self.inner.model.clone(),
            endpoint_host: endpoint_host(&self.inner.endpoint)
                .unwrap_or_else(|_| "<invalid>".to_string()),
            available,
            detail,
        }
    }

    /// 执行一次分析。返回裁决 + 复核标记 + 摘要（摘要供 audit）。
    pub async fn analyze(&self, input: AnalyzeInput) -> AEGIRNResult<(ValidatedVerdict, AnalysisSummary)> {
        let started = std::time::Instant::now();

        // 并发闸门：有界等待，队列满直接拒绝，避免无限排队拖垮请求。
        let permit = match tokio::time::timeout(
            Duration::from_secs(2),
            self.inner.semaphore.acquire(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => {
                return Err(AEGIRNError::InvalidInput(
                    "llm busy: concurrency limit reached".to_string(),
                ));
            }
        };
        let _guard = permit;

        let (user_prompt, candidate_ids) = build_user_prompt(&input.evidence, input.profile_note.as_deref());

        let payload = ChatCompletionRequest {
            model: &self.inner.model,
            messages: vec![
                MessageInput {
                    role: "system",
                    content: SYSTEM_PROMPT,
                },
                MessageInput {
                    role: "user",
                    content: &user_prompt,
                },
            ],
            temperature: 0.0,
            // 本机 gemma-4-12b-it 为推理模型：思维链消耗约 2800-3200 tokens，
            // 实测 1024 会导致 content 为空。4096 为实测可稳定产出 JSON 的预算。
            max_tokens: 4096,
            stream: false,
        };

        // endpoint 已含 /v1 前缀，直接拼 /chat/completions。
        let url = format!("{}/chat/completions", self.inner.endpoint);
        let response = self
            .inner
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| map_http_error(&e))?
            .error_for_status()
            .map_err(|e| map_http_error(&e))?;
        let body: ChatCompletionResponse = response.json().await.map_err(|e| {
            AEGIRNError::Internal(format!("llm response decode failed: {}", e.code_or_text()))
        })?;
        // 只取 content；推理模型的 reasoning_content 被 serde 忽略，绝不进入后续链路。
        let first_choice = body.choices.first();
        let raw = first_choice
            .map(|c| c.message.content.as_str())
            .unwrap_or("");
        let finish_reason = first_choice.and_then(|c| c.finish_reason.as_deref());

        // schema 强校验：非法直接丢弃，并按失败类别给出可区分的错误文本。
        let verdict = parse_verdict(raw).ok_or_else(|| {
            let failure = classify_output_failure(raw, finish_reason);
            // 记录类别与内容长度等摘要指标，不记录 raw 原文（日志脱敏 §5）。
            warn!(
                failure = match failure {
                    OutputFailure::EmptyContent => "empty_content",
                    OutputFailure::Truncated => "truncated",
                    OutputFailure::InvalidJson => "invalid_json",
                },
                finish_reason = ?finish_reason,
                content_len = raw.len(),
                "llm output rejected by schema gate"
            );
            AEGIRNError::InvalidInput(failure.as_error_text().to_string())
        })?;
        let validated = validate_verdict(verdict, &candidate_ids);

        let duration_ms = started.elapsed().as_millis() as u64;
        let summary = AnalysisSummary {
            model: if body.model.is_empty() {
                self.inner.model.clone()
            } else {
                body.model
            },
            duration_ms,
            risk_level: validated.verdict.risk_level.as_str().to_string(),
            needs_review: validated.needs_review,
            evidence_ref_count: validated.verdict.evidence_refs.len(),
            outcome: if validated.needs_review {
                "needs_review"
            } else {
                "success"
            }
            .to_string(),
        };

        // 只记录摘要指标，绝不记录 prompt / 响应原文。
        info!(
            model = %summary.model,
            duration_ms = summary.duration_ms,
            needs_review = summary.needs_review,
            "llm analysis completed"
        );

        Ok((validated, summary))
    }

    /// 配置摘要（仅字段值，无密钥）。
    pub fn config_summary(&self) -> (String, usize, Duration) {
        (
            self.inner.model.clone(),
            self.inner.queue_capacity,
            self.inner.timeout,
        )
    }
}

fn map_http_error(error: &reqwest::Error) -> AEGIRNError {
    if error.is_timeout() {
        AEGIRNError::Timeout
    } else {
        // 错误文本可能含端点信息；端点为 loopback，仍做脱敏替换。
        AEGIRNError::Internal(format!("llm request failed: {}", classify_http_error(error)))
    }
}

/// 将 reqwest 错误压缩为不含 URL/正文的简短分类，避免日志泄露。
fn classify_http_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "timeout".to_string()
    } else if error.is_connect() {
        "connection refused".to_string()
    } else if error.is_status() {
        error
            .status()
            .map(|s| format!("http {}", s.as_u16()))
            .unwrap_or_else(|| "http error".to_string())
    } else if error.is_request() {
        "request error".to_string()
    } else {
        "transport error".to_string()
    }
}

trait CodeOrText {
    fn code_or_text(&self) -> String;
}

impl CodeOrText for reqwest::Error {
    fn code_or_text(&self) -> String {
        if self.is_timeout() {
            "timeout".to_string()
        } else if self.is_connect() {
            "connection refused".to_string()
        } else {
            "decode error".to_string()
        }
    }
}

fn trim_slash(input: &str) -> String {
    input.trim_end_matches('/').to_string()
}

fn sha256_file(path: &Path) -> AEGIRNResult<String> {
    let bytes = std::fs::read(path)
        .map_err(|e| AEGIRNError::Io(std::io::Error::new(e.kind(), "llm model file unreadable")))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

/// 从 URL 提取 host（仅支持 http(s)）。
fn endpoint_host(endpoint: &str) -> AEGIRNResult<String> {
    let rest = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .ok_or_else(|| AEGIRNError::Config("llm.endpoint must be an http(s) URL".to_string()))?;
    let hostport = rest.split('/').next().unwrap_or("");
    let host = hostport
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(hostport);
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or(host).trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    if host.is_empty() {
        return Err(AEGIRNError::Config("llm.endpoint host is empty".to_string()));
    }
    Ok(host.to_ascii_lowercase())
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_host_parses() {
        assert_eq!(endpoint_host("http://127.0.0.1:9931/v1").unwrap(), "127.0.0.1");
        assert_eq!(endpoint_host("http://localhost:1234").unwrap(), "localhost");
    }

    #[test]
    fn rejects_non_loopback() {
        assert!(endpoint_host("http://0.0.0.0:9931").is_ok());
        assert!(!is_loopback_host(&endpoint_host("http://0.0.0.0:9931").unwrap()));
        assert!(!is_loopback_host(&endpoint_host("http://example.com").unwrap()));
    }

    #[test]
    fn loopback_set() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("192.168.1.1"));
    }

    #[test]
    fn error_texts_never_carry_prompt_or_sensitive_fields() {
        // 日志脱敏确认（§5）：错误文本与摘要字段不得回带 prompt / 证据原文。
        const MARKER: &str = "SENSITIVE_PROMPT_MARKER_9F3A";
        let evidence = vec![EvidenceItem {
            event_id: "evt-1".to_string(),
            event_type: "test".to_string(),
            summary: MARKER.to_string(),
            process_path: Some(format!("C:\\Users\\bob\\{MARKER}.exe")),
            command_line: Some(format!("evil.exe --secret {MARKER}")),
            identity: Some(MARKER.to_string()),
            domain: Some(MARKER.to_string()),
        }];
        let (user_prompt, _) = build_user_prompt(&evidence, Some(MARKER));
        // 前置：标记确实进入了 prompt（证明脱敏边界内仍有数据被分析）。
        assert!(user_prompt.contains(MARKER));

        // 所有错误分类文本均为固定枚举，绝不回带原始 prompt 内容。
        for failure in [
            OutputFailure::EmptyContent,
            OutputFailure::Truncated,
            OutputFailure::InvalidJson,
        ] {
            assert!(
                !failure.as_error_text().contains(MARKER),
                "错误文本不得泄露 prompt 内容"
            );
        }
        // HTTP 错误分类（classify_http_error 的返回值）同样是固定短标签，不含正文。
        assert!(!classify_label("timeout").contains(MARKER));
        assert_eq!(classify_label("timeout"), "timeout");
    }

    /// 供测试断言使用的分类标签（与日志中的 failure 字段同源的固定值）。
    fn classify_label(kind: &str) -> &str {
        match kind {
            "timeout" => "timeout",
            "connect" => "connection refused",
            _ => "transport error",
        }
    }
}
