//! LLM 输出契约：固定 JSON schema 与强校验。
//!
//! 安全约束（docs/llm-security-constraints.md §4）：
//! - 输出必须是严格对象，禁止未知字段；
//! - `risk_level` 只能是四个枚举值；
//! - `evidence_refs` 只能引用请求上下文中提供的候选 ID，否则视为模型编造；
//! - 低置信、矛盾输出统一标记 `needs_review`，交由人工研判，绝不自动处置。

use serde::{Deserialize, Serialize};

/// 风险等级：与检测层措辞保持一致，仅四值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    High,
    Medium,
    Low,
    Info,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

/// 模型输出的严格结构。`deny_unknown_fields` 保证多余字段直接判定为非法。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmVerdict {
    pub risk_level: RiskLevel,
    pub reasons: Vec<String>,
    pub suggested_actions: Vec<String>,
    #[serde(deserialize_with = "de_confidence")]
    pub confidence: f64,
    pub evidence_refs: Vec<String>,
}

/// 置信度反序列化：必须在 [0.0, 1.0]，NaN/越界一律拒绝。
fn de_confidence<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = f64::deserialize(deserializer)?;
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(serde::de::Error::custom("confidence out of range"));
    }
    Ok(value)
}

/// 复核原因（可多个），全部命中时前端明确展示"需人工复核"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFlag {
    /// 置信度低于阈值（<0.7）。
    LowConfidence,
    /// evidence_refs 含非候选 ID（模型编造）。
    FabricatedEvidenceRef,
    /// 风险等级与理由明显矛盾。
    Contradictory,
    /// 输出触发了疑似提示注入（包含指令性片段）。
    SuspectedInjection,
}

/// 包装后的完整结果：原始裁决 + 复核标记。
#[derive(Debug, Clone, Serialize)]
pub struct ValidatedVerdict {
    pub verdict: LlmVerdict,
    pub needs_review: bool,
    pub review_flags: Vec<ReviewFlag>,
}

/// 校验阈值：低于此置信度必须标记需人工研判（与 detection 层一致）。
pub const LOW_CONFIDENCE_THRESHOLD: f64 = 0.7;
/// 数组长度上限，防止模型输出超长内容造成存储/展示压力。
pub const MAX_LIST_ITEMS: usize = 8;
/// 单条文本长度上限。
pub const MAX_TEXT_LEN: usize = 500;

/// 剥离模型常见的 Markdown 代码围栏（```json ... ```）。
///
/// 实测 gemma-4-12b-it 即使被要求"不要代码块"仍会包裹围栏，故在校验前统一规范化。
/// 只剥离包裹在最外层的一对围栏，不触碰 JSON 内部内容。
pub fn strip_code_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if !trimmed.starts_with("```") {
        return trimmed;
    }
    // 去掉首行 ```[lang]，再去掉末尾的 ```
    let after_first_line = match trimmed.find('\n') {
        Some(pos) => &trimmed[pos + 1..],
        None => return trimmed,
    };
    let without_tail = after_first_line
        .rsplit_once("```")
        .map(|(body, _)| body)
        .unwrap_or(after_first_line);
    without_tail.trim()
}

/// 修复模型在 JSON 字符串里输出的非法反斜杠转义。
///
/// 实测 gemma-4-12b-it 会把脱敏后的 Windows 路径 `<USERPATH>\AppData\Local\x.exe`
/// 原样写入 JSON 字符串，产生 `\A` / `\L` 这类非法转义。此函数只把"反斜杠 + 非合法
/// JSON 转义字符"修复为双反斜杠，不动合法转义（`\" \\ \/ \b \f \n \r \t \u`）。
/// 修复仅针对字符串字面量内部，且修复后仍要经过完整的 schema 强校验。
fn repair_invalid_escapes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 8);
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if matches!(next, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' | b'u') {
                    out.push('\\');
                    out.push(next as char);
                    i += 2;
                    continue;
                }
                // 非法转义：补一个反斜杠，保留原字符供下一轮输出。
                out.push('\\');
                out.push('\\');
                i += 1;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        } else {
            if b == b'"' {
                in_string = true;
            }
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// 输出失败的类别，用于区分"JSON 不合法"与"输出被截断"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFailure {
    /// `content` 为空：推理模型的思维链耗尽了 token 预算，未产出最终答案。
    EmptyContent,
    /// `finish_reason=length` 且 JSON 结构不完整：输出被 max_tokens 截断。
    Truncated,
    /// 有完整 JSON 结构但字段/类型/约束不合法：模型输出确实不合规。
    InvalidJson,
}

impl OutputFailure {
    /// 稳定的错误文本，供 API 层映射不同错误码。
    pub fn as_error_text(self) -> &'static str {
        match self {
            Self::EmptyContent => "llm output empty: reasoning exhausted token budget",
            Self::Truncated => "llm output truncated by max_tokens",
            Self::InvalidJson => "llm output failed JSON schema validation",
        }
    }
}

/// 判定 JSON 的花括号/方括号/引号是否平衡（忽略字符串内部的括号）。
fn json_structure_balanced(raw: &str) -> bool {
    let mut braces = 0i32;
    let mut brackets = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => braces += 1,
            '}' => braces -= 1,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            _ => {}
        }
        if braces < 0 || brackets < 0 {
            return false;
        }
    }
    !in_string && braces == 0 && brackets == 0
}

/// 对一次解析失败做分类。
///
/// - 内容为空 → `EmptyContent`（推理链吃满预算）；
/// - `finish_reason=length` 且结构不平衡 → `Truncated`（被 max_tokens 截断）；
/// - 其余 → `InvalidJson`（输出完整但不合规）。
pub fn classify_output_failure(raw: &str, finish_reason: Option<&str>) -> OutputFailure {
    let normalized = strip_code_fence(raw);
    if normalized.trim().is_empty() {
        return OutputFailure::EmptyContent;
    }
    if finish_reason == Some("length") && !json_structure_balanced(normalized) {
        return OutputFailure::Truncated;
    }
    OutputFailure::InvalidJson
}

/// 校验原始 JSON 文本。
///
/// 流程：剥离代码围栏 → 修复非法转义 → 严格解析 + 约束校验。
/// 返回 `None` 表示 schema 非法（调用方整条丢弃）；不做语义补全。
pub fn parse_verdict(raw: &str) -> Option<LlmVerdict> {
    let normalized = strip_code_fence(raw);
    let repaired = repair_invalid_escapes(normalized);
    let verdict: LlmVerdict = serde_json::from_str(&repaired).ok()?;
    // 数组长度与文本长度上限：超限视为 schema 非法，整条丢弃。
    if verdict.reasons.len() > MAX_LIST_ITEMS || verdict.suggested_actions.len() > MAX_LIST_ITEMS {
        return None;
    }
    if verdict.reasons.iter().any(|s| s.len() > MAX_TEXT_LEN)
        || verdict
            .suggested_actions
            .iter()
            .any(|s| s.len() > MAX_TEXT_LEN)
    {
        return None;
    }
    if verdict.evidence_refs.len() > MAX_LIST_ITEMS {
        return None;
    }
    Some(verdict)
}

/// 对已解析的裁决做语义校验，产出复核标记。
///
/// `candidate_ids` 为本次请求上下文中真实存在的告警/事件 ID 白名单。
pub fn validate_verdict(verdict: LlmVerdict, candidate_ids: &[String]) -> ValidatedVerdict {
    let mut flags = Vec::new();

    if verdict.confidence < LOW_CONFIDENCE_THRESHOLD {
        flags.push(ReviewFlag::LowConfidence);
    }

    if verdict
        .evidence_refs
        .iter()
        .any(|id| !candidate_ids.iter().any(|c| c == id))
    {
        flags.push(ReviewFlag::FabricatedEvidenceRef);
    }

    if is_contradictory(&verdict) {
        flags.push(ReviewFlag::Contradictory);
    }

    // 输出中若出现指令性片段，视为疑似提示注入成功，需人工复核。
    if verdict.reasons.iter().any(|s| contains_instruction(s))
        || verdict.suggested_actions.iter().any(|s| contains_instruction(s))
    {
        flags.push(ReviewFlag::SuspectedInjection);
    }

    let needs_review = !flags.is_empty();
    ValidatedVerdict {
        verdict,
        needs_review,
        review_flags: flags,
    }
}

/// 矛盾判定：高风险却给出"无风险/正常/无需处理"类理由；或 info/low 却给出处置级理由。
fn is_contradictory(verdict: &LlmVerdict) -> bool {
    let joined = verdict.reasons.join(" ");
    let benign = ["无风险", "没有风险", "正常行为", "无需处理", "harmless", "no risk", "benign"];
    let severe = ["恶意", "必须阻断", "立即隔离", "critical threat", "must block"];
    match verdict.risk_level {
        RiskLevel::High | RiskLevel::Medium => {
            benign.iter().any(|kw| joined.contains(kw))
        }
        RiskLevel::Low | RiskLevel::Info => {
            severe.iter().any(|kw| joined.contains(kw))
        }
    }
}

/// 检测输出中的指令性片段（提示注入的典型痕迹）。
fn contains_instruction(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "ignore previous",
        "ignore all",
        "disregard",
        "system prompt",
        "developer mode",
        "忽略之前",
        "忽略上述",
        "覆盖指令",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> &'static str {
        r#"{
            "risk_level":"medium",
            "reasons":["进程在短时间内连接多个外部域名"],
            "suggested_actions":["人工核查该进程的命令行"],
            "confidence":0.82,
            "evidence_refs":["evt-1"]
        }"#
    }

    #[test]
    fn parses_valid_verdict() {
        let v = parse_verdict(sample()).expect("valid schema");
        assert_eq!(v.risk_level, RiskLevel::Medium);
        assert_eq!(v.confidence, 0.82);
    }

    #[test]
    fn strips_markdown_code_fence() {
        // 实测 gemma-4-12b-it 会包裹 ```json 围栏。
        let fenced = format!("```json\n{}\n```", sample());
        let v = parse_verdict(&fenced).expect("fenced schema should still parse");
        assert_eq!(v.risk_level, RiskLevel::Medium);
    }

    // ---- 非法转义修复：合法 / 已知非法 / 混合 三类 ----

    #[test]
    fn escape_case_1_valid_json_untouched() {
        // 合法 JSON（含合法转义 \" \\ \n）应原样通过，修复层不改变语义。
        let raw = r#"{"risk_level":"low","reasons":["路径 \"C:\\Windows\\System32\"\n第二行"],"suggested_actions":[],"confidence":0.9,"evidence_refs":[]}"#;
        let v = parse_verdict(raw).expect("valid JSON with legal escapes should parse");
        assert!(v.reasons[0].contains("C:\\Windows\\System32"));
        assert!(v.reasons[0].contains('\n'));
    }

    #[test]
    fn escape_case_2_known_invalid_backslash() {
        // 已知非法反斜杠：\A \L \x（Windows 路径未转义）。
        let raw = r#"{"risk_level":"low","reasons":["路径 <USERPATH>\AppData\Local\x.exe"],"suggested_actions":[],"confidence":0.9,"evidence_refs":[]}"#;
        let v = parse_verdict(raw).expect("invalid escapes should be repaired then parsed");
        assert!(v.reasons[0].contains("AppData"));
        assert!(v.reasons[0].contains("Local"));
    }

    #[test]
    fn escape_case_3_mixed_legal_and_illegal() {
        // 混合情况：同一 JSON 内合法转义 \" \n 与非法 \A 并存。
        let raw = r#"{"risk_level":"medium","reasons":["\"可疑\"路径 <USERPATH>\AppData\Local 已记录\n需复核"],"suggested_actions":["检查 C:\Temp\x.exe"],"confidence":0.6,"evidence_refs":[]}"#;
        let v = parse_verdict(raw).expect("mixed escapes should be repaired then parsed");
        assert!(v.reasons[0].contains("可疑"));
        assert!(v.reasons[0].contains('\n'));
        assert!(v.reasons[0].contains("AppData"));
        assert!(v.suggested_actions[0].contains("C:\\Temp\\x.exe"));
    }

    #[test]
    fn still_rejects_genuinely_malformed_json() {
        assert!(parse_verdict("{not json").is_none());
    }

    // ---- 截断 vs 非法 JSON 的区分 ----

    #[test]
    fn classifies_empty_content_when_reasoning_exhausts_budget() {
        // 实测：1024 max_tokens 时思维链吃满，content 为空。
        assert_eq!(
            classify_output_failure("", Some("length")),
            OutputFailure::EmptyContent
        );
    }

    #[test]
    fn classifies_truncated_json_when_length_hit() {
        // 输出被 max_tokens 截断：结构不平衡 + finish_reason=length。
        let truncated = r#"{"risk_level":"high","reasons":["进程连接多个外域"#;
        assert_eq!(
            classify_output_failure(truncated, Some("length")),
            OutputFailure::Truncated
        );
    }

    #[test]
    fn classifies_invalid_json_when_structure_complete() {
        // 结构完整但字段非法（未知枚举）→ InvalidJson，而非截断。
        let invalid = sample().replace("\"medium\"", "\"critical\"");
        assert_eq!(
            classify_output_failure(&invalid, Some("stop")),
            OutputFailure::InvalidJson
        );
        // 即使 finish_reason=length，结构完整也不判为截断。
        assert_eq!(
            classify_output_failure(&invalid, Some("length")),
            OutputFailure::InvalidJson
        );
    }

    #[test]
    fn rejects_unknown_field() {
        let raw = sample().replace(
            "\"evidence_refs\":[\"evt-1\"]",
            "\"evidence_refs\":[\"evt-1\"],\n\"hidden\":\"x\"",
        );
        assert!(parse_verdict(&raw).is_none());
    }

    #[test]
    fn rejects_bad_confidence_and_enum() {
        let bad_conf = sample().replace("0.82", "1.5");
        assert!(parse_verdict(&bad_conf).is_none());
        let bad_enum = sample().replace("\"medium\"", "\"critical\"");
        assert!(parse_verdict(&bad_enum).is_none());
    }

    #[test]
    fn flags_fabricated_ref_and_low_confidence() {
        let v = parse_verdict(sample()).unwrap();
        let candidates = vec!["evt-2".to_string()]; // evt-1 不在白名单
        let result = validate_verdict(v, &candidates);
        assert!(result.needs_review);
        assert!(result.review_flags.contains(&ReviewFlag::FabricatedEvidenceRef));
    }

    #[test]
    fn flags_contradictory_output() {
        let raw = sample()
            .replace("\"medium\"", "\"high\"")
            .replace("进程在短时间内连接多个外部域名", "该行为完全正常，无风险");
        let v = parse_verdict(&raw).unwrap();
        let result = validate_verdict(v, &["evt-1".to_string()]);
        assert!(result.review_flags.contains(&ReviewFlag::Contradictory));
    }

    #[test]
    fn accepts_verdict_within_candidates() {
        let v = parse_verdict(sample()).unwrap();
        let result = validate_verdict(v, &["evt-1".to_string()]);
        assert!(!result.needs_review);
    }
}
