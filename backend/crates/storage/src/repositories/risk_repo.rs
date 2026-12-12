//! 风险事件（`event_type = 'alert'`）查询仓储（阶段 4 / M5-H-A）。
//!
//! 与 [`super::event_repo::EventRepository`] 平行，但把风险事件 API 的全部过滤条件
//! 下推到 SQL：固定 `event_type = 'alert'`、时间窗、`severity`、`process_instance_id`、
//! `payload.rule_id` 以及 payload 字符串叶子上的 IP / 域名匹配，最后用
//! `(event_time, event_id)` keyset 续页。所有用户输入都通过 `QueryBuilder::push_bind`
//! 绑定，绝不拼接进 SQL 文本。
//!
//! 只使用 `security_event` 既有结构与索引（`idx_type_time` 等），不新增索引、不改 schema，
//! 也不依赖 `event-pipeline` 等上层 crate。

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, MySql, QueryBuilder};
use usp_app_common::{USPError, USPResult};
use usp_event_model::{EventType, Severity};
use uuid::Uuid;

use super::event_repo::{EventIdentifier, EventOrder};
use crate::database::Database;

/// 文本过滤条件的最大长度（与 API 层一致，防止异常输入放大查询）。
const MAX_FILTER_BYTES: usize = 256;
/// DNS 名最大长度（含结尾点），与 `NetworkEventFilter` 保持一致。
const MAX_DNS_NAME_BYTES: usize = 254;
/// 查询窗口上限。
const MAX_WINDOW_DAYS: i64 = 7;
/// 单页条数上限。
const MAX_LIMIT: u16 = 100;

/// 风险事件过滤条件。时间窗与 keyset 必须由调用方给出；其余维度可选。
#[derive(Debug, Clone)]
pub struct RiskEventFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// `payload.rule_id` 精确匹配（区分大小写，按二进制比较）。
    pub rule_id: Option<String>,
    /// `severity` 列等值匹配（`risk_level` 的写库投影：low=1/medium=2/high=3/critical=4）。
    pub severity: Option<Severity>,
    pub process_instance_id: Option<Uuid>,
    /// 在 payload 全部字符串叶子中做 IP 等值匹配（大小写不敏感）。
    pub ip: Option<String>,
    /// 在 payload 全部字符串叶子中做域名等值或子域后缀匹配（大小写不敏感、忽略末尾点）。
    pub domain: Option<String>,
    pub order: EventOrder,
    pub limit: u16,
    /// keyset：与 `order` 同向的 `(event_time, event_id)` 游标。
    pub after: Option<(DateTime<Utc>, Uuid)>,
}

impl RiskEventFilter {
    /// 防御性校验（API 层已先校验一次；仓储不信任调用方）。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.start >= self.end || self.end - self.start > chrono::Duration::days(MAX_WINDOW_DAYS)
        {
            return Err("invalid risk event time window");
        }
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err("risk event limit must be between 1 and 100");
        }
        if let Some((time, _)) = self.after {
            if time < self.start || time >= self.end {
                return Err("risk event cursor must fall inside the time window");
            }
        }
        if let Some(rule_id) = self.rule_id.as_deref() {
            validate_printable(rule_id, "rule_id")?;
        }
        if let Some(ip) = self.ip.as_deref() {
            validate_printable(ip, "ip")?;
        }
        if let Some(domain) = self.domain.as_deref() {
            validate_domain(domain)?;
        }
        Ok(())
    }
}

fn validate_printable(value: &str, label: &'static str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err(match label {
            "rule_id" => "rule_id filter must not be empty",
            _ => "ip filter must not be empty",
        });
    }
    if value.len() > MAX_FILTER_BYTES {
        return Err(match label {
            "rule_id" => "rule_id filter must be at most 256 bytes",
            _ => "ip filter must be at most 256 bytes",
        });
    }
    if value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err(match label {
            "rule_id" => "rule_id filter must be printable ASCII",
            _ => "ip filter must be printable ASCII",
        });
    }
    Ok(())
}

fn validate_domain(value: &str) -> Result<(), &'static str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.is_empty() {
        return Err("domain filter must not be empty");
    }
    if name.len() > MAX_DNS_NAME_BYTES {
        return Err("domain filter must be at most 254 bytes");
    }
    if name.starts_with('.') || name.split('.').any(str::is_empty) {
        return Err("domain filter must not contain empty labels");
    }
    if name
        .bytes()
        .any(|byte| !(0x21..=0x7e).contains(&byte) || byte == b'%' || byte == b'\\')
    {
        return Err("domain filter contains unsupported characters");
    }
    Ok(())
}

/// 风险事件行：摘要所需列 + 受大小限制的 payload。
///
/// `payload` 为 `None` 表示超过 65KB 传输上限，调用方应按“载荷不可用”跳过。
#[derive(Debug, Clone, FromRow)]
pub struct RiskEventRow {
    pub event_id: String,
    #[sqlx(try_from = "String")]
    pub device_id: EventIdentifier,
    pub event_time: DateTime<Utc>,
    pub source: String,
    #[sqlx(try_from = "Option<String>")]
    pub process_instance_id: EventIdentifier,
    pub severity: i8,
    payload: Option<sqlx::types::Json<Value>>,
}

impl RiskEventRow {
    /// 返回受大小限制的 payload JSON；超限或缺失时为 `None`。
    pub fn payload_json(&self) -> Option<&Value> {
        self.payload.as_ref().map(|payload| &payload.0)
    }
}

const RISK_EVENT_COLUMNS: &str = "event_id, \
     CAST(device_id AS CHAR CHARACTER SET utf8mb4) AS device_id, \
     event_time, source, \
     CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS process_instance_id, \
     severity, \
     CASE WHEN JSON_STORAGE_SIZE(payload) <= 65536 THEN payload ELSE NULL END AS payload";

/// 风险事件查询仓储。只读。
pub struct RiskEventRepository;

impl RiskEventRepository {
    /// 下推分页查询，返回 `limit + 1` 行用于判断是否还有下一页。
    pub async fn page(db: &Database, filter: &RiskEventFilter) -> USPResult<Vec<RiskEventRow>> {
        filter
            .validate()
            .map_err(|reason| USPError::InvalidInput(reason.to_string()))?;
        let mut query = build_query(filter);
        query
            .build_query_as()
            .fetch_all(db.pool())
            .await
            .map_err(|error| USPError::Database(format!("risk event query failed: {error}")))
    }
}

/// 构造参数化查询。所有条件均使用 `?` 占位，用户输入通过 `push_bind` 绑定。
fn build_query(filter: &RiskEventFilter) -> QueryBuilder<'_, MySql> {
    let mut query = QueryBuilder::<MySql>::new("SELECT /*+ MAX_EXECUTION_TIME(750) */ ");
    query
        .push(RISK_EVENT_COLUMNS)
        .push(" FROM security_event WHERE event_type = ")
        .push_bind(EventType::Alert.as_str())
        .push(" AND event_time >= ")
        .push_bind(filter.start)
        .push(" AND event_time < ")
        .push_bind(filter.end);
    if let Some(severity) = filter.severity {
        query.push(" AND severity = ").push_bind(severity as i8);
    }
    if let Some(process) = filter.process_instance_id {
        query
            .push(" AND process_instance_id = ")
            .push_bind(process.to_string());
    }
    if let Some(rule_id) = filter.rule_id.as_deref() {
        // 二进制比较保留旧的“精确、区分大小写”语义，避免 utf8mb4_0900_ai_ci 把大小写折叠。
        query
            .push(" AND CAST(JSON_UNQUOTE(JSON_EXTRACT(payload, '$.rule_id')) AS BINARY) = CAST(")
            .push_bind(rule_id)
            .push(" AS BINARY)");
    }
    // IP / 域名在 payload 全部字符串叶子上匹配（与旧应用层 json_contains 口径一致）。
    // SQL 侧的 JSON_SEARCH 只作为“尽力收窄”：大小写折叠 + 包含匹配可能略宽，
    // 调用方反序列化后再做一次精确校验，保证返回结果与旧逻辑完全一致。
    if let Some(ip) = filter.ip.as_deref() {
        push_payload_string_search(&mut query, ip);
    }
    if let Some(domain) = filter.domain.as_deref() {
        push_payload_string_search(&mut query, domain);
    }
    let (comparison, order) = match filter.order {
        EventOrder::Asc => (">", " ORDER BY event_time ASC, event_id ASC LIMIT "),
        EventOrder::Desc => ("<", " ORDER BY event_time DESC, event_id DESC LIMIT "),
    };
    if let Some((time, id)) = filter.after {
        query
            .push(" AND (event_time ")
            .push(comparison)
            .push(" ")
            .push_bind(time)
            .push(" OR (event_time = ")
            .push_bind(time)
            .push(" AND event_id ")
            .push(comparison)
            .push(" ")
            .push_bind(id.to_string())
            .push("))");
    }
    query.push(order).push_bind(u32::from(filter.limit) + 1);
    query
}

/// 在 payload 的全部字符串值上做大小写不敏感的包含搜索。
///
/// 先用 `LOWER(CAST(payload AS CHAR))` 折叠大小写，再用 `JSON_SEARCH` 递归匹配字符串值；
/// `%` / `_` / `\` 通过 [`escape_like`] 转义，避免用户输入变成通配符。包含匹配（`%x%`）
/// 是有意放宽的粗筛：它覆盖等值、子域后缀以及末尾点等所有旧语义，精确判定由调用方完成。
fn push_payload_string_search(query: &mut QueryBuilder<'_, MySql>, needle: &str) {
    // 旧 `json_contains` 会先去掉首尾点再比较（域名 FQDN、以及 IP 的末尾点），
    // 粗筛保持同一口径，否则 `EXAMPLE.com.` 会因多出的末尾点而漏掉。
    let needle = needle.trim_end_matches('.');
    let pattern = format!("%{}%", escape_like(&needle.to_ascii_lowercase()));
    query
        .push(" AND JSON_SEARCH(LOWER(CAST(payload AS CHAR CHARACTER SET utf8mb4)), 'one', ")
        .push_bind(pattern)
        .push(") IS NOT NULL");
}

/// `LIKE` / `JSON_SEARCH` 通配符转义（`%` / `_` / `\`）。
fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 8);
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '%' => escaped.push_str("\\%"),
            '_' => escaped.push_str("\\_"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn filter() -> RiskEventFilter {
        let now = Utc::now();
        RiskEventFilter {
            start: now - TimeDelta::minutes(1),
            end: now + TimeDelta::minutes(1),
            rule_id: None,
            severity: None,
            process_instance_id: None,
            ip: None,
            domain: None,
            order: EventOrder::Desc,
            limit: 50,
            after: None,
        }
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn validation_rejects_unsafe_bounds_and_filters() {
        let mut valid = filter();
        assert!(valid.validate().is_ok());

        valid.limit = 0;
        assert!(valid.validate().is_err());
        valid.limit = 101;
        assert!(valid.validate().is_err());
        valid.limit = 50;

        valid.start = valid.end + TimeDelta::seconds(1);
        assert!(valid.validate().is_err());
        valid = filter();
        valid.end = valid.start + TimeDelta::days(8);
        assert!(valid.validate().is_err());

        let mut rule = filter();
        rule.rule_id = Some("bad id".to_string());
        assert!(
            rule.validate().is_err(),
            "space is not printable filter input"
        );
        rule.rule_id = Some("x".repeat(257));
        assert!(rule.validate().is_err());
        rule.rule_id = Some("net.high_conn_rate.v1".to_string());
        assert!(rule.validate().is_ok());

        let mut ip = filter();
        ip.ip = Some("203.0.113.9".to_string());
        assert!(ip.validate().is_ok());
        ip.ip = Some(String::new());
        assert!(ip.validate().is_err());

        let mut domain = filter();
        domain.domain = Some("a..example.com".to_string());
        assert!(domain.validate().is_err());
        domain.domain = Some("example.com.".to_string());
        assert!(domain.validate().is_ok());
        domain.domain = Some("bad%domain".to_string());
        assert!(
            domain.validate().is_err(),
            "wildcards are rejected for domains"
        );
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn query_is_parameterized_and_never_interpolates_input() {
        let mut input = filter();
        input.rule_id = Some("'OR'1'='1".to_string());
        input.ip = Some("' OR 1=1--".to_string());
        input.domain = Some("example.com".to_string());
        input.severity = Some(Severity::High);
        input.after = Some((input.start + TimeDelta::seconds(1), Uuid::new_v4()));

        let query = build_query(&input);
        let sql = query.sql();
        assert!(sql.contains("event_type = ?"));
        assert!(sql.contains("JSON_SEARCH"));
        assert!(sql.contains("$.rule_id"));
        assert!(
            !sql.contains("OR 1=1"),
            "input must never reach SQL text: {sql}"
        );
        assert!(
            !sql.contains("'OR'"),
            "input must never reach SQL text: {sql}"
        );
        // 所有用户输入与时间/游标/limit 都是绑定参数：SQL 中不出现字面值 'alert'。
        assert!(sql.matches('?').count() >= 10, "{sql}");
    }

    /// 超时限制说明：纯内存断言，无 I/O，单项远小于 15 秒。
    #[test]
    fn wildcard_escaping_keeps_like_literals() {
        assert_eq!(escape_like("100%_a\\b"), "100\\%\\_a\\\\b");
        assert_eq!(escape_like("example.com"), "example.com");
    }

    /// JSON_SEARCH 大小写与末尾点语义探针（真实 MySQL；未配置时 SKIP）。
    /// 证明 `LOWER(CAST(payload AS CHAR))` + 包含匹配覆盖旧 `json_contains` 的匹配集合。
    #[tokio::test]
    async fn mysql_json_search_lowercased_contains_covers_old_semantics() {
        let Ok(url) = std::env::var("USP_M9_DATABASE_URL") else {
            eprintln!("SKIP: USP_M9_DATABASE_URL not set");
            return;
        };
        let db = crate::test_support::connect(&url, 1).await;
        let row = sqlx::query(
            "SELECT \
             CAST(JSON_UNQUOTE(JSON_SEARCH('[\"ABC.Example.COM.\"]', 'one', '%abc.example.com%')) AS CHAR CHARACTER SET utf8mb4) AS raw_hit, \
             CAST(JSON_UNQUOTE(JSON_SEARCH(LOWER('[\"ABC.Example.COM.\"]'), 'one', '%abc.example.com%')) AS CHAR CHARACTER SET utf8mb4) AS lower_hit, \
             CAST(JSON_UNQUOTE(JSON_SEARCH(LOWER('[\"ABC.Example.COM.\"]'), 'one', '%zzz%')) AS CHAR CHARACTER SET utf8mb4) AS miss",
        )
        .fetch_one(db.pool())
        .await
        .expect("json_search probe");
        use sqlx::Row;
        let raw_hit: Option<String> = row.try_get("raw_hit").unwrap();
        let lower_hit: Option<String> = row.try_get("lower_hit").unwrap();
        let miss: Option<String> = row.try_get("miss").unwrap();
        assert!(
            lower_hit.is_some(),
            "lowercased contains must match case/trailing dot"
        );
        assert!(miss.is_none());
        // 不同 MySQL 版本对 JSON_SEARCH 大小写处理不同；报告实际行为，不用断言绑死。
        eprintln!("json_search raw_hit={raw_hit:?} lower_hit={lower_hit:?}");
        db.close().await;
    }
}
