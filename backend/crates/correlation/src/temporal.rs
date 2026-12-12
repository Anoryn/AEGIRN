//! 时间窗策略与时间语义工具。
//!
//! 所有关联判定必须落在有限时间窗内：既是为了正确性（进程/连接都是时间局部实体），
//! 也是为了性能（避免跨月分区全表扫描，见 `data-model-audit.md`）。

use chrono::{DateTime, TimeDelta, Utc};

/// DNS 查询与其可能影响的连接建立之间的最大前向时间窗。
///
/// 依据：未采集 TTL，无法按真实 TTL 判定缓存有效期。取固定 5 分钟作为
/// **保守上界**，超出即视为无法建立 DNS→连接 关联（而不是猜测）。
pub const DEFAULT_CONTEXT_WINDOW: TimeDelta = TimeDelta::minutes(5);

/// 进程退出后，采集器仍可能短暂归因到该实例的容忍窗口。
///
/// 与 `collector-core` 的 `RECENT_EXIT_TTL_SEC` 语义对齐：进程刚退出时产生的
/// 文件/网络事件仍可合理归属到该实例，但超出窗口后不再关联。
pub const RECENT_EXIT_SLACK: TimeDelta = TimeDelta::seconds(5);

/// 时间窗策略。集中定义，避免各模块自行魔改导致口径漂移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPolicy {
    /// 单次查询允许的最大跨度。
    pub max_query_span: TimeDelta,
    /// DNS → 连接 的前向时间窗上界。
    pub dns_to_connection: TimeDelta,
    /// 进程退出后的归因容忍窗口。
    pub exit_slack: TimeDelta,
}

impl WindowPolicy {
    /// 生产默认策略：查询跨度 ≤ 7 天（与既有 API 契约一致）。
    pub const DEFAULT: Self = Self {
        max_query_span: TimeDelta::days(7),
        dns_to_connection: DEFAULT_CONTEXT_WINDOW,
        exit_slack: RECENT_EXIT_SLACK,
    };

    pub fn validate(&self) -> bool {
        self.max_query_span > TimeDelta::zero()
            && self.dns_to_connection > TimeDelta::zero()
            && self.exit_slack >= TimeDelta::zero()
            // DNS 前向窗必须远小于查询跨度，否则关联在语义上失去意义。
            && self.dns_to_connection < self.max_query_span
    }

    /// 事件时间是否落在进程存活窗口内。
    ///
    /// - 上界：`exit_time` 存在时取 `exit_time + exit_slack`；缺失时取 `observed_until`
    ///   （调用方必须传入该实例最后一次被观测到的时间，**不得**用 `now()` 推断进程仍在运行）。
    /// - 下界：`create_time`。
    pub fn within_lifetime(
        &self,
        create_time: DateTime<Utc>,
        exit_time: Option<DateTime<Utc>>,
        observed_until: DateTime<Utc>,
        event_time: DateTime<Utc>,
    ) -> bool {
        let upper = match exit_time {
            Some(exit) => exit + self.exit_slack,
            None => observed_until,
        };
        event_time >= create_time && event_time <= upper
    }

    /// DNS 查询时间是否可以作为连接的合理解释（查询在前、间隔在窗内）。
    pub fn dns_explains_connection(
        &self,
        dns_time: DateTime<Utc>,
        connection_time: DateTime<Utc>,
    ) -> bool {
        connection_time >= dns_time && connection_time - dns_time <= self.dns_to_connection
    }

    /// 查询跨度是否合法。
    pub fn span_allowed(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
        start < end && end - start <= self.max_query_span
    }
}

/// 域名规范化：小写并去掉单个尾点。**不改写** label 结构与国际化编码。
///
/// 与存储层/查询层口径一致；调用方不得另行规范化，避免同一域名两种形态。
pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    trimmed.to_ascii_lowercase()
}

/// IP 文本规范化：仅做去空白与 IPv6 大小写折叠，**不做**地址族转换或压缩。
///
/// IPv4-mapped IPv6（`::ffff:a.b.c.d`）与 `a.b.c.d` **不视为相同**：
/// 两者在采集数据中是不同字面量，擅自等价会制造无法验证的关联。
pub fn normalize_ip(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn default_policy_is_self_consistent() {
        assert!(WindowPolicy::DEFAULT.validate());
        assert_eq!(WindowPolicy::DEFAULT.max_query_span, TimeDelta::days(7));
    }

    #[test]
    fn policy_rejects_inverted_windows() {
        let mut policy = WindowPolicy::DEFAULT;
        policy.max_query_span = TimeDelta::zero();
        assert!(!policy.validate());

        let mut policy = WindowPolicy::DEFAULT;
        policy.dns_to_connection = TimeDelta::days(30);
        assert!(!policy.validate(), "DNS 前向窗不得大于查询跨度");
    }

    #[test]
    fn lifetime_uses_observed_until_when_exit_missing() {
        let policy = WindowPolicy::DEFAULT;
        let create = t("2026-12-12T10:00:00Z");
        let observed = t("2026-12-12T10:30:00Z");
        assert!(policy.within_lifetime(create, None, observed, t("2026-12-12T10:20:00Z")));
        // 超过最后观测时间 → 不得假定进程仍在运行
        assert!(!policy.within_lifetime(create, None, observed, t("2026-12-12T11:00:00Z")));
        // 早于创建时间
        assert!(!policy.within_lifetime(create, None, observed, t("2026-12-12T09:59:59Z")));
    }

    #[test]
    fn lifetime_applies_exit_slack() {
        let policy = WindowPolicy::DEFAULT;
        let create = t("2026-12-12T10:00:00Z");
        let exit = t("2026-12-12T10:10:00Z");
        assert!(policy.within_lifetime(create, Some(exit), exit, t("2026-12-12T10:10:03Z")));
        assert!(!policy.within_lifetime(create, Some(exit), exit, t("2026-12-12T10:10:10Z")));
    }

    #[test]
    fn dns_window_requires_query_before_connection() {
        let policy = WindowPolicy::DEFAULT;
        let dns = t("2026-12-12T10:00:00Z");
        assert!(policy.dns_explains_connection(dns, t("2026-12-12T10:01:00Z")));
        assert!(!policy.dns_explains_connection(dns, t("2026-12-12T10:06:00Z")));
        // 连接早于查询 → 不能由该查询解释（DNS 缓存场景不得反推）
        assert!(!policy.dns_explains_connection(dns, t("2026-12-12T09:59:00Z")));
    }

    #[test]
    fn span_allowed_matches_api_contract() {
        let policy = WindowPolicy::DEFAULT;
        let start = t("2026-12-01T00:00:00Z");
        assert!(policy.span_allowed(start, t("2026-12-08T00:00:00Z")));
        assert!(!policy.span_allowed(start, t("2026-12-09T00:00:00Z")));
        assert!(!policy.span_allowed(start, start));
    }

    #[test]
    fn domain_normalization_is_minimal() {
        assert_eq!(normalize_domain("WWW.Example.COM."), "www.example.com");
        assert_eq!(normalize_domain("www.example.com"), "www.example.com");
        // 仅去掉一个尾点，不吞掉空 label（由上层校验拒绝非法域名）
        assert_eq!(normalize_domain("a..b."), "a..b");
    }

    #[test]
    fn ipv4_mapped_v6_is_not_treated_as_ipv4() {
        assert_ne!(normalize_ip("::ffff:1.2.3.4"), normalize_ip("1.2.3.4"));
        assert_eq!(normalize_ip(" 2001:DB8::1 "), "2001:db8::1");
    }
}
