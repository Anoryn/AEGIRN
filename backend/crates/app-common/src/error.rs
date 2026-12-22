/// AEGIRN 统一错误类型。
///
/// 设计原则：
/// - 错误必须可分类，便于 API 层映射为稳定错误码。
/// - 不携带敏感数据（凭据、命令行原文）到错误文本中。
/// - `NotImplemented` 用于 V1 明确未启用的能力（如主动网络阻断），禁止静默降级。
#[derive(Debug, thiserror::Error)]
pub enum AEGIRNError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {}", redact_error_text(.0.as_str()))]
    Database(String),

    #[error("event pipeline error: {0}")]
    Pipeline(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("capability not implemented: {0}")]
    NotImplemented(&'static str),

    #[error("windows api error: {0}")]
    Windows(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("operation timeout")]
    Timeout,

    #[error("internal error: {0}")]
    Internal(String),
}

impl AEGIRNError {
    /// 返回稳定的机器可读错误码，供 API 层与前端统一处理。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "E_CONFIG",
            Self::Database(_) => "E_DATABASE",
            Self::Pipeline(_) => "E_PIPELINE",
            Self::Auth(_) => "E_AUTH",
            Self::PermissionDenied(_) => "E_PERMISSION",
            Self::NotImplemented(_) => "E_NOT_IMPLEMENTED",
            Self::Windows(_) => "E_WINDOWS",
            Self::Io(_) => "E_IO",
            Self::InvalidInput(_) => "E_INVALID_INPUT",
            Self::Timeout => "E_TIMEOUT",
            Self::Internal(_) => "E_INTERNAL",
        }
    }

    /// 是否属于可重试错误。
    ///
    /// 只有**瞬态**数据库错误（SQLITE_BUSY / SQLITE_LOCKED、事务启动/提交时的短时竞争、
    /// 超时、IO）才可重试；真正的数据库错误（约束冲突、语法/模式错误、只读、磁盘满、
    /// 损坏、触发器 RAISE、库连接已关闭等）立即失败，不再无意义地重试 3 次拖慢写入。
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout | Self::Io(_) => true,
            Self::Database(message) => is_transient_database_error(message),
            _ => false,
        }
    }

    /// 锁冲突（SQLITE_BUSY / SQLITE_LOCKED / database is locked）专用判定。
    ///
    /// 删除重试等只对锁冲突退避的场景使用，避免把其它瞬态错误误判为锁竞争。
    pub fn is_lock_conflict(&self) -> bool {
        match self {
            Self::Database(message) => is_lock_conflict_text(message),
            _ => false,
        }
    }
}

/// SQLite 瞬态错误文本判定（供 `is_retryable` 与外部调用方共用）。
///
/// 同时识别 SQLite 扩展错误码的 `(code: N)` 形式与 sqlx 的固定前缀文本；
/// 判定只看错误文本，不区分错误来源。注意 `SQLITE_BUSY` 的不同扩展码
/// （5、261、517、773）都属于可重试竞争。
pub fn is_transient_database_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if is_lock_conflict_text(message) {
        return true;
    }
    // 磁盘满/磁盘 IO 错误与悲观锁一样，等空间/等观测窗口恢复后可以重试。
    lower.contains("database or disk is full")
        || lower.contains("sqlite_full")
        || lower.contains("code: 13")
        || lower.contains("disk i/o error")
        || lower.contains("sqlite_ioerr")
        || lower.contains("database table is locked")
        // 连接池瞬时状态：只有超时等竞争型状态可重试。
        // `attempted to acquire a connection on a closed pool`（sqlx PoolClosed）是确定性
        // 生命周期终态（数据库已关闭、服务停用/迁移中），不是锁竞争，重试 3 次无意义，
        // 必须快速失败；`pool closed` 文本仅作为其它实现的兼容匹配，不再被 sqlx 的真实
        // 文本命中。
        || lower.contains("pool timed out")
        || lower.contains("pooltimedout")
}

/// 连接池已关闭（sqlx `PoolClosed` / `PoolTimedOut` 的文本形式）——确定性生命周期错误，不可重试。
pub fn is_pool_closed_text(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("closed pool")
        || lower.contains("pool closed")
        || lower.contains("poolclosed")
}

/// 锁冲突文本判定：SQLITE_BUSY(5) / SQLITE_LOCKED(6) 及其扩展码，或 sqlx 文本。
pub fn is_lock_conflict_text(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    if lower.contains("database is locked")
        || lower.contains("database table is locked")
        || lower.contains("sqlite_busy")
        || lower.contains("sqlite_locked")
        || lower.contains("database schema is locked")
    {
        return true;
    }
    // sqlx 的 Database 错误文本形如 "... (code: 5)" / "(code: 517)"。
    // 5=SQLITE_BUSY, 6=SQLITE_LOCKED, 261=SQLITE_BUSY_RECOVERY, 262=SQLITE_LOCKED_SHAREDCACHE,
    // 517=SQLITE_BUSY_SNAPSHOT, 518=SQLITE_LOCKED_VTAB, 773=SQLITE_BUSY_TIMEOUT。
    const BUSY_CODES: [&str; 6] = [
        "(code: 5)",
        "(code: 6)",
        "(code: 261)",
        "(code: 262)",
        "(code: 517)",
        "(code: 773)",
    ];
    BUSY_CODES.iter().any(|code| lower.contains(code))
}

pub type AEGIRNResult<T> = Result<T, AEGIRNError>;

/// 脱敏替换标记。
pub const REDACTED: &str = "[REDACTED]";

/// 大写 SQL 语句关键字：命中后从关键字起到文本末尾整体脱敏。
///
/// **只匹配全大写**是有意为之：SQL 回显保留原始大小写（本项目 SQL 全部大写书写），
/// 而英文普通词（"please update…"）不会被误伤。引号内片段由 `match_quoted` 兜底，
/// 因此小写 SQL（`near 'select …'`）同样会被覆盖。
const SQL_KEYWORDS: [&str; 13] = [
    "SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP", "TRUNCATE", "REPLACE",
    "RENAME", "MERGE", "GRANT", "REVOKE",
];

/// 错误文本脱敏（落盘与外发前的最后防线）。
///
/// 手写扫描，无正则依赖。按顺序尝试以下规则，命中即替换为 `[REDACTED]`：
/// 1. 文本含 `access denied` → 整体替换为固定文案（凭据拒绝信息）；
/// 2. `scheme://…` 连接串（含 `user:pass@host`）→ `[REDACTED]`；
/// 3. `user@host`（含 `'user'@'host'` 引号形态）→ `[REDACTED]`；
/// 4. 引号（`'`/`"`/`` ` ``）内片段 → `[REDACTED]`，覆盖表名/列名/数据值；
/// 5. 全大写 SQL 关键字起到文本末尾 → `[REDACTED]`，覆盖 SQL 语句片段。
///
/// 错误分类码与 HTTP 映射不受影响；本函数幂等（`[REDACTED]` 二次处理不变）。
pub fn redact_error_text(input: &str) -> String {
    if input.to_ascii_lowercase().contains("access denied") {
        return "access denied (credentials redacted)".to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = match_url(bytes, i) {
            out.push_str(REDACTED);
            i += len;
        } else if let Some(len) = match_user_host(bytes, i) {
            out.push_str(REDACTED);
            i += len;
        } else if let Some(len) = match_quoted(bytes, i) {
            out.push_str(REDACTED);
            i += len;
        } else if match_sql_keyword(bytes, i) {
            // SQL 语句片段延伸到文本末尾，尾部不再保留。
            out.push_str(REDACTED);
            break;
        } else {
            let ch_len = input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// `scheme://…` 连接串（URL 与数据库 DSN）。
fn match_url(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    if !bytes.get(j).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'.' | b'-'))
    {
        j += 1;
    }
    if bytes.get(j..j + 3) != Some(b"://") {
        return None;
    }
    j += 3;
    while j < bytes.len() && !is_token_end(bytes[j]) {
        j += 1;
    }
    Some(j - i)
}

/// `user@host` 形态（含 `'user'@'host'` 引号形态、含端口）。
fn match_user_host(bytes: &[u8], i: usize) -> Option<usize> {
    let user_len = match_token(bytes, i)?;
    if bytes.get(i + user_len) != Some(&b'@') {
        return None;
    }
    let host_len = match_token(bytes, i + user_len + 1)?;
    Some(user_len + 1 + host_len)
}

/// 引号（`'`/`"`/`` ` ``）包裹的片段；未闭合时吞到文本末尾。
fn match_quoted(bytes: &[u8], i: usize) -> Option<usize> {
    let quote = *bytes.get(i)?;
    if !matches!(quote, b'\'' | b'"' | b'`') {
        return None;
    }
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] != quote {
        j += 1;
    }
    Some(if j < bytes.len() {
        j + 1 - i
    } else {
        bytes.len() - i
    })
}

/// 标识符片段：引号形态或裸词（字母数字 `_ . - :`）。
fn match_token(bytes: &[u8], i: usize) -> Option<usize> {
    match bytes.get(i)? {
        quote @ (b'\'' | b'"' | b'`') => match_quoted(bytes, i).filter(|len| {
            // 引号形态要求闭合，避免把 "…'abc" 的开放引号吞到末尾造成大面积误脱敏。
            let _ = quote;
            bytes.get(i + len - 1) == Some(quote)
        }),
        b if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':') => {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-' | b':'))
            {
                j += 1;
            }
            Some(j - i)
        }
        _ => None,
    }
}

/// 全大写 SQL 关键字（词边界），大小写敏感以避免误伤普通英文动词。
fn match_sql_keyword(bytes: &[u8], i: usize) -> bool {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return false;
    }
    let rest = &bytes[i..];
    SQL_KEYWORDS.iter().any(|keyword| {
        let kw = keyword.as_bytes();
        rest.len() >= kw.len()
            && &rest[..kw.len()] == kw
            && bytes
                .get(i + kw.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
    })
}

fn is_token_end(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'\'' | b'"' | b'`' | b')' | b',' | b';')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(AEGIRNError::Config("x".into()).code(), "E_CONFIG");
        assert_eq!(AEGIRNError::Timeout.code(), "E_TIMEOUT");
        assert_eq!(
            AEGIRNError::NotImplemented("network_block").code(),
            "E_NOT_IMPLEMENTED"
        );
    }

    #[test]
    fn retryable_classification() {
        // 瞬态/锁冲突：可重试。
        assert!(AEGIRNError::Database("database is locked".into()).is_retryable());
        assert!(AEGIRNError::Database("error returned from database: (code: 5) database is locked".into()).is_retryable());
        assert!(AEGIRNError::Database("error returned from database: (code: 517) database is locked".into()).is_retryable());
        assert!(AEGIRNError::Database("database or disk is full".into()).is_retryable());
        assert!(AEGIRNError::Timeout.is_retryable());
        // 确定性数据库错误：不可重试（避免无意义重试 3 次）。
        assert!(!AEGIRNError::Database("forced drop_record failure".into()).is_retryable());
        assert!(!AEGIRNError::Database("batch insert failed: UNIQUE constraint failed".into()).is_retryable());
        assert!(!AEGIRNError::Database("no such table: x".into()).is_retryable());
        assert!(!AEGIRNError::Database("attempt to write a readonly database".into()).is_retryable());
        assert!(!AEGIRNError::Auth("bad token".into()).is_retryable());
        assert!(!AEGIRNError::InvalidInput("bad".into()).is_retryable());
        // 已关闭连接池是确定的生命周期终态（服务停用/关闭后的写竞争），重试无意义。
        assert!(!AEGIRNError::Database(
            "begin immediate sqlite transaction failed: error communicating with database: attempted to acquire a connection on a closed pool".into()
        )
        .is_retryable());
        // 连接池获取超时属于竞争型瞬态，仍可重试。
        assert!(AEGIRNError::Database(
            "begin immediate sqlite transaction failed: pool timed out while waiting for an open connection".into()
        )
        .is_retryable());
    }

    #[test]
    fn lock_conflict_classification_is_scoped() {
        assert!(AEGIRNError::Database("database is locked".into()).is_lock_conflict());
        assert!(AEGIRNError::Database("(code: 5) database is locked".into()).is_lock_conflict());
        assert!(AEGIRNError::Database("(code: 517)".into()).is_lock_conflict());
        assert!(AEGIRNError::Database("SQLITE_BUSY".into()).is_lock_conflict());
        // 非锁冲突的瞬态错误可重试，但不是锁冲突。
        assert!(!AEGIRNError::Database("database or disk is full".into()).is_lock_conflict());
        assert!(!AEGIRNError::Timeout.is_lock_conflict());
        assert!(!AEGIRNError::Database("forced failure".into()).is_lock_conflict());
    }

    #[test]
    fn redacts_access_denied_entirely() {
        assert_eq!(
            redact_error_text("Access denied for user 'root'@'localhost'"),
            "access denied (credentials redacted)"
        );
    }

    #[test]
    fn redacts_user_at_host_variants() {
        let text = redact_error_text("for user 'root'@'localhost' using password");
        assert!(!text.contains("root"), "{text}");
        assert!(!text.contains("localhost"), "{text}");
        let bare = redact_error_text("cannot login as svc_backup@10.0.0.5");
        assert!(!bare.contains("svc_backup"), "{bare}");
        assert!(!bare.contains("10.0.0.5"), "{bare}");
    }

    #[test]
    fn redacts_connection_urls() {
        let text = redact_error_text("bad dsn mysql://user:pass@db.example.com:3306/aegirn");
        assert!(!text.contains("user:pass"), "{text}");
        assert!(!text.contains("db.example.com"), "{text}");
        assert!(text.contains(REDACTED));
    }

    #[test]
    fn redacts_sql_fragments_and_quoted_identifiers() {
        let text = redact_error_text(
            "error in your SQL syntax near 'SELECT * FROM security_event' at line 1",
        );
        assert!(!text.contains("security_event"), "{text}");
        assert!(!text.contains("SELECT"), "{text}");
        let quoted = redact_error_text("Unknown column 'secret_col' in 'field list'");
        assert!(!quoted.contains("secret_col"), "{quoted}");
    }

    #[test]
    fn redaction_keeps_ordinary_prose_and_is_idempotent() {
        let text = redact_error_text("please update your connection settings first");
        assert_eq!(text, "please update your connection settings first");
        let once = redact_error_text("for user 'root'@'localhost'");
        assert_eq!(redact_error_text(&once), once);
    }
}
