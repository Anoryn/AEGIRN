/// USP 统一错误类型。
///
/// 设计原则：
/// - 错误必须可分类，便于 API 层映射为稳定错误码。
/// - 不携带敏感数据（凭据、命令行原文）到错误文本中。
/// - `NotImplemented` 用于 V1 明确未启用的能力（如主动网络阻断），禁止静默降级。
#[derive(Debug, thiserror::Error)]
pub enum USPError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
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

impl USPError {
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
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Database(_) | Self::Timeout | Self::Io(_))
    }
}

pub type USPResult<T> = Result<T, USPError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(USPError::Config("x".into()).code(), "E_CONFIG");
        assert_eq!(USPError::Timeout.code(), "E_TIMEOUT");
        assert_eq!(
            USPError::NotImplemented("network_block").code(),
            "E_NOT_IMPLEMENTED"
        );
    }

    #[test]
    fn retryable_classification() {
        assert!(USPError::Database("down".into()).is_retryable());
        assert!(USPError::Timeout.is_retryable());
        assert!(!USPError::Auth("bad token".into()).is_retryable());
        assert!(!USPError::InvalidInput("bad".into()).is_retryable());
    }
}
