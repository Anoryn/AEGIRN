use std::time::Duration;

use serde::Serialize;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::MySqlPool;
use tracing::info;
use usp_app_common::{USPError, USPResult};

/// 数据库连接封装。唯一持有 [`MySqlPool`] 的类型。
#[derive(Debug, Clone)]
pub struct Database {
    pool: MySqlPool,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct DatabaseMetrics {
    pub connected: Option<bool>,
    pub pool_connections: Option<u32>,
    pub idle_connections: Option<u32>,
    pub active_connections: Option<u32>,
}

impl DatabaseMetrics {
    pub fn unavailable() -> Self {
        Self {
            connected: None,
            pool_connections: None,
            idle_connections: None,
            active_connections: None,
        }
    }
}

impl Database {
    /// 建立连接池。连接串由调用方从环境变量读取，禁止硬编码在源码中。
    pub async fn connect(
        url: &str,
        max_connections: u32,
        acquire_timeout: Duration,
    ) -> USPResult<Self> {
        let pool = MySqlPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect(url)
            .await
            .map_err(|e| {
                USPError::Database(format!(
                    "cannot connect to MySQL: {}",
                    sanitize_db_error(&e)
                ))
            })?;

        info!("database connection pool established");
        Ok(Self { pool })
    }

    /// 返回内部连接池引用，仅供本 crate 的仓储实现使用。
    pub(crate) fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// 开启事务（仅供本 crate 的批量写入器使用）。
    pub(crate) async fn begin(&self) -> USPResult<sqlx::Transaction<'_, sqlx::MySql>> {
        self.pool
            .begin()
            .await
            .map_err(|e| USPError::Database(format!("begin transaction failed: {}", e)))
    }

    /// 健康检查。失败时返回错误，由 diagnostics 聚合为 Unhealthy。
    pub async fn health_check(&self) -> USPResult<()> {
        sqlx::query("SELECT 1")
            .execute(self.pool())
            .await
            .map_err(|e| {
                USPError::Database(format!("health check failed: {}", sanitize_db_error(&e)))
            })?;
        Ok(())
    }

    /// 优雅关闭连接池。
    pub async fn close(&self) {
        self.pool.close().await;
        info!("database connection pool closed");
    }

    /// 当前空闲连接数，用于诊断。
    pub fn idle_connections(&self) -> u32 {
        self.pool.num_idle() as u32
    }

    /// Bounded probe for background sampling. SQLx does not expose active MySQL sessions.
    pub async fn metrics(&self, timeout: Duration) -> DatabaseMetrics {
        let connected = tokio::time::timeout(timeout, self.health_check())
            .await
            .is_ok_and(|result| result.is_ok());
        DatabaseMetrics {
            connected: Some(connected),
            pool_connections: Some(self.pool.size()),
            idle_connections: Some(self.idle_connections()),
            active_connections: None,
        }
    }
}

/// 数据库错误文本可能包含主机名或用户名，写入日志前做基本脱敏。
fn sanitize_db_error(err: &sqlx::Error) -> String {
    let text = err.to_string();
    if text.to_lowercase().contains("access denied") {
        "access denied (credentials redacted)".to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::warn;

    #[test]
    fn access_denied_is_redacted() {
        let err = sqlx::Error::Protocol("Access denied for user 'root'@'localhost'".to_string());
        assert_eq!(
            sanitize_db_error(&err),
            "access denied (credentials redacted)"
        );
    }

    #[tokio::test]
    async fn connect_rejects_invalid_url_without_panic() {
        let result = Database::connect("not-a-valid-url", 1, Duration::from_millis(100)).await;
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.code(), "E_DATABASE");
        warn!("invalid url rejected as expected");
    }
}
