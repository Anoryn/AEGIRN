//! 存储层：整个工作区唯一持有 SQLx 连接池的 crate（ADR D2）。
//!
//! 其他模块只能通过 [`repositories`] 中定义的仓储接口访问数据。
//! 本模块不解释业务语义，不主动采集，不做检测判断。

pub mod batch_writer;
pub mod database;
pub mod dead_letter;
pub mod migrate;
pub mod repositories;
pub mod wal;

/// M6-A 关联数据审计探针（仅测试构建可见，不进入生产 API 表面）。
#[cfg(test)]
mod audit_m6;

/// M6 关联仓储的真实 MySQL 集成测试（仅测试构建可见）。
#[cfg(test)]
mod m6_mysql_tests;

pub use batch_writer::{BatchMetrics, BatchWriteResult, BatchWriter, BatchWriterConfig};
pub use database::{Database, DatabaseMetrics};
pub use dead_letter::DeadLetter;
pub use migrate::run_migrations;
pub use repositories::{EventRepository, IngestStatRepository, ProcessRepository};
pub use wal::{FlushPolicy, WalConfig, WalError, WalStatus};

/// 测试专用：保证同一进程内迁移只执行一次。
///
/// 单元测试并行运行，若每个用例各自建表，会与其它用例的插入竞争，
/// 在全新数据库上表现为偶发失败。这里用 `OnceCell` 串行化建表阶段。
#[cfg(test)]
pub(crate) mod test_support {
    use std::time::Duration;

    use tokio::sync::OnceCell;

    use crate::database::Database;

    static SCHEMA: OnceCell<()> = OnceCell::const_new();

    pub(crate) async fn ensure_schema(db: &Database) {
        SCHEMA
            .get_or_init(|| async {
                crate::run_migrations(db)
                    .await
                    .expect("test schema migrations");
            })
            .await;
    }

    /// 连接测试数据库并确保表结构就绪。
    pub(crate) async fn connect(url: &str, max_connections: u32) -> Database {
        let db = Database::connect(url, max_connections, Duration::from_secs(5))
            .await
            .expect("database connection");
        ensure_schema(&db).await;
        db
    }
}
