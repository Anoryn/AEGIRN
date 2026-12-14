use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::database::Database;
use crate::dialect::Backend;

static MYSQL_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations-sqlite");

/// 执行版本化数据库迁移。MySQL 与 SQLite 使用各自独立的迁移目录，
/// 避免把 ENGINE / AUTO_INCREMENT / ENUM / 前缀索引等 DDL 带到 SQLite。
pub async fn run_migrations(db: &Database) -> AEGIRNResult<()> {
    match db.backend() {
        Backend::MySql => MYSQL_MIGRATOR
            .run(db.mysql_pool().expect("mysql pool"))
            .await,
        Backend::Sqlite => SQLITE_MIGRATOR
            .run(db.sqlite_pool().expect("sqlite pool"))
            .await,
    }
    .map_err(|e| AEGIRNError::Database(format!("migration failed: {}", e)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_migrators_are_embeddable() {
        assert!(!MYSQL_MIGRATOR.migrations.is_empty());
        assert!(!SQLITE_MIGRATOR.migrations.is_empty());
    }
}
