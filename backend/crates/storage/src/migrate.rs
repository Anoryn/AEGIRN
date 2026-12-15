use aegirn_app_common::{AEGIRNError, AEGIRNResult};

use crate::database::Database;

static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations-sqlite");

/// 执行版本化 SQLite 迁移。
pub async fn run_migrations(db: &Database) -> AEGIRNResult<()> {
    SQLITE_MIGRATOR
        .run(db.sqlite_pool().expect("sqlite pool"))
        .await
        .map_err(|e| AEGIRNError::Database(format!("migration failed: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_migrator_is_embedded() {
        assert!(!SQLITE_MIGRATOR.migrations.is_empty());
    }
}
