use usp_app_common::{USPError, USPResult};

use crate::database::Database;

/// 执行版本化数据库迁移。迁移文件位于 `backend/migrations`。
///
/// 注意：升级前备份由安装程序负责（阶段 6），本函数只执行迁移。
pub async fn run_migrations(db: &Database) -> USPResult<()> {
    let migrator = sqlx::migrate!("../../migrations");
    migrator
        .run(db.pool())
        .await
        .map_err(|e| USPError::Database(format!("migration failed: {}", e)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn migrator_is_embeddable() {
        let _migrator = sqlx::migrate!("../../migrations");
    }
}
