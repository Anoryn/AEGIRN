//! 一次性运维工具：清空 MySQL 业务表数据，保留表结构与迁移记录。
//!
//! 用法：
//!   cargo run -p aegirn-storage --example truncate_mysql -- --list
//!   cargo run -p aegirn-storage --example truncate_mysql -- --apply
//!
//! 仅 TRUNCATE 白名单业务表；不 DROP 表、不删库、不动迁移表/binlog。

use std::time::Duration;

use sqlx::mysql::MySqlPoolOptions;

/// 与 backend/migrations 中的业务表一一对应；迁移记录表明确不在名单内。
const BUSINESS_TABLES: &[&str] = &[
    "device_registry",
    "identity_user",
    "process_instance",
    "security_event",
    "security_alert",
    "file_event",
    "network_connection",
    "network_dns_event",
    "audit_log",
    "system_ingest_stat",
    "system_setting",
];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let apply = std::env::args().any(|arg| arg == "--apply");
    let url = std::env::var("AEGIRN_DATABASE_URL")
        .map_err(|_| anyhow::anyhow!("AEGIRN_DATABASE_URL is not set"))?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await?;

    let mut tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema = DATABASE() ORDER BY table_name",
    )
    .fetch_all(&pool)
    .await?;
    println!("DATABASE tables ({}): {:?}", tables.len(), tables);

    let targets: Vec<&str> = BUSINESS_TABLES
        .iter()
        .copied()
        .filter(|name| tables.iter().any(|table| table.eq_ignore_ascii_case(name)))
        .collect();
    for table in &targets {
        let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM `{table}`"))
            .fetch_one(&pool)
            .await?;
        println!("BEFORE {table}: {count}");
    }
    println!(
        "PRESERVED: {} table(s) not selected (migrations/index tables untouched)",
        tables.len() - targets.len()
    );
    if let Ok(migrations) = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM `_sqlx_migrations`")
        .fetch_one(&pool)
        .await
    {
        println!("PRESERVED _sqlx_migrations rows: {migrations}");
    }

    if apply {
        for table in &targets {
            sqlx::query(&format!("TRUNCATE TABLE `{table}`"))
                .execute(&pool)
                .await?;
            println!("TRUNCATED {table}");
        }
        tables = sqlx::query_scalar(
            "SELECT table_name FROM information_schema.tables \
             WHERE table_schema = DATABASE() ORDER BY table_name",
        )
        .fetch_all(&pool)
        .await?;
        for table in &targets {
            let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM `{table}`"))
                .fetch_one(&pool)
                .await?;
            let exists = tables
                .iter()
                .any(|name| name.eq_ignore_ascii_case(table));
            println!("AFTER {table}: rows={count} exists={exists}");
        }
        println!("FINAL tables ({}): {:?}", tables.len(), tables);
    } else {
        println!("LIST-ONLY: no data was modified; pass --apply to truncate");
    }
    pool.close().await;
    Ok(())
}
