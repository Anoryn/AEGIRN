//! 文件隔离区端到端验证：使用临时 SQLite 文件，完全不依赖本机 MySQL。

use std::time::Duration;

use aegirn_app_api::quarantine::{
    delete_file, list, quarantine_file, restore_file, QuarantineError, STATUS_DELETED,
    STATUS_QUARANTINED, STATUS_RESTORED,
};
use aegirn_storage::{run_migrations, Database};
use sha2::{Digest, Sha256};

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

async fn test_db(path: &std::path::Path) -> Database {
    let db = Database::connect_sqlite(path, 5_000).await.expect("connect sqlite");
    run_migrations(&db).await.expect("migrations include quarantine table");
    db
}

#[tokio::test(flavor = "multi_thread")]
async fn quarantine_restore_and_delete_are_consistent() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    let original = work.path().join("trojan.exe");
    let content = b"MZ-quarantine-test-payload";
    tokio::fs::write(&original, content).await.expect("write source");

    // 1) 隔离：源文件消失，隔离副本摘要一致，记录落库。
    let record = quarantine_file(
        &db,
        root.path(),
        original.to_string_lossy().as_ref(),
        Some("detect.malicious_file_drop".to_string()),
    )
    .await
    .expect("quarantine");
    assert_eq!(record.status, STATUS_QUARANTINED);
    assert_eq!(record.sha256, sha256(content));
    assert!(!original.exists(), "source must be moved away");
    let quarantined = std::path::PathBuf::from(&record.quarantine_path);
    assert!(quarantined.is_file(), "quarantined copy must exist");
    assert_eq!(tokio::fs::read(&quarantined).await.unwrap(), content);
    assert_eq!(list(&db).await.unwrap().len(), 1);

    // 2) 目标已存在时拒绝覆盖。
    tokio::fs::write(&original, b"new file at original path")
        .await
        .expect("recreate original");
    let conflict = restore_file(&db, &record.id).await.expect_err("overwrite refused");
    assert_eq!(conflict, QuarantineError::Conflict("original path already exists; overwrite is refused"));
    assert!(quarantined.is_file(), "quarantined copy must survive conflict");
    tokio::fs::remove_file(&original).await.expect("remove blocker");

    // 3) 恢复：原路径内容一致，隔离副本消失，状态更新。
    let restored = restore_file(&db, &record.id).await.expect("restore");
    assert_eq!(restored.status, STATUS_RESTORED);
    assert_eq!(tokio::fs::read(&original).await.unwrap(), content);
    assert!(!quarantined.exists(), "quarantined copy must be moved back");

    // 4) 再次隔离后彻底删除：文件不存在且记录状态同步，不返回假成功。
    let record2 = quarantine_file(&db, root.path(), original.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine again");
    let deleted = delete_file(&db, &record2.id).await.expect("permanent delete");
    assert_eq!(deleted.status, STATUS_DELETED);
    assert!(!std::path::Path::new(&deleted.quarantine_path).exists());
    let items = list(&db).await.expect("list after delete");
    assert_eq!(items.len(), 2);
    assert!(items.iter().any(|item| item.id == record2.id && item.status == STATUS_DELETED));

    db.close().await;
    tokio::time::timeout(Duration::from_millis(1), async {}).await.unwrap();
}

#[tokio::test]
async fn system_paths_and_missing_files_are_rejected() {
    let root = tempfile::tempdir().expect("data root");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;
    let error = quarantine_file(
        &db,
        root.path(),
        r"C:\Windows\System32\definitely-not-a-real-file.bin",
        None,
    )
    .await
    .expect_err("system path refused");
    assert!(matches!(error, QuarantineError::InvalidInput(_)));

    let outside = tempfile::tempdir().expect("outside work dir");
    let missing = outside.path().join("does-not-exist.bin");
    let error = quarantine_file(&db, root.path(), missing.to_string_lossy().as_ref(), None)
        .await
        .expect_err("missing file refused");
    assert!(matches!(error, QuarantineError::NotFound(_)));
    db.close().await;
}
