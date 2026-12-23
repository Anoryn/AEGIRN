//! 文件隔离区端到端验证：使用临时 SQLite 文件，完全不依赖本机 MySQL。

use std::time::Duration;

use aegirn_app_api::quarantine::{
    delete_file, list, quarantine_dir, quarantine_file, reconcile, restore_file,
    revert_pending_delete_if_present, QuarantineError, QuarantineRecord, STATUS_DELETED,
    STATUS_ORPHANED, STATUS_PENDING_DELETE, STATUS_PENDING_QUARANTINE, STATUS_PENDING_RESTORE,
    STATUS_QUARANTINED, STATUS_RESTORED,
};
use aegirn_storage::{run_migrations, Database};
use chrono::Utc;
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

async fn test_db(path: &std::path::Path) -> Database {
    let db = Database::connect_sqlite(path, 5_000).await.expect("connect sqlite");
    run_migrations(&db)
        .await
        .expect("migrations include quarantine table");
    db
}

/// 直接写入一条待办记录，模拟「崩溃发生在待办已落库、文件系统改动尚未完成」的状态。
async fn insert_pending(db: &Database, record: &QuarantineRecord) {
    let pool = db.sqlite_pool().expect("sqlite pool");
    sqlx::query(
        "INSERT INTO quarantine_record \
            (id, original_path, quarantine_path, sha256, file_size, rule_id, created_at, status) \
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&record.id)
    .bind(&record.original_path)
    .bind(&record.quarantine_path)
    .bind(&record.sha256)
    .bind(record.file_size)
    .bind(&record.rule_id)
    .bind(record.created_at)
    .bind(&record.status)
    .execute(pool)
    .await
    .expect("insert pending record");
}

fn pending_record(
    original: &std::path::Path,
    target: &std::path::Path,
    hash: &str,
    size: i64,
    status: &str,
) -> QuarantineRecord {
    QuarantineRecord {
        id: Uuid::new_v4().to_string(),
        original_path: original.to_string_lossy().to_string(),
        quarantine_path: target.to_string_lossy().to_string(),
        sha256: hash.to_string(),
        file_size: size,
        rule_id: None,
        created_at: Utc::now(),
        status: status.to_string(),
    }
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
    let conflict = restore_file(&db, &record.id)
        .await
        .expect_err("overwrite refused");
    assert_eq!(
        conflict,
        QuarantineError::Conflict("original path already exists; overwrite is refused")
    );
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
    assert!(items
        .iter()
        .any(|item| item.id == record2.id && item.status == STATUS_DELETED));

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

// ---- 崩溃后启动对账 -------------------------------------------------------

/// 崩溃点：待办已落库，但文件尚未移动（源在、目标不在）。
/// 对账应清除待办记录，源文件保持原位；待办不出现在普通列表中。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_quarantine_before_move_clears_record() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    let original = work.path().join("drop.bin");
    let content = b"pending-quarantine-before-move";
    tokio::fs::write(&original, content).await.expect("write source");
    let hash = sha256(content);
    let target = quarantine_dir(root.path()).join("id-drop.bin");

    let record = pending_record(&original, &target, &hash, content.len() as i64, STATUS_PENDING_QUARANTINE);
    insert_pending(&db, &record).await;

    // 待办记录对半完成，不得出现在普通隔离清单里。
    assert!(list(&db).await.unwrap().is_empty());

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.pending_scanned, 1);
    assert_eq!(report.cleared, 1);
    assert_eq!(report.quarantined_finalized, 0);
    assert_eq!(report.left_pending, 0);

    // 源文件原样保留，记录已清除。
    assert!(original.is_file(), "source must stay in place");
    assert_eq!(tokio::fs::read(&original).await.unwrap(), content);
    assert!(!target.exists(), "no stray quarantine copy");
    assert!(list(&db).await.unwrap().is_empty());

    // 幂等：第二次对账无待办可处理，不产生改动。
    let second = reconcile(&db, root.path()).await.expect("second reconcile");
    assert_eq!(second.pending_scanned, 0);
    assert_eq!(second.cleared, 0);

    db.close().await;
}

/// 崩溃点：复制已完成、源已删除（目标在、源不在）。对账应定稿为 quarantined。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_quarantine_after_move_finalizes() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    let original = work.path().join("moved.bin");
    let content = b"pending-quarantine-after-move";
    tokio::fs::write(&original, content).await.expect("write source");
    let hash = sha256(content);
    tokio::fs::create_dir_all(quarantine_dir(root.path())).await.unwrap();
    let target = quarantine_dir(root.path()).join("id-moved.bin");
    // 模拟移动已完成：副本就位、源已删除。
    tokio::fs::copy(&original, &target).await.unwrap();
    tokio::fs::remove_file(&original).await.unwrap();

    let record = pending_record(&original, &target, &hash, content.len() as i64, STATUS_PENDING_QUARANTINE);
    insert_pending(&db, &record).await;

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.quarantined_finalized, 1);
    assert_eq!(report.cleared, 0);
    assert_eq!(report.left_pending, 0);

    assert!(!original.exists(), "source stays removed");
    assert!(target.is_file(), "copy kept in quarantine");
    assert_eq!(tokio::fs::read(&target).await.unwrap(), content);
    let items = list(&db).await.expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, STATUS_QUARANTINED);

    let second = reconcile(&db, root.path()).await.expect("second reconcile");
    assert_eq!(second.pending_scanned, 0);
    db.close().await;
}

/// 崩溃点：复制成功但源删除失败（两侧都在）。对账应补删源、定稿隔离。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_quarantine_both_exist_completes_move() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    let original = work.path().join("both.bin");
    let content = b"pending-quarantine-both-exist";
    tokio::fs::write(&original, content).await.expect("write source");
    let hash = sha256(content);
    tokio::fs::create_dir_all(quarantine_dir(root.path())).await.unwrap();
    let target = quarantine_dir(root.path()).join("id-both.bin");
    tokio::fs::copy(&original, &target).await.unwrap(); // 源保留：模拟删除失败

    let record = pending_record(&original, &target, &hash, content.len() as i64, STATUS_PENDING_QUARANTINE);
    insert_pending(&db, &record).await;

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.quarantined_finalized, 1);
    assert_eq!(report.left_pending, 0);

    assert!(!original.exists(), "source must be removed on reconcile");
    assert!(target.is_file(), "copy kept");
    assert_eq!(tokio::fs::read(&target).await.unwrap(), content);

    let second = reconcile(&db, root.path()).await.expect("second reconcile");
    assert_eq!(second.pending_scanned, 0);
    db.close().await;
}

/// 崩溃点：两侧都缺失（不可恢复）。对账归档为 orphaned，且不进入普通列表。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_quarantine_neither_exists_marks_orphaned() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    let original = work.path().join("gone.bin");
    let target = quarantine_dir(root.path()).join("id-gone.bin");
    let hash = sha256(b"nothing");

    let record = pending_record(&original, &target, &hash, 0, STATUS_PENDING_QUARANTINE);
    insert_pending(&db, &record).await;

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.orphaned, 1);
    assert_eq!(report.left_pending, 0);

    let pool = db.sqlite_pool().unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&record.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status, STATUS_ORPHANED);
    assert!(list(&db).await.unwrap().is_empty(), "orphaned must be hidden");

    // 幂等：orphaned 不是待办，第二次对账不再处理。
    let second = reconcile(&db, root.path()).await.expect("second reconcile");
    assert_eq!(second.pending_scanned, 0);
    db.close().await;
}

/// 待办删除：文件存在 → 复核摘要后删除；文件已消失 → 直接归档 deleted。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_delete_retries_and_marks_gone() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;

    // 场景 1：文件仍在，对账完成删除。
    let original = work.path().join("delete-me.bin");
    let content = b"pending-delete-still-there";
    tokio::fs::write(&original, content).await.expect("write source");
    let quarantined = quarantine_file(&db, root.path(), original.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine");
    let pool = db.sqlite_pool().unwrap();
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_DELETE)
        .bind(&quarantined.id)
        .execute(pool)
        .await
        .unwrap();

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.deleted_finalized, 1);
    assert!(!std::path::Path::new(&quarantined.quarantine_path).exists());
    let status: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&quarantined.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status, STATUS_DELETED);

    // 场景 2：崩溃时文件已被删除，对账直接归档 deleted，不重复报错。
    let original2 = work.path().join("delete-me-2.bin");
    let content2 = b"pending-delete-already-gone";
    tokio::fs::write(&original2, content2).await.expect("write source 2");
    let quarantined2 = quarantine_file(&db, root.path(), original2.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine 2");
    tokio::fs::remove_file(&quarantined2.quarantine_path).await.unwrap();
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_DELETE)
        .bind(&quarantined2.id)
        .execute(pool)
        .await
        .unwrap();

    let report2 = reconcile(&db, root.path()).await.expect("reconcile 2");
    assert_eq!(report2.deleted_finalized, 1);
    let status2: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&quarantined2.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status2, STATUS_DELETED);

    let third = reconcile(&db, root.path()).await.expect("third reconcile");
    assert_eq!(third.pending_scanned, 0);
    db.close().await;
}

/// 待办恢复：副本在/原路径不在 → 移回；副本不在/原路径在 → 复核后定稿；
/// 两侧都在 → 拒绝覆盖，保留待办等待人工复核。
#[tokio::test(flavor = "multi_thread")]
async fn reconcile_pending_restore_completes_or_conflicts() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;
    let pool = db.sqlite_pool().unwrap();

    // 场景 1：副本在、原路径不在 → 移回原路径。
    let original = work.path().join("restore-me.bin");
    let content = b"pending-restore-back";
    tokio::fs::write(&original, content).await.expect("write source");
    let quarantined = quarantine_file(&db, root.path(), original.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine");
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_RESTORE)
        .bind(&quarantined.id)
        .execute(pool)
        .await
        .unwrap();

    let report = reconcile(&db, root.path()).await.expect("reconcile");
    assert_eq!(report.restored_finalized, 1);
    assert_eq!(report.left_pending, 0);
    assert!(original.is_file());
    assert_eq!(tokio::fs::read(&original).await.unwrap(), content);
    assert!(!std::path::Path::new(&quarantined.quarantine_path).exists());

    // 场景 2：副本不在、原路径在（恢复已完成）→ 复核摘要后定稿 restored。
    let original2 = work.path().join("restore-me-2.bin");
    let content2 = b"pending-restore-already-back";
    tokio::fs::write(&original2, content2).await.expect("write source 2");
    let quarantined2 = quarantine_file(&db, root.path(), original2.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine 2");
    // 手动把副本移回原路径，模拟恢复已完成、记录停留在 pending_restore。
    tokio::fs::copy(&quarantined2.quarantine_path, &original2).await.unwrap();
    tokio::fs::remove_file(&quarantined2.quarantine_path).await.unwrap();
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_RESTORE)
        .bind(&quarantined2.id)
        .execute(pool)
        .await
        .unwrap();

    let report2 = reconcile(&db, root.path()).await.expect("reconcile 2");
    assert_eq!(report2.restored_finalized, 1);
    let status2: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&quarantined2.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status2, STATUS_RESTORED);

    // 场景 3：两侧都在（原路径被重新占用）→ 冲突，拒绝覆盖，保留待办。
    let original3 = work.path().join("restore-me-3.bin");
    let content3 = b"pending-restore-conflict";
    tokio::fs::write(&original3, content3).await.expect("write source 3");
    let quarantined3 = quarantine_file(&db, root.path(), original3.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine 3");
    tokio::fs::write(&original3, b"blocker-at-original").await.expect("blocker");
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_RESTORE)
        .bind(&quarantined3.id)
        .execute(pool)
        .await
        .unwrap();

    let report3 = reconcile(&db, root.path()).await.expect("reconcile 3");
    assert_eq!(report3.left_pending, 1);
    assert_eq!(report3.restored_finalized, 0);
    // 两侧文件均未被改动，记录仍是待办。
    assert!(std::path::Path::new(&quarantined3.quarantine_path).is_file());
    assert_eq!(tokio::fs::read(&original3).await.unwrap(), b"blocker-at-original");
    let status3: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&quarantined3.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status3, STATUS_PENDING_RESTORE);

    // 冲突待办在解除阻塞前不会被自动收尾；再次对账仍保留。
    let report4 = reconcile(&db, root.path()).await.expect("reconcile 4");
    assert_eq!(report4.left_pending, 1);

    db.close().await;
}

/// data_root 缺失时对账安全跳过，不报错、不改动文件系统。
#[tokio::test]
async fn reconcile_missing_data_root_is_noop() {
    let root = tempfile::tempdir().expect("data root");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;
    let missing = root.path().join("does-not-exist");
    let report = reconcile(&db, &missing).await.expect("reconcile with missing root");
    assert_eq!(report.pending_scanned, 0);
    assert_eq!(report.quarantined_finalized, 0);
    db.close().await;
}

/// 删除失败收尾：文件仍在 → 回滚 `quarantined`（列表可见、可再次删除）；
/// 文件已消失 → 保留 `pending_delete`，等待启动对账归档。
#[tokio::test(flavor = "multi_thread")]
async fn revert_pending_delete_retains_present_or_keeps_pending_when_gone() {
    let root = tempfile::tempdir().expect("data root");
    let work = tempfile::tempdir().expect("work dir");
    let db = test_db(&root.path().join("var").join("aegirn.db")).await;
    let pool = db.sqlite_pool().unwrap();

    // 场景 1：文件仍在，回滚为 quarantined。
    let original = work.path().join("revert-present.bin");
    let content = b"revert-present";
    tokio::fs::write(&original, content).await.expect("write source");
    let record = quarantine_file(&db, root.path(), original.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine");
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_DELETE)
        .bind(&record.id)
        .execute(pool)
        .await
        .unwrap();

    let reverted = revert_pending_delete_if_present(&db, &record)
        .await
        .expect("revert");
    assert!(reverted, "file present must revert to quarantined");
    assert!(std::path::Path::new(&record.quarantine_path).is_file());
    let status: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&record.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status, STATUS_QUARANTINED);
    let items = list(&db).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, record.id);

    // 场景 2：文件已消失，保留 pending_delete，由启动对账归档。
    let original2 = work.path().join("revert-gone.bin");
    let content2 = b"revert-gone";
    tokio::fs::write(&original2, content2).await.expect("write source 2");
    let record2 = quarantine_file(&db, root.path(), original2.to_string_lossy().as_ref(), None)
        .await
        .expect("quarantine 2");
    tokio::fs::remove_file(&record2.quarantine_path)
        .await
        .unwrap();
    sqlx::query("UPDATE quarantine_record SET status = ? WHERE id = ?")
        .bind(STATUS_PENDING_DELETE)
        .bind(&record2.id)
        .execute(pool)
        .await
        .unwrap();

    let kept = revert_pending_delete_if_present(&db, &record2)
        .await
        .expect("revert 2");
    assert!(!kept, "file gone must keep pending_delete");
    let status2: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
        .bind(&record2.id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(status2, STATUS_PENDING_DELETE);

    // 场景 1 的记录回滚后第二次删除成功。
    let deleted = delete_file(&db, &record.id).await.expect("delete after revert");
    assert_eq!(deleted.status, STATUS_DELETED);
    db.close().await;
}

/// 端到端：Windows 下以拒绝删除共享的句柄锁定隔离文件，`delete_file` 必须失败，
/// 文件保留且记录回滚为 `quarantined`（列表可见）；释放句柄后第二次删除成功。
#[cfg(windows)]
mod delete_lock_test {
    use super::*;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const core::ffi::c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: isize,
        ) -> isize;
        fn CloseHandle(h_object: isize) -> i32;
    }

    /// 打开句柄但不授予 FILE_SHARE_DELETE：其他进程不能在句柄存活期间删除该文件。
    fn open_exclusive_delete(path: &std::path::Path) -> Option<isize> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0u16]).collect();
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;
        const OPEN_EXISTING: u32 = 3;
        const INVALID_HANDLE: isize = -1;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if handle == INVALID_HANDLE {
            None
        } else {
            Some(handle)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_failure_with_file_present_reverts_to_quarantined() {
        let root = tempfile::tempdir().expect("data root");
        let work = tempfile::tempdir().expect("work dir");
        let db = test_db(&root.path().join("var").join("aegirn.db")).await;
        let original = work.path().join("locked.bin");
        let content = b"delete-lock-revert";
        tokio::fs::write(&original, content).await.expect("write source");
        let quarantined = quarantine_file(
            &db,
            root.path(),
            original.to_string_lossy().as_ref(),
            None,
        )
        .await
        .expect("quarantine");
        let qpath = std::path::PathBuf::from(&quarantined.quarantine_path);

        let handle = open_exclusive_delete(&qpath).expect("open handle denying delete share");
        let result = delete_file(&db, &quarantined.id).await;
        assert!(matches!(result, Err(QuarantineError::Io)), "delete must fail under lock");

        assert!(qpath.is_file(), "locked file must remain on disk");
        let pool = db.sqlite_pool().unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM quarantine_record WHERE id = ?")
            .bind(&quarantined.id)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(status, STATUS_QUARANTINED, "record must revert to quarantined");
        let items = list(&db).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, quarantined.id);

        unsafe {
            CloseHandle(handle);
        }
        let deleted = delete_file(&db, &quarantined.id).await.expect("delete after release");
        assert_eq!(deleted.status, STATUS_DELETED);
        assert!(!qpath.exists());
        db.close().await;
    }
}
