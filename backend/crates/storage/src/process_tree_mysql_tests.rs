//! P1 有界多层进程树查询的真实 MySQL 集成测试。
//! 夹具按 instance_id 精确创建与清理，不触碰真实进程实例。

use chrono::{DateTime, TimeDelta, Utc};
use aegirn_app_common::{DeviceId, InstanceId};
use uuid::Uuid;

use crate::database::Database;
use crate::repositories::{ProcessRepository, MAX_TREE_DEPTH, MAX_TREE_NODES};

async fn connect() -> Option<Database> {
    let url = std::env::var("AEGIRN_DATABASE_URL").ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let db = Database::connect(&url, 4, std::time::Duration::from_secs(5))
        .await
        .expect("tree test db connect");
    crate::test_support::ensure_schema(&db).await;
    Some(db)
}

fn micros(value: DateTime<Utc>) -> DateTime<Utc> {
    chrono::DateTime::from_timestamp(value.timestamp(), value.timestamp_subsec_micros() * 1_000)
        .unwrap()
}

fn id(tag: &str) -> InstanceId {
    // 固定命名空间派生，重复运行得到相同夹具 ID，便于清理。
    InstanceId::from_uuid(uuid::Uuid::new_v5(
        &Uuid::NAMESPACE_OID,
        format!("aegirn/p1-tree/test/{tag}").as_bytes(),
    ))
}

async fn insert(
    db: &Database,
    instance: InstanceId,
    parent: Option<InstanceId>,
    pid: u32,
    created: DateTime<Utc>,
) {
    ProcessRepository::upsert(
        db,
        instance,
        DeviceId::new().as_uuid(),
        pid,
        parent,
        None,
        "p1-test.exe",
        Some("C:\\Windows\\System32\\p1-test.exe"),
        created,
    )
    .await
    .expect("fixture upsert");
}

async fn cleanup(db: &Database, ids: &[InstanceId]) {
    if ids.is_empty() {
        return;
    }
    let sql = format!(
        "DELETE FROM process_instance WHERE instance_id IN ({})",
        vec!["?"; ids.len()].join(",")
    );
    let mut query = sqlx::query(&sql);
    for instance in ids {
        query = query.bind(instance.as_uuid().to_string());
    }
    query.execute(db.pool()).await.expect("fixture cleanup");
}

#[tokio::test]
async fn tree_query_covers_all_boundary_cases() {
    let Some(db) = connect().await else {
        eprintln!("skipped: AEGIRN_DATABASE_URL not set");
        return;
    };
    let base = micros(Utc::now() - TimeDelta::hours(1));
    let root = id("root");
    let mut all = vec![
        root,
        id("child"),
        id("grandchild"),
        id("greatgrandchild"),
        id("leaf"),
        id("reuse-a"),
        id("reuse-b"),
        id("wide-root"),
    ];
    for i in 1..=9 {
        all.push(id(&format!("wide-{i}")));
    }
    cleanup(&db, &all).await;

    // 三层以上链路：root -> child -> grandchild -> greatgrandchild
    insert(&db, root, None, 1000, base).await;
    insert(
        &db,
        id("child"),
        Some(root),
        1001,
        base + TimeDelta::seconds(1),
    )
    .await;
    insert(
        &db,
        id("grandchild"),
        Some(id("child")),
        1002,
        base + TimeDelta::seconds(2),
    )
    .await;
    insert(
        &db,
        id("greatgrandchild"),
        Some(id("grandchild")),
        1003,
        base + TimeDelta::seconds(3),
    )
    .await;
    insert(&db, id("leaf"), None, 2000, base).await;

    // 1) 单层 / 多层完整树 + 创建/退出时间保留。
    let tree = ProcessRepository::descendants(&db, root, 16, 100)
        .await
        .unwrap();
    assert_eq!(tree.len(), 3);
    assert_eq!(tree[0].instance_id, id("child").as_uuid().to_string());
    assert_eq!(tree[0].depth, 1);
    assert_eq!(tree[1].depth, 2);
    assert_eq!(tree[2].depth, 3);
    assert_eq!(tree[0].create_time, base + TimeDelta::seconds(1));

    // 2) 父进程已退出：关系与退出时间仍保留。
    let exit_at = base + TimeDelta::seconds(5);
    assert_eq!(
        ProcessRepository::mark_exit(&db, id("child"), exit_at)
            .await
            .unwrap(),
        1
    );
    let tree = ProcessRepository::descendants(&db, root, 16, 100)
        .await
        .unwrap();
    assert_eq!(tree[0].exit_time, Some(exit_at));
    assert_eq!(tree.len(), 3, "exited parent must keep descendants");

    // 3) 最大深度限制。
    let tree = ProcessRepository::descendants(&db, root, 2, 100)
        .await
        .unwrap();
    assert_eq!(tree.len(), 2);
    assert_eq!(tree[1].depth, 2);

    // 4) 空树与不存在根。
    assert!(ProcessRepository::descendants(&db, id("leaf"), 16, 100)
        .await
        .unwrap()
        .is_empty());
    assert!(ProcessRepository::descendants(&db, id("missing"), 16, 100)
        .await
        .unwrap()
        .is_empty());

    // 5) PID 复用：同一 PID 的两个实例保持独立节点。
    insert(
        &db,
        id("reuse-a"),
        Some(root),
        7777,
        base + TimeDelta::seconds(10),
    )
    .await;
    insert(
        &db,
        id("reuse-b"),
        Some(root),
        7777,
        base + TimeDelta::seconds(20),
    )
    .await;
    let tree = ProcessRepository::descendants(&db, root, 16, 100)
        .await
        .unwrap();
    let reused: Vec<_> = tree.iter().filter(|node| node.pid == 7777).collect();
    assert_eq!(reused.len(), 2);
    assert_ne!(reused[0].instance_id, reused[1].instance_id);

    // 6) 循环引用与重复节点：把曾孙的父指向根，BFS 必须终止且每个实例只出现一次。
    sqlx::query("UPDATE process_instance SET parent_instance_id = ? WHERE instance_id = ?")
        .bind(root.as_uuid().to_string())
        .bind(id("greatgrandchild").as_uuid().to_string())
        .execute(db.pool())
        .await
        .unwrap();
    let tree = ProcessRepository::descendants(&db, root, 16, 100)
        .await
        .unwrap();
    let unique: std::collections::HashSet<_> = tree.iter().map(|node| &node.instance_id).collect();
    assert_eq!(unique.len(), tree.len(), "cycle must not duplicate nodes");
    assert_eq!(tree.len(), 5, "4 chain + 2 reuse - 1 moved under root = 5");

    // 7) 最大返回数量限制（含硬上限）。
    insert(&db, id("wide-root"), None, 3000, base).await;
    for i in 1..=9 {
        insert(
            &db,
            id(&format!("wide-{i}")),
            Some(id("wide-root")),
            4000 + i,
            base + TimeDelta::milliseconds(i as i64),
        )
        .await;
    }
    let tree = ProcessRepository::descendants(&db, id("wide-root"), 16, 3)
        .await
        .unwrap();
    assert_eq!(tree.len(), 3, "max_nodes honored");
    let tree = ProcessRepository::descendants(&db, id("wide-root"), 16, MAX_TREE_NODES * 2)
        .await
        .unwrap();
    assert_eq!(tree.len(), 9, "all children returned below hard cap");
    let tree = ProcessRepository::descendants(&db, id("wide-root"), MAX_TREE_DEPTH + 100, 100)
        .await
        .unwrap();
    assert_eq!(tree.len(), 9, "depth hard cap accepted");

    cleanup(&db, &all).await;
    db.close().await;
}
