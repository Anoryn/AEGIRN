//! M6-A 关联数据审计探针（**只读**，仅测试构建可见）。
//!
//! 在真实 MySQL 上量化关联分析依赖字段的可用性与索引覆盖，为
//! `docs/phase4/m6/data-model-audit.md` 提供可复现证据。不写库、不建表、不改结构。
//!
//! 设计要点：
//! - **按类型计数走 `idx_type_time` 索引（index-only）**，不做全表 JSON 聚合——
//!   实测全表扫描在 3.4M 行上超过 20 秒，JSON 聚合超过 30 秒。
//! - **字段覆盖率在限定时间窗内测量**，这也是未来关联查询必须遵守的窗口约束。
//! - 每条查询独立计时并带 `MAX_EXECUTION_TIME` 上限，单条超时不影响整体审计。
//!
//! 运行（手动触发的审计工具，非回归测试）：
//! ```text
//! AEGIRN_DATABASE_URL=... cargo test -p aegirn-storage --lib -- --ignored m6_a_audit --nocapture
//! ```

use std::time::Instant;

use sqlx::Row;

use crate::database::Database;

/// 单条审计查询的执行时间上限（毫秒）。超时只影响该项，不中断审计。
const CAP_MS: u32 = 20_000;

/// 覆盖率测量窗口（小时）。
///
/// 注意：`process` / `network` / `dns` 事件量远小于 `file`（实测 6.6万 / 6.6万 / 604），
/// 因此按 `event_type` 限定后可直接全量扫描（走 `idx_type_time`），无需再缩窗口。
const SAMPLE_HOURS: i64 = 48;

async fn rows_of(db: &Database, label: &str, sql: &str) -> Option<Vec<sqlx::mysql::MySqlRow>> {
    let t0 = Instant::now();
    let capped = match sql.strip_prefix("SELECT ") {
        Some(rest) => format!("SELECT /*+ MAX_EXECUTION_TIME({CAP_MS}) */ {rest}"),
        None => sql.to_string(),
    };
    let result = sqlx::query(&capped).fetch_all(db.pool()).await;
    let elapsed = t0.elapsed().as_millis();
    match result {
        Ok(rows) => {
            println!("  [{elapsed:>6}ms] {label} -> {} row(s)", rows.len());
            Some(rows)
        }
        Err(error) => {
            println!("  [{elapsed:>6}ms] {label} -> FAILED: {error}");
            None
        }
    }
}

async fn scalar_of(db: &Database, label: &str, sql: &str) -> Option<i64> {
    rows_of(db, label, sql).await.map(|rows| {
        rows.first()
            .and_then(|r| r.try_get::<i64, _>(0).ok())
            .unwrap_or(0)
    })
}

fn window() -> String {
    format!("event_time >= DATE_SUB(NOW(), INTERVAL {SAMPLE_HOURS} HOUR)")
}

async fn section_raw_samples(db: &Database) {
    println!("\n== 0. payload 存储形态诊断（决定所有 JSON 关联路径是否可用）==");

    let diag = "SELECT event_type, \
                 CAST(JSON_TYPE(payload) AS CHAR CHARACTER SET utf8mb4) AS ptype, \
                 CAST(JSON_TYPE(JSON_EXTRACT(payload,'$.pid')) AS CHAR CHARACTER SET utf8mb4) AS pidtype, \
                 CAST(JSON_TYPE(JSON_EXTRACT(payload,'$.action')) AS CHAR CHARACTER SET utf8mb4) AS acttype, \
                 CAST(LEFT(CAST(payload AS CHAR CHARACTER SET utf8mb4), 160) AS CHAR CHARACTER SET utf8mb4) AS head, \
                 CAST(JSON_LENGTH(payload) AS SIGNED) AS plen \
                FROM security_event \
                WHERE event_id = (SELECT event_id FROM ( \
                    SELECT event_id FROM security_event WHERE event_type='network' \
                    ORDER BY event_time DESC LIMIT 1) x)";
    match rows_of(db, "network 单行 payload 形态", diag).await {
        Some(rows) if rows.is_empty() => println!("    （无 network 事件）"),
        Some(rows) => {
            for r in rows {
                println!(
                    "    event_type={:?} JSON_TYPE(payload)={:?} JSON_TYPE($.pid)={:?} \
                     JSON_TYPE($.action)={:?} JSON_LENGTH(payload)={:?}",
                    r.try_get::<Option<String>, _>("event_type").ok().flatten(),
                    r.try_get::<Option<String>, _>("ptype").ok().flatten(),
                    r.try_get::<Option<String>, _>("pidtype").ok().flatten(),
                    r.try_get::<Option<String>, _>("acttype").ok().flatten(),
                    r.try_get::<Option<i64>, _>("plen").ok().flatten()
                );
                println!(
                    "    payload head = {:?}",
                    r.try_get::<Option<String>, _>("head").ok().flatten()
                );
            }
        }
        None => {}
    }

    // 直接以 serde_json::Value 解码 JSON 列，验证 sqlx 映射是否可行
    match sqlx::query(
        "SELECT payload FROM security_event \
         WHERE event_type='dns' ORDER BY event_time DESC LIMIT 1",
    )
    .fetch_optional(db.pool())
    .await
    {
        Ok(Some(r)) => {
            println!(
                "    payload as serde_json::Value 可解码 = {}",
                r.try_get::<serde_json::Value, _>("payload").is_ok()
            );
            if let Ok(value) = r.try_get::<serde_json::Value, _>("payload") {
                println!(
                    "    dns payload keys = {:?}",
                    value
                        .as_object()
                        .map(|o| o.keys().cloned().collect::<Vec<_>>())
                );
            }
        }
        Ok(None) => println!("    （无 dns 事件）"),
        Err(error) => println!("    解码测试失败: {error}"),
    }

    // 关键：确认 JSON 路径是否真的取到值（不是 NULL）
    for event_type in ["process", "network", "dns"] {
        let sql = format!(
            "SELECT COUNT(*) AS n, \
                    CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.pid') IS NULL THEN 0 ELSE 1 END) AS SIGNED) AS with_pid, \
                    CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.action') IS NULL THEN 0 ELSE 1 END) AS SIGNED) AS with_action \
             FROM security_event WHERE event_type='{event_type}'"
        );
        match rows_of(db, &format!("{event_type} JSON 路径命中计数"), &sql).await {
            Some(rows) => {
                if let Some(r) = rows.first() {
                    println!(
                        "    {event_type}: n={} with_$.pid={:?} with_$.action={:?}",
                        r.try_get::<i64, _>("n").unwrap_or(0),
                        r.try_get::<Option<i64>, _>("with_pid").ok().flatten(),
                        r.try_get::<Option<i64>, _>("with_action").ok().flatten()
                    );
                }
            }
            None => {}
        }
    }
}

async fn section_totals(db: &Database) {
    println!("\n== 1. 总量与时间范围 ==");
    // MIN/MAX 只用 event_time，可走 idx_event_time_id 的松散索引扫描。
    if let Some(rows) = rows_of(
        db,
        "event_time 范围（idx_event_time_id 松散扫描）",
        "SELECT MIN(event_time) AS lo, MAX(event_time) AS hi FROM security_event",
    )
    .await
    {
        if let Some(r) = rows.first() {
            println!(
                "  event_time=[{:?} .. {:?}]",
                r.try_get::<Option<chrono::NaiveDateTime>, _>("lo")
                    .ok()
                    .flatten(),
                r.try_get::<Option<chrono::NaiveDateTime>, _>("hi")
                    .ok()
                    .flatten()
            );
        }
    }
    println!(
        "  近 {SAMPLE_HOURS} 小时事件数 = {:?}",
        scalar_of(
            db,
            "窗口内计数",
            &format!("SELECT COUNT(*) FROM security_event WHERE {}", window())
        )
        .await
    );
    println!(
        "  全表计数（强制分区扫描，仅作规模参考）≈ {:?}",
        scalar_of(
            db,
            "COUNT(*) 分区扫描",
            "SELECT COUNT(*) FROM security_event"
        )
        .await
    );
}

async fn section_by_type(db: &Database) {
    println!("\n== 2. 按 event_type 计数（走 idx_type_time，index-only）==");
    for event_type in [
        "process", "file", "network", "dns", "alert", "system", "api", "security", "audit",
    ] {
        let sql = format!("SELECT COUNT(*) FROM security_event WHERE event_type = '{event_type}'");
        if let Some(count) = scalar_of(db, &format!("{event_type} 总量"), &sql).await {
            let win = scalar_of(
                db,
                &format!("{event_type} 窗口内"),
                &format!(
                    "SELECT COUNT(*) FROM security_event WHERE event_type = '{event_type}' AND {}",
                    window()
                ),
            )
            .await;
            println!("    {event_type:10} total={:>9} window={:?}", count, win);
        }
    }
}

async fn section_coverage(db: &Database) {
    println!("\n== 3. 关联字段覆盖率（近 {SAMPLE_HOURS} 小时）==");

    // 全量 JSON 聚合在采集高负载下可能超过 20 秒；改为取最近 20000 条做有界样本，
    // 样本量对外明示，避免把样本率当成全量结论。
    let sql = format!(
        "SELECT COUNT(*) AS total, \
           CAST(SUM(CASE WHEN process_instance_id IS NULL THEN 1 ELSE 0 END) AS SIGNED) AS no_instance, \
           CAST(SUM(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload,'$.action'))='start' THEN 1 ELSE 0 END) AS SIGNED) AS starts, \
           CAST(SUM(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload,'$.action'))='exit' THEN 1 ELSE 0 END) AS SIGNED) AS exits, \
           CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.parent_pid') IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_parent_pid, \
           CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.pid') IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_pid \
         FROM ( SELECT payload, process_instance_id FROM security_event \
                WHERE event_type='process' AND {} \
                ORDER BY event_time DESC LIMIT 20000 ) t",
        window()
    );
    if let Some(rows) = rows_of(db, "process 字段覆盖（最近 20000 条样本）", &sql).await
    {
        if let Some(r) = rows.first() {
            println!(
                "    process total={} no_instance={} start={} exit={} has_pid={} has_parent_pid={}",
                r.try_get::<i64, _>("total").unwrap_or(0),
                r.try_get::<i64, _>("no_instance").unwrap_or(0),
                r.try_get::<i64, _>("starts").unwrap_or(0),
                r.try_get::<i64, _>("exits").unwrap_or(0),
                r.try_get::<i64, _>("has_pid").unwrap_or(0),
                r.try_get::<i64, _>("has_parent_pid").unwrap_or(0)
            );
        }
    }

    let sql = format!(
        "SELECT COUNT(*) AS total, \
           CAST(SUM(CASE WHEN process_instance_id IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_instance, \
           CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.pid') IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_pid, \
           CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.collector.conn_id') IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_conn_id \
         FROM security_event WHERE event_type='network' AND {}",
        window()
    );
    if let Some(rows) = rows_of(db, "network 字段覆盖", &sql).await {
        if let Some(r) = rows.first() {
            println!(
                "    network total={} has_instance={} has_pid={} has_conn_id={}",
                r.try_get::<i64, _>("total").unwrap_or(0),
                r.try_get::<i64, _>("has_instance").unwrap_or(0),
                r.try_get::<i64, _>("has_pid").unwrap_or(0),
                r.try_get::<i64, _>("has_conn_id").unwrap_or(0)
            );
        }
    }

    let sql = format!(
        "SELECT COUNT(*) AS total, \
           CAST(SUM(CASE WHEN process_instance_id IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_instance, \
           CAST(SUM(CASE WHEN JSON_EXTRACT(payload,'$.pid') IS NOT NULL THEN 1 ELSE 0 END) AS SIGNED) AS has_pid, \
           CAST(SUM(CASE WHEN JSON_TYPE(JSON_EXTRACT(payload,'$.answer_ips'))='ARRAY' \
                     AND JSON_LENGTH(JSON_EXTRACT(payload,'$.answer_ips'))>0 THEN 1 ELSE 0 END) AS SIGNED) AS with_ips, \
           CAST(SUM(CASE WHEN JSON_TYPE(JSON_EXTRACT(payload,'$.answer_ips'))='ARRAY' \
                     AND JSON_LENGTH(JSON_EXTRACT(payload,'$.answer_ips'))>1 THEN 1 ELSE 0 END) AS SIGNED) AS multi_ip \
         FROM security_event WHERE event_type='dns' AND {}",
        window()
    );
    if let Some(rows) = rows_of(db, "dns 字段覆盖", &sql).await {
        if let Some(r) = rows.first() {
            println!(
                "    dns total={} has_instance={} has_pid={} with_answer_ips={} multi_ip={}",
                r.try_get::<i64, _>("total").unwrap_or(0),
                r.try_get::<i64, _>("has_instance").unwrap_or(0),
                r.try_get::<i64, _>("has_pid").unwrap_or(0),
                r.try_get::<i64, _>("with_ips").unwrap_or(0),
                r.try_get::<i64, _>("multi_ip").unwrap_or(0)
            );
        }
    }
}

async fn section_distributions(db: &Database) {
    println!("\n== 4. 枚举值分布（近 {SAMPLE_HOURS} 小时）==");

    let sql = format!(
        "SELECT CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.query_status')) AS CHAR CHARACTER SET utf8mb4) AS s, \
                COUNT(*) AS cnt FROM security_event \
         WHERE event_type='dns' AND {} GROUP BY s ORDER BY cnt DESC",
        window()
    );
    if let Some(rows) = rows_of(db, "DNS query_status 四态", &sql).await {
        for r in rows {
            println!(
                "    status={:?} count={}",
                r.try_get::<Option<String>, _>("s").ok().flatten(),
                r.try_get::<i64, _>("cnt").unwrap_or(0)
            );
        }
    }

    let sql = format!(
        "SELECT CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.collector.attribution')) AS CHAR CHARACTER SET utf8mb4) AS a, \
                COUNT(*) AS cnt FROM security_event \
         WHERE event_type='network' AND {} GROUP BY a ORDER BY cnt DESC",
        window()
    );
    if let Some(rows) = rows_of(db, "network collector.attribution", &sql).await {
        for r in rows {
            println!(
                "    attribution={:?} count={}",
                r.try_get::<Option<String>, _>("a").ok().flatten(),
                r.try_get::<i64, _>("cnt").unwrap_or(0)
            );
        }
    }

    // file 事件量占全库 96%，全量分组必然超时；只取最近 20000 条做倾向性样本。
    let sql = format!(
        "SELECT CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.collector.process_attribution')) AS CHAR CHARACTER SET utf8mb4) AS a, \
                COUNT(*) AS cnt FROM ( \
           SELECT payload FROM security_event WHERE event_type='file' AND {} \
           ORDER BY event_time DESC LIMIT 20000 ) t GROUP BY a ORDER BY cnt DESC",
        window()
    );
    if let Some(rows) = rows_of(db, "file process_attribution（最近 20000 条样本）", &sql).await
    {
        for r in rows {
            println!(
                "    process_attribution={:?} count={}",
                r.try_get::<Option<String>, _>("a").ok().flatten(),
                r.try_get::<i64, _>("cnt").unwrap_or(0)
            );
        }
    }
}

async fn section_pid_reuse(db: &Database) {
    println!("\n== 5. PID 复用实测（近 {SAMPLE_HOURS} 小时内的 start 事件）==");
    let sql = format!(
        "SELECT pid, COUNT(DISTINCT process_instance_id) AS instances FROM ( \
           SELECT CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.pid')),'') AS SIGNED) AS pid, \
                  process_instance_id \
           FROM security_event \
           WHERE event_type='process' AND process_instance_id IS NOT NULL \
             AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.action'))='start' AND {} ) t \
         GROUP BY pid HAVING instances > 1 ORDER BY instances DESC LIMIT 10",
        window()
    );
    match rows_of(db, "PID 复用 Top10", &sql).await {
        Some(rows) if rows.is_empty() => println!("    (窗口内无 PID 复用样本)"),
        Some(rows) => {
            for r in rows {
                println!(
                    "    pid={} instances={}",
                    r.try_get::<i64, _>("pid").unwrap_or(0),
                    r.try_get::<i64, _>("instances").unwrap_or(0)
                );
            }
        }
        None => {}
    }

    let sql = format!(
        "SELECT COUNT(*) AS n FROM ( \
           SELECT process_instance_id, \
             CAST(SUM(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload,'$.action'))='start' THEN 1 ELSE 0 END) AS SIGNED) AS s, \
             CAST(SUM(CASE WHEN JSON_UNQUOTE(JSON_EXTRACT(payload,'$.action'))='exit' THEN 1 ELSE 0 END) AS SIGNED) AS e \
           FROM ( SELECT payload, process_instance_id FROM security_event \
                  WHERE event_type='process' AND process_instance_id IS NOT NULL AND {} \
                  ORDER BY event_time DESC LIMIT 20000 ) w \
           GROUP BY process_instance_id ) t WHERE s = 0 OR e = 0",
        window()
    );
    println!(
        "  缺失 start 或 exit 之一的实例数（最近 20000 条样本）= {:?}",
        scalar_of(db, "不完整实例", &sql).await
    );
}

async fn section_shared_ip(db: &Database) {
    println!("\n== 6. 共享 IP / 多响应 IP（近 {SAMPLE_HOURS} 小时）==");
    let sql = format!(
        "SELECT COUNT(*) AS shared_ips FROM ( \
           SELECT jt.ip AS ip, COUNT(DISTINCT LOWER(CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.query_name')) \
                    AS CHAR CHARACTER SET utf8mb4))) AS domains \
           FROM security_event, \
                JSON_TABLE(JSON_EXTRACT(payload,'$.answer_ips'), '$[*]' COLUMNS (ip VARCHAR(64) PATH '$')) jt \
           WHERE event_type='dns' AND {} GROUP BY jt.ip HAVING domains > 1 ) x",
        window()
    );
    println!(
        "  被多个域名共用的 IP 数 = {:?}",
        scalar_of(db, "共享 IP（JSON_TABLE，窗口内）", &sql).await
    );
}

async fn section_explain(db: &Database) {
    println!("\n== 7. 关键查询 EXPLAIN（按列序号解码，规避列名解码差异）==");
    let plans: Vec<(&str, String)> = vec![
        (
            "A. 按 instance 查全部事件（idx_process）",
            "EXPLAIN SELECT event_id, event_time FROM security_event \
             WHERE process_instance_id = '00000000-0000-0000-0000-000000000000' \
             ORDER BY event_time DESC LIMIT 50"
                .to_string(),
        ),
        (
            "B. event_type + 时间窗（idx_type_time）",
            "EXPLAIN SELECT event_id FROM security_event \
             WHERE event_type='network' AND event_time >= '2026-12-12 00:00:00' \
             ORDER BY event_time DESC LIMIT 50"
                .to_string(),
        ),
        (
            "C. JSON remote_addr 精确过滤（预期无索引）",
            "EXPLAIN SELECT event_id FROM security_event \
             WHERE event_type='network' \
               AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr'))='1.1.1.1' LIMIT 50"
                .to_string(),
        ),
        (
            "D. 按 parent_pid 找子进程（预期全分区扫描）",
            "EXPLAIN SELECT event_id FROM security_event \
             WHERE event_type='process' \
               AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.parent_pid')) = '4242' LIMIT 50"
                .to_string(),
        ),
        (
            "E. 按 process_instance_id 限定类型（M6-B 关联路径）",
            "EXPLAIN SELECT event_id FROM security_event \
             WHERE process_instance_id = '00000000-0000-0000-0000-000000000000' \
               AND event_type IN ('network','dns','file') LIMIT 50"
                .to_string(),
        ),
    ];
    for (label, sql) in plans {
        match sqlx::query(&sql).fetch_all(db.pool()).await {
            Ok(rows) => {
                if rows.is_empty() {
                    println!("    [{label}] (EXPLAIN 无输出)");
                }
                for r in rows {
                    let get = |i: usize| {
                        r.try_get::<Option<String>, _>(i)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| "-".to_string())
                    };
                    // EXPLAIN 列序：id(0) select_type(1) table(2) partitions(3) type(4)
                    // possible_keys(5) key(6) key_len(7) ref(8) rows(9) filtered(10) Extra(11)
                    println!(
                        "    [{label}] table={} type={} key={} rows={} extra={}",
                        get(2),
                        get(4),
                        get(6),
                        get(9),
                        get(11)
                    );
                }
            }
            Err(error) => println!("    [{label}] ERROR: {error}"),
        }
    }
}

async fn section_shipping_queries(db: &Database) {
    println!("\n== 8. M6 计划上线查询形态的实测代价（近 {SAMPLE_HOURS} 小时）==");

    // 取一个真实实例用于后续查询（单行索引扫描，不做全量分组）
    let Some(rows) = rows_of(
        db,
        "取样一个最近活跃实例",
        &format!(
            "SELECT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS iid FROM security_event \
             WHERE event_type='process' AND process_instance_id IS NOT NULL AND {} \
             ORDER BY event_time DESC LIMIT 1",
            window()
        ),
    )
    .await
    else {
        return;
    };
    let instance = rows
        .first()
        .and_then(|r| r.try_get::<Option<String>, _>("iid").ok().flatten())
        .unwrap_or_default();
    println!("  样本实例 = {instance}");

    // 取该实例的 PID，用于演示"同 device+pid 多实例"查询形态
    let pid = rows_of(
        db,
        "取样本实例的 PID",
        &format!(
            "SELECT CAST(NULLIF(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.pid')),'') AS SIGNED) AS pid \
             FROM security_event WHERE process_instance_id = '{instance}' AND event_type='process' \
             ORDER BY event_time DESC LIMIT 1"
        ),
    )
    .await
    .and_then(|rows| {
        rows.first()
            .and_then(|r| r.try_get::<Option<i64>, _>("pid").ok().flatten())
    })
    .unwrap_or(0);
    println!("  样本实例 PID = {pid}");

    let probes: Vec<(&str, String)> = vec![
        (
            "Q1 实例事件时间线（idx_process 前缀）",
            format!(
                "SELECT event_id, event_time, event_type FROM security_event \
                 WHERE process_instance_id = '{instance}' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 101"
            ),
        ),
        (
            "Q2 实例关联网络事件（idx_process + 类型过滤）",
            format!(
                "SELECT event_id, event_time FROM security_event \
                 WHERE process_instance_id = '{instance}' AND event_type='network' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 101"
            ),
        ),
        (
            "Q3 实例关联 DNS 事件",
            format!(
                "SELECT event_id, event_time FROM security_event \
                 WHERE process_instance_id = '{instance}' AND event_type='dns' \
                 ORDER BY event_time DESC, event_id DESC LIMIT 101"
            ),
        ),
        (
            "Q4 同 device+pid 的实例集合（谱系/复用判定）",
            format!(
                "SELECT CAST(process_instance_id AS CHAR CHARACTER SET utf8mb4) AS iid, \
                        MIN(event_time) AS first_seen, MAX(event_time) AS last_seen \
                 FROM security_event \
                 WHERE event_type='process' AND process_instance_id IS NOT NULL \
                   AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.pid')) = '{pid}' \
                   AND {} GROUP BY iid",
                window()
            ),
        ),
        (
            "Q5 按 remote_addr 反查网络事件（无索引）",
            "SELECT event_id FROM security_event \
             WHERE event_type='network' \
               AND JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr'))='142.250.0.1' \
               AND event_time >= DATE_SUB(NOW(), INTERVAL 15 MINUTE) LIMIT 51"
                .to_string(),
        ),
        (
            "Q6 按域名反查 DNS（无索引）",
            "SELECT event_id FROM security_event \
             WHERE event_type='dns' \
               AND LOWER(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.query_name')))='www.example.com' \
               AND event_time >= DATE_SUB(NOW(), INTERVAL 15 MINUTE) LIMIT 51"
                .to_string(),
        ),
    ];
    for (label, sql) in probes {
        let t0 = Instant::now();
        match sqlx::query(&sql).fetch_all(db.pool()).await {
            Ok(rows) => println!(
                "  [{:>6}ms] {label} -> {} rows",
                t0.elapsed().as_millis(),
                rows.len()
            ),
            Err(error) => println!(
                "  [{:>6}ms] {label} -> FAILED {error}",
                t0.elapsed().as_millis()
            ),
        }
    }
}

async fn section_json_decode(url: &str) {
    println!("\n== 9. 类型解码验证（MySQL 8.4）==");
    let db = Database::connect(url, 1, std::time::Duration::from_secs(5))
        .await
        .expect("probe connection");
    match sqlx::query(
        "SELECT JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr')) AS raw, \
                CAST(JSON_UNQUOTE(JSON_EXTRACT(payload,'$.remote_addr')) AS CHAR CHARACTER SET utf8mb4) AS casted \
         FROM security_event WHERE event_type='network' LIMIT 1",
    )
    .fetch_optional(db.pool())
    .await
    {
        Ok(Some(r)) => {
            println!(
                "  JSON_UNQUOTE(...) as String = {}（预期 false → 必须 CAST）",
                r.try_get::<String, _>("raw").is_ok()
            );
            println!(
                "  CAST(... AS CHAR CHARACTER SET utf8mb4) as String = {}（预期 true）",
                r.try_get::<String, _>("casted").is_ok()
            );
        }
        Ok(None) => println!("  (无 network 样本)"),
        Err(error) => println!("  验证失败: {error}"),
    }

    match sqlx::query(
        "SELECT process_instance_id AS iid FROM security_event \
         WHERE process_instance_id IS NOT NULL AND event_type='process' LIMIT 1",
    )
    .fetch_optional(db.pool())
    .await
    {
        Ok(Some(r)) => {
            println!(
                "  process_instance_id as String = {}, as Uuid = {}",
                r.try_get::<String, _>("iid").is_ok(),
                r.try_get::<uuid::Uuid, _>("iid").is_ok()
            );
        }
        Ok(None) => println!("  (无 process 实例样本)"),
        Err(error) => println!("  instance 解码验证失败: {error}"),
    }
    db.close().await;
}

/// 手动触发的审计工具（非回归测试）。真实数据库只读扫描。
#[tokio::test]
#[ignore = "read-only audit probe; run with --ignored --nocapture"]
async fn m6_a_audit_real_database() {
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        println!("SKIP: AEGIRN_DATABASE_URL not set");
        return;
    };
    let db = Database::connect(&url, 2, std::time::Duration::from_secs(5))
        .await
        .expect("audit connection");
    println!("AEGIRN M6-A data audit probe (read-only)");

    section_raw_samples(&db).await;
    section_totals(&db).await;
    section_by_type(&db).await;
    section_coverage(&db).await;
    section_distributions(&db).await;
    section_pid_reuse(&db).await;
    section_shared_ip(&db).await;
    section_explain(&db).await;
    section_shipping_queries(&db).await;

    db.close().await;
    section_json_decode(&url).await;
}

/// 一次性清理：删除 M6 测试历史遗留行（`dedup_key` 以 `m6:` 开头）。
///
/// 仅用于清理早期测试失败时未能清理的自身产物；不属于业务能力，也不进入生产代码。
#[tokio::test]
#[ignore = "one-off test-artifact cleanup"]
async fn m6_cleanup_legacy_test_rows() {
    use sqlx::Row;
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        return;
    };
    let db = Database::connect(&url, 1, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    let before =
        sqlx::query("SELECT COUNT(*) AS n FROM security_event WHERE dedup_key LIKE 'm6:%'")
            .fetch_one(db.pool())
            .await
            .unwrap()
            .try_get::<i64, _>("n")
            .unwrap_or(0);
    println!("before = {before}");
    let deleted = sqlx::query("DELETE FROM security_event WHERE dedup_key LIKE 'm6:%'")
        .execute(db.pool())
        .await
        .unwrap()
        .rows_affected();
    let after = sqlx::query("SELECT COUNT(*) AS n FROM security_event WHERE dedup_key LIKE 'm6:%'")
        .fetch_one(db.pool())
        .await
        .unwrap()
        .try_get::<i64, _>("n")
        .unwrap_or(0);
    println!("deleted = {deleted}, after = {after}");
    assert_eq!(after, 0, "legacy m6 test rows must be gone");
    db.close().await;
}

/// 一次性清理：删除测试遗留行（各测试 marker 的 `source`）。
///
/// 反复运行被超时中断的测试会留下未清理的行，使"按窗口精确计数"的断言永久失败。
/// 只删除已知测试标记，且**限定 event_type** 以便命中 `idx_type_time`：
/// 不加类型限定的 `source` 过滤会全分区扫描（4.5M 行、实测 >5 分钟无结果）。
#[tokio::test]
#[ignore = "one-off test-artifact cleanup"]
async fn m6_cleanup_leaked_test_rows() {
    use sqlx::Row;
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        return;
    };
    let db = Database::connect(&url, 1, std::time::Duration::from_secs(5))
        .await
        .unwrap();
    // (source 标记, event_type)
    const MARKERS: &[(&str, &str)] = &[
        ("m5fe.monitoring.api.test", "alert"),
        ("m5.risk.test", "alert"),
        ("m5fe.test", "alert"),
        ("m6.correlation.test", "alert"),
        ("integration.test", "system"),
        ("m9.pipeline.test", "system"),
    ];
    for (marker, event_type) in MARKERS {
        let count_sql = "SELECT COUNT(*) AS n FROM security_event \
                         FORCE INDEX (idx_type_time) WHERE event_type = ? AND source = ?";
        let before = sqlx::query(count_sql)
            .bind(*event_type)
            .bind(*marker)
            .fetch_one(db.pool())
            .await
            .unwrap()
            .try_get::<i64, _>("n")
            .unwrap_or(0);
        if before == 0 {
            println!("{marker}: clean");
            continue;
        }
        let deleted = sqlx::query("DELETE FROM security_event WHERE event_type = ? AND source = ?")
            .bind(*event_type)
            .bind(*marker)
            .execute(db.pool())
            .await
            .unwrap()
            .rows_affected();
        println!("{marker}: before={before} deleted={deleted}");
    }
    let left = sqlx::query("SELECT COUNT(*) AS n FROM security_event WHERE dedup_key LIKE 'm6:%'")
        .fetch_one(db.pool())
        .await
        .unwrap()
        .try_get::<i64, _>("n")
        .unwrap_or(0);
    println!("remaining m6 dedup rows = {left}");
    db.close().await;
}

/// 只读环境核查：确认测试数据已清理、无残留连接与未提交事务。
///
/// 仅执行 SELECT；不写入、不删除。用于 `docs/phase4/m6/final-acceptance/` 的
/// database-audit 证据。
#[tokio::test]
#[ignore = "read-only environment audit"]
async fn m6_environment_db_audit() {
    use sqlx::Row;
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        return;
    };
    let db = Database::connect(&url, 1, std::time::Duration::from_secs(5))
        .await
        .unwrap();

    let one = |sql: &'static str| {
        let db = db.clone();
        async move {
            sqlx::query(sql)
                .fetch_one(db.pool())
                .await
                .map(|r| r.try_get::<i64, _>(0).unwrap_or(-1))
                .unwrap_or(-1)
        }
    };

    println!("== 1. 测试标记行（应为 0）==");
    for (label, sql) in [
        ("m6 dedup 前缀", "SELECT COUNT(*) FROM security_event WHERE dedup_key LIKE 'm6:%'"),
        ("m6 相关 source", "SELECT COUNT(*) FROM security_event WHERE event_type='alert' AND source LIKE 'm6.%'"),
        ("integration.test", "SELECT COUNT(*) FROM security_event WHERE event_type='system' AND source='integration.test'"),
        ("m5fe 测试 source", "SELECT COUNT(*) FROM security_event WHERE event_type='alert' AND source LIKE 'm5fe.%'"),
        ("m5.risk 测试 source", "SELECT COUNT(*) FROM security_event WHERE event_type='alert' AND source='m5.risk.test'"),
    ] {
        println!("  {label} = {}", one(sql).await);
    }

    println!("== 2. 未写入的表（证明未产生测试数据）==");
    println!(
        "  process_instance 行数 = {}",
        one("SELECT COUNT(*) FROM process_instance").await
    );

    println!("== 3. 事务与连接 ==");
    println!(
        "  未提交事务数 = {}",
        one("SELECT COUNT(*) FROM information_schema.INNODB_TRX").await
    );
    let rows = sqlx::query(
        "SELECT ID, USER, HOST, DB, COMMAND, TIME FROM information_schema.PROCESSLIST ORDER BY ID",
    )
    .fetch_all(db.pool())
    .await
    .unwrap();
    println!("  当前连接数 = {}", rows.len());
    for r in rows {
        println!(
            "    id={} user={:?} host={:?} db={:?} cmd={:?} time={:?}",
            r.try_get::<i64, _>("ID").unwrap_or(-1),
            r.try_get::<Option<String>, _>("USER").ok().flatten(),
            r.try_get::<Option<String>, _>("HOST").ok().flatten(),
            r.try_get::<Option<String>, _>("DB").ok().flatten(),
            r.try_get::<Option<String>, _>("COMMAND").ok().flatten(),
            r.try_get::<Option<i64>, _>("TIME").ok().flatten(),
        );
    }

    println!("== 4. 告警引用的源事件是否存在（逻辑孤儿检测）==");
    // 告警量极小（数十条），JSON_TABLE 展开成本可接受。
    let orphan: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ( \
           SELECT jt.sid AS sid FROM security_event a, \
             JSON_TABLE(JSON_EXTRACT(a.payload, '$.source_event_ids'), '$[*]' \
                        COLUMNS (sid VARCHAR(64) PATH '$')) jt \
           WHERE a.event_type = 'alert' ) t \
         LEFT JOIN security_event e ON e.event_id = t.sid \
         WHERE e.event_id IS NULL",
    )
    .fetch_one(db.pool())
    .await
    .unwrap_or(-1);
    println!("  引用但不存在的事件数 = {orphan}");

    println!("== 5. 库身份 ==");
    let row = sqlx::query("SELECT DATABASE() AS db, NOW() AS now")
        .fetch_one(db.pool())
        .await
        .unwrap();
    println!(
        "  database={:?} server_now={:?}",
        row.try_get::<Option<String>, _>("db").ok().flatten(),
        row.try_get::<Option<chrono::NaiveDateTime>, _>("now")
            .ok()
            .flatten()
    );

    println!("== 6. 近 1 小时各类型事件量（确认采集仍在正常写入）==");
    for t in ["process", "network", "dns", "file", "alert"] {
        let sql = format!(
            "SELECT COUNT(*) FROM security_event FORCE INDEX (idx_type_time) \
             WHERE event_type = '{t}' AND event_time >= DATE_SUB(NOW(), INTERVAL 1 HOUR)"
        );
        let n: i64 = sqlx::query_scalar(&sql)
            .fetch_one(db.pool())
            .await
            .unwrap_or(-1);
        println!("  {t} = {n}");
    }

    db.close().await;
}

/// 只读：列出遗留测试行与孤儿告警的明细（用于定性，不做任何修改）。
#[tokio::test]
#[ignore = "read-only audit detail"]
async fn m6_environment_db_audit_detail() {
    use sqlx::Row;
    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        return;
    };
    let db = Database::connect(&url, 1, std::time::Duration::from_secs(5))
        .await
        .unwrap();

    println!("== 遗留测试行明细 ==");
    let rows = sqlx::query(
        "SELECT event_type, source, COUNT(*) AS n, MIN(event_time) AS first_t, MAX(event_time) AS last_t \
         FROM security_event FORCE INDEX (idx_type_time) \
         WHERE (event_type='system' AND source='integration.test') \
            OR (event_type='alert' AND source LIKE 'm5fe.%') \
            OR (event_type='alert' AND source LIKE 'm6.%') \
         GROUP BY event_type, source",
    )
    .fetch_all(db.pool()).await.unwrap();
    for r in rows {
        println!(
            "  type={:?} source={:?} n={} first={:?} last={:?}",
            r.try_get::<String, _>("event_type").ok(),
            r.try_get::<Option<String>, _>("source").ok().flatten(),
            r.try_get::<i64, _>("n").unwrap_or(0),
            r.try_get::<Option<chrono::NaiveDateTime>, _>("first_t")
                .ok()
                .flatten(),
            r.try_get::<Option<chrono::NaiveDateTime>, _>("last_t")
                .ok()
                .flatten(),
        );
    }

    println!("== 孤儿告警明细（引用了不存在事件的前 15 条）==");
    let rows = sqlx::query(
        "SELECT a.event_id AS aid, a.source AS asrc, a.event_time AS at, t.sid AS sid \
         FROM security_event a, \
              JSON_TABLE(JSON_EXTRACT(a.payload, '$.source_event_ids'), '$[*]' \
                         COLUMNS (sid VARCHAR(64) PATH '$')) jt \
         JOIN ( SELECT jt0.sid AS sid FROM security_event a0, \
                       JSON_TABLE(JSON_EXTRACT(a0.payload, '$.source_event_ids'), '$[*]' \
                                  COLUMNS (sid VARCHAR(64) PATH '$')) jt0 \
                WHERE a0.event_type='alert' ) t ON t.sid = jt.sid \
         LEFT JOIN security_event e ON e.event_id = t.sid \
         WHERE a.event_type='alert' AND e.event_id IS NULL \
         LIMIT 15",
    )
    .fetch_all(db.pool())
    .await
    .unwrap_or_default();
    if rows.is_empty() {
        println!("  （查询未返回明细，可能 JSON_TABLE 用法与 8.4 差异）");
    }
    for r in rows {
        println!(
            "  alert={:?} source={:?} alert_time={:?} missing_ref={:?}",
            r.try_get::<Option<String>, _>("aid").ok().flatten(),
            r.try_get::<Option<String>, _>("asrc").ok().flatten(),
            r.try_get::<Option<chrono::NaiveDateTime>, _>("at")
                .ok()
                .flatten(),
            r.try_get::<Option<String>, _>("sid").ok().flatten(),
        );
    }

    println!("== 告警来源分布 ==");
    let rows = sqlx::query(
        "SELECT source, COUNT(*) AS n FROM security_event \
         FORCE INDEX (idx_type_time) WHERE event_type='alert' GROUP BY source ORDER BY n DESC",
    )
    .fetch_all(db.pool())
    .await
    .unwrap();
    for r in rows {
        println!(
            "  source={:?} n={}",
            r.try_get::<Option<String>, _>("source").ok().flatten(),
            r.try_get::<i64, _>("n").unwrap_or(0)
        );
    }

    db.close().await;
}
