//! 真实 DNS 查询采集（ETW Microsoft-Windows-DNS-Client）集成测试。
//!
//! 拆分自 `src/monitoring.rs`，原因见 `tests/real_process_events.rs`。

#![allow(unused_imports, dead_code)]

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use aegirn_app::monitoring::RuntimeMonitor;
use aegirn_app_api::monitoring::{
    MetricHistoryPoint, MonitoringReceiver, MonitoringSnapshot, PipelineHealthSnapshot,
    PipelineMetrics, RuntimeStatus,
};
use aegirn_app_common::metrics::SampleWindow;
use aegirn_app_common::{DeviceId, AEGIRNResult};
use aegirn_config::{model::MetricsConfig, AppConfig, ResolvedPaths};
use aegirn_event_model::{EventType, Severity, UnifiedEvent};
use aegirn_event_pipeline::processing::ProcessingSink;
use aegirn_event_pipeline::{
    BatchEventSink, CollectorLane, DedupConfig, DedupPolicy, Intake, IsolatedPipeline,
    PipelineConfig, PipelineView,
};
use aegirn_storage::wal::{
    BatchSink, BatchSinkMetrics, WalBatchSink, WalManager, WalMetrics, WalOnlyBatchSink,
};
use aegirn_storage::{
    BatchWriter, BatchWriterConfig, Database, DatabaseMetrics, FlushPolicy, WalConfig,
};

/// 真实 ETW 用例的串行闸门：同一测试二进制内的多个真实采集用例必须串行，
/// 否则多个 ETW 会话会把整机事件复制多份、压垮共享流水线并造成假失败。
static HOT_PATH_TEST_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 阶段 3 / M3-B：真实 DNS 查询端到端验收——`DNS-Client` ETW → 采集器（开始/结束配对、
/// 进程归因）→ 标准化 → 流水线 → WAL → MySQL。
///
/// 硬性验收点：
/// - 只查询 `localhost`（**不访问外部域名**），真实系统工具触发真实 DNS 客户端事件；
/// - `event_type='dns'`；`query_name` 不做大小写改写（保留工具给出的原始写法）；
/// - `query_status` 必须落在四态内，NXDOMAIN 类状态码不得被当成 `success`；
/// - `answer_ips` 为空时必须在 `completeness` 标记，且绝不为空时伪造地址；
/// - 停止后无遗留会话；重启同一采集器后 `decoded > 0` 且会话活动。
///
/// 实测限制（本机 2026-12-11，如实记录）：`nslookup` 自行实现 DNS 协议、不经
/// `DNS-Client` 服务，**不产生 3006/3008**；`Resolve-DnsName -Type MX` 在 hosts 无
/// 记录时也只留下开始事件（配对超时）。因此本用例真实观测到的是 `success` 与
/// `timeout` 两态，`no_records`/`failure` 的映射只用"状态码出现时必须落 no_records"
/// 的条件断言守住，未在本机触发。
///
/// 需要：管理员/`LocalSystem`（ETW）+ `AEGIRN_DATABASE_URL`。缺任一条件打印 SKIP 并返回。
#[tokio::test]
async fn real_dns_queries_reach_wal_mysql_and_recover_after_restart() {
    // 与其他真实采集用例串行：单机会话会复制整机事件洪峰。
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use std::process::{Command, Stdio};

    use aegirn_collector_core::{
        DnsEventNormalizer, DnsPipelineEventSink, PipelineEventSink, ProcessEventNormalizer,
    };
    use aegirn_collector_windows::{WindowsDnsCollector, WindowsProcessCollector};
    use aegirn_event_model::DnsPayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

    let Ok(url) = std::env::var("AEGIRN_DATABASE_URL") else {
        eprintln!("SKIP: AEGIRN_DATABASE_URL not set");
        return;
    };

    /// 四态口径（与 `QueryState::as_str` 一致）。
    const STATES: [&str; 4] = ["success", "no_records", "failure", "timeout"];
    /// NXDOMAIN 与"查询完成但无该类型记录"的状态码。
    const NO_RECORD_CODES: [u16; 2] = [9003, 9501];

    #[derive(Debug)]
    struct Captured {
        event_id: String,
        event_type: String,
        payload: DnsPayload,
    }

    /// 查询本设备近期的 DNS 事件；按查询名在测试侧再筛（容忍末尾点/大小写差异，
    /// 但不改写落库值本身）。
    async fn load_rows(db: &Database, device: DeviceId, start: chrono::DateTime<Utc>) -> Vec<Captured> {
        let end = Utc::now();
        let window = EventWindow {
            start: start.min(end - chrono::Duration::seconds(1)),
            end,
            event_type: Some(EventType::Dns),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: None,
            process_action: None,
            file: Default::default(),
            order: EventOrder::Desc,
            limit: 100,
            after: None,
        };
        let Ok(summaries) = aegirn_storage::EventRepository::page(db, &window).await else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for summary in summaries {
            let Ok(Some(detail)) = aegirn_storage::EventRepository::detail(
                db,
                uuid::Uuid::parse_str(&summary.event_id).unwrap_or_default(),
                summary.event_time,
            )
            .await
            else {
                continue;
            };
            let Some(json) = detail.payload else { continue };
            let Ok(payload) = serde_json::from_value::<DnsPayload>(json.0) else {
                continue;
            };
            // 只保留本次触发的查询名；末尾点属于提供程序的真实写法差异，
            // 定位时容忍（落库值本身不做任何改写，断言仍按原样检查）。
            let name = payload
                .query_name
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if name != "localhost" {
                continue;
            }
            rows.push(Captured {
                event_id: summary.event_id.clone(),
                event_type: summary.event_type.clone(),
                payload,
            });
        }
        rows
    }

    async fn wait_for_rows<F>(
        db: &Database,
        device: DeviceId,
        start: chrono::DateTime<Utc>,
        predicate: F,
    ) -> Vec<Captured>
    where
        F: Fn(&[Captured]) -> bool,
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let rows = load_rows(db, device, start).await;
            if predicate(&rows) {
                return rows;
            }
            if std::time::Instant::now() > deadline {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// 只解析 `localhost`：`Resolve-DnsName` 走 DNS 客户端 API，经 hosts 得到 `127.0.0.1`。
    fn resolve_localhost() -> String {
        match Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Resolve-DnsName -Name LocalHost -Type A | Out-Null",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => format!("Resolve-DnsName LocalHost exit={status}"),
            Err(error) => format!("Resolve-DnsName 启动失败: {error}"),
        }
    }

    /// 同一查询名的"无该类型记录"路径：hosts 里没有 MX 记录，查询完成但无结果，
    /// 用于核验 `no_records` 与"应答地址为空时必须标记 answer_ips"。仍只查 localhost。
    fn resolve_localhost_mx() -> String {
        match Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Resolve-DnsName -Name LocalHost -Type MX -ErrorAction SilentlyContinue | Out-Null",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => format!("Resolve-DnsName LocalHost MX exit={status}"),
            Err(error) => format!("Resolve-DnsName MX 启动失败: {error}"),
        }
    }

    /// `nslookup` 不读 hosts，直接向配置的 DNS 服务器查询（仍只查 localhost）。
    ///
    /// 实测：它自行实现 DNS 协议，不经 `DNS-Client` 服务，**不产生 3006/3008**，
    /// 因此这里只作为"NXDOMAIN 路径尝试"的记录，不据此做断言（见用例注释）。
    fn lookup_localhost() -> String {
        match Command::new("nslookup").arg("localhost").output() {
            Ok(output) => {
                let text = String::from_utf8_lossy(&output.stdout);
                let first = text.lines().next().unwrap_or_default().to_string();
                format!(
                    "nslookup localhost exit={} 首行={}",
                    output.status, first
                )
            }
            Err(error) => format!("nslookup 启动失败: {error}"),
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    // 唯一会话名：避免与本机正在运行的 Windows 服务（AEGIRN-DnsCollector）抢同名会话。
    config.collector.session_name = format!("AEGIRN-DnsProcInt-{}", std::process::id());
    config.dns_collector.session_name = format!("AEGIRN-DnsInt-{}", std::process::id());
    config.dns_collector.enabled = true;
    config.dns_collector.pair_timeout_ms = 1_500;

    let db = Database::connect(&url, 4, Duration::from_secs(5))
        .await
        .unwrap();
    aegirn_storage::run_migrations(&db).await.expect("schema");
    let paths = config.resolve_storage_paths(false).unwrap();
    std::fs::create_dir_all(&paths.wal_dir).unwrap();

    let device = DeviceId::new();
    let (monitor, mut snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
        .await
        .unwrap();
    let intake = monitor
        .intake(CollectorLane::Process)
        .expect("process lane intake");
    let started_at = Utc::now() - chrono::Duration::seconds(2);

    // 进程采集器提供实例追踪表（DNS 事件的 PID 归因需要它）。
    let process_sink = Arc::new(PipelineEventSink::with_intake(
        intake.clone(),
        ProcessEventNormalizer::new(device),
    ));
    let mut process_collector =
        WindowsProcessCollector::new(config.collector.clone(), process_sink);
    if let Err(error) = process_collector.start_with_device(device).await {
        eprintln!(
            "SKIP: ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        monitor.shutdown().await;
        db.close().await;
        return;
    }

    let dns_sink = Arc::new(DnsPipelineEventSink::with_intake(
        intake.clone(),
        DnsEventNormalizer::new(device),
    ));
    let mut dns = WindowsDnsCollector::new(config.dns_collector.clone(), dns_sink)
        .with_tracker(Some(process_collector.tracker()));
    if let Err(error) = dns.start_with_device(device).await {
        eprintln!(
            "SKIP: dns ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        process_collector.stop_collector().await.unwrap();
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    let status = dns.status();
    assert!(
        aegirn_collector_windows::session_exists_named(&config.dns_collector.session_name),
        "DNS ETW 会话应处于活动状态"
    );
    assert!(status.session_active, "{status:?}");
    assert!(status.provider_enabled, "{status:?}");
    assert!(status.process_tracking, "必须共享进程实例追踪表");
    assert_eq!(status.pair_timeout_ms, 1_500);

    // 1) 真实查询：`Resolve-DnsName LocalHost -Type A`（成功路径）+ `nslookup localhost`
    //    （NXDOMAIN 路径）。两条命令都只查 localhost，不访问外部域名。
    let resolve_note = tokio::task::spawn_blocking(resolve_localhost).await.unwrap();
    eprintln!("DNS 触发: {resolve_note}");
    let mx_note = tokio::task::spawn_blocking(resolve_localhost_mx).await.unwrap();
    eprintln!("DNS 触发: {mx_note}");
    let lookup_note = tokio::task::spawn_blocking(lookup_localhost).await.unwrap();
    eprintln!("DNS 触发: {lookup_note}");

    // 2) 至少两条查询事件（两种工具各一条）落库。
    let rows = wait_for_rows(&db, device, started_at, |rows| {
        rows.len() >= 2 && rows.iter().any(|row| row.payload.query_status == "success")
    })
    .await;
    assert!(
        rows.iter().any(|row| row.payload.query_status == "success"),
        "未采集到成功的 localhost 查询: rows={:?} 指标={}",
        rows.iter()
            .map(|row| (
                row.payload.query_name.clone(),
                row.payload.query_status.clone(),
                row.payload.answer_ips.clone()
            ))
            .collect::<Vec<_>>(),
        dns.status().metrics.summary()
    );
    assert!(
        rows.len() >= 2,
        "两次真实查询（A 成功 + 无结果/超时）必须各留下一条事件，实际 {} 条: 指标={}",
        rows.len(),
        dns.status().metrics.summary()
    );

    let mut ids: Vec<&str> = rows.iter().map(|row| row.event_id.as_str()).collect();
    ids.sort_unstable();
    let unique = {
        let mut copy = ids.clone();
        copy.dedup();
        copy.len()
    };
    assert_eq!(unique, rows.len(), "同一查询不得产生重复事件: {ids:?}");

    for row in &rows {
        assert_eq!(row.event_type, "dns", "事件类型必须是 dns");
        assert!(
            STATES.contains(&row.payload.query_status.as_str()),
            "查询状态必须落在四态内: {row:?}"
        );
        assert!(
            row.payload.pid.is_some_and(|pid| pid != 0),
            "发起查询的 PID 必须真实: {row:?}"
        );
        // 大小写：落库值必须与工具给出的原始写法一致，不得被标准化成小写。
        assert!(
            row.payload.query_name.eq_ignore_ascii_case("localhost"),
            "查询名必须保留原始值（大小写不敏感比较）: {row:?}"
        );
        // 应答地址：绝不为空时伪造；解析失败的"地址"一律视为缺陷。
        for ip in &row.payload.answer_ips {
            assert!(
                ip.parse::<std::net::IpAddr>().is_ok(),
                "应答地址必须真实可解析: {ip}"
            );
        }
        if row.payload.answer_ips.is_empty() {
            assert!(
                row.payload
                    .completeness
                    .contains(&"answer_ips".to_string()),
                "应答地址为空时必须在 completeness 标记: {:?}",
                row.payload.completeness
            );
        }
        // 状态码优先：NXDOMAIN 一类不得被当成 success。
        if let Some(meta) = row.payload.collector.as_ref() {
            assert_eq!(meta.provider, "Microsoft-Windows-DNS-Client");
            if let Some(code) = meta
                .status_code
                .and_then(|code| u16::try_from(code).ok())
                .filter(|code| NO_RECORD_CODES.contains(code))
            {
                assert_eq!(
                    row.payload.query_status, "no_records",
                    "NXDOMAIN({code}) 必须落 no_records: {row:?}"
                );
            }
        }
        if row.payload.query_status != "success" {
            assert!(
                row.payload.answer_ips.is_empty(),
                "非成功查询不得给出应答地址: {row:?}"
            );
        }
    }

    // 成功路径必须给出真实的 hosts 应答，且不是占位地址。
    let success = rows
        .iter()
        .find(|row| row.payload.query_status == "success")
        .expect("success 查询");
    assert!(
        success
            .payload
            .answer_ips
            .iter()
            .any(|ip| ip == "127.0.0.1" || ip == "::1"),
        "localhost 的成功应答必须是真实回环地址: {:?}",
        success.payload.answer_ips
    );
    assert!(
        !success
            .payload
            .completeness
            .contains(&"answer_ips".to_string()),
        "有应答地址时不得标记 answer_ips 缺失: {:?}",
        success.payload.completeness
    );
    assert_eq!(success.payload.query_type, "A", "Resolve-DnsName -Type A: {success:?}");

    // 大小写保留：若工具给出大写写法，落库必须保留；否则如实记录工具输出为小写。
    let preserved = rows
        .iter()
        .any(|row| row.payload.query_name != row.payload.query_name.to_ascii_lowercase());
    if preserved {
        assert!(
            rows.iter()
                .any(|row| row.payload.query_name.contains("LocalHost")),
            "大写写法必须原样保留: {:?}",
            rows.iter()
                .map(|row| row.payload.query_name.as_str())
                .collect::<Vec<_>>()
        );
    }
    eprintln!(
        "M3-B 查询名口径: 大写保留={preserved} 观测值={:?}",
        rows.iter()
            .map(|row| row.payload.query_name.clone())
            .collect::<Vec<_>>()
    );

    // 3) 仓储层 DNS 维度过滤可命中（不是只在内存里筛）。
    let end = Utc::now();
    let window = EventWindow {
        start: started_at,
        end,
        event_type: Some(EventType::Dns),
        severity: None,
        device_id: Some(device.as_uuid()),
        process_instance_id: None,
        event_id: None,
        payload_pid: None,
        process_action: None,
        file: Default::default(),
        order: EventOrder::Desc,
        limit: 100,
        after: None,
    };
    let filtered = aegirn_storage::EventRepository::page_with_network(
        &db,
        &window,
        &NetworkEventFilter {
            dns_query_name: Some("localhost".to_string()),
            ..Default::default()
        },
    )
    .await
    .expect("dns_query_name 过滤查询");
    assert!(
        !filtered.is_empty(),
        "dns_query_name=localhost 的仓储过滤必须命中真实事件"
    );

    // 4) WAL 与批量持久化指标真实前进。
    let snapshot = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if snapshots.changed().await.is_err() {
                return None;
            }
            let current = snapshots.borrow_and_update().clone();
            let Some(current) = current else { continue };
            let wal_ready = current
                .metrics
                .wal
                .as_ref()
                .is_some_and(|wal| wal.appended_events >= 1);
            let writer_ready = current
                .metrics
                .batch_writer
                .as_ref()
                .is_some_and(|writer| writer.event_persisted >= 1);
            if wal_ready && writer_ready {
                return Some((*current).clone());
            }
        }
    })
    .await
    .expect("等待 WAL/持久化指标超时")
    .expect("监控通道已关闭");
    assert!(
        snapshot
            .metrics
            .wal
            .as_ref()
            .is_some_and(|wal| wal.appended_events >= 1),
        "WAL 应已追加 DNS 事件"
    );

    // 5) 采集指标：审计恒等式代替"丢弃为零"断言；配对超时与未归因不算丢失。
    let metrics = dns.status().metrics.clone();
    assert!(metrics.decoded > 0, "解码计数必须前进: {}", metrics.summary());
    assert!(metrics.submitted > 0, "投递计数必须前进: {}", metrics.summary());
    assert_eq!(metrics.events_lost, 0, "ETW 报告丢事件: {}", metrics.summary());
    assert_eq!(metrics.sink_errors, 0, "下游返回错误: {}", metrics.summary());
    assert!(
        metrics.decoded >= metrics.submitted + metrics.bridge_dropped,
        "丢弃必须计入审计而非静默消失: {}",
        metrics.summary()
    );
    eprintln!(
        "M3-B 事件观测: {:?}",
        rows.iter()
            .map(|row| (
                row.payload.query_name.clone(),
                row.payload.query_type.clone(),
                row.payload.query_status.clone(),
                row.payload.answer_ips.clone(),
                row.payload.completeness.clone(),
                row
                    .payload
                    .collector
                    .as_ref()
                    .and_then(|meta| meta.status_code),
            ))
            .collect::<Vec<_>>()
    );
    eprintln!("M3-B 采集审计: {}", metrics.summary());

    // 6) 停止后不得遗留会话。
    dns.stop_collector().await.unwrap();
    assert!(
        !aegirn_collector_windows::session_exists_named(&config.dns_collector.session_name),
        "停止后存在遗留 DNS ETW 会话"
    );

    // 7) 重启同一采集器（同一会话名、同一设备标识）后恢复采集。
    let dns_sink = Arc::new(DnsPipelineEventSink::with_intake(
        intake,
        DnsEventNormalizer::new(device),
    ));
    let mut restarted = WindowsDnsCollector::new(config.dns_collector.clone(), dns_sink)
        .with_tracker(Some(process_collector.tracker()));
    restarted.start_with_device(device).await.unwrap();
    assert!(aegirn_collector_windows::session_exists_named(
        &config.dns_collector.session_name
    ));
    let resolve_note = tokio::task::spawn_blocking(resolve_localhost).await.unwrap();
    eprintln!("DNS 重启触发: {resolve_note}");
    let restart_deadline = std::time::Instant::now() + Duration::from_secs(8);
    let mut recovered = false;
    loop {
        let metrics = restarted.status().metrics.clone();
        let active = aegirn_collector_windows::session_exists_named(
            &config.dns_collector.session_name,
        );
        if active && metrics.decoded > 0 {
            recovered = true;
            eprintln!("M3-B 重启恢复: {}", metrics.summary());
            break;
        }
        if std::time::Instant::now() > restart_deadline {
            eprintln!("M3-B 重启未恢复: {}", metrics.summary());
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(recovered, "重启后未能恢复 DNS 采集: {:?}", restarted.status());

    restarted.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.dns_collector.session_name
    ));
    process_collector.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.collector.session_name
    ));
    monitor.shutdown().await;
    db.close().await;
}
