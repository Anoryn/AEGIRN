//! 真实网络连接采集（ETW Kernel-Network）集成测试。
//!
//! 拆分自 `src/monitoring.rs`。三个用例共享 `loopback_three_rounds` / `recorded_port_matches`
//! 辅助函数，且都需要 `Kernel-Network` 会话，因此留在同一目标里、由闸门串行执行。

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

fn recorded_port_matches(recorded: u16, expected: u16) -> bool {
    recorded == expected || recorded == expected.rotate_left(8)
}

/// 校验 `payload.collector.conn_id` 是真实连接标识。
///
/// 当前实现下该字段优先为稳定连接 ID，格式为 `<epoch:x>-<connid>[-<generation>]`
/// （见 `network_collector.rs::stable_conn_id`，如 `18f331ae9bc3a4d8-0`）；
/// 未进入连接归并表时回退为内核 connid 的十进制字符串。两种形态都接受，
/// 但都必须是真实数值构成，排除空串/占位符/伪造文本。
fn is_real_conn_id(id: &str) -> bool {
    if id.is_empty() {
        return false;
    }
    // 回退形态：纯十进制内核 connid。
    if id.parse::<u64>().is_ok() {
        return true;
    }
    // 稳定形态：<epoch 十六进制>-<connid 十进制>[-<generation 十进制>]。
    let parts: Vec<&str> = id.split('-').collect();
    if !(2..=3).contains(&parts.len()) {
        return false;
    }
    if u64::from_str_radix(parts[0], 16).is_err() || parts[1].parse::<u64>().is_err() {
        return false;
    }
    parts
        .get(2)
        .map(|g| g.parse::<u32>().is_ok())
        .unwrap_or(true)
}

/// 建立三次**共享同一五元组**的本机 TCP 回环连接，返回（监听端口, 固定源端口）。
///
/// 前两轮用 `SO_LINGER=0`（RST）关闭，避免 TIME_WAIT 让同一四元组无法复用；
/// 第三轮由服务端先关闭、客户端读到 EOF 后再关闭，产生真实的 DISCONNECT。
async fn loopback_three_rounds() -> (u16, u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    assert_ne!(server_port, 0);
    let local_port = {
        // 先取一个当前空闲端口，再固定为客户端源端口（不指定就得不到同一五元组）。
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    };
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], local_port));
    let remote = std::net::SocketAddr::from(([127, 0, 0, 1], server_port));

    for round in 0..3u32 {
        let mut stream = {
            let mut attempt = 0;
            loop {
                let socket = tokio::net::TcpSocket::new_v4().expect("tcp socket");
                socket.set_reuseaddr(true).expect("reuseaddr");
                #[allow(deprecated)]
                if round < 2 {
                    // SO_LINGER=0：关闭时发 RST，让同一四元组可立即复用。
                    socket.set_linger(Some(Duration::ZERO)).expect("linger");
                }
                match socket.bind(local) {
                    Ok(()) => match socket.connect(remote).await {
                        Ok(stream) => break stream,
                        Err(error) => panic!("第 {round} 轮连接 {remote} 失败: {error}"),
                    },
                    Err(error) if attempt < 5 => {
                        attempt += 1;
                        eprintln!(
                            "第 {round} 轮固定源端口 {local} 暂不可用（{error}），重试 {attempt}"
                        );
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(error) => panic!("第 {round} 轮无法绑定固定源端口 {local}: {error}"),
                }
            }
        };
        let (mut accepted, peer) = listener.accept().await.expect("accept loopback");
        assert_eq!(
            peer.port(),
            local_port,
            "服务端看到的对端端口必须是固定源端口（同一五元组的前提）"
        );
        stream.write_all(b"m3-loopback").await.expect("write");
        let mut buf = [0u8; 16];
        let _ = accepted.read(&mut buf).await;
        if round == 2 {
            drop(accepted);
            let mut tail = [0u8; 1];
            let _ = stream.read(&mut tail).await;
        }
        drop(stream);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    (server_port, local_port)
}

/// 阶段 3 / M3-A：真实网络连接端到端验收——`Kernel-Network` ETW → 采集器（connid 归并、
/// 进程归因）→ 标准化 → 流水线 → WAL → SQLite。
///
/// 覆盖：真实 TCP 回环连接（固定源端口 + 固定监听端口，三次连接共享同一五元组）；
/// 同五元组多次连接不得合并（各自独立 `event_id`）；`protocol=tcp`、`connid` 落库；
/// 关闭 SEND/RECV 时 `completeness` 标记 `bytes`；载荷不含任何业务内容；
/// 进程归因自洽；停止后无遗留会话；指标用审计恒等式核对（**不断言"丢弃为零"**）。
///
/// 末尾固定了**地址/端口字节序**验收：回环连接的地址必须是 `127.0.0.1`、
/// 远端端口必须是真实监听端口。

/// 阶段 3 / M3-A：真实网络连接端到端验收——`Kernel-Network` ETW → 采集器（connid 归并、
/// 进程归因）→ 标准化 → 流水线 → WAL → SQLite。
///
/// 覆盖：真实 TCP 回环连接（固定源端口 + 固定监听端口，三次连接共享同一五元组）；
/// 同五元组多次连接不得合并（各自独立 `event_id`）；`protocol=tcp`、`connid` 落库；
/// 关闭 SEND/RECV 时 `completeness` 标记 `bytes`；载荷不含任何业务内容；
/// 进程归因自洽；停止后无遗留会话；指标用审计恒等式核对（**不断言"丢弃为零"**）。
///
/// 末尾固定了**地址/端口字节序**验收：回环连接的地址必须是 `127.0.0.1`、
/// 远端端口必须是真实监听端口。
#[tokio::test]
async fn real_network_connections_reach_wal_sqlite_with_distinct_event_ids() {
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use aegirn_collector_core::{
        NetworkEventNormalizer, NetworkPipelineEventSink, PipelineEventSink,
        ProcessEventNormalizer,
    };
    use aegirn_collector_windows::{WindowsNetworkCollector, WindowsProcessCollector};
    use aegirn_event_model::NetworkPayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

    /// 通过既有仓储查询到的网络事件（摘要 + 详情载荷 + 原始 JSON）。
    #[derive(Debug)]
    struct Captured {
        event_id: String,
        event_type: String,
        instance_id: Option<uuid::Uuid>,
        payload: NetworkPayload,
        json: serde_json::Value,
    }

    /// 只读本测试进程产生的网络事件（按载荷 PID 收敛）。
    ///
    /// 不用地址/端口做 SQL 过滤：整机 Kernel-Network 是系统范围的，且地址/端口字节序
    /// 另有缺陷；端口匹配放在内存里做（见 `recorded_port_matches`）。
    async fn load_rows(db: &Database, device: DeviceId, pid: u32) -> Vec<Captured> {
        let end = Utc::now();
        let window = EventWindow {
            start: end - chrono::Duration::hours(1),
            end,
            event_type: Some(EventType::Network),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: Some(pid),
            process_action: None,
            file: Default::default(),
            order: EventOrder::Asc,
            limit: 100,
            after: None,
        };
        let filter = NetworkEventFilter {
            protocol: Some("tcp".to_string()),
            ..Default::default()
        };
        let summaries =
            match aegirn_storage::EventRepository::page_with_network(db, &window, &filter).await {
                Ok(summaries) => summaries,
                Err(error) => {
                    eprintln!("网络事件查询失败（code={}）: {error}", error.code());
                    return Vec::new();
                }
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
            let Ok(payload) = serde_json::from_value::<NetworkPayload>(json.0.clone()) else {
                continue;
            };
            rows.push(Captured {
                event_id: summary.event_id.clone(),
                event_type: summary.event_type.clone(),
                instance_id: summary.process_instance_id.uuid(),
                payload,
                json: json.0,
            });
        }
        rows
    }

    /// 轮询等待本进程至少 `wants` 条本次五元组的断开事件。
    ///
    /// 同一进程内所有测试共用 PID 且并行执行，因此必须再按端口收敛，
    /// 否则会把别的用例的连接算进来。
    async fn wait_for_lifecycle_rows(
        db: &Database,
        device: DeviceId,
        pid: u32,
        server_port: u16,
        local_port: u16,
        wants: usize,
    ) -> Vec<Captured> {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let rows = load_rows(db, device, pid).await;
            let counted = rows
                .iter()
                .filter(|row| {
                    row.payload.state == "closed"
                        && recorded_port_matches(row.payload.local_port, local_port)
                        && recorded_port_matches(row.payload.remote_port, server_port)
                })
                .count();
            if counted >= wants {
                return rows;
            }
            if std::time::Instant::now() > deadline {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    // 唯一会话名：避免与正在运行的 Windows 服务（AEGIRN-NetworkCollector）抢同名会话。
    config.collector.session_name = format!("AEGIRN-NetProcInt-{}", std::process::id());
    config.network_collector.session_name = format!("AEGIRN-NetInt-{}", std::process::id());
    config.network_collector.enabled = true;
    // 保持默认：不订阅高频 TCP SEND/RECV（占事件量 ~88%）。
    config.network_collector.include_send_recv = false;

    let db = Database::connect_sqlite(&temp.path().join("events.db"), 5_000)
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

    // 进程采集器提供实例追踪表，网络事件据此归因（不是只记 PID）。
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

    let network_intake = monitor
        .intake(CollectorLane::Network)
        .expect("network lane intake");
    let net_sink = Arc::new(NetworkPipelineEventSink::with_intake(
        network_intake,
        NetworkEventNormalizer::new(device),
    ));
    let mut network = WindowsNetworkCollector::new(
        config.network_collector.clone(),
        net_sink,
        Some(process_collector.tracker()),
    );
    if let Err(error) = network.start_with_device(device).await {
        eprintln!(
            "SKIP: network ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        process_collector.stop_collector().await.unwrap();
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    let status = network.status();
    assert!(
        aegirn_collector_windows::session_exists_named(&config.network_collector.session_name),
        "网络 ETW 会话应处于活动状态"
    );
    assert!(status.session_active, "{status:?}");
    assert!(status.provider_enabled, "{status:?}");
    assert!(status.process_tracking, "必须共享进程实例追踪表");
    assert!(!status.include_send_recv, "默认不得订阅高频 SEND/RECV");

    // 1) 真实 TCP 回环：三次连接共享同一五元组。
    let (server_port, local_port) = loopback_three_rounds().await;

    // 2) 三次连接必须各留一条独立记录（同五元组不得合并）。
    //
    //    实测事实（本机，默认配置）：解码层把「方向」当成「是否 SEND/RECV」，
    //    `include_send_recv=false` 时 CONNECT(12)/ACCEPT(15) 一起被抑制，库中只有
    //    DISCONNECT(13)。连接建立缺失由
    //    `real_network_default_config_must_capture_connect_events` 单独固定为失败用例。
    let pid = std::process::id();
    let rows =
        wait_for_lifecycle_rows(&db, device, pid, server_port, local_port, 3).await;
    let closed: Vec<&Captured> = rows
        .iter()
        .filter(|row| {
            row.payload.state == "closed"
                && recorded_port_matches(row.payload.local_port, local_port)
                && recorded_port_matches(row.payload.remote_port, server_port)
        })
        .collect();
    assert!(
        closed.len() >= 3,
        "本进程的三次连接必须各留下一条记录，实际 {} 条: 期望 {}:{}, 逐行={:?}, 指标={}",
        closed.len(),
        local_port,
        server_port,
        rows.iter()
            .map(|row| (
                row.payload.state.clone(),
                row.payload.local_port,
                row.payload.remote_port
            ))
            .collect::<Vec<_>>(),
        network.status().metrics.summary()
    );

    let mut ids: Vec<&str> = closed.iter().map(|row| row.event_id.as_str()).collect();
    ids.sort_unstable();
    let unique = {
        let mut copy = ids.clone();
        copy.dedup();
        copy.len()
    };
    assert!(
        unique >= 3,
        "同一五元组的三次连接必须产生 3 条不同 event_id，实际 {unique} 条: {ids:?}"
    );

    let first = (
        closed[0].payload.local_addr.clone(),
        closed[0].payload.local_port,
        closed[0].payload.remote_addr.clone(),
        closed[0].payload.remote_port,
    );
    for row in &closed {
        assert_eq!(
            (
                row.payload.local_addr.clone(),
                row.payload.local_port,
                row.payload.remote_addr.clone(),
                row.payload.remote_port
            ),
            first,
            "三次连接必须共享同一五元组: {row:?}"
        );
        assert_eq!(row.event_type, "network", "事件类型必须是 network");
        assert_eq!(row.payload.protocol, "tcp", "协议必须是 tcp: {row:?}");
        assert_eq!(row.payload.direction, "other", "断开事件无方向语义: {row:?}");
        assert_eq!(row.payload.pid, Some(pid), "PID 必须是真实发起进程: {row:?}");
    }

    // connid 必须被采集并落到载荷元数据里。该字段现为稳定连接 ID
    // （`<epoch:x>-<connid>[-<generation>]`），未归并时回退为内核 connid 十进制串。
    let collector_meta = closed[0].payload.collector.as_ref().expect("采集器元数据");
    assert_eq!(collector_meta.provider, "Microsoft-Windows-Kernel-Network");
    let conn_id = collector_meta.conn_id.as_deref().expect("connid 必须存在");
    assert!(
        is_real_conn_id(conn_id),
        "connid 必须是真实连接标识（稳定 ID 或内核 connid）: {conn_id}"
    );

    // 关闭 SEND/RECV 时不得声称知道连接字节数，必须显式标记缺失。
    for row in &closed {
        assert!(
            row.payload.completeness.contains(&"bytes".to_string()),
            "SEND/RECV 关闭时必须标记 bytes 缺失: {:?}",
            row.payload.completeness
        );
        assert_eq!(
            (row.payload.bytes_sent, row.payload.bytes_recv),
            (0, 0),
            "未订阅 SEND/RECV 时字节数必须是 0 且被标记: {row:?}"
        );
    }

    // 3) 载荷不得包含任何业务内容：只允许流级元数据字段。
    for row in &rows {
        let keys: Vec<&str> = row
            .json
            .as_object()
            .map(|object| object.keys().map(String::as_str).collect())
            .unwrap_or_default();
        for forbidden in ["payload_data", "data", "payload", "content", "bytes_payload"] {
            assert!(
                !keys.contains(&forbidden),
                "网络载荷不得包含业务内容字段 {forbidden}: {keys:?}"
            );
        }
    }

    // 4) 进程归因自洽（M2-C 口径）：有实例就不得标记缺失；未命中就必须显式标记。
    let attribution = collector_meta.attribution.as_str();
    match attribution {
        "live_instance" => {
            assert!(closed[0].instance_id.is_some(), "归因命中但缺实例 ID");
            assert!(
                !closed[0]
                    .payload
                    .completeness
                    .contains(&"process_instance".to_string()),
                "归因命中时不应标记 process_instance 缺失: {collector_meta:?}"
            );
        }
        "unmatched" | "mismatch" => {
            assert!(closed[0].instance_id.is_none(), "归因未命中却伪造实例 ID");
            assert!(
                closed[0]
                    .payload
                    .completeness
                    .contains(&"process_instance".to_string()),
                "归因未命中必须显式标记缺失: {:?}",
                closed[0].payload.completeness
            );
        }
        other => panic!("非法归因状态: {other}"),
    }
    eprintln!(
        "M3-A 网络归因: status={attribution} instance={:?} pid={:?} connid={conn_id}",
        closed[0].instance_id, closed[0].payload.pid
    );

    // 5) WAL 与批量持久化指标真实前进。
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
        "WAL 应已追加事件"
    );
    assert!(
        snapshot
            .metrics
            .batch_writer
            .as_ref()
            .is_some_and(|writer| writer.event_persisted >= 1),
        "SQLite 批量写入应已提交事件"
    );

    // 6) 采集指标：用审计恒等式核对，不断言"丢弃为零"。
    let metrics = network.status().metrics.clone();
    assert!(metrics.decoded > 0, "解码计数必须前进: {}", metrics.summary());
    assert!(metrics.submitted > 0, "投递计数必须前进: {}", metrics.summary());
    assert_eq!(metrics.events_lost, 0, "ETW 报告丢事件: {}", metrics.summary());
    assert_eq!(metrics.sink_errors, 0, "下游返回错误: {}", metrics.summary());
    assert!(
        metrics.decoded >= metrics.submitted + metrics.bridge_dropped,
        "丢弃必须计入审计而非静默消失: {}",
        metrics.summary()
    );
    eprintln!("M3-A 采集审计: {}", metrics.summary());

    // 7) 停止后不得遗留 ETW 会话。
    network.stop_collector().await.unwrap();
    assert!(
        !aegirn_collector_windows::session_exists_named(&config.network_collector.session_name),
        "停止后存在遗留网络 ETW 会话"
    );

    // 8) 【验收：地址与端口必须真实】
    //
    //    实测失败（本机 2026-12-11，真实 ETW）：`network_decode` 把 TDH 取到的
    //    UINT32 地址与 UINT16 端口按主机序直接解释（`Ipv4Addr::from(u32)` /
    //    `u16::try_from(u32)`），而提供程序字段是网络字节序，导致地址与端口整体字节翻转：
    //    127.0.0.1 → "1.0.0.127"、192.168.1.8 → "8.1.168.192"、443 → 47873、53 → 13568。
    //    下方断言固定"必须是真实值"，未修复前保持失败。
    eprintln!(
        "M3-A 五元组实观测: local={}:{} remote={}:{}（期望 127.0.0.1:{} → 127.0.0.1:{}）",
        closed[0].payload.local_addr,
        closed[0].payload.local_port,
        closed[0].payload.remote_addr,
        closed[0].payload.remote_port,
        local_port,
        server_port
    );
    assert_eq!(
        closed[0].payload.local_addr, "127.0.0.1",
        "回环连接的本地地址必须是 127.0.0.1，实际 {}（地址字节序被翻转）",
        closed[0].payload.local_addr
    );
    assert_eq!(
        closed[0].payload.remote_addr, "127.0.0.1",
        "回环连接的远端地址必须是 127.0.0.1，实际 {}（地址字节序被翻转）",
        closed[0].payload.remote_addr
    );
    assert_eq!(
        closed[0].payload.remote_port, server_port,
        "远端端口必须是真实监听端口 {server_port}，实际 {}（端口字节序被翻转）",
        closed[0].payload.remote_port
    );
    assert_eq!(
        closed[0].payload.local_port, local_port,
        "本地端口必须是固定源端口 {local_port}，实际 {}",
        closed[0].payload.local_port
    );

    process_collector.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.collector.session_name
    ));
    monitor.shutdown().await;
    db.close().await;
}

/// 阶段 3 / M3-A：**连接建立事件**必须被解码交付（显式开启 SEND/RECV，使 12/15 不被抑制）。
///
/// 硬性验收点：同一五元组（固定源端口 + 固定监听端口）的三次 TCP 回环连接必须产生
/// 3 条 `connect` 事件且 `event_id` 互不相同；`protocol=tcp`、方向为出方向；
/// 开启 SEND/RECV 后 `completeness` 不再声称 `bytes` 缺失（字节数可得）。
///
/// 说明：本用例用**真实 ETW + 真实解码/标准化**，但下游接到计数 sink 而不是 SQLite，
/// 原因有二：① 它验证的是"连接建立是否被解码"，持久化链路由
/// `real_network_connections_reach_wal_sqlite_with_distinct_event_ids` 覆盖；
/// ② 开启 SEND/RECV 会把整机 ~88% 的 TCP 事件灌进全局流水线，与并行的 M2 文件用例
/// 抢容量（实测可致其 `pipeline_dropped` 暴涨而假失败）。采集链路没有任何 mock。

/// 阶段 3 / M3-A：**连接建立事件**必须被解码交付（显式开启 SEND/RECV，使 12/15 不被抑制）。
///
/// 硬性验收点：同一五元组（固定源端口 + 固定监听端口）的三次 TCP 回环连接必须产生
/// 3 条 `connect` 事件且 `event_id` 互不相同；`protocol=tcp`、方向为出方向；
/// 开启 SEND/RECV 后 `completeness` 不再声称 `bytes` 缺失（字节数可得）。
///
/// 说明：本用例用**真实 ETW + 真实解码/标准化**，但下游接到计数 sink 而不是 SQLite，
/// 原因有二：① 它验证的是"连接建立是否被解码"，持久化链路由
/// `real_network_connections_reach_wal_sqlite_with_distinct_event_ids` 覆盖；
/// ② 开启 SEND/RECV 会把整机 ~88% 的 TCP 事件灌进全局流水线，与并行的 M2 文件用例
/// 抢容量（实测可致其 `pipeline_dropped` 暴涨而假失败）。采集链路没有任何 mock。
#[tokio::test]
async fn real_network_connect_events_are_decoded_when_send_recv_enabled() {
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use std::sync::Mutex as StdMutex;

    use aegirn_collector_core::{
        NetworkEventNormalizer, NetworkEventSink, ResolvedNetworkEvent, SubmitOutcome,
    };
    use aegirn_collector_windows::WindowsNetworkCollector;
    use aegirn_event_model::NetworkPayload;

    struct CountingSink {
        normalizer: NetworkEventNormalizer,
        rows: Arc<StdMutex<Vec<(uuid::Uuid, NetworkPayload)>>>,
    }

    #[async_trait::async_trait]
    impl NetworkEventSink for CountingSink {
        async fn submit(&self, event: ResolvedNetworkEvent) -> AEGIRNResult<SubmitOutcome> {
            // 用生产标准化器构造真实事件与载荷，只把落库换成计数。
            let unified = self.normalizer.build(&event)?;
            let payload: NetworkPayload = serde_json::from_value(unified.payload.clone())
                .map_err(|error| {
                    aegirn_app_common::AEGIRNError::Internal(format!(
                        "network payload decode failed: {error}"
                    ))
                })?;
            self.rows
                .lock()
                .unwrap()
                .push((unified.event_id, payload));
            Ok(SubmitOutcome::Accepted)
        }

        fn name(&self) -> &'static str {
            "test-counting-sink"
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.network_collector.session_name =
        format!("AEGIRN-NetConnInt-{}", std::process::id());
    config.network_collector.enabled = true;
    config.network_collector.include_send_recv = true;

    let device = DeviceId::new();
    let rows = Arc::new(StdMutex::new(Vec::new()));
    let sink = Arc::new(CountingSink {
        normalizer: NetworkEventNormalizer::new(device),
        rows: rows.clone(),
    });
    let mut network =
        WindowsNetworkCollector::new(config.network_collector.clone(), sink, None);
    if let Err(error) = network.start_with_device(device).await {
        eprintln!(
            "SKIP: network ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        return;
    }
    assert!(network.status().include_send_recv, "本用例显式订阅 SEND/RECV");

    let (server_port, local_port) = loopback_three_rounds().await;

    // 轮询等待三条 connect 事件（同进程其它测试并行，按端口收敛）。
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    let connects: Vec<(uuid::Uuid, NetworkPayload)> = loop {
        let current: Vec<(uuid::Uuid, NetworkPayload)> = rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, payload)| {
                payload.state == "connect"
                    && recorded_port_matches(payload.local_port, local_port)
                    && recorded_port_matches(payload.remote_port, server_port)
            })
            .cloned()
            .collect();
        if current.len() >= 3 || std::time::Instant::now() > deadline {
            break current;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let metrics = network.status().metrics.clone();
    eprintln!(
        "M3-A 连接建立解码观测（SEND/RECV 开启）: connect_events={} 指标={}",
        connects.len(),
        metrics.summary()
    );
    assert!(
        connects.len() >= 3,
        "三次连接必须各产生一条 connect 事件，实际 {} 条: 指标={}",
        connects.len(),
        metrics.summary()
    );

    let mut ids: Vec<uuid::Uuid> = connects.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    let unique = {
        let mut copy = ids.clone();
        copy.dedup();
        copy.len()
    };
    assert!(
        unique >= 3,
        "同一五元组的三次连接必须产生 3 条不同 event_id，实际 {unique} 条: {ids:?}"
    );

    for (_, payload) in &connects {
        assert_eq!(payload.protocol, "tcp");
        assert_eq!(payload.direction, "outbound", "连接建立是出方向");
        assert_eq!(payload.state, "connect");
        assert_eq!(
            payload.pid,
            Some(std::process::id()),
            "PID 必须是真实发起进程"
        );
        assert!(
            !payload.completeness.contains(&"bytes".to_string()),
            "开启 SEND/RECV 后字节数可得，不得再标记 bytes 缺失: {:?}",
            payload.completeness
        );
        assert!(
            payload.collector.as_ref().is_some_and(|meta| {
                meta.conn_id.as_deref().is_some_and(is_real_conn_id)
            }),
            "connid 必须是真实连接标识（稳定 ID 或内核 connid）: {payload:?}"
        );
    }
    eprintln!(
        "M3-A 连接建立五元组（记录值）: local={}:{} remote={}:{}（期望源端口 {} → 监听端口 {}）",
        connects[0].1.local_addr,
        connects[0].1.local_port,
        connects[0].1.remote_addr,
        connects[0].1.remote_port,
        local_port,
        server_port
    );

    network.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.network_collector.session_name
    ));
}

/// 阶段 3 / M3-A 回归：默认配置（`include_send_recv = false`）下**连接建立(12) 与
/// 接受(15) 必须照常采集**，只允许 SEND/RECV(10/11) 被开关抑制。
///
/// 实测失败（本机 2026-12-11，真实 ETW）：`network_decode::is_suppressed` 用「方向」
/// 判断是否为 SEND/RECV，而 `classify` 把 CONNECT(12) 归为 `Outbound`、ACCEPT(15)
/// 归为 `Inbound`，于是默认配置下连接建立事件被当作高频 I/O 丢弃并计入
/// `send_recv_skipped`——落库只剩 DISCONNECT(13)，"谁连了谁"在默认部署下不可见。
/// 同一场景在 `include_send_recv=true` 时可采到 connect 事件
/// （见 `..._keep_distinct_event_ids_when_send_recv_enabled`），说明差异只来自该判定。
///
/// 本用例把期望行为固定为失败断言：修复解码层后应转绿。

/// 阶段 3 / M3-A 回归：默认配置（`include_send_recv = false`）下**连接建立(12) 与
/// 接受(15) 必须照常采集**，只允许 SEND/RECV(10/11) 被开关抑制。
///
/// 实测失败（本机 2026-12-11，真实 ETW）：`network_decode::is_suppressed` 用「方向」
/// 判断是否为 SEND/RECV，而 `classify` 把 CONNECT(12) 归为 `Outbound`、ACCEPT(15)
/// 归为 `Inbound`，于是默认配置下连接建立事件被当作高频 I/O 丢弃并计入
/// `send_recv_skipped`——落库只剩 DISCONNECT(13)，"谁连了谁"在默认部署下不可见。
/// 同一场景在 `include_send_recv=true` 时可采到 connect 事件
/// （见 `..._keep_distinct_event_ids_when_send_recv_enabled`），说明差异只来自该判定。
///
/// 本用例把期望行为固定为失败断言：修复解码层后应转绿。
#[tokio::test]
async fn real_network_default_config_must_capture_connect_events() {
    let _gate = HOT_PATH_TEST_GATE.lock().await;
    use aegirn_collector_core::{NetworkEventNormalizer, NetworkPipelineEventSink};
    use aegirn_collector_windows::WindowsNetworkCollector;
    use aegirn_event_model::NetworkPayload;
    use aegirn_storage::repositories::{EventOrder, EventWindow, NetworkEventFilter};

    async fn connect_count(
        db: &Database,
        device: DeviceId,
        pid: u32,
        server_port: u16,
    ) -> usize {
        let end = Utc::now();
        let window = EventWindow {
            start: end - chrono::Duration::hours(1),
            end,
            event_type: Some(EventType::Network),
            severity: None,
            device_id: Some(device.as_uuid()),
            process_instance_id: None,
            event_id: None,
            payload_pid: Some(pid),
            process_action: None,
            file: Default::default(),
            order: EventOrder::Asc,
            limit: 100,
            after: None,
        };
        let filter = NetworkEventFilter {
            protocol: Some("tcp".to_string()),
            ..Default::default()
        };
        let Ok(summaries) =
            aegirn_storage::EventRepository::page_with_network(db, &window, &filter).await
        else {
            return 0;
        };
        let mut count = 0;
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
            let Ok(payload) = serde_json::from_value::<NetworkPayload>(json.0) else {
                continue;
            };
            if payload.state == "connect"
                && recorded_port_matches(payload.remote_port, server_port)
            {
                count += 1;
            }
        }
        count
    }

    let temp = tempfile::tempdir().unwrap();
    let mut config = AppConfig::default();
    config.paths.data_root = Some(temp.path().to_string_lossy().into_owned());
    config.metrics.sample_interval_ms = 250;
    config.metrics.probe_timeout_ms = 200;
    config.network_collector.session_name =
        format!("AEGIRN-NetDefaultInt-{}", std::process::id());
    config.network_collector.enabled = true;
    config.network_collector.include_send_recv = false;

    let db = Database::connect_sqlite(&temp.path().join("events.db"), 5_000)
        .await
        .unwrap();
    aegirn_storage::run_migrations(&db).await.expect("schema");
    let paths = config.resolve_storage_paths(false).unwrap();
    std::fs::create_dir_all(&paths.wal_dir).unwrap();

    let device = DeviceId::new();
    let (monitor, _snapshots) = RuntimeMonitor::start(&config, &paths, Some(db.clone()))
        .await
        .unwrap();
    let network_intake = monitor
        .intake(CollectorLane::Network)
        .expect("network lane intake");
    let net_sink = Arc::new(NetworkPipelineEventSink::with_intake(
        network_intake,
        NetworkEventNormalizer::new(device),
    ));
    let mut network =
        WindowsNetworkCollector::new(config.network_collector.clone(), net_sink, None);
    if let Err(error) = network.start_with_device(device).await {
        eprintln!(
            "SKIP: network ETW capture unavailable in this session ({}: {})",
            error.code(),
            error
        );
        monitor.shutdown().await;
        db.close().await;
        return;
    }
    assert!(!network.status().include_send_recv, "默认配置不得订阅 SEND/RECV");

    let (server_port, _local_port) = loopback_three_rounds().await;

    let pid = std::process::id();
    // 该用例期望的是"必须存在"的事件：轮询上限压到 4 秒足够（实测 0 条即判定），
    // 缩短窗口可减少本会话对并行 M2 用例的整机负载干扰。
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let observed = loop {
        let current = connect_count(&db, device, pid, server_port).await;
        if current >= 3 || std::time::Instant::now() > deadline {
            break current;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let metrics = network.status().metrics.clone();
    eprintln!(
        "M3-A 默认配置连接建立观测: connect_rows={observed} 指标={}",
        metrics.summary()
    );
    assert!(
        observed >= 3,
        "默认配置下三次连接必须采集到 3 条 connect 事件，实际 {observed} 条。\
         CONNECT(12)/ACCEPT(15) 被当成 SEND/RECV 抑制（send_recv_skipped={}，decoded={}），\
         落库只剩 DISCONNECT。指标: {}",
        metrics.send_recv_skipped,
        metrics.decoded,
        metrics.summary()
    );

    network.stop_collector().await.unwrap();
    assert!(!aegirn_collector_windows::session_exists_named(
        &config.network_collector.session_name
    ));
    monitor.shutdown().await;
    db.close().await;
}
