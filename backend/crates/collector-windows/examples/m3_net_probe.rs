//! 阶段 3 / M3 可行性探针：`Microsoft-Windows-Kernel-Network` ETW 提供程序实测。
//!
//! 目的：在写任何生产代码之前，用本机真实事件确定
//! 提供程序 GUID、关键字、事件 ID、属性名与 TDH IN 类型，
//! 以及本地/远端地址与端口、PID、方向、协议字段是否可得。
//!
//! 受控触发：仅在本机 127.0.0.1 上监听/连接/回环 UDP，不抓包、不解密、不阻断。
//!
//! 运行：`cargo run -p aegirn-collector-windows --example m3_net_probe`
//! 前置：管理员或 LocalSystem（内核提供程序）。

use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    TRACE_EVENT_INFO, WNODE_FLAG_TRACED_GUID,
};

/// `Microsoft-Windows-Kernel-Network` 提供程序 GUID（wevtutil gp 实测）。
const KERNEL_NETWORK_PROVIDER: u128 = 0x7DD4_2A49_5329_4832_8DFD_43D979153A88;

// wevtutil gp Microsoft-Windows-Kernel-Network /gm:true 实测关键字：
// KERNEL_NETWORK_KEYWORD_IPV4 = 0x10，KERNEL_NETWORK_KEYWORD_IPV6 = 0x20。
// 事件实际 keyword 还带 0x8000000000000000 高位（manifest 未列出），故用全掩码订阅。

// TDH 输入类型（TDH_IN_TYPE）。
const IN_UNICODESTRING: u16 = 1;
const IN_ANSISTRING: u16 = 2;
const IN_INT8: u16 = 3;
const IN_UINT8: u16 = 4;
const IN_INT16: u16 = 5;
const IN_UINT16: u16 = 6;
const IN_INT32: u16 = 7;
const IN_UINT32: u16 = 8;
const IN_INT64: u16 = 9;
const IN_UINT64: u16 = 10;
const IN_REAL32: u16 = 11;
const IN_REAL64: u16 = 12;
const IN_BOOL: u16 = 13;
const IN_BINARY: u16 = 14;
const IN_GUID: u16 = 15;
const IN_POINTER: u16 = 16;
const IN_FILETIME: u16 = 17;
const IN_SYSTEMTIME: u16 = 18;
const IN_SID: u16 = 19;
const IN_HEXINT32: u16 = 20;
const IN_HEXINT64: u16 = 21;

const EVENT_ID_SLOTS: usize = 65536;

struct Ctx {
    /// 全部事件的 ID 直方图（评估事件量/背压）。
    counts: Vec<AtomicU32>,
    /// 本进程事件的 ID 直方图。
    focus_counts: Vec<AtomicU32>,
    /// 每个 ID 是否已打印过属性名/类型清单。
    schema_printed: Vec<AtomicBool>,
    /// 每个 ID 已打印的值样本数。
    sample_counts: Vec<AtomicU32>,
    focus_pid: u32,
    total: AtomicU64,
    printed: AtomicU32,
}

impl Ctx {
    fn new(focus_pid: u32) -> Arc<Self> {
        Arc::new(Self {
            counts: (0..EVENT_ID_SLOTS).map(|_| AtomicU32::new(0)).collect(),
            focus_counts: (0..EVENT_ID_SLOTS).map(|_| AtomicU32::new(0)).collect(),
            schema_printed: (0..EVENT_ID_SLOTS).map(|_| AtomicBool::new(false)).collect(),
            sample_counts: (0..EVENT_ID_SLOTS).map(|_| AtomicU32::new(0)).collect(),
            focus_pid,
            total: AtomicU64::new(0),
            printed: AtomicU32::new(0),
        })
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let ctx = (*record).UserContext as *const Ctx;
    if ctx.is_null() {
        return;
    }
    let ctx = &*ctx;
    let record = &*record;
    let id = record.EventHeader.EventDescriptor.Id as usize;
    if id >= EVENT_ID_SLOTS {
        return;
    }
    ctx.total.fetch_add(1, Ordering::Relaxed);
    ctx.counts[id].fetch_add(1, Ordering::Relaxed);

    let focus = ctx.focus_pid == 0 || record.EventHeader.ProcessId == ctx.focus_pid;
    if !focus {
        return;
    }
    ctx.focus_counts[id].fetch_add(1, Ordering::Relaxed);

    let first_schema = !ctx.schema_printed[id].swap(true, Ordering::Relaxed);
    let sample = ctx.sample_counts[id].fetch_add(1, Ordering::Relaxed) < 3;
    let budget = ctx.printed.fetch_add(1, Ordering::Relaxed) < 400;
    if budget && (first_schema || sample) {
        print_event(record, first_schema);
    }
}

unsafe fn print_event(record: &EVENT_RECORD, schema_only: bool) {
    let header = &record.EventHeader;
    println!(
        "\n=== id={} version={} opcode={} level={} task={} keyword=0x{:016x} pid={} tid={} provider={} ===",
        header.EventDescriptor.Id,
        header.EventDescriptor.Version,
        header.EventDescriptor.Opcode,
        header.EventDescriptor.Level,
        header.EventDescriptor.Task,
        header.EventDescriptor.Keyword,
        header.ProcessId,
        header.ThreadId,
        format_guid(&header.ProviderId),
    );

    let mut size = 0u32;
    let code = TdhGetEventInformation(record, 0, ptr::null(), ptr::null_mut(), &mut size);
    if code != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        println!("  <no TDH schema> code={code}");
        return;
    }
    let words = (size as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let mut size = (words * 8) as u32;
    let info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if TdhGetEventInformation(record, 0, ptr::null(), info, &mut size) != ERROR_SUCCESS {
        println!("  <TDH information failed>");
        return;
    }
    let count = (*info).PropertyCount as usize;
    let base = buffer.as_ptr() as *const u8;
    let array = (*info).EventPropertyInfoArray.as_ptr();
    for index in 0..count {
        let property = &*array.add(index);
        let offset = property.NameOffset as usize;
        if offset == 0 {
            continue;
        }
        let name = read_utf16_at(base, offset).unwrap_or_else(|| "<unnamed>".to_string());
        let in_type = property.Anonymous1.nonStructType.InType;
        if schema_only {
            println!("  [{index}] {name}:T{in_type}");
        } else {
            let value = property_value(record, &name, in_type);
            println!("  [{index}] {name}:T{in_type} = {value}");
        }
    }
}

unsafe fn property_value(record: &EVENT_RECORD, name: &str, in_type: u16) -> String {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: 0,
        Reserved: 0,
    };
    let mut size = 0u32;
    if TdhGetPropertySize(record, 0, ptr::null(), 1, &descriptor, &mut size) != ERROR_SUCCESS
        || size == 0
    {
        return "<size failed>".to_string();
    }
    let words = (size as usize).div_ceil(4).max(1);
    let mut buffer = vec![0u32; words];
    if TdhGetProperty(
        record,
        0,
        ptr::null(),
        1,
        &descriptor,
        size,
        buffer.as_mut_ptr() as *mut u8,
    ) != ERROR_SUCCESS
    {
        return "<read failed>".to_string();
    }
    let bytes: &[u8] = std::slice::from_raw_parts(buffer.as_ptr() as *const u8, size as usize);
    match in_type {
        IN_UNICODESTRING => utf16(bytes),
        IN_ANSISTRING => {
            use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
            let n = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            if n == 0 {
                return String::new();
            }
            let needed = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), n as i32, ptr::null_mut(), 0);
            if needed <= 0 {
                return String::new();
            }
            let mut out = vec![0u16; needed as usize];
            let written = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), n as i32, out.as_mut_ptr(), needed);
            String::from_utf16_lossy(&out[..written.max(0) as usize])
        }
        IN_UINT16 if bytes.len() >= 2 => {
            let v = u16::from_le_bytes([bytes[0], bytes[1]]);
            format!("{v} (0x{v:x})")
        }
        IN_INT16 if bytes.len() >= 2 => {
            format!("{}", i16::from_le_bytes([bytes[0], bytes[1]]))
        }
        IN_UINT8 | IN_INT8 if !bytes.is_empty() => format!("{}", bytes[0]),
        IN_UINT32 | IN_HEXINT32 if bytes.len() >= 4 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if name.contains("addr") || name.contains("Addr") {
                format!("{v} ({})", ipv4(v))
            } else {
                format!("{v} (0x{v:x})")
            }
        }
        IN_INT32 if bytes.len() >= 4 => {
            format!("{}", i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        IN_UINT64 | IN_POINTER | IN_HEXINT64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            let v = u64::from_le_bytes(raw);
            format!("{v} (0x{v:x})")
        }
        IN_INT64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("{}", i64::from_le_bytes(raw))
        }
        IN_FILETIME if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("filetime={}", u64::from_le_bytes(raw))
        }
        IN_BOOL if !bytes.is_empty() => format!("{}", bytes[0] != 0),
        IN_REAL32 if bytes.len() >= 4 => {
            format!("{}", f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        IN_REAL64 if bytes.len() >= 8 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[..8]);
            format!("{}", f64::from_le_bytes(raw))
        }
        IN_BINARY | IN_SID | IN_GUID | IN_SYSTEMTIME => {
            let mut text = String::new();
            for b in bytes.iter().take(32) {
                text.push_str(&format!("{b:02x}"));
            }
            format!("hex[{size}]={text}")
        }
        _ => format!("<type {in_type}, {} bytes>", bytes.len()),
    }
}

fn ipv4(v: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        v & 0xff,
        (v >> 8) & 0xff,
        (v >> 16) & 0xff,
        (v >> 24) & 0xff
    )
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

unsafe fn read_utf16_at(base: *const u8, offset: usize) -> Option<String> {
    let raw = base.add(offset) as *const u16;
    let mut len = 0usize;
    while len < 512 && *raw.add(len) != 0 {
        len += 1;
    }
    (len > 0).then(|| String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
}

fn format_guid(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

struct Properties {
    buffer: Vec<u64>,
}

impl Properties {
    fn new(name: &[u16]) -> Self {
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let total = size + name.len() * 2;
        let words = total.div_ceil(8).max(1);
        let mut buffer = vec![0u64; words];
        unsafe {
            let properties = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*properties).Wnode.BufferSize = total as u32;
            (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*properties).Wnode.ClientContext = 2;
            (*properties).BufferSize = 128;
            (*properties).MinimumBuffers = 64;
            (*properties).MaximumBuffers = 256;
            (*properties).FlushTimer = 1;
            (*properties).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*properties).LoggerNameOffset = size as u32;
            let destination = (buffer.as_mut_ptr() as *mut u8).add(size) as *mut u16;
            for (index, unit) in name.iter().enumerate() {
                *destination.add(index) = *unit;
            }
        }
        Self { buffer }
    }

    fn as_mut(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    let session_name = format!("AEGIRN-M3NetProbe-{}", std::process::id());
    let name = wide(&session_name);
    let context = Ctx::new(std::process::id());

    unsafe {
        let mut properties = Properties::new(&name);
        let mut session = CONTROLTRACE_HANDLE { Value: 0 };
        let mut code = StartTraceW(&mut session, name.as_ptr(), properties.as_mut());
        if code == ERROR_ALREADY_EXISTS {
            let mut stop = Properties::new(&name);
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name.as_ptr(),
                stop.as_mut(),
                EVENT_TRACE_CONTROL_STOP,
            );
            let mut retry = Properties::new(&name);
            code = StartTraceW(&mut session, name.as_ptr(), retry.as_mut());
        }
        if code != ERROR_SUCCESS {
            eprintln!("StartTraceW failed: code {code} (需要管理员并启用 SeSystemProfilePrivilege)");
            std::process::exit(2);
        }

        let provider = GUID::from_u128(KERNEL_NETWORK_PROVIDER);
        // 默认全掩码订阅，确保捕获 manifest 未列出的高位 keyword 事件；
        // 可用 AEGIRN_M3_KEYWORDS=<hex> 覆盖以实测最小关键字掩码。
        let keywords = match std::env::var("AEGIRN_M3_KEYWORDS") {
            Ok(text) => u64::from_str_radix(text.trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| panic!("invalid AEGIRN_M3_KEYWORDS: {text}")),
            Err(_) => u64::MAX,
        };
        let enable_code = EnableTraceEx2(
            session,
            &provider,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            5, // TRACE_LEVEL_VERBOSE
            keywords,
            0,
            0,
            ptr::null(),
        );
        println!("session={session_name} provider={} keywords=0x{keywords:x} enable_code={enable_code}", format_guid(&provider));

        let mut logfile = Box::new(std::mem::zeroed::<EVENT_TRACE_LOGFILEW>());
        logfile.LoggerName = name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Context = Arc::as_ptr(&context) as *mut c_void;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        let trace = OpenTraceW(&mut *logfile);
        if trace.Value == u64::MAX {
            eprintln!("OpenTraceW failed");
            std::process::exit(3);
        }

        let consumer = std::thread::spawn(move || {
            let handles = [trace];
            ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null())
        });

        std::thread::sleep(std::time::Duration::from_millis(500));
        println!("\n>>> MARK controlled-loopback-start");
        trigger_loopback();
        println!(">>> MARK controlled-loopback-end");
        std::thread::sleep(std::time::Duration::from_millis(2500));

        CloseTrace(trace);
        let mut stop = Properties::new(&name);
        let stop_code = ControlTraceW(
            session,
            name.as_ptr(),
            stop.as_mut(),
            EVENT_TRACE_CONTROL_STOP,
        );
        let _ = consumer.join();
        let stats = &*stop.as_mut();
        println!("\nstop_code={stop_code} events_total={} events_lost={} rt_buffers_lost={}",
            context.total.load(Ordering::Relaxed),
            stats.EventsLost,
            stats.RealTimeBuffersLost,
        );

        println!("\n--- event id histogram (all processes) ---");
        let mut top: Vec<(usize, u32)> = context
            .counts
            .iter()
            .enumerate()
            .filter_map(|(id, c)| {
                let v = c.load(Ordering::Relaxed);
                (v > 0).then_some((id, v))
            })
            .collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (id, count) in top.iter().take(40) {
            println!("  id={id} count={count}");
        }
        println!("  distinct_ids={}", top.len());

        println!("\n--- event id histogram (pid={}) ---", std::process::id());
        for (id, count) in context.focus_counts.iter().enumerate() {
            let v = count.load(Ordering::Relaxed);
            if v > 0 {
                println!("  id={id} count={v}");
            }
        }
    }
}

/// 受控回环网络操作：仅 127.0.0.1，短时、少量，不访问外部网络。
fn trigger_loopback() {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("TcpListener::bind failed: {e}");
            return;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    println!(">>> MARK tcp-listen 127.0.0.1:{port}");

    for round in 0..3 {
        println!(">>> MARK tcp-round-{round}");
        let connector = std::thread::spawn(move || {
            let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("connect failed: {e}");
                    return;
                }
            };
            let _ = stream.write_all(format!("aegirn-m3-{round}").as_bytes());
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });
        if let Ok((mut accepted, addr)) = listener.accept() {
            println!(">>> MARK tcp-accept from {addr}");
            let mut buf = [0u8; 64];
            let _ = accepted.read(&mut buf);
            let _ = accepted.write_all(b"pong");
            let _ = accepted.shutdown(std::net::Shutdown::Both);
        }
        let _ = connector.join();
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    drop(listener);
    println!(">>> MARK tcp-closed");

    println!(">>> MARK udp-loopback");
    if let Ok(sender) = UdpSocket::bind("127.0.0.1:0") {
        if let Ok(receiver) = UdpSocket::bind("127.0.0.1:0") {
            let target = receiver.local_addr().unwrap();
            let _ = sender.send_to(b"aegirn-m3-udp", target);
            let mut buf = [0u8; 64];
            let _ = receiver.recv_from(&mut buf);
        }
    }
    println!(">>> MARK udp-closed");
}
