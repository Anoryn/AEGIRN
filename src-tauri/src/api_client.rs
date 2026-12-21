//! 桌面端访问本机管理 API 的极简 HTTP 客户端（仅 std + serde_json）。
//!
//! 用于托盘状态轮询、暂停/恢复防护、告警通知轮询等后台任务。与
//! `backend_manager` 一致：只连接 `127.0.0.1:8787`，令牌只放 Authorization 头，
//! 不写日志、不落盘。

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub status: u16,
    pub json: Option<serde_json::Value>,
}

/// 发起一次本机 API 请求。网络失败返回 `None`（调用方按离线处理）。
pub fn request_json(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Option<ApiResponse> {
    let payload = body.map(|value| value.to_string()).unwrap_or_default();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;

    let authorization = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {token}\r\n")
    };
    let content_headers = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
    } else {
        String::new()
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\n{authorization}{content_headers}Connection: close\r\n\r\n{payload}"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= MAX_BODY_BYTES {
                    break;
                }
            }
            // 读超时/中断：若已收到完整头部则按已有数据解析，否则视为失败。
            Err(_) => break,
        }
    }
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Option<ApiResponse> {
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let chunked = head
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("transfer-encoding:") && line.to_ascii_lowercase().contains("chunked"));
    let body_bytes = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    let json = if body.is_empty() {
        None
    } else {
        serde_json::from_slice::<serde_json::Value>(&body).ok()
    };
    Some(ApiResponse { status, json })
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&data[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

/// 读取本机 API 令牌与端口（与 `BackendManager` 单例状态一致）。
pub fn token_of(manager: &crate::backend_manager::BackendManager) -> (u16, String) {
    (crate::backend_manager::DEFAULT_API_PORT, manager.token().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_response_with_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.json.unwrap()["ok"], true);
    }

    #[test]
    fn decodes_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n";
        let response = parse_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.json.unwrap()["a"], 1);
    }

    #[test]
    fn missing_status_line_returns_none() {
        assert!(parse_response(b"garbage").is_none());
    }
}
