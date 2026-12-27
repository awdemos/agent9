use crate::bridge::Bridge;
use crate::mcp::process_message_async;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEADER_BYTES: usize = 65_536;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

pub fn validate_loopback_bind(addr: SocketAddr) -> Result<(), String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "HTTP MCP bridge must bind a loopback address, got {addr}"
        ));
    }
    Ok(())
}

pub async fn serve_http(bridge: Arc<Bridge>, listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            drop(stream);
            continue;
        }
        let bridge = bridge.clone();
        tokio::spawn(async move {
            let _ = handle_connection(bridge, stream).await;
        });
    }
}

async fn handle_connection(bridge: Arc<Bridge>, stream: TcpStream) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    loop {
        let header_block = match tokio::time::timeout(
            Duration::from_secs(120),
            read_headers(&mut reader),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => return Ok(()),
        };
        let Some(raw_headers) = header_block else {
            return Ok(());
        };
        let (method, path, keep_alive, content_length, auth_header) = match parse_request_head(&raw_headers) {
            Ok(parsed) => parsed,
            Err(msg) => {
                write_response(&mut write_half, 400, "Bad Request", None, msg.as_bytes(), false)
                    .await?;
                return Ok(());
            }
        };
        if content_length > MAX_BODY_BYTES {
            write_response(&mut write_half, 413, "Payload Too Large", None, b"body too large", false)
                .await?;
            return Ok(());
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).await?;
        }

        if method == "OPTIONS" {
            write_response(&mut write_half, 204, "No Content", None, &[], keep_alive).await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        if method == "GET" && (path == "/health" || path == "/healthz") {
            let payload = json!({"status": "ok", "persistent": bridge.is_persistent()}).to_string();
            write_response(
                &mut write_half,
                200,
                "OK",
                Some("application/json"),
                payload.as_bytes(),
                keep_alive,
            )
            .await?;
        } else if method == "GET" && (path == "/mcp" || path == "/") {
            write_response(
                &mut write_half,
                405,
                "Method Not Allowed",
                Some("application/json"),
                br#"{"error":"stateless server; use POST"}"#,
                keep_alive,
            )
            .await?;
        } else if method != "POST" || (path != "/mcp" && path != "/" && path != "/health") {
            write_response(&mut write_half, 404, "Not Found", None, b"not found", keep_alive).await?;
        } else if !bearer_authorized(&bridge, auth_header.as_deref()) {
            write_response(
                &mut write_half,
                401,
                "Unauthorized",
                Some("application/json"),
                br#"{"error":"unauthorized: bearer token required"}"#,
                keep_alive,
            )
            .await?;
        } else {
            match handle_json_rpc(&bridge, &body).await {
                Ok(Some(payload)) => {
                    write_response(
                        &mut write_half,
                        200,
                        "OK",
                        Some("application/json"),
                        payload.as_bytes(),
                        keep_alive,
                    )
                    .await?;
                }
                Ok(None) => {
                    write_response(&mut write_half, 202, "Accepted", None, &[], keep_alive).await?;
                }
                Err(resp_body) => {
                    write_response(
                        &mut write_half,
                        400,
                        "Bad Request",
                        Some("application/json"),
                        resp_body.as_bytes(),
                        keep_alive,
                    )
                    .await?;
                }
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}

async fn read_headers<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<Option<String>> {
    let mut buf = String::new();
    let mut total = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        total += n;
        if total > MAX_HEADER_BYTES {
            return Ok(None);
        }
        let done = line == "\r\n" || line == "\n";
        buf.push_str(&line);
        if done {
            return Ok(Some(buf));
        }
    }
}

async fn handle_json_rpc(bridge: &Arc<Bridge>, body: &[u8]) -> Result<Option<String>, String> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}}).to_string())?;
    if let Some(items) = value.as_array() {
        if items.is_empty() {
            return Err(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "empty batch"}}).to_string());
        }
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if let Some(resp) = process_message_async(bridge, item).await {
                out.push(resp);
            }
        }
        if out.is_empty() {
            Ok(None)
        } else {
            serde_json::to_string(&out).map(Some).map_err(|e| e.to_string())
        }
    } else {
        match process_message_async(bridge, &value).await {
            Some(resp) => serde_json::to_string(&resp).map(Some).map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }
}

fn bearer_authorized(bridge: &Bridge, auth_header: Option<&str>) -> bool {
    let Some(token) = bridge.http_auth_token() else {
        return true;
    };
    let expected = format!("Bearer {token}");
    let given = auth_header.unwrap_or("");
    if expected.len() != given.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.as_bytes().iter().zip(given.as_bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn parse_request_head(raw: &str) -> Result<(String, String, bool, usize, Option<String>), String> {
    let mut lines = raw.split('\n').map(|l| l.trim_end_matches('\r'));
    let request_line = lines.next().ok_or_else(|| "empty request".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| "missing method".to_string())?.to_string();
    let path = parts.next().ok_or_else(|| "missing path".to_string())?.to_string();
    let http_version = parts.next().unwrap_or("HTTP/1.1");
    let mut keep_alive = http_version == "HTTP/1.1";
    let mut content_length = 0usize;
    let mut auth_header: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name_lc = name.trim().to_ascii_lowercase();
            let val = val.trim();
            if name_lc == "authorization" {
                auth_header = Some(val.to_string());
            } else if name_lc == "content-length" {
                content_length = val.parse().map_err(|_| "invalid Content-Length".to_string())?;
            } else if name_lc == "connection" {
                for tok in val.split(',').map(|t| t.trim().to_ascii_lowercase()) {
                    if tok == "close" {
                        keep_alive = false;
                    } else if tok == "keep-alive" {
                        keep_alive = true;
                    }
                }
            }
        }
    }
    Ok((method, path, keep_alive, content_length, auth_header))
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    code: u16,
    reason: &str,
    content_type: Option<&str>,
    body: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    let ct = content_type.unwrap_or("text/plain");
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let auth_hdr = if code == 401 { "WWW-Authenticate: Bearer\r\n" } else { "" };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}{auth_hdr}\r\nConnection: {conn}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        w.write_all(body).await?;
    }
    w.flush().await
}
