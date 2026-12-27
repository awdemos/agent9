use crate::bridge::Bridge;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::sync::Arc;
use tokio::runtime::Handle;

/// Runs the newline-delimited JSON-RPC 2.0 MCP stdio loop synchronously on the
/// current thread, using `handle` to drive async broker calls.
pub fn serve_stdio<R: BufRead, W: Write>(
    bridge: Arc<Bridge>,
    reader: R,
    mut writer: W,
    handle: &Handle,
) -> std::io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(err) => {
                write_msg(
                    &mut writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {"code": -32700, "message": format!("parse error: {err}")}
                    }),
                )?;
                continue;
            }
        };
        if let Some(resp) = process_message(&bridge, &req, handle) {
            write_msg(&mut writer, &resp)?;
        }
    }
    Ok(())
}

/// Sync wrapper around `process_message_async` for the stdio loop thread.
pub fn process_message(bridge: &Arc<Bridge>, req: &Value, handle: &Handle) -> Option<Value> {
    handle.block_on(process_message_async(bridge, req))
}

/// Handles a single decoded JSON-RPC value; returns `None` for notifications.
pub async fn process_message_async(bridge: &Arc<Bridge>, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => {
            let proto = req
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            json!({
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "agent9-mcp-bridge", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        "ping" => json!({}),
        "tools/list" => bridge.list_tools(),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let key = params
                .get("_meta")
                .and_then(|m| m.get("idempotencyKey"))
                .and_then(Value::as_str)
                .or_else(|| params.get("idempotency_key").and_then(Value::as_str))
                .map(str::to_owned);
            bridge.call_tool_with_key(name, args, key).await
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method not found: {method}")}
            }));
        }
    };

    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn write_msg<W: Write>(w: &mut W, value: &Value) -> std::io::Result<()> {
    let line = serde_json::to_string(value)?;
    w.write_all(line.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()
}
