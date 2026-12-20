//! Minimal mock MCP server for tests: newline-delimited JSON-RPC 2.0 over
//! stdio. Exposes one tool, `add`, that sums two numbers, and one tool,
//! `fail`, that always returns isError.

use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let is_request = msg.get("id").is_some();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            continue;
        };
        if !is_request {
            continue; // notifications
        }
        let id = msg.get("id").cloned().unwrap();
        // A tool whose name forces the mock to stay silent after the request
        // was dispatched, so tests can witness post-dispatch timeout
        // classification without waiting for the real 30 s timeout.
        if method == "tools/call"
            && msg
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                == Some("hang")
        {
            continue;
        }
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp", "version": "0.1.0"}
            }),
            "tools/list" => json!({"tools": [
                {
                    "name": "add",
                    "description": "Sum two integers.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "a": {"type": "integer"},
                            "b": {"type": "integer"}
                        },
                        "required": ["a", "b"]
                    }
                },
                {
                    "name": "fail",
                    "description": "Always fails.",
                    "inputSchema": {"type": "object"}
                },
                {
                    "name": "hang",
                    "description": "Never answers; witnesses timeout classification.",
                    "inputSchema": {"type": "object"}
                }
            ]}),
            "tools/call" => {
                let name = msg
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let args = msg
                    .get("params")
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or(Value::Null);
                match name {
                    "add" => {
                        let a = args.get("a").and_then(Value::as_i64).unwrap_or(0);
                        let b = args.get("b").and_then(Value::as_i64).unwrap_or(0);
                        json!({"content": [{"type": "text", "text": (a + b).to_string()}]})
                    }
                    "fail" => json!({
                        "content": [{"type": "text", "text": "deliberate failure"}],
                        "isError": true
                    }),
                    other => {
                        json!({"error": {"code": -32601, "message": format!("unknown tool {other}")}})
                    }
                }
            }
            _ => json!({"error": {"code": -32601, "message": format!("unknown method {method}")}}),
        };
        let resp = if result.get("error").is_some() {
            json!({"jsonrpc": "2.0", "id": id, "error": result.get("error")})
        } else {
            json!({"jsonrpc": "2.0", "id": id, "result": result})
        };
        writeln!(out, "{resp}").expect("stdout write");
        out.flush().expect("stdout flush");
    }
}
