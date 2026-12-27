use agent9_pilot::bridge::Bridge;
use agent9_pilot::config::{
    BridgeConfig, BridgeGrantLimits, HostConfig, HostTool, RemoteToolEntry,
};
use agent9_pilot::{host, mcp, read_key_file};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn scratch_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("agent9-pilot-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn script_path() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools/spark_tool.py")
        .to_string_lossy()
        .into_owned()
}

fn python_bin() -> String {
    if PathBuf::from("/usr/bin/python3").exists() {
        "/usr/bin/python3".into()
    } else {
        "python3".into()
    }
}

fn host_config(dir: &std::path::Path, key_note: &str) -> HostConfig {
    let _ = key_note;
    HostConfig {
        bind_addr: "127.0.0.1".into(),
        identity: "fedora-broker".into(),
        root: dir.to_path_buf(),
        extra_identities: vec![],
        tools: vec![
            HostTool {
                name: "info".into(),
                capability_id: Some(101),
                port: 0,
                program: python_bin(),
                base_args: vec![script_path(), "info".into()],
                env_allow: vec!["PATH".into()],
                timeout_secs: 10,
                max_output_bytes: 32768,
                landlock: true,
                extra_ro_paths: vec![],
                extra_rw_paths: vec![],
                require_idempotency_key: false,
                network_policy: "none".into(),
                allowed_tcp_ports: vec![],
                max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
                max_file_bytes: Some(64 * 1024 * 1024),
            },
            HostTool {
                name: "work".into(),
                capability_id: Some(102),
                port: 0,
                program: python_bin(),
                base_args: vec![script_path(), "work".into(), "{arg}".into()],
                env_allow: vec!["PATH".into()],
                timeout_secs: 2,
                max_output_bytes: 32768,
                landlock: true,
                extra_ro_paths: vec![],
                extra_rw_paths: vec![],
                require_idempotency_key: false,
                network_policy: "none".into(),
                allowed_tcp_ports: vec![],
                max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
                max_file_bytes: Some(64 * 1024 * 1024),
            },
            HostTool {
                name: "env".into(),
                capability_id: Some(103),
                port: 0,
                program: python_bin(),
                base_args: vec![script_path(), "env".into()],
                env_allow: vec!["PATH".into()],
                timeout_secs: 10,
                max_output_bytes: 32768,
                landlock: true,
                extra_ro_paths: vec![],
                extra_rw_paths: vec![],
                require_idempotency_key: false,
                network_policy: "none".into(),
                allowed_tcp_ports: vec![],
                max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
                max_file_bytes: Some(64 * 1024 * 1024),
            },
        ],
    }
}

async fn setup_bridge(
    dir: &std::path::Path,
    max_calls: Option<u64>,
) -> (Arc<Bridge>, BridgeConfig) {
    let key_path = dir.join("remote.key");
    std::fs::write(&key_path, b"0123456789abcdef0123456789abcdef-test-key\n").unwrap();
    let hc = host_config(dir, "default");
    let addrs = host::start_servers(&hc, "0123456789abcdef0123456789abcdef-test-key")
        .await
        .unwrap();

    let bridge_cfg = BridgeConfig {
        db_path: dir.join("bridge.sqlite3"),
        state_path: dir.join("state.json"),
        identity: "fedora-broker".into(),
        key_file: key_path,
        principal_id: 77,
        task_id: 5,
        grant: BridgeGrantLimits {
            expires_secs: 3600,
            max_calls,
            max_cost_micros: None,
            max_delegation_depth: 0,
        },
        allow_ephemeral_fallback: false,
        http_auth_token_file: None,
        db_synchronous_full: false,
        remotes: vec![
            RemoteToolEntry {
                name: "spark_info".into(),
                description: "System summary".into(),
                addr: addrs[0],
            },
            RemoteToolEntry {
                name: "spark_work".into(),
                description: "CPU busy work for N seconds".into(),
                addr: addrs[1],
            },
            RemoteToolEntry {
                name: "spark_env".into(),
                description: "Visible child environment".into(),
                addr: addrs[2],
            },
        ],
    };
    let bridge = Bridge::open(bridge_cfg.clone()).await.unwrap();
    assert!(bridge.is_persistent());
    (bridge, bridge_cfg)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_tools_run_through_broker_and_scrub_env() {
    let dir = scratch_dir("exec");
    let (bridge, _) = setup_bridge(&dir, Some(50)).await;

    let list = bridge.list_tools();
    let names: Vec<&str> = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["spark_info", "spark_work", "spark_env"]);

    let info = bridge.call_tool("spark_info", json!({"args": []})).await;
    assert_eq!(info["isError"], false, "info failed: {info}");
    let text = info["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("host"), "unexpected info text: {text}");

    let work = bridge
        .call_tool("spark_work", json!({"args": ["0.2"]}))
        .await;
    assert_eq!(work["isError"], false, "work failed: {work}");

    unsafe {
        std::env::set_var("AGENT9_TEST_SECRET_SENTINEL", "must-not-leak");
    }
    let env_res = bridge.call_tool("spark_env", json!({"args": []})).await;
    assert_eq!(env_res["isError"], false);
    let env_text = env_res["content"][0]["text"].as_str().unwrap();
    assert!(
        !env_text.contains("must-not-leak"),
        "secret leaked into sandbox: {env_text}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_and_timeout_enforced() {
    let dir = scratch_dir("budget");
    let (bridge, _) = setup_bridge(&dir, Some(2)).await;

    let c1 = bridge
        .call_tool("spark_work", json!({"args": ["0.1"]}))
        .await;
    assert_eq!(c1["isError"], false, "first call denied: {c1}");
    let c2 = bridge
        .call_tool("spark_work", json!({"args": ["0.1"]}))
        .await;
    assert_eq!(c2["isError"], false, "second call denied: {c2}");
    let c3 = bridge
        .call_tool("spark_work", json!({"args": ["0.1"]}))
        .await;
    assert_eq!(
        c3["isError"], true,
        "third call should hit budget cap: {c3}"
    );

    let dir2 = scratch_dir("timeout");
    let (bridge2, _) = setup_bridge(&dir2, Some(50)).await;
    let slow = bridge2
        .call_tool("spark_work", json!({"args": ["5"]}))
        .await;
    assert_eq!(
        slow["isError"], true,
        "5s work must hit 2s sandbox timeout: {slow}"
    );

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_recovers_budget_and_tokens_from_sqlite() {
    let dir = scratch_dir("persist");
    let (bridge1, mut cfg) = setup_bridge(&dir, Some(2)).await;
    let c1 = bridge1.call_tool("spark_info", json!({"args": []})).await;
    assert_eq!(c1["isError"], false);
    drop(bridge1);

    cfg.remotes.truncate(1);
    let bridge2 = Bridge::open(cfg).await.unwrap();
    assert!(bridge2.is_persistent());
    let c2 = bridge2.call_tool("spark_info", json!({"args": []})).await;
    assert_eq!(c2["isError"], false, "expected 1 remaining call: {c2}");
    let c3 = bridge2.call_tool("spark_info", json!({"args": []})).await;
    assert_eq!(
        c3["isError"], true,
        "budget must persist across reopen: {c3}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_json_rpc_loop_and_key_file_validation() {
    let dir = scratch_dir("mcp");
    let (bridge, _) = setup_bridge(&dir, Some(5)).await;
    let handle = tokio::runtime::Handle::current();

    let requests = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"spark_info\",\"arguments\":{\"args\":[]}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"bogus\"}\n"
    );
    let bridge_clone = bridge.clone();
    let h = handle.clone();
    let out: Vec<u8> = tokio::task::block_in_place(move || {
        let mut buf: Vec<u8> = Vec::new();
        mcp::serve_stdio(bridge_clone, std::io::Cursor::new(requests), &mut buf, &h).unwrap();
        buf
    });
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "notification must not produce a reply: {text}"
    );
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["serverInfo"]["name"], "agent9-mcp-bridge");
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 3);
    let r3: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(r3["result"]["isError"], false);
    let r4: Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(r4["error"]["code"], -32601);

    let bad_key = dir.join("short.key");
    std::fs::write(&bad_key, b"short").unwrap();
    assert!(read_key_file(&bad_key).is_err());
    let good_key = dir.join("good.key");
    std::fs::write(&good_key, "x".repeat(64) + "\n").unwrap();
    assert_eq!(read_key_file(&good_key).unwrap().len(), 64);

    let _ = Duration::from_secs(1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn real_binaries_end_to_end_over_stdio_and_tcp() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let dir = scratch_dir("e2e-bins");
    let key_path = dir.join("remote.key");
    std::fs::write(&key_path, "0123456789abcdef0123456789abcdef-test-key\n").unwrap();

    let hc = HostConfig {
        bind_addr: "127.0.0.1".into(),
        identity: "fedora-broker".into(),
        root: dir.clone(),
        extra_identities: vec![],
        tools: host_config(&dir, "e2e").tools,
    };
    let hc_path = dir.join("host.json");
    std::fs::write(&hc_path, serde_json::to_vec_pretty(&hc).unwrap()).unwrap();

    let mut host_child = Command::new(env!("CARGO_BIN_EXE_agent9-host"))
        .arg("--config")
        .arg(&hc_path)
        .arg("--key-file")
        .arg(&key_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let host_stdout = host_child.stdout.take().unwrap();
    let mut host_reader = BufReader::new(host_stdout);
    let mut addr_line = String::new();
    host_reader.read_line(&mut addr_line).unwrap();
    let addrs: Vec<std::net::SocketAddr> = serde_json::from_str(addr_line.trim()).unwrap();
    assert_eq!(addrs.len(), 3);

    let bridge_cfg = BridgeConfig {
        db_path: dir.join("bridge.sqlite3"),
        state_path: dir.join("state.json"),
        identity: "fedora-broker".into(),
        key_file: key_path,
        principal_id: 9,
        task_id: 3,
        grant: BridgeGrantLimits {
            expires_secs: 3600,
            max_calls: Some(2),
            max_cost_micros: None,
            max_delegation_depth: 0,
        },
        allow_ephemeral_fallback: false,
        http_auth_token_file: None,
        db_synchronous_full: false,
        remotes: addrs
            .iter()
            .enumerate()
            .map(|(i, a)| RemoteToolEntry {
                name: format!("tool_{i}"),
                description: format!("tool {i}"),
                addr: *a,
            })
            .collect(),
    };
    let bc_path = dir.join("bridge.json");
    std::fs::write(&bc_path, serde_json::to_vec_pretty(&bridge_cfg).unwrap()).unwrap();

    let mut bridge_child = Command::new(env!("CARGO_BIN_EXE_agent9-mcp-bridge"))
        .arg("--config")
        .arg(&bc_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let stdin = bridge_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"tool_0\",\"arguments\":{{\"args\":[]}}}}}}").unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"tool_0\",\"arguments\":{{\"args\":[]}}}}}}").unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"tool_0\",\"arguments\":{{\"args\":[]}}}}}}").unwrap();
    }
    drop(bridge_child.stdin.take());
    let out = bridge_child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4, "unexpected bridge stdout: {stdout}");
    assert_eq!(
        lines[1]["result"]["isError"], false,
        "call 1 failed: {lines:?}"
    );
    assert_eq!(
        lines[2]["result"]["isError"], false,
        "call 2 failed: {lines:?}"
    );
    assert_eq!(
        lines[3]["result"]["isError"], true,
        "call 3 must exceed budget: {lines:?}"
    );

    let _ = host_child.kill();
    let _ = host_child.wait();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn bridge_refuses_ephemeral_fallback_by_default() {
    let dir = scratch_dir("fail-closed");
    let (_first, cfg) = setup_bridge(&dir, Some(10)).await;
    let second = Bridge::open(cfg.clone()).await;
    let err = match second {
        Ok(_) => panic!("second bridge must not open an ephemeral broker by default"),
        Err(e) => e,
    };
    assert!(err.contains("refusing ephemeral fallback"), "{err}");

    let mut opt_in = cfg.clone();
    opt_in.allow_ephemeral_fallback = true;
    let fallback = Bridge::open(opt_in).await.unwrap();
    assert!(!fallback.is_persistent());

    let json_cfg = serde_json::to_value(&cfg).unwrap();
    assert_eq!(
        json_cfg.get("allow_ephemeral_fallback"),
        Some(&Value::Bool(false))
    );
    let mut minimal = json_cfg.clone();
    minimal.as_object_mut().unwrap().remove("allow_ephemeral_fallback");
    let parsed: BridgeConfig = serde_json::from_value(minimal).unwrap();
    assert!(!parsed.allow_ephemeral_fallback);

    std::fs::remove_dir_all(&dir).ok();
}

async fn http_exchange(addr: std::net::SocketAddr, raw_request: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .expect("http response timed out")
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            if let Some(cl) = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            }) && buf.len() >= pos + 4 + cl {
                break;
            }
            if head.contains("202 Accepted") {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("").to_string();
    (status, body)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn post_raw(body: &Value) -> String {
    let s = serde_json::to_string(body).unwrap();
    format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        s.len(),
        s
    )
}

#[tokio::test]
async fn http_bridge_serves_mcp_and_shares_budget_across_connections() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let dir = scratch_dir("http-bridge");
    let (bridge, _cfg) = setup_bridge(&dir, Some(1)).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_bridge = bridge.clone();
    tokio::spawn(async move {
        agent9_pilot::http::serve_http(server_bridge, listener).await.ok();
    });

    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}});
    let (status, body) = http_exchange(addr, &post_raw(&init)).await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["serverInfo"]["name"], "agent9-mcp-bridge");

    let note = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let (status, _body) = http_exchange(addr, &post_raw(&note)).await;
    assert_eq!(status, 202);

    let (status, _body) = http_exchange(addr, "GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert_eq!(status, 405);
    let (status, body) = http_exchange(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert_eq!(status, 200);
    assert!(body.contains("\"persistent\":true"));

    // Two keep-alive-free independent TCP connections must share the same grant budget.
    let call1 = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"spark_info","arguments":{"args":[]}}});
    let (status, body1) = http_exchange(addr, &post_raw(&call1)).await;
    assert_eq!(status, 200, "{body1}");
    let r1: Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(r1["result"]["isError"], false, "{body1}");

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(post_raw(&call1).as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut reader = tokio::io::BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("200"), "{status_line}");
    let mut cl = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line == "\n" { break; }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            cl = v.trim().parse().unwrap();
        }
    }
    let mut body2 = vec![0u8; cl];
    reader.read_exact(&mut body2).await.unwrap();
    let r2: Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(r2["result"]["isError"], true, "second connection must hit shared budget: {r2}");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn idempotent_key_forwarding_dedupes_provider_execution_and_budget() {
    let dir = scratch_dir("idempotency");
    let key_path = dir.join("remote.key");
    std::fs::write(&key_path, b"0123456789abcdef0123456789abcdef-test-key\n").unwrap();
    let code = "import pathlib\np=pathlib.Path('count.txt')\nn=int(p.read_text())+1 if p.exists() else 1\np.write_text(str(n))\nprint(n)\n";
    let hc = HostConfig {
        bind_addr: "127.0.0.1".into(),
        identity: "fedora-broker".into(),
        root: dir.clone(),
        extra_identities: vec![],
        tools: vec![HostTool {
            name: "counter".into(),
            capability_id: Some(900),
            port: 0,
            program: python_bin(),
            base_args: vec!["-c".into(), code.into()],
            env_allow: vec!["PATH".into()],
            timeout_secs: 10,
            max_output_bytes: 8192,
            landlock: true,
            extra_ro_paths: vec![],
            extra_rw_paths: vec![],
            require_idempotency_key: true,
            network_policy: "none".into(),
            allowed_tcp_ports: vec![],
            max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
            max_file_bytes: Some(64 * 1024 * 1024),
        }],
    };
    let addrs = host::start_servers(&hc, "0123456789abcdef0123456789abcdef-test-key")
        .await
        .unwrap();
    let cfg = BridgeConfig {
        db_path: dir.join("bridge.sqlite3"),
        state_path: dir.join("state.json"),
        identity: "fedora-broker".into(),
        key_file: key_path,
        principal_id: 1,
        task_id: 1,
        grant: BridgeGrantLimits {
            expires_secs: 3600,
            max_calls: Some(2),
            max_cost_micros: None,
            max_delegation_depth: 0,
        },
        remotes: vec![RemoteToolEntry {
            name: "counter".into(),
            description: "Count invocations".into(),
            addr: addrs[0],
        }],
        allow_ephemeral_fallback: false,
        http_auth_token_file: None,
        db_synchronous_full: false,
    };
    let bridge = Bridge::open(cfg).await.unwrap();

    let call = |id: u64, key: Option<&str>, arg_key: Option<&str>| {
        let mut params = json!({"name": "counter", "arguments": {"args": []}});
        if let Some(k) = key {
            params["_meta"] = json!({"idempotencyKey": k});
        }
        if let Some(k) = arg_key {
            params["arguments"]["idempotency_key"] = json!(k);
        }
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
    };

    let r_no_key = mcp::process_message_async(&bridge, &call(1, None, None)).await.unwrap();
    assert_eq!(r_no_key["result"]["isError"], true, "{r_no_key}");

    let r1 = mcp::process_message_async(&bridge, &call(2, Some("k1"), None)).await.unwrap();
    assert_eq!(r1["result"]["isError"], false, "{r1}");
    assert_eq!(std::fs::read_to_string(dir.join("count.txt")).unwrap(), "1");

    let r1_replay = mcp::process_message_async(&bridge, &call(3, Some("k1"), None)).await.unwrap();
    assert_eq!(r1_replay["result"]["isError"], false, "{r1_replay}");
    assert_eq!(std::fs::read_to_string(dir.join("count.txt")).unwrap(), "1", "replay re-executed provider");

    let r2 = mcp::process_message_async(&bridge, &call(4, None, Some("k2"))).await.unwrap();
    assert_eq!(r2["result"]["isError"], false, "{r2}");
    assert_eq!(std::fs::read_to_string(dir.join("count.txt")).unwrap(), "2");

    let r3 = mcp::process_message_async(&bridge, &call(5, None, Some("k3"))).await.unwrap();
    assert_eq!(r3["result"]["isError"], true, "third distinct key must exhaust max_calls=2: {r3}");
    assert_eq!(std::fs::read_to_string(dir.join("count.txt")).unwrap(), "2");

    std::fs::remove_dir_all(&dir).ok();
}

fn post_raw_with_auth(body: &Value, token: Option<&str>) -> String {
    let s = serde_json::to_string(body).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        s.len(),
        s
    )
}

#[tokio::test]
async fn http_bridge_bearer_auth_enforced_and_token_file_mode_checked() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir("http-bearer");
    let token_path = dir.join("http.token");
    let token = "0123456789abcdef-test-http-bearer-token";
    std::fs::write(&token_path, format!("{token}\n")).unwrap();

    let (_first, cfg) = setup_bridge(&dir, Some(5)).await;
    drop(_first);

    let dir2 = scratch_dir("http-bearer-auth-on");
    std::fs::create_dir_all(&dir2).unwrap();
    let mut hc2_cfg = cfg.clone();
    hc2_cfg.db_path = dir2.join("bridge.sqlite3");
    hc2_cfg.state_path = dir2.join("state.json");
    hc2_cfg.http_auth_token_file = Some(token_path.clone());
    hc2_cfg.db_synchronous_full = true;

    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = match Bridge::open(hc2_cfg.clone()).await {
        Ok(_) => panic!("world-readable token file must be rejected"),
        Err(e) => e,
    };
    assert!(err.contains("0600"), "{err}");

    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bridge = Bridge::open(hc2_cfg).await.unwrap();
    assert!(bridge.is_persistent());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        agent9_pilot::http::serve_http(bridge, listener).await.ok();
    });

    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"spark_info","arguments":{"args":[]}}});
    let (s1, _b1) = http_exchange(addr, &post_raw_with_auth(&call, None)).await;
    let (s2, _b2) = http_exchange(addr, &post_raw_with_auth(&call, Some("wrong-token-0123456789"))).await;
    let (s3, b3) = http_exchange(addr, &post_raw_with_auth(&call, Some(token))).await;
    assert_eq!(s1, 401, "{s1}");
    assert_eq!(s2, 401, "{s2}");
    assert_eq!(s3, 200, "{b3}");
    let v: Value = serde_json::from_str(&b3).unwrap();
    assert_eq!(v["result"]["isError"], false, "{b3}");

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

#[tokio::test]
async fn host_supports_independent_identity_keys() {
    use agent9_remote::{RemoteCapability, RemoteCredentials};
    const MAIN_KEY: &str = "0123456789abcdef0123456789abcdef-main-key";
    const BOB_KEY: &str = "fedcba9876543210fedcba9876543210-bob-key";
    let dir = scratch_dir("multi-id");
    let bob_key_path = dir.join("bob.key");
    std::fs::write(&bob_key_path, BOB_KEY).unwrap();

    let mut hc = host_config(&dir, "multi");
    hc.extra_identities = vec![agent9_pilot::config::HostIdentity {
        identity: "bob-agent".into(),
        key_file: bob_key_path,
    }];
    let addrs = host::start_servers(&hc, MAIN_KEY).await.unwrap();

    let main_creds = RemoteCredentials { identity: "fedora-broker", key: MAIN_KEY };
    let bob_creds = RemoteCredentials { identity: "bob-agent", key: BOB_KEY };
    let bad_bob_creds = RemoteCredentials { identity: "bob-agent", key: MAIN_KEY };

    let cap_main = RemoteCapability::connect(addrs[0], &main_creds).await.unwrap();
    assert!(cap_main.invoke(serde_json::json!({"args": []}), pilot_call_cx()).await.is_ok());
    let cap_bob = RemoteCapability::connect(addrs[0], &bob_creds).await.unwrap();
    assert!(cap_bob.invoke(serde_json::json!({"args": []}), pilot_call_cx()).await.is_ok());
    assert!(RemoteCapability::connect(addrs[0], &bad_bob_creds).await.is_err());

    std::fs::remove_dir_all(&dir).ok();
}

fn pilot_call_cx() -> agent9_capability::CallContext {
    agent9_capability::CallContext {
        task_id: agent9_types::TaskId::new(1),
        invocation_id: agent9_types::InvocationId::new(1),
        deadline: tokio::time::Instant::now() + Duration::from_secs(10),
        cancellation: tokio_util::sync::CancellationToken::new(),
        artifacts: agent9_capability::ScopedArtifactWriter::new(
            agent9_event::ArtifactStore::new(),
            agent9_types::InvocationId::new(1),
        ),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    }
}

struct SchemaCap {
    desc: Arc<agent9_types::Descriptor>,
}

#[async_trait::async_trait]
impl agent9_capability::Capability for SchemaCap {
    fn descriptor(&self) -> Arc<agent9_types::Descriptor> {
        self.desc.clone()
    }

    async fn invoke(
        &self,
        _args: Value,
        _cx: agent9_capability::CallContext,
    ) -> Result<agent9_capability::Output, agent9_capability::CallError> {
        Ok(agent9_capability::Output {
            value: json!({"ok": true}),
            artifacts: vec![],
            cost: agent9_types::Money::ZERO,
        })
    }
}

fn cap_schema(desc_ty: &str) -> Arc<agent9_types::Descriptor> {
    Arc::new(agent9_types::Descriptor {
        id: agent9_types::CapabilityId::new(777),
        version: "0.1.0".into(),
        input_schema: serde_json::from_value(json!({"type":"object","properties":{"v":{"type":desc_ty}}})).unwrap(),
        output_schema: serde_json::from_value(json!({"type":"object"})).unwrap(),
        effects: agent9_types::EffectSpec::default(),
        approval: agent9_types::ApprovalRequirement::Never,
        idempotency: agent9_types::IdempotencySemantics::None,
        declared_cost: agent9_types::Money::ZERO,
    })
}

#[tokio::test]
async fn bridge_descriptor_change_gives_actionable_error() {
    use agent9_remote::{RemoteCredentials, RemoteServer};
    const KEY: &str = "0123456789abcdef0123456789abcdef-mismatch-key";
    let dir = scratch_dir("rebind-mismatch");
    let key_path = dir.join("k.key");
    std::fs::write(&key_path, KEY).unwrap();

    let s1 = RemoteServer::new(Arc::new(SchemaCap { desc: cap_schema("integer") }), RemoteCredentials { identity: "fedora-broker", key: KEY });
    let h1 = s1.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();

    let cfg = BridgeConfig {
        db_path: dir.join("bridge.sqlite3"),
        state_path: dir.join("state.json"),
        identity: "fedora-broker".into(),
        key_file: key_path,
        principal_id: 1,
        task_id: 1,
        grant: BridgeGrantLimits {
            expires_secs: 3600,
            max_calls: Some(5),
            max_cost_micros: None,
            max_delegation_depth: 0,
        },
        remotes: vec![RemoteToolEntry {
            name: "schema_tool".into(),
            description: "schema test".into(),
            addr: h1.addr(),
        }],
        allow_ephemeral_fallback: false,
        http_auth_token_file: None,
        db_synchronous_full: false,
    };
    let b1 = Bridge::open(cfg.clone()).await.unwrap();
    drop(b1);

    let s2 = RemoteServer::new(Arc::new(SchemaCap { desc: cap_schema("string") }), RemoteCredentials { identity: "fedora-broker", key: KEY });
    let h2 = s2.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut cfg2 = cfg;
    cfg2.remotes[0].addr = h2.addr();

    let err = match Bridge::open(cfg2).await {
        Ok(_) => panic!("changed schema without version/capability_id bump must fail"),
        Err(e) => e,
    };
    assert!(err.contains("could not be rebound"), "{err}");
    assert!(err.contains("bump remote version or capability_id"), "{err}");

    std::fs::remove_dir_all(&dir).ok();
}
