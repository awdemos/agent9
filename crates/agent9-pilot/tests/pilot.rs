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
