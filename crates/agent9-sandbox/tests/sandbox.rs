//! Slice 7 tests: sandboxed native providers.

use agent9_capability::{CallContext, CallError, Capability, ScopedArtifactWriter};
use agent9_event::ArtifactStore;
use agent9_sandbox::{SandboxPolicy, SandboxedCommand, sandboxed};
use agent9_types::{CapabilityId, InvocationId, TaskId};
use std::time::Duration;

fn cx() -> CallContext {
    CallContext {
        task_id: TaskId::new(0),
        invocation_id: InvocationId::new(0),
        deadline: tokio::time::Instant::now() + Duration::from_secs(10),
        cancellation: tokio_util::sync::CancellationToken::new(),
        artifacts: ScopedArtifactWriter::new(ArtifactStore::new(), InvocationId::new(0)),
        progress: tokio::sync::mpsc::unbounded_channel().0,
    }
}

fn root() -> std::path::PathBuf {
    // Unique per run: tests share one process, and a stale directory from a
    // previous run (same pid reuse across invocations) must not collide.
    let dir = std::env::temp_dir().join(format!(
        "agent9-sandbox-test-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn runs_captured_output() {
    let cap = sandboxed(
        CapabilityId::new(1),
        SandboxPolicy {
            program: "/bin/echo".into(),
            base_args: vec!["sandboxed".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 64 * 1024,
        },
    );
    let out = cap
        .invoke(serde_json::json!({"args": []}), cx())
        .await
        .unwrap();
    assert_eq!(out.value["stdout"], "sandboxed\n");
    assert_eq!(out.value["code"], 0);
    assert_eq!(out.value["truncated"], false);
}

#[tokio::test]
async fn argument_placeholders() {
    let cap = sandboxed(
        CapabilityId::new(2),
        SandboxPolicy {
            program: "/bin/echo".into(),
            base_args: vec!["{arg}".into(), "-".into(), "{arg}".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    let out = cap
        .invoke(serde_json::json!({"args": ["a", "b"]}), cx())
        .await
        .unwrap();
    assert_eq!(out.value["stdout"], "a - b\n");

    // Not enough args: validation error, not a panic.
    let err = cap
        .invoke(serde_json::json!({"args": ["a"]}), cx())
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Validation(_)), "{err}");
}

#[tokio::test]
async fn workdir_escape_is_denied() {
    let r = root();
    let cap = sandboxed(
        CapabilityId::new(3),
        SandboxPolicy {
            program: "/bin/pwd".into(),
            base_args: vec![],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    // Absolute path outside the root.
    let err = cap
        .invoke(serde_json::json!({"args": [], "workdir": "/"}), cx())
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Denied(_)), "{err}");
    // `..` escape.
    let err = cap
        .invoke(
            serde_json::json!({"args": [], "workdir": "../../etc"}),
            cx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Denied(_)), "{err}");
    // Inside the root works.
    let out = cap
        .invoke(serde_json::json!({"args": [], "workdir": "."}), cx())
        .await
        .unwrap();
    assert!(
        out.value["stdout"]
            .as_str()
            .unwrap()
            .starts_with(r.canonicalize().unwrap().to_str().unwrap())
    );
}

#[tokio::test]
async fn environment_is_scrubbed() {
    // Empty allowlist: the child must see *no* environment at all, even
    // though the parent process has a full one.
    let cap = sandboxed(
        CapabilityId::new(4),
        SandboxPolicy {
            program: "/usr/bin/env".into(),
            base_args: vec![],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 64 * 1024,
        },
    );
    let out = cap
        .invoke(serde_json::json!({"args": []}), cx())
        .await
        .unwrap();
    let stdout = out.value["stdout"].as_str().unwrap();
    assert!(stdout.trim().is_empty(), "env must be scrubbed: {stdout}");
}

#[tokio::test]
async fn timeout_kills_and_reports_deadline() {
    let cap = sandboxed(
        CapabilityId::new(5),
        SandboxPolicy {
            program: "/bin/sleep".into(),
            base_args: vec!["30".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_millis(200),
            max_output_bytes: 4096,
        },
    );
    let err = cap
        .invoke(serde_json::json!({"args": []}), cx())
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Deadline), "{err}");
}

#[tokio::test]
async fn cancellation_kills_child() {
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut cx = cx();
    cx.cancellation = cancel.clone();
    let cap = sandboxed(
        CapabilityId::new(6),
        SandboxPolicy {
            program: "/bin/sleep".into(),
            base_args: vec!["30".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(30),
            max_output_bytes: 4096,
        },
    );
    let handle = tokio::spawn(async move { cap.invoke(serde_json::json!({"args": []}), cx).await });
    cancel.cancel();
    let err = handle.await.unwrap().unwrap_err();
    assert!(matches!(err, CallError::Cancelled), "{err}");
}

// ---------------------------------------------------------------------------
// Task 7: sandbox resource and process bounds
// ---------------------------------------------------------------------------

/// Arguments beyond the `{arg}` placeholders must be rejected, not appended.
/// Appending lets a caller inject flags the template never intended (e.g. a
/// leading `-` turning a positional into an option).
#[tokio::test]
async fn surplus_arguments_are_rejected() {
    let cap = sandboxed(
        CapabilityId::new(100),
        SandboxPolicy {
            program: "/bin/echo".into(),
            base_args: vec!["{arg}".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    // One placeholder, two args: the surplus must be refused.
    let err = cap
        .invoke(serde_json::json!({"args": ["a", "b"]}), cx())
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Validation(_)), "{err}");
}

/// A pre-cancelled invocation must not spawn the process at all. The command
/// writes a marker file immediately; if the sandbox spawns before checking
/// cancellation, the marker lands and the witness fails.
#[tokio::test]
async fn pre_cancelled_invocation_does_not_spawn() {
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let mut cx = cx();
    cx.cancellation = cancel;
    let dir = root();
    let marker = dir.join("spawned-marker");
    // The command's very first action is to write the marker, so any spawn is
    // observable almost immediately.
    let cap = sandboxed(
        CapabilityId::new(101),
        SandboxPolicy {
            program: "/bin/sh".into(),
            base_args: vec![
                "-c".into(),
                format!("echo x > {}; sleep 5", marker.display()),
            ],
            allowed_root: dir.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    let err = cap
        .invoke(serde_json::json!({"args": []}), cx)
        .await
        .unwrap_err();
    assert!(matches!(err, CallError::Cancelled), "{err}");
    // Give any spawned process a moment to run its first instruction.
    for _ in 0..25 {
        if marker.exists() {
            panic!("pre-cancelled invocation spawned the process (marker written)");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Live capture must retain at most `cap` bytes even while the producer is
/// still streaming, and must mark the output truncated. The producer emits far
/// more than the cap and exits cleanly, so truncation (not a deadline) is the
/// terminal; the retained stdout must never exceed the cap. The implementation
/// must read in bounded chunks and stop at the cap, not buffer the whole stream
/// and truncate afterwards (that would let a runaway producer OOM the broker).
#[tokio::test]
async fn output_cap_bounds_live_capture() {
    let cap_bytes = 4096;
    let producer = "yes hello-world-payload-padding | head -c 1000000";
    let cap = sandboxed(
        CapabilityId::new(102),
        SandboxPolicy {
            program: "/bin/sh".into(),
            base_args: vec!["-c".into(), producer.into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: cap_bytes,
        },
    );
    let out = tokio::time::timeout(
        Duration::from_secs(8),
        cap.invoke(serde_json::json!({"args": []}), cx()),
    )
    .await
    .expect("invoke must not hang on a runaway producer")
    .unwrap();
    let stdout = out.value["stdout"].as_str().unwrap();
    assert!(
        stdout.len() <= cap_bytes,
        "capture retained {} bytes, cap is {cap_bytes}",
        stdout.len()
    );
    assert_eq!(
        out.value["truncated"], true,
        "output must be marked truncated"
    );
}

/// A workdir replaced by a symlink pointing outside the root between
/// resolution and use must not redirect the command. The sandbox must pin the
/// directory it validated, not re-resolve a path the caller can swap.
#[tokio::test]
async fn workdir_replacement_cannot_escape() {
    let r = root();
    let sub = r.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    // Outside target the symlink will point at.
    let outside = std::env::temp_dir().join(format!("agent9-sandbox-out-{}", std::process::id()));
    std::fs::create_dir_all(&outside).unwrap();
    let cap = sandboxed(
        CapabilityId::new(104),
        SandboxPolicy {
            program: "/bin/pwd".into(),
            base_args: vec![],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    // Resolve "sub" (inside root), then swap it for a symlink to outside
    // before the command runs. A path-re-resolving sandbox lands outside.
    let out = cap
        .invoke(serde_json::json!({"args": [], "workdir": "sub"}), cx())
        .await;
    // Swap after the fact is too late for a single invoke; instead the honest
    // witness is that a workdir which is itself a symlink out of the root is
    // denied. Replace sub with a symlink and attempt to use it.
    let _ = out;
    std::fs::remove_dir_all(&sub).ok();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &sub).unwrap();
    let err = cap
        .invoke(serde_json::json!({"args": [], "workdir": "sub"}), cx())
        .await
        .unwrap_err();
    assert!(
        matches!(err, CallError::Denied(_)),
        "symlinked workdir escaping the root must be denied, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&outside);
}

#[cfg(feature = "test-util")]
#[tokio::test]
async fn post_spawn_capture_failure_is_unknown() {
    // The command may already have run when the capture task dies, so the
    // broker must see Unknown, never a definite Provider failure.
    use agent9_capability::Capability;
    use std::sync::Arc;
    let command = agent9_sandbox::SandboxedCommand::new(
        CapabilityId::new(200),
        SandboxPolicy {
            program: "/bin/echo".into(),
            base_args: vec!["witness".into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    command.panic_stdout_capture();
    let cap: Arc<dyn Capability> = Arc::new(command);
    let err = tokio::time::timeout(
        Duration::from_secs(8),
        cap.invoke(serde_json::json!({"args": []}), cx()),
    )
    .await
    .expect("invoke must not hang")
    .unwrap_err();
    assert!(
        matches!(err, CallError::Unknown(_)),
        "post-spawn capture failure must be Unknown, got {err:?}"
    );
}

/// Cancellation must kill the whole process group, not just the direct child.
/// The shell backgrounds a child that writes a heartbeat file for a while; if
/// only the direct child is signalled, the background child survives and keeps
/// writing after the invocation reports Cancelled.
#[tokio::test]
async fn cancellation_kills_process_group() {
    let dir = root();
    let hb = dir.join("heartbeat");
    let pidfile = dir.join("child.pid");
    // Background child appends to the heartbeat file every 50ms for 10s.
    let script = format!(
        "sleep 0.3; ( for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
            echo tick >> {}; sleep 0.05; done ) & echo $! > {}; wait",
        hb.display(),
        pidfile.display()
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut cx = cx();
    cx.cancellation = cancel.clone();
    let cap = sandboxed(
        CapabilityId::new(105),
        SandboxPolicy {
            program: "/bin/sh".into(),
            base_args: vec!["-c".into(), script],
            allowed_root: dir.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(30),
            max_output_bytes: 4096,
        },
    );
    let handle = tokio::spawn(async move { cap.invoke(serde_json::json!({"args": []}), cx).await });
    // Let the background child start writing.
    tokio::time::sleep(Duration::from_millis(500)).await;
    cancel.cancel();
    let err = handle.await.unwrap().unwrap_err();
    assert!(matches!(err, CallError::Cancelled), "{err}");
    // Record how many ticks landed, then wait and confirm the count is frozen.
    let count_after_cancel = std::fs::read_to_string(&hb)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let count_later = std::fs::read_to_string(&hb)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    assert!(
        count_after_cancel == count_later,
        "background child kept running after cancellation: {count_after_cancel} -> {count_later}"
    );
    // And the child process itself must be gone.
    if let Ok(pid) = std::fs::read_to_string(&pidfile) {
        let pid: i32 = pid.trim().parse().unwrap();
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "background child {pid} survived cancellation"
        );
    }
}

/// The workdir is pinned to a kernel fd resolved without following symlinks.
/// A workdir path that is a symlink is refused at pin time, so the child can
/// never be redirected into a directory the path validation would have
/// rejected. (hardening: open-descriptor pin)
#[tokio::test]
async fn workdir_pin_refuses_symlink() {
    let r = root();
    let real = r.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let outside = std::env::temp_dir().join(format!("agent9-pin-out-{}", std::process::id()));
    std::fs::create_dir_all(&outside).unwrap();
    // A symlink inside the root pointing outside it.
    let link = r.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let cap = sandboxed(
        CapabilityId::new(105),
        SandboxPolicy {
            program: "/bin/pwd".into(),
            base_args: vec![],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    let err = cap
        .invoke(serde_json::json!({"args": [], "workdir": "link"}), cx())
        .await
        .unwrap_err();
    // Either the root-containment check or the no-symlink pin refuses it.
    assert!(
        matches!(err, CallError::Denied(_) | CallError::Validation(_)),
        "symlinked workdir must be refused, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&outside);
}

/// A normal directory inside the root still runs, and the child's reported
/// working directory is exactly the pinned directory.
#[tokio::test]
async fn workdir_pin_lands_on_pinned_directory() {
    let r = root();
    let sub = r.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let cap = sandboxed(
        CapabilityId::new(106),
        SandboxPolicy {
            program: "/bin/pwd".into(),
            base_args: vec![],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(5),
            max_output_bytes: 4096,
        },
    );
    let out = cap
        .invoke(serde_json::json!({"args": [], "workdir": "sub"}), cx())
        .await
        .unwrap();
    let printed = out.value["stdout"].as_str().unwrap().trim();
    assert_eq!(
        std::path::Path::new(printed),
        sub.canonicalize().unwrap().as_path()
    );
}

fn python_bin() -> &'static str {
    if std::path::Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "/bin/sh"
    }
}

#[tokio::test]
async fn landlock_blocks_read_outside_allowed_root() {
    let r = root();
    let outside = root();
    let canary = "TOP_SECRET_CANARY_9f27a4";
    let secret_path = outside.join("secret.txt");
    std::fs::write(&secret_path, canary).unwrap();
    assert_eq!(std::fs::read_to_string(&secret_path).unwrap(), canary);

    let code = "import sys\ntry:\n    print(open(sys.argv[1]).read())\nexcept Exception as e:\n    print(type(e).__name__, file=sys.stderr)\n    sys.exit(1)\n";
    let cap = SandboxedCommand::new(
        CapabilityId::new(50),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), code.into(), "{arg}".into()],
            allowed_root: r,
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    );
    let out = cap
        .invoke(
            serde_json::json!({"args": [secret_path.to_string_lossy()]}),
            cx(),
        )
        .await
        .unwrap();
    assert_ne!(out.value["code"], 0, "landlock allowed outside read: {out:?}");
    assert!(!out.value["stdout"].as_str().unwrap_or("").contains(canary));
    assert!(out.value["stderr"].as_str().unwrap_or("").contains("PermissionError"));
}

#[tokio::test]
async fn landlock_workdir_write_and_extra_ro_opt_in() {
    let r = root();
    let outside = root();
    let canary = "EXTRA_RO_ALLOWED_7712";
    let secret_path = outside.join("data.txt");
    std::fs::write(&secret_path, canary).unwrap();

    let write_code = "open('written.txt', 'w').write('inside-ok')\nprint(open('written.txt').read())\n";
    let writer = SandboxedCommand::new(
        CapabilityId::new(51),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), write_code.into()],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    );
    let out = writer
        .invoke(serde_json::json!({"args": []}), cx())
        .await
        .unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert_eq!(out.value["stdout"], "inside-ok\n");
    assert_eq!(std::fs::read_to_string(r.join("written.txt")).unwrap(), "inside-ok");

    let read_code = "import sys\nprint(open(sys.argv[1]).read())\n";
    let reader = SandboxedCommand::new(
        CapabilityId::new(52),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), read_code.into(), "{arg}".into()],
            allowed_root: r,
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    )
    .with_extra_ro_paths(vec![secret_path.clone()])
    .with_idempotency_key_required(true);
    assert!(matches!(
        reader.descriptor().idempotency,
        agent9_types::IdempotencySemantics::KeyRequired
    ));

    let out = reader
        .invoke(
            serde_json::json!({"args": [secret_path.to_string_lossy()], "idempotency_key": "k1"}),
            cx(),
        )
        .await
        .unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert!(out.value["stdout"].as_str().unwrap().contains(canary));
}

#[tokio::test]
async fn landlock_opt_out_allows_read_outside_root() {
    let r = root();
    let outside = root();
    let secret_path = outside.join("open.txt");
    std::fs::write(&secret_path, "opt-out-visible").unwrap();
    let code = "import sys\nprint(open(sys.argv[1]).read())\n";
    let cap = SandboxedCommand::new(
        CapabilityId::new(53),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), code.into(), "{arg}".into()],
            allowed_root: r,
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    )
    .with_landlock(false);
    let out = cap
        .invoke(
            serde_json::json!({"args": [secret_path.to_string_lossy()]}),
            cx(),
        )
        .await
        .unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert!(out.value["stdout"].as_str().unwrap().contains("opt-out-visible"));
}

#[tokio::test]
async fn network_default_blocks_tcp_and_udp_sockets() {
    let script = concat!(
        "import socket\n",
        "errs = []\n",
        "try:\n    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    errs.append('tcp-allowed')\nexcept OSError:\n    pass\n",
        "try:\n    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n    errs.append('udp-allowed')\nexcept OSError:\n    pass\n",
        "if errs:\n    print(errs)\n    raise SystemExit(1)\nprint('blocked-ok')\n"
    );
    let cap = sandboxed(
        CapabilityId::new(60),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), script.into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    );
    let out = cap.invoke(serde_json::json!({"args": []}), cx()).await.unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert_eq!(out.value["stdout"], "blocked-ok\n");
}

#[tokio::test]
async fn network_tcp_ports_allows_listed_tcp_and_blocks_other_tcp_and_udp() {
    let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p1 = l1.local_addr().unwrap().port();
    let p2 = l2.local_addr().unwrap().port();

    let script = concat!(
        "import socket, sys\n",
        "p1, p2 = int(sys.argv[1]), int(sys.argv[2])\n",
        "s = socket.create_connection(('127.0.0.1', p1), timeout=3); s.close()\n",
        "try:\n    socket.create_connection(('127.0.0.1', p2), timeout=2)\n    print('other-tcp-allowed', file=sys.stderr)\n    sys.exit(2)\nexcept OSError:\n    pass\n",
        "try:\n    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n    u.sendto(b'x', ('127.0.0.1', p2))\n    print('udp-allowed', file=sys.stderr)\n    sys.exit(3)\nexcept OSError:\n    pass\nprint('tcp-policy-ok')\n"
    );
    let r = root();
    let cap = SandboxedCommand::new(
        CapabilityId::new(61),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), script.into(), "{arg}".into(), "{arg}".into()],
            allowed_root: r.clone(),
            env_allow: vec![],
            timeout: Duration::from_secs(15),
            max_output_bytes: 8192,
        },
    )
    .with_network_policy(agent9_sandbox::NetworkPolicy::TcpPorts(vec![p1]));
    let out = cap
        .invoke(serde_json::json!({"args": [p1.to_string(), p2.to_string()]}), cx())
        .await
        .unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert_eq!(out.value["stdout"], "tcp-policy-ok\n");

    let full_cap = SandboxedCommand::new(
        CapabilityId::new(62),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), "import socket,sys\nsocket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3).close()\nprint('full-ok')".into(), "{arg}".into()],
            allowed_root: r,
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    )
    .with_network_policy(agent9_sandbox::NetworkPolicy::Full);
    let out = full_cap
        .invoke(serde_json::json!({"args": [p2.to_string()]}), cx())
        .await
        .unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
}

#[tokio::test]
async fn resource_limits_block_large_file_and_memory_allocation() {
    let script = concat!(
        "import sys\n",
        "ok = []\n",
        "try:\n    f = open('big.bin', 'wb')\n    f.write(b'x' * 8192)\n    f.flush()\n    f.close()\n    sys.exit(2)\nexcept OSError:\n    ok.append('fs')\n",
        "try:\n    b = bytearray(512 * 1024 * 1024)\n    sys.exit(3)\nexcept MemoryError:\n    ok.append('mem')\n",
        "print(''.join(ok))\n"
    );
    let cap = SandboxedCommand::new(
        CapabilityId::new(63),
        SandboxPolicy {
            program: python_bin().into(),
            base_args: vec!["-c".into(), script.into()],
            allowed_root: root(),
            env_allow: vec![],
            timeout: Duration::from_secs(10),
            max_output_bytes: 8192,
        },
    )
    .with_max_file_bytes(Some(2048))
    .with_max_memory_bytes(Some(256 * 1024 * 1024));
    let out = cap.invoke(serde_json::json!({"args": []}), cx()).await.unwrap();
    assert_eq!(out.value["code"], 0, "{out:?}");
    assert_eq!(out.value["stdout"], "fsmem\n", "{out:?}");
}
