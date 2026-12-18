//! Slice 7 tests: sandboxed native providers.

use agent9_capability::{CallContext, CallError, ScopedArtifactWriter};
use agent9_event::ArtifactStore;
use agent9_sandbox::{SandboxPolicy, sandboxed};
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
    let dir = std::env::temp_dir().join(format!("agent9-sandbox-test-{}", std::process::id()));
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
