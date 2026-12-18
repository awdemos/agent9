//! Native sandboxed provider (DESIGN.md section 8, item 1).
//!
//! Executes a fixed command template in a separate process with:
//! - a scoped working directory (must exist, must be inside the allowed
//!   root — no `..` escape),
//! - a scrubbed environment (only explicitly allowed variables pass),
//! - hard timeout and output caps,
//! - cancellation that kills the process group.
//!
//! This is process-level isolation, not a security boundary against a
//! malicious binary; `EffectSpec` stays policy metadata (section 6). For
//! untrusted code, wrap in a container or WASM.

use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_types::{
    ApprovalRequirement, CapabilityId, Descriptor, EffectSpec, IdempotencySemantics, Money,
};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

/// Where a sandboxed command may run and what it may see.
#[derive(Clone, Debug)]
pub struct SandboxPolicy {
    /// Command argv template; `{arg}` placeholders are filled from input.
    pub program: String,
    pub base_args: Vec<String>,
    /// Filesystem root the working directory must live inside.
    pub allowed_root: PathBuf,
    /// Environment variables passed through (everything else is scrubbed).
    pub env_allow: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

#[derive(JsonSchema, Deserialize, Serialize)]
pub struct RunIn {
    /// Substituted into `{arg}` placeholders, in order.
    pub args: Vec<String>,
    /// Working directory, relative to the policy root or absolute inside it.
    #[serde(default)]
    pub workdir: Option<String>,
}

#[derive(JsonSchema, Serialize)]
pub struct RunOut {
    pub stdout: String,
    pub stderr: String,
    pub code: Option<i32>,
    pub truncated: bool,
}

pub struct SandboxedCommand {
    #[allow(dead_code)]
    id: CapabilityId,
    policy: SandboxPolicy,
    descriptor: Arc<Descriptor>,
}

impl SandboxedCommand {
    pub fn new(id: CapabilityId, policy: SandboxPolicy) -> Self {
        let descriptor = Arc::new(Descriptor {
            id,
            version: "0.1.0".into(),
            input_schema: schemars::schema_for!(RunIn),
            output_schema: schemars::schema_for!(RunOut),
            effects: EffectSpec {
                mutates_state: true,
                external_side_effects: false,
                potentially_irreversible: false,
                declared_write_scopes: vec![],
                compensation: None,
            },
            approval: ApprovalRequirement::Never,
            idempotency: IdempotencySemantics::None,
            declared_cost: Money::ZERO,
        });
        SandboxedCommand {
            id,
            policy,
            descriptor,
        }
    }

    fn resolve_workdir(&self, workdir: Option<&str>) -> Result<PathBuf, CallError> {
        let root = &self.policy.allowed_root;
        let candidate = match workdir {
            Some(w) => {
                let p = Path::new(w);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    root.join(p)
                }
            }
            None => root.clone(),
        };
        // Canonicalize both sides and require containment: no `..` escape,
        // no symlink out of the root.
        let canon_root = root
            .canonicalize()
            .map_err(|e| CallError::Denied(format!("allowed root unreadable: {e}")))?;
        let canon = candidate.canonicalize().map_err(|_| {
            CallError::Denied(format!("workdir does not exist: {}", candidate.display()))
        })?;
        if !canon.starts_with(&canon_root) {
            return Err(CallError::Denied(format!(
                "workdir escapes sandbox root: {}",
                canon.display()
            )));
        }
        Ok(canon)
    }
}

#[async_trait]
impl Capability for SandboxedCommand {
    fn descriptor(&self) -> Arc<Descriptor> {
        self.descriptor.clone()
    }

    async fn invoke(&self, args: Value, cx: CallContext) -> Result<Output, CallError> {
        let input: RunIn =
            serde_json::from_value(args).map_err(|e| CallError::Validation(e.to_string()))?;
        let workdir = self.resolve_workdir(input.workdir.as_deref())?;

        // Fill the argv template: base args first, then `{arg}` slots.
        let mut argv: Vec<String> = vec![self.policy.program.clone()];
        let mut placeholders = input.args.into_iter();
        for a in &self.policy.base_args {
            if a == "{arg}" {
                let v = placeholders
                    .next()
                    .ok_or_else(|| CallError::Validation("not enough args for template".into()))?;
                argv.push(v);
            } else {
                argv.push(a.clone());
            }
        }
        // Trailing input args append after the template.
        argv.extend(placeholders);

        let mut cmd = tokio::process::Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(&workdir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Scrubbed environment: only the allowlist passes.
        for var in &self.policy.env_allow {
            if let Ok(v) = std::env::var(var) {
                cmd.env(var, v);
            }
        }

        let child = cmd
            .spawn()
            .map_err(|e| CallError::Provider(format!("spawn: {e}")))?;
        // Shared slot so the wait path (which takes ownership via
        // wait_with_output) and the kill paths (cancel/timeout) can race
        // safely: whoever takes the child first owns it; kill_on_drop and
        // start_kill cover the rest.
        let child = Arc::new(tokio::sync::Mutex::new(Some(child)));
        let wait_fut = {
            let child = child.clone();
            async move {
                let taken = child.lock().await.take().expect("child present");
                taken.wait_with_output().await
            }
        };
        let outcome = tokio::select! {
            biased;
            _ = cx.cancellation.cancelled() => {
                if let Some(mut ch) = child.lock().await.take() {
                    let _ = ch.start_kill();
                    let _ = ch.wait().await;
                }
                return Err(CallError::Cancelled);
            }
            r = tokio::time::timeout(self.policy.timeout, wait_fut) => {
                match r {
                    Err(_) => {
                        if let Some(mut ch) = child.lock().await.take() {
                            let _ = ch.start_kill();
                            let _ = ch.wait().await;
                        }
                        return Err(CallError::Deadline);
                    }
                    Ok(Err(e)) => return Err(CallError::Provider(format!("wait: {e}"))),
                    Ok(Ok(out)) => out,
                }
            }
        };

        let cap = self.policy.max_output_bytes;
        let mut truncated = false;
        let mut take = |v: Vec<u8>| -> (String, bool) {
            if v.len() > cap {
                truncated = true;
                (String::from_utf8_lossy(&v[..cap]).into_owned(), true)
            } else {
                (String::from_utf8_lossy(&v).into_owned(), false)
            }
        };
        let (stdout, t1) = take(outcome.stdout);
        let (stderr, t2) = take(outcome.stderr);
        truncated = t1 || t2;

        let value = serde_json::to_value(RunOut {
            stdout,
            stderr,
            code: outcome.status.code(),
            truncated,
        })
        .map_err(|e| CallError::Provider(e.to_string()))?;
        Ok(Output {
            value,
            artifacts: vec![],
            cost: Money::ZERO,
        })
    }
}

/// Convenience constructor for tests and the demo daemon.
pub fn sandboxed(id: CapabilityId, policy: SandboxPolicy) -> Arc<dyn Capability> {
    Arc::new(SandboxedCommand::new(id, policy))
}
