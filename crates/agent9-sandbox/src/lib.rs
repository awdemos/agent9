//! Native sandboxed provider (DESIGN.md section 8, item 2).
//!
//! Executes a fixed command template in a separate process with:
//! - a scoped working directory (must exist, must be inside the allowed
//!   root — no `..` escape), pinned by an `openat2` descriptor,
//! - Landlock filesystem confinement by default on Linux (fail closed if the
//!   kernel lacks Landlock; opt out with `with_landlock(false)`),
//! - a scrubbed environment (only explicitly allowed variables pass),
//! - hard timeout and output caps,
//! - cancellation that kills the process group.
//!
//! Landlock restricts filesystem paths, not syscalls or network sockets, and
//! there is no seccomp filter or mount namespace; `EffectSpec` stays policy
//! metadata (section 6). For hostile kernel exploits or network policy,
//! combine with a container, VM, or WASM runtime.

#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod seccomp;

/// Network policy for sandboxed children (default `NetworkPolicy::None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Deny IPv4/IPv6 socket creation via seccomp and all Landlock TCP ports.
    None,
    /// Allow outbound TCP connect only to listed ports (Landlock ABI >= 4); UDP/raw sockets blocked by seccomp.
    TcpPorts(Vec<u16>),
    /// Explicit opt-out with no network restrictions.
    Full,
}

use agent9_capability::{CallContext, CallError, Capability, Output};
use agent9_types::{
    ApprovalRequirement, CapabilityId, Descriptor, EffectSpec, IdempotencySemantics, Money,
};
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// `openat2` syscall number from the kernel ABI headers for this architecture
/// (437 on both x86_64 and aarch64 asm-generic; 428 on aarch64 is open_tree).
const SYS_OPENAT2: libc::c_long = libc::SYS_openat2 as libc::c_long;

/// Kernel `struct open_how` for `openat2`: flags, mode, resolve.
/// Kernel layout is three `__u64` words; `mode` must be full-width so no
/// uninitialized padding lands in the upper half of `mode`.
#[repr(C)]
struct OpenHow {
    flags: libc::c_ulong,
    mode: libc::c_ulong,
    resolve: libc::c_ulong,
}

const RESOLVE_NO_SYMLINKS: libc::c_ulong = 0x04;

/// Pin the working directory to a kernel file descriptor resolved without
/// following any symlink. Returns the fd (O_PATH, directory) or an error. The
/// caller must close the fd; on success the child inherits it and `fchdir`s
/// onto it, so a workdir swapped after `canonicalize` cannot redirect the
/// child to a different directory.
#[cfg(unix)]
fn pin_workdir(path: &Path) -> io::Result<RawFd> {
    // O_PATH is (1 << 21) = 0o10000000 on Linux asm-generic, not 0o4000000.
    const O_PATH: libc::c_ulong = libc::O_PATH as libc::c_ulong;
    let c_path = std::ffi::CString::new(path.as_os_str().to_string_lossy().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "workdir contains NUL"))?;
    let how = OpenHow {
        flags: O_PATH,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Reject anything that is not a directory before handing the fd to a child.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd as RawFd, &mut stat) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd as RawFd) };
        return Err(err);
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        unsafe { libc::close(fd as RawFd) };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workdir is not a directory",
        ));
    }
    Ok(fd as RawFd)
}

/// Read from a pipe until EOF or `limit` bytes, never buffering more than
/// `limit + 1`. Returns (bytes, hit_limit). The extra byte distinguishes
/// "exactly at cap" from "over cap" so truncation is reported honestly.
async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut r: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(limit.min(8 * 1024));
    let mut chunk = vec![0u8; 8 * 1024];
    loop {
        if buf.len() >= limit {
            // Try one more read to know whether the stream is longer.
            let n = r.read(&mut chunk[..1]).await?;
            if n == 0 {
                return Ok((buf, false));
            }
            return Ok((buf, true));
        }
        let want = chunk.len().min(limit + 1 - buf.len());
        let n = r.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Ok((buf, false));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Trim a bounded read to at most `cap` bytes, reporting whether anything was
/// dropped. The probe byte past the cap is never retained.
fn trim_to_cap(bytes: Vec<u8>, cap: usize, hit_limit: bool) -> (Vec<u8>, bool) {
    let over = bytes.len() > cap;
    if over {
        (bytes[..cap].to_vec(), true)
    } else {
        (bytes, hit_limit)
    }
}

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
    landlock: bool,
    extra_ro_paths: Vec<PathBuf>,
    extra_rw_paths: Vec<PathBuf>,
    network_policy: NetworkPolicy,
    max_memory_bytes: Option<u64>,
    max_file_bytes: Option<u64>,
    max_cpu_secs: Option<u64>,
    #[cfg(feature = "test-util")]
    panic_capture: std::sync::atomic::AtomicBool,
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
            landlock: cfg!(target_os = "linux"),
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
            network_policy: NetworkPolicy::None,
            max_memory_bytes: Some(2 * 1024 * 1024 * 1024),
            max_file_bytes: Some(64 * 1024 * 1024),
            max_cpu_secs: None,
            #[cfg(feature = "test-util")]
            panic_capture: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Wraps the configured command as a trait-object provider.
    pub fn into_dyn(self) -> Arc<dyn Capability> {
        Arc::new(self)
    }

    /// Enables or disables Landlock filesystem confinement (Linux only).
    pub fn with_landlock(mut self, enabled: bool) -> Self {
        self.landlock = enabled;
        self
    }

    /// Extra read-only paths allowed through Landlock.
    pub fn with_extra_ro_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.extra_ro_paths = paths;
        self
    }

    /// Extra read-write paths allowed through Landlock (for example GPU device nodes).
    pub fn with_extra_rw_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.extra_rw_paths = paths;
        self
    }

    /// Sets network policy (default `NetworkPolicy::None`; `TcpPorts` requires Landlock).
    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = policy;
        self
    }

    /// Sets RLIMIT_AS address-space cap in bytes (`None` disables; default 2 GiB).
    pub fn with_max_memory_bytes(mut self, bytes: Option<u64>) -> Self {
        self.max_memory_bytes = bytes;
        self
    }

    /// Sets RLIMIT_FSIZE per-file write cap in bytes (`None` disables; default 64 MiB).
    pub fn with_max_file_bytes(mut self, bytes: Option<u64>) -> Self {
        self.max_file_bytes = bytes;
        self
    }

    /// Sets RLIMIT_CPU soft limit in seconds (default `timeout_secs + 5` backstop).
    pub fn with_max_cpu_secs(mut self, secs: Option<u64>) -> Self {
        self.max_cpu_secs = secs;
        self
    }

    /// Requires `idempotency_key` on invocations and enables broker replay deduplication.
    pub fn with_idempotency_key_required(mut self, required: bool) -> Self {
        let mut d = (*self.descriptor).clone();
        d.idempotency = if required {
            IdempotencySemantics::KeyRequired
        } else {
            IdempotencySemantics::None
        };
        self.descriptor = Arc::new(d);
        self
    }

    /// Test seam: the next invocation's stdout capture task panics after
    /// spawn, witnessing that post-spawn capture failure is Unknown.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn panic_stdout_capture(&self) {
        self.panic_capture
            .store(true, std::sync::atomic::Ordering::SeqCst);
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
        // Pin the workdir to a kernel fd resolved without following symlinks.
        // The child fchdir's onto this fd in pre_exec, so a directory swapped
        // after canonicalize cannot redirect the child elsewhere.
        #[cfg(unix)]
        let pinned = pin_workdir(&workdir)
            .map_err(|e| CallError::Validation(format!("workdir pin failed: {e}")))?;
        #[cfg(not(unix))]
        let pinned = ();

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
        // Trailing input args append after the template. Surplus args beyond
        // the template's `{arg}` slots are refused: appending would let a
        // caller inject flags the template never intended.
        let surplus: Vec<String> = placeholders.collect();
        if !surplus.is_empty() {
            return Err(CallError::Validation(format!(
                "template accepts {} args, got {}",
                self.policy
                    .base_args
                    .iter()
                    .filter(|a| *a == "{arg}")
                    .count(),
                self.policy
                    .base_args
                    .iter()
                    .filter(|a| *a == "{arg}")
                    .count()
                    + surplus.len()
            )));
        }

        // A pre-cancelled invocation must not spawn at all.
        if cx.cancellation.is_cancelled() {
            return Err(CallError::Cancelled);
        }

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
        if matches!(self.network_policy, NetworkPolicy::TcpPorts(_)) && !self.landlock {
            return Err(CallError::Denied(
                "tcp_ports network policy requires Landlock enabled".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        let mut prepared_seccomp = seccomp::PreparedSeccomp::for_policy(&self.network_policy)
            .map_err(|e| CallError::Denied(format!("seccomp setup failed: {e}")))?;
        #[cfg(target_os = "linux")]
        let prepared_ruleset = if self.landlock {
            let canon_root = self
                .policy
                .allowed_root
                .canonicalize()
                .map_err(|e| CallError::Denied(format!("sandbox root canonicalize: {e}")))?;
            Some(
                landlock::prepare_ruleset(
                    &canon_root,
                    &self.extra_ro_paths,
                    &self.extra_rw_paths,
                    &self.network_policy,
                )
                .map_err(|e| CallError::Denied(format!("landlock ruleset setup failed: {e}")))?,
            )
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let landlock_fd = prepared_ruleset.as_ref().map(|p| p.ruleset_fd);
        #[cfg(not(target_os = "linux"))]
        if self.landlock || !matches!(self.network_policy, NetworkPolicy::Full) {
            return Err(CallError::Denied("landlock/seccomp require Linux".into()));
        }
        let max_mem = self.max_memory_bytes;
        let max_file = self.max_file_bytes;
        let cpu_secs = self
            .max_cpu_secs
            .unwrap_or_else(|| self.policy.timeout.as_secs().saturating_add(5));
        let enforce_seccomp = self.network_policy != NetworkPolicy::Full;

        // Put the child in its own process group so cancellation can signal
        // the whole tree, not just the direct child.
        #[cfg(unix)]
        unsafe {
            let pinned_fd: RawFd = pinned;
            #[cfg(target_os = "linux")]
            let ll_fd = landlock_fd;
            #[cfg(not(target_os = "linux"))]
            let ll_fd: Option<RawFd> = None;
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fchdir(pinned_fd) == -1 {
                    return Err(io::Error::last_os_error());
                }
                libc::close(pinned_fd);
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                for (res, limit) in [
                    (libc::RLIMIT_AS, max_mem),
                    (libc::RLIMIT_FSIZE, max_file),
                    (libc::RLIMIT_CPU, Some(cpu_secs)),
                ] {
                    if let Some(v) = limit {
                        let lim = libc::rlimit {
                            rlim_cur: v as _,
                            rlim_max: if res == libc::RLIMIT_CPU { (v + 5) as _ } else { v as _ },
                        };
                        if libc::setrlimit(res, &lim) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                }
                #[cfg(target_os = "linux")]
                if enforce_seccomp
                    && let Some(ref mut sp) = prepared_seccomp
                {
                    sp.apply()?;
                }
                if let Some(fd) = ll_fd
                    && libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        #[cfg(not(unix))]
        let _ = pinned;

        let spawn_result = cmd.spawn();
        #[cfg(target_os = "linux")]
        drop(prepared_ruleset);
        #[cfg(unix)]
        unsafe {
            libc::close(pinned as RawFd);
        }
        let mut child = spawn_result.map_err(|e| CallError::Provider(format!("spawn: {e}")))?;
        // Past this point the command exists and may already have had side
        // effects, so every failure below is Unknown, never a definite
        // Provider error: a definite failure would release the cost estimate
        // and let a keyed retry re-execute committed work.
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CallError::Unknown("stdout pipe missing".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| CallError::Unknown("stderr pipe missing".into()))?;

        let cap = self.policy.max_output_bytes;
        // Capture the pid up front: the wait path moves the Child out of the
        // slot, but cancellation must still be able to signal the whole group
        // by pid even after ownership has moved.
        let child_pid = child.id();
        let stdout_slot = Arc::new(tokio::sync::Mutex::new(Some(child)));

        // Bounded capture: read stdout/stderr concurrently, each capped at
        // `cap` bytes, so a runaway producer cannot make the broker buffer an
        // unbounded amount.
        let cap_stdout = cap;
        #[cfg(feature = "test-util")]
        let panic_stdout = self
            .panic_capture
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(feature = "test-util"))]
        let panic_stdout = false;
        let stdout_fut = tokio::spawn(async move {
            if panic_stdout {
                // Witness seam: a panicking capture after spawn must surface
                // as Unknown, never a definite failure.
                panic!("injected stdout capture failure");
            }
            read_bounded(stdout, cap_stdout).await
        });
        let cap_stderr = cap;
        let stderr_fut = tokio::spawn(async move { read_bounded(stderr, cap_stderr).await });

        let wait_fut = {
            let slot = stdout_slot.clone();
            async move {
                let mut taken = slot.lock().await.take().expect("child present");
                taken.wait().await
            }
        };
        let status = tokio::select! {
            biased;
            _ = cx.cancellation.cancelled() => {
                kill_group(child_pid, &stdout_slot).await;
                return Err(CallError::Cancelled);
            }
            r = tokio::time::timeout(self.policy.timeout, wait_fut) => match r {
                Err(_) => {
                    kill_group(child_pid, &stdout_slot).await;
                    return Err(CallError::Deadline);
                }
                Ok(Err(e)) => return Err(CallError::Unknown(format!("wait: {e}"))),
                Ok(Ok(status)) => status,
            }
        };

        // Collect capture results; a failed capture after spawn is Unknown.
        let (stdout_bytes, t1) = stdout_fut
            .await
            .map_err(|e| CallError::Unknown(format!("stdout capture: {e}")))?
            .map_err(|e| CallError::Unknown(format!("stdout read: {e}")))?;
        let (stdout_bytes, t1) = trim_to_cap(stdout_bytes, cap, t1);
        let (stderr_bytes, t2) = stderr_fut
            .await
            .map_err(|e| CallError::Unknown(format!("stderr capture: {e}")))?
            .map_err(|e| CallError::Unknown(format!("stderr read: {e}")))?;
        let (stderr_bytes, t2) = trim_to_cap(stderr_bytes, cap, t2);
        let truncated = t1 || t2;
        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        let value = serde_json::to_value(RunOut {
            stdout,
            stderr,
            code: status.code(),
            truncated,
        })
        .map_err(|e| CallError::Unknown(e.to_string()))?;
        Ok(Output {
            value,
            artifacts: vec![],
            cost: Money::ZERO,
        })
    }
}

/// Signal the child's whole process group by pid, then reap it. The pid is
/// passed in because the wait path may already own the Child handle; the
/// group signal must not depend on who holds it. Falls back to killing just
/// the child if the group cannot be signalled.
#[cfg(unix)]
async fn kill_group(
    pid: Option<u32>,
    slot: &Arc<tokio::sync::Mutex<Option<tokio::process::Child>>>,
) {
    if let Some(pid) = pid {
        // Negative pid signals the process group (the child is a group
        // leader thanks to setsid).
        unsafe {
            libc::kill(0 - pid as libc::pid_t, libc::SIGKILL);
        }
    }
    // Reap whatever handle is still around so we do not leak a zombie.
    if let Some(mut ch) = slot.lock().await.take() {
        let _ = ch.wait().await;
    }
}

#[cfg(not(unix))]
async fn kill_group(
    _pid: Option<u32>,
    slot: &Arc<tokio::sync::Mutex<Option<tokio::process::Child>>>,
) {
    if let Some(mut ch) = slot.lock().await.take() {
        let _ = ch.start_kill();
        let _ = ch.wait().await;
    }
}

/// Convenience constructor for tests and the demo daemon.
pub fn sandboxed(id: CapabilityId, policy: SandboxPolicy) -> Arc<dyn Capability> {
    Arc::new(SandboxedCommand::new(id, policy))
}
