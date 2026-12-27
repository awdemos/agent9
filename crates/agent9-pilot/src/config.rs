use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Configuration for `agent9-host`: a set of sandboxed remote tools.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostConfig {
    /// Address to bind remote servers on, e.g. `127.0.0.1` or a LAN IP.
    pub bind_addr: String,
    /// Broker identity allowed to call these tools.
    pub identity: String,
    /// Root directory that all sandboxed working directories must stay inside.
    pub root: PathBuf,
    /// Tools to serve; each gets its own authenticated `RemoteServer`.
    pub tools: Vec<HostTool>,
    /// Extra independent broker identities and key files accepted by every server
    /// (outcomes and idempotency records are namespaced per identity on the host).
    #[serde(default)]
    pub extra_identities: Vec<HostIdentity>,
}

/// One sandboxed remote tool served on its own TCP port.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostTool {
    /// Human-readable tool name (informational on host; bridge sets MCP names).
    pub name: String,
    /// Capability ID; must be unique per tool on this broker. Defaults to `port`.
    #[serde(default)]
    pub capability_id: Option<u64>,
    /// TCP port to bind on `bind_addr` (use 0 in tests for an ephemeral port).
    pub port: u16,
    /// Absolute program path executed without a shell.
    pub program: String,
    /// Fixed argv template; `{arg}` consumes one element of caller `args`.
    pub base_args: Vec<String>,
    /// Environment variables allowed through to the child (all others scrubbed).
    #[serde(default = "default_env_allow")]
    pub env_allow: Vec<String>,
    /// Per-invocation timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum combined captured stdout/stderr bytes per invocation.
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    /// Apply Landlock filesystem confinement (default true; fails closed if unsupported).
    #[serde(default = "default_landlock")]
    pub landlock: bool,
    /// Extra filesystem paths readable inside the Landlock sandbox.
    #[serde(default)]
    pub extra_ro_paths: Vec<PathBuf>,
    /// Extra filesystem paths readable and writable inside the Landlock sandbox.
    #[serde(default)]
    pub extra_rw_paths: Vec<PathBuf>,
    /// Require caller `idempotency_key` and deduplicate broker invocations by key.
    #[serde(default)]
    pub require_idempotency_key: bool,
    /// Network policy: `none` (default, all IP sockets blocked), `tcp_ports`
    /// (outbound TCP to `allowed_tcp_ports` only, UDP blocked), or `full` (opt-out).
    #[serde(default = "default_network_policy")]
    pub network_policy: String,
    /// Outbound TCP ports allowed when `network_policy` is `tcp_ports`.
    #[serde(default)]
    pub allowed_tcp_ports: Vec<u16>,
    /// Child address-space memory cap in bytes (default 2 GiB; null disables, for GPU tools).
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: Option<u64>,
    /// Child per-file write cap in bytes (default 64 MiB; null disables).
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: Option<u64>,
}

/// Additional named identity and its pre-shared key file accepted by `agent9-host`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostIdentity {
    pub identity: String,
    pub key_file: PathBuf,
}

fn default_env_allow() -> Vec<String> {
    vec!["PATH".into()]
}

fn default_timeout_secs() -> u64 {
    60
}

fn default_max_output_bytes() -> usize {
    65536
}

fn default_landlock() -> bool {
    true
}

fn default_network_policy() -> String {
    "none".into()
}

fn default_max_memory_bytes() -> Option<u64> {
    Some(2 * 1024 * 1024 * 1024)
}

fn default_max_file_bytes() -> Option<u64> {
    Some(64 * 1024 * 1024)
}

/// Configuration for `agent9-mcp-bridge`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BridgeConfig {
    /// SQLite store path for durable grants, budgets, and audit events.
    pub db_path: PathBuf,
    /// State file mapping tool names to target IDs and bearer tokens.
    pub state_path: PathBuf,
    /// Identity presented to remote hosts.
    pub identity: String,
    /// Path to the shared remote pre-shared key file.
    pub key_file: PathBuf,
    /// Principal that receives the root grants.
    #[serde(default = "default_principal_id")]
    pub principal_id: u64,
    /// Task ID bound to the bridge's capabilities.
    #[serde(default = "default_task_id")]
    pub task_id: u64,
    /// Root grant limits for bridged tools.
    pub grant: BridgeGrantLimits,
    /// Remote agent9 servers to expose as MCP tools.
    pub remotes: Vec<RemoteToolEntry>,
    /// Allow falling back to an ephemeral in-memory broker when SQLite is
    /// unavailable (default false: fail closed so budgets cannot silently reset).
    #[serde(default)]
    pub allow_ephemeral_fallback: bool,
    /// Optional 0600 file holding a bearer token required on HTTP `/mcp` requests.
    #[serde(default)]
    pub http_auth_token_file: Option<PathBuf>,
    /// Use SQLite `synchronous=FULL` (power-loss durability) for bridge DB instead of `NORMAL`.
    #[serde(default)]
    pub db_synchronous_full: bool,
}

/// Grant budget and expiry for tools exposed by the bridge.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BridgeGrantLimits {
    /// Grant lifetime in seconds (refreshed only when a grant is reissued).
    #[serde(default = "default_expires_secs")]
    pub expires_secs: u64,
    /// Maximum invocations per tool before calls are denied.
    pub max_calls: Option<u64>,
    /// Maximum cost in micro-units per grant, if any.
    #[serde(default)]
    pub max_cost_micros: Option<u64>,
    /// Maximum delegation depth allowed from this grant (0 = cannot delegate).
    #[serde(default)]
    pub max_delegation_depth: u8,
}

/// One remote capability exposed to MCP clients.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RemoteToolEntry {
    /// MCP tool name.
    pub name: String,
    /// Tool description shown to the model.
    pub description: String,
    /// Socket address of the remote `agent9-host` tool (`host:port`).
    pub addr: std::net::SocketAddr,
}

fn default_principal_id() -> u64 {
    1
}

fn default_task_id() -> u64 {
    1
}

fn default_expires_secs() -> u64 {
    86400
}

/// Reads a JSON config file.
pub fn load_json<T: serde::de::DeserializeOwned>(path: &std::path::Path) -> Result<T, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read config {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parse config {}: {e}", path.display()))
}
