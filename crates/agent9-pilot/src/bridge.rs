use crate::config::{BridgeConfig, RemoteToolEntry, load_json};
use crate::read_key_file;
use agent9_broker::{Broker, ControlPlane};
use agent9_event::{ArtifactStore, EventLog};
use agent9_grant::in_seconds;
use agent9_remote::{RemoteCapability, RemoteCredentials};
use agent9_store::{SqliteStore, Store};
use agent9_types::{GrantLimits, Money, PrincipalId, Rights, TargetId, TaskId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SavedBinding {
    target: TargetId,
    task: TaskId,
    token: [u8; 32],
}

struct BoundTool {
    description: String,
    schema: serde_json::Value,
    token: [u8; 32],
    task: TaskId,
}

/// Local capability broker exposing configured remote tools to MCP clients.
pub struct Bridge {
    config: BridgeConfig,
    broker: Arc<Broker>,
    tools: Vec<(String, BoundTool)>,
    persistent: bool,
    http_auth_token: Option<String>,
}

impl Bridge {
    /// Connects all configured remotes, registers/rebinds them, and restores
    /// saved capability tokens so grant budgets survive bridge restarts.
    pub async fn open(config: BridgeConfig) -> Result<Arc<Self>, String> {
        let key = read_key_file(&config.key_file)?;
        let identity: &'static str = Box::leak(config.identity.clone().into_boxed_str());
        let key_static: &'static str = Box::leak(key.into_boxed_str());
        let creds = RemoteCredentials {
            identity,
            key: key_static,
        };

        let mut persistent = true;
        let mut saved: HashMap<String, SavedBinding> = HashMap::new();

        let http_auth_token = match &config.http_auth_token_file {
            Some(path) => Some(load_http_token(path)?),
            None => None,
        };

        let broker: Arc<Broker> = {
            let opened = open_store_and_recover(&config.db_path, config.db_synchronous_full);
            match opened {
                Ok(b) => b,
                Err(err) if config.allow_ephemeral_fallback => {
                    eprintln!(
                        "agent9-mcp-bridge: durable store unavailable ({err}); using ephemeral broker (allow_ephemeral_fallback=true)"
                    );
                    persistent = false;
                    Arc::new(Broker::new(EventLog::new(), ArtifactStore::new()))
                }
                Err(err) => {
                    return Err(format!(
                        "durable store {} unavailable: {err}; refusing ephemeral fallback (set allow_ephemeral_fallback=true to override)",
                        config.db_path.display()
                    ));
                }
            }
        };

        if persistent
            && let Ok(text) = std::fs::read_to_string(&config.state_path)
            && let Ok(map) = serde_json::from_str::<HashMap<String, SavedBinding>>(&text)
        {
            saved = map;
        }

        let cp = ControlPlane::new(&broker);
        let mut tools = Vec::with_capacity(config.remotes.len());
        for remote in &config.remotes {
            let cap = RemoteCapability::connect(remote.addr, &creds)
                .await
                .map_err(|e| format!("connect remote {} ({}): {e}", remote.name, remote.addr))?;
            let desc = cap.descriptor();

            let mut target: Option<TargetId> = None;
            let mut reused: Option<([u8; 32], TaskId)> = None;
            let mut rebind_err: Option<String> = None;
            if persistent
                && let Some(prev) = saved.get(&remote.name)
            {
                match broker.rebind_provider(prev.target, cap.clone()) {
                    Ok(()) => {
                        target = Some(prev.target);
                        if let Some(live) = broker.capability(&prev.token) {
                            let g = live.grant();
                            if !g.is_expired() && !g.is_revoked() {
                                reused = Some((prev.token, prev.task));
                            }
                        }
                    }
                    Err(e) => rebind_err = Some(e.to_string()),
                }
            }
            let target = match target {
                Some(t) => t,
                None => broker.register(cap.clone()).map_err(|e| match &rebind_err {
                    Some(re) => format!(
                        "remote {} target could not be rebound ({re}) and fresh registration failed ({e}); bump remote version or capability_id for schema changes, or use a fresh bridge db_path/state_path to issue new grants",
                        remote.name
                    ),
                    None => format!("register {}: {e}", remote.name),
                })?,
            };

            let (token, task) = match reused {
                Some(pair) => pair,
                None => {
                    let limits = GrantLimits {
                        expires_at: in_seconds(config.grant.expires_secs),
                        max_calls: config.grant.max_calls,
                        max_cost: config.grant.max_cost_micros.map(|micros| Money { micros }),
                        max_delegation_depth: config.grant.max_delegation_depth,
                        argument_schema: None,
                        scopes: vec![],
                    };
                    let grant = cp
                        .issue_grant(
                            PrincipalId::new(config.principal_id),
                            Rights::READ | Rights::INVOKE,
                            limits,
                        )
                        .map_err(|e| format!("issue grant for {}: {e}", remote.name))?;
                    let cap_handle = cp
                        .issue_cap(target, grant, TaskId::new(config.task_id))
                        .map_err(|e| format!("issue cap for {}: {e}", remote.name))?;
                    (*cap_handle.token_bytes(), cap_handle.task())
                }
            };

            if persistent {
                saved.insert(
                    remote.name.clone(),
                    SavedBinding {
                        target,
                        task,
                        token,
                    },
                );
            }

            let schema = serde_json::to_value(&desc.input_schema)
                .map_err(|e| format!("serialize schema for {}: {e}", remote.name))?;
            let description = tool_description(remote, &desc.idempotency);
            tools.push((
                remote.name.clone(),
                BoundTool {
                    description,
                    schema,
                    token,
                    task,
                },
            ));
        }

        if persistent {
            write_state(&config, &saved)?;
        }

        Ok(Arc::new(Self {
            config,
            broker,
            tools,
            persistent,
            http_auth_token,
        }))
    }

    /// Expected HTTP bearer token for `/mcp`, if `http_auth_token_file` is set.
    pub fn http_auth_token(&self) -> Option<&str> {
        self.http_auth_token.as_deref()
    }

    /// Whether this bridge owns a durable SQLite store (false means fallback).
    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    /// Builds the MCP `tools/list` payload.
    pub fn list_tools(&self) -> serde_json::Value {
        let arr: Vec<serde_json::Value> = self
            .tools
            .iter()
            .map(|(name, t)| {
                serde_json::json!({
                    "name": name,
                    "description": t.description,
                    "inputSchema": t.schema,
                })
            })
            .collect();
        serde_json::json!({ "tools": arr })
    }

    /// Invokes one bridged tool through the local broker, returning an MCP
    /// `CallToolResult` JSON value. Broker denials become `isError: true`.
    pub async fn call_tool(&self, name: &str, args: serde_json::Value) -> serde_json::Value {
        self.call_tool_with_key(name, args, None).await
    }

    /// Same as `call_tool`, forwarding an optional MCP `_meta.idempotencyKey`
    /// (or explicit key) into `args.idempotency_key` without overwriting an
    /// existing argument-level key.
    pub async fn call_tool_with_key(
        &self,
        name: &str,
        mut args: serde_json::Value,
        idempotency_key: Option<String>,
    ) -> serde_json::Value {
        let Some((_, tool)) = self.tools.iter().find(|(n, _)| n == name) else {
            return serde_json::json!({
                "content": [{"type": "text", "text": format!("unknown agent9 tool: {name}")}],
                "isError": true,
            });
        };
        if let Some(key) = idempotency_key {
            if key.trim().is_empty() {
                return serde_json::json!({
                    "content": [{"type": "text", "text": "idempotency key must not be empty"}],
                    "isError": true,
                });
            }
            if !args.is_object() {
                args = serde_json::json!({});
            }
            if let Some(map) = args.as_object_mut()
                && !map.contains_key("idempotency_key")
            {
                map.insert("idempotency_key".into(), serde_json::Value::String(key));
            }
        }
        match self.broker.invoke(&tool.token, tool.task, args).await {
            Ok(out) => {
                let pretty = serde_json::to_string_pretty(&out.value)
                    .unwrap_or_else(|_| out.value.to_string());
                serde_json::json!({
                    "content": [{"type": "text", "text": pretty}],
                    "structuredContent": out.value,
                    "isError": false,
                })
            }
            Err(err) => serde_json::json!({
                "content": [{"type": "text", "text": format!("agent9 call denied/failed: {err}")}],
                "isError": true,
            }),
        }
    }

    /// Path to the durable DB if persistent.
    pub fn db_path(&self) -> &Path {
        &self.config.db_path
    }
}

fn tool_description(
    remote: &RemoteToolEntry,
    _idem: &agent9_types::IdempotencySemantics,
) -> String {
    format!(
        "{} (remote agent9 capability at {}; pass JSON args matching inputSchema)",
        remote.description, remote.addr
    )
}

fn load_http_token(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("stat http_auth_token_file {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "http_auth_token_file {} must have mode 0600 or stricter (no group/other access)",
            path.display()
        ));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("read http_auth_token_file {}: {e}", path.display()))?;
    let token = raw.trim();
    if token.len() < 16 {
        return Err("http_auth_token_file token must be at least 16 characters".into());
    }
    Ok(token.to_string())
}

fn open_store_and_recover(path: &Path, synchronous_full: bool) -> Result<Arc<Broker>, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create db dir {}: {e}", parent.display()))?;
    }
    if let Ok(mut perms) = std::fs::metadata(parent_or_dot(path)).map(|m| m.permissions()) {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o700);
        let _ = std::fs::set_permissions(parent_or_dot(path), perms);
    }
    let store = SqliteStore::open_with_sync(path, synchronous_full).map_err(|e| e.to_string())?;
    let store_dyn: Arc<dyn Store> = store;
    let broker = Broker::recover(store_dyn).map_err(|e| e.to_string())?;
    Ok(Arc::new(broker))
}

fn parent_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn write_state(config: &BridgeConfig, saved: &HashMap<String, SavedBinding>) -> Result<(), String> {
    if let Some(parent) = config.state_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create state dir {}: {e}", parent.display()))?;
    }
    let tmp = config.state_path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(saved).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, data).map_err(|e| format!("write state tmp: {e}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &config.state_path).map_err(|e| format!("rename state file: {e}"))?;
    Ok(())
}

/// Loads `BridgeConfig` from JSON.
pub fn load_bridge_config(path: &Path) -> Result<BridgeConfig, String> {
    load_json(path)
}
