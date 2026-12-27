use crate::config::{HostConfig, load_json};
use agent9_remote::{RemoteCredentials, RemoteServer};
use agent9_sandbox::SandboxedCommand;
use agent9_types::CapabilityId;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// Starts all configured `RemoteServer`s and returns their bound addresses in
/// config order. Servers keep running on the current tokio runtime.
pub async fn start_servers(config: &HostConfig, key: &str) -> Result<Vec<SocketAddr>, String> {
    if config.tools.is_empty() {
        return Err("host config must declare at least one tool".into());
    }
    std::fs::create_dir_all(&config.root)
        .map_err(|e| format!("create sandbox root {}: {e}", config.root.display()))?;
    let root = config
        .root
        .canonicalize()
        .map_err(|e| format!("canonicalize sandbox root {}: {e}", config.root.display()))?;
    let bind_ip: IpAddr = config
        .bind_addr
        .parse()
        .map_err(|e| format!("invalid bind_addr {}: {e}", config.bind_addr))?;

    let identity: &'static str = Box::leak(config.identity.clone().into_boxed_str());
    let key_static: &'static str = Box::leak(key.to_string().into_boxed_str());

    let mut addrs = Vec::with_capacity(config.tools.len());
    for (idx, tool) in config.tools.iter().enumerate() {
        let cap_id = tool.capability_id.unwrap_or_else(|| (idx as u64) + 1);
        let policy = agent9_sandbox::SandboxPolicy {
            program: tool.program.clone(),
            base_args: tool.base_args.clone(),
            allowed_root: root.clone(),
            env_allow: tool.env_allow.clone(),
            timeout: Duration::from_secs(tool.timeout_secs),
            max_output_bytes: tool.max_output_bytes,
        };
        let mut extra_ro = tool.extra_ro_paths.clone();
        for arg in &tool.base_args {
            let p = std::path::Path::new(arg);
            if p.is_absolute() && p.is_file() {
                let canon = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
                if !extra_ro.contains(&canon) {
                    extra_ro.push(canon);
                }
            }
        }
        let provider = SandboxedCommand::new(CapabilityId::new(cap_id), policy)
            .with_landlock(tool.landlock)
            .with_extra_ro_paths(extra_ro)
            .with_extra_rw_paths(tool.extra_rw_paths.clone())
            .with_idempotency_key_required(tool.require_idempotency_key)
            .into_dyn();
        let creds = RemoteCredentials {
            identity,
            key: key_static,
        };
        let server = RemoteServer::new(provider, creds);
        let handle = server
            .serve(SocketAddr::new(bind_ip, tool.port))
            .await
            .map_err(|e| format!("bind tool {} on {}: {e}", tool.name, tool.port))?;
        addrs.push(handle.addr());
    }
    Ok(addrs)
}

/// Loads `HostConfig` from a JSON file path.
pub fn load_host_config(path: &Path) -> Result<HostConfig, String> {
    load_json(path)
}
