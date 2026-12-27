//! Cross-host capability broker pilot: `agent9-host` remote sandboxed tool
//! servers and `agent9-mcp-bridge` stdio MCP bridge into a local broker.

pub mod bridge;
pub mod config;
pub mod host;
pub mod http;
pub mod mcp;

use std::path::Path;

/// Reads and validates the shared remote pre-shared key from a file.
pub fn read_key_file(path: impl AsRef<Path>) -> Result<String, String> {
    let raw = std::fs::read_to_string(path.as_ref())
        .map_err(|e| format!("read key file {}: {e}", path.as_ref().display()))?;
    let key = raw.trim();
    if key.len() < 32 {
        return Err(format!(
            "key in {} must be at least 32 characters",
            path.as_ref().display()
        ));
    }
    Ok(key.to_string())
}
