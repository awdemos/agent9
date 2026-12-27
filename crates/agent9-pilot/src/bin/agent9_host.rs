use agent9_pilot::config::load_json;
use agent9_pilot::{host, read_key_file};
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next().map(PathBuf::from),
            "--key-file" => key_file = args.next().map(PathBuf::from),
            _ => {
                eprintln!(
                    "unknown argument: {arg}; usage: agent9-host --config host.json --key-file key"
                );
                std::process::exit(2);
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("missing --config");
        std::process::exit(2);
    };
    let key = match key_file {
        Some(p) => read_key_file(p),
        None => Err("missing --key-file".to_string()),
    };
    let key = match key {
        Ok(k) => k,
        Err(e) => {
            eprintln!("agent9-host key error: {e}");
            std::process::exit(1);
        }
    };
    let config = match load_json::<agent9_pilot::config::HostConfig>(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent9-host config error: {e}");
            std::process::exit(1);
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("agent9-host runtime error: {e}");
            std::process::exit(1);
        }
    };
    rt.block_on(async move {
        match host::start_servers(&config, &key).await {
            Ok(addrs) => {
                for (tool, addr) in config.tools.iter().zip(addrs.iter()) {
                    eprintln!("agent9-host: tool {} serving on {}", tool.name, addr);
                }
                println!(
                    "{}",
                    serde_json::to_string(&addrs).unwrap_or_else(|_| "[]".into())
                );
            }
            Err(e) => {
                eprintln!("agent9-host failed: {e}");
                std::process::exit(1);
            }
        }
        std::future::pending::<()>().await;
    });
}
