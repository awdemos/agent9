use agent9_pilot::bridge::{Bridge, load_bridge_config};
use agent9_pilot::http::{serve_http, validate_loopback_bind};
use agent9_pilot::mcp::serve_stdio;
use std::io::{BufReader, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    let mut http_addr: Option<SocketAddr> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next().map(PathBuf::from),
            "--http" => {
                let raw = args.next().unwrap_or_default();
                match raw.parse::<SocketAddr>() {
                    Ok(addr) => http_addr = Some(addr),
                    Err(e) => {
                        eprintln!("invalid --http address {raw}: {e}");
                        std::process::exit(2);
                    }
                }
            }
            _ => {
                eprintln!(
                    "unknown argument: {arg}; usage: agent9-mcp-bridge --config bridge.json [--http 127.0.0.1:18720]"
                );
                std::process::exit(2);
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("missing --config");
        std::process::exit(2);
    };
    if let Some(addr) = http_addr
        && let Err(e) = validate_loopback_bind(addr)
    {
        eprintln!("{e}");
        std::process::exit(2);
    }
    let config = match load_bridge_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agent9-mcp-bridge config error: {e}");
            std::process::exit(1);
        }
    };

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("agent9-mcp-bridge runtime error: {e}");
            std::process::exit(1);
        }
    };

    if let Some(addr) = http_addr {
        let code = rt.block_on(async move {
            let bridge = match Bridge::open(config).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("agent9-mcp-bridge init failed: {e}");
                    return 1;
                }
            };
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("agent9-mcp-bridge HTTP bind {addr} failed: {e}");
                    return 1;
                }
            };
            let bound = listener.local_addr().unwrap_or(addr);
            eprintln!(
                "agent9-mcp-bridge: HTTP MCP listening on http://{bound}/mcp (persistent={}, tools={})",
                bridge.is_persistent(),
                bridge.list_tools()["tools"]
                    .as_array()
                    .map_or(0, |a| a.len())
            );
            match serve_http(bridge, listener).await {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("agent9-mcp-bridge HTTP error: {e}");
                    1
                }
            }
        });
        std::process::exit(code);
    }

    let bridge = match rt.block_on(Bridge::open(config)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("agent9-mcp-bridge init failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!(
        "agent9-mcp-bridge: ready (persistent={}, tools={})",
        bridge.is_persistent(),
        bridge.list_tools()["tools"]
            .as_array()
            .map_or(0, |a| a.len())
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();
    if let Err(e) = serve_stdio(bridge, reader, writer, rt.handle()) {
        eprintln!("agent9-mcp-bridge stdio error: {e}");
        std::process::exit(1);
    }
    let _ = std::io::stdout().flush();
}
