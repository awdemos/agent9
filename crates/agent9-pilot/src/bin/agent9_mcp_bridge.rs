use agent9_pilot::bridge::{Bridge, load_bridge_config};
use agent9_pilot::mcp::serve_stdio;
use std::io::{BufReader, Write};
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config_path = args.next().map(PathBuf::from),
            _ => {
                eprintln!("unknown argument: {arg}; usage: agent9-mcp-bridge --config bridge.json");
                std::process::exit(2);
            }
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("missing --config");
        std::process::exit(2);
    };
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
