#!/usr/bin/env python3
"""Render deploy/ templates into an output directory with real local paths."""

import argparse
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent9-dir", required=True, help="remote agent9 install dir (tools/ and work/ live here)")
    ap.add_argument("--home-dir", required=True, help="local user's home directory")
    ap.add_argument("--ssh-host", default="spark", help="SSH host alias for the tunnel unit")
    ap.add_argument("--out", type=Path, required=True, help="output directory")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "systemd").mkdir(exist_ok=True)

    mapping = {
        "__AGENT9_DIR__": args.agent9_dir,
        "__HOME__": args.home_dir,
        "__SSH_HOST__": args.ssh_host,
    }

    files = [
        (HERE / "agent9-host.example.json", args.out / "host.json"),
        (HERE / "agent9-bridge.example.json", args.out / "bridge.json"),
        (HERE / "systemd/agent9-host.service", args.out / "systemd/agent9-host.service"),
        (HERE / "systemd/agent9-mcp-bridge.service", args.out / "systemd/agent9-mcp-bridge.service"),
        (HERE / "systemd/agent9-spark-tunnel.service", args.out / "systemd/agent9-spark-tunnel.service"),
    ]
    for src, dst in files:
        text = src.read_text()
        for k, v in mapping.items():
            text = text.replace(k, v)
        dst.write_text(text)
        dst.chmod(0o644 if dst.suffix == ".service" else 0o600)
        print(f"rendered {dst}")


if __name__ == "__main__":
    main()
