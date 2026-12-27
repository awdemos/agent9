#!/usr/bin/env python3
"""agent9 release pipeline: Dagger-only cross-arch builds, no GitHub Actions.

Builds agent9d, agent9-host, and agent9-mcp-bridge for x86_64 and aarch64
inside one pinned Rust toolchain image, writes SHA-256 checksums, and can
create/upload the GitHub Release directly via the `gh` CLI.

Usage (from repo root):
  PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.2.0 --create-release --upload
  PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.2.0 --create-release --upload --video-dir target/demo-web

Env:
  DOCKER_HOST  podman socket (e.g. unix:///run/user/1000/podman/podman.sock)
"""

import argparse
import asyncio
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import dagger

RUST_IMAGE = "docker.io/library/rust:1.93.1"
EXCLUDES = ["target", ".git", ".venv", ".env", "ci/dist", ".cargo/config.toml"]
BINS = ("agent9d", "agent9-host", "agent9-mcp-bridge")
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
REPO = "awdemos/agent9"


async def build_all(conn: dagger.Connection) -> dict[str, Path]:
    base = (
        conn.container()
        .from_(RUST_IMAGE)
        .with_directory("/src", conn.host().directory(".", exclude=EXCLUDES))
        .with_workdir("/src")
        .with_env_variable("CARGO_TARGET_DIR", "/build")
        .with_exec([
            "bash", "-c",
            "apt-get update -qq && apt-get install -y -qq gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu "
            "&& rustup target add aarch64-unknown-linux-gnu",
        ])
        .with_env_variable("CC_aarch64_unknown_linux_gnu", "aarch64-linux-gnu-gcc")
        .with_env_variable("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", "aarch64-linux-gnu-gcc")
        .with_mounted_cache("/usr/local/cargo/registry", conn.cache_volume("agent9-release-registry"))
        .with_mounted_cache("/build", conn.cache_volume("agent9-release-target"))
    )
    out_dir = Path("ci/dist")
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: dict[str, Path] = {}
    for target in TARGETS:
        stripper = "strip" if target.startswith("x86_64") else "aarch64-linux-gnu-strip"
        cmd = (
            f"set -e; cargo build --release -p agent9d -p agent9-pilot --bins "
            f"--target {target} > /tmp/build-{target}.log 2>&1 "
            f"|| {{ tail -60 /tmp/build-{target}.log; exit 4; }}; "
            f"for b in agent9d agent9-host agent9-mcp-bridge; do "
            f"cp /build/{target}/release/$b /out-$b && {stripper} /out-$b; done"
        )
        cont = base.with_exec(["bash", "-c", cmd])
        for b in BINS:
            f = cont.file(f"/out-{b}")
            local = out_dir / f"{b}-{target}"
            await f.export(str(local))
            os.chmod(local, 0o755)
            digest = hashlib.sha256(local.read_bytes()).hexdigest()
            print(f"built {local} sha256={digest[:16]}...", flush=True)
            exported[local.name] = local

    sums_files = []
    for target in TARGETS:
        sums_path = out_dir / f"SHA256SUMS-{target}"
        lines = []
        for b in BINS:
            name = f"{b}-{target}"
            h = hashlib.sha256(exported[name].read_bytes()).hexdigest()
            lines.append(f"{h}  {name}")
        sums_path.write_text("\n".join(lines) + "\n")
        sums_files.append(sums_path)
        exported[sums_path.name] = sums_path
    return exported


def write_notes(tag: str, files: dict[str, Path], extra_assets: list[Path]) -> Path:
    lines = [
        "## agent9: capability-based RPC broker for sandboxed AI tool calls",
        "",
        "Think of it as **RBAC for agents**: grants bundle `Rights` over tools, resource scopes, budgets, expiry, and approval rules, and each task sees only the tools mounted into its derived namespace. Built via Dagger (no GitHub Actions).",
        "",
        "### Highlights in v0.2.0",
        "- **Shared HTTP MCP bridge daemon**: `agent9-mcp-bridge --config bridge.json --http 127.0.0.1:18720` serves one loopback broker for Kimi Code, Hermes, and other MCP clients over `http://127.0.0.1:18720/mcp` so every client shares one set of durable budgets.",
        "- **Fail-closed budgets**: bridge refuses to start when the SQLite writer lock is held instead of silently minting fresh budgets (`allow_ephemeral_fallback: true` opts in explicitly).",
        "- **Landlock filesystem sandbox by default**: `agent9-sandbox` enforces Linux Landlock rules plus `openat2` fd-pinned workdir, scrubbed environment, exact `{arg}` argument counts, output caps, and process-group timeouts. Landlock is filesystem-scoped (no seccomp or network filter); use a container or VM for hostile binaries.",
        "- **Idempotent retries**: bridge forwards MCP `_meta.idempotencyKey` into broker idempotency; `require_idempotency_key` opt-in per host tool.",
        "- **Cross-host pilot**: prebuilt `agent9d`, `agent9-host`, and `agent9-mcp-bridge` for x86_64 and aarch64 Linux (DGX Spark verified).",
        "",
        "### Install",
        "Download the three binaries for your architecture and verify against `SHA256SUMS-*`:",
        "```sh",
        "chmod +x agent9d-* agent9-host-* agent9-mcp-bridge-*",
        "./agent9d-x86_64-unknown-linux-gnu   # or aarch64",
        "```",
        "",
        "## Checksums (SHA-256)",
        "",
        "```text",
    ]
    for name in sorted(n for n in files if n.startswith("SHA256SUMS-")):
        lines.append(files[name].read_text().strip())
    lines.append("```")
    if extra_assets:
        lines += ["", "## Demo video", "", "Full 36-second 720p recording: MP4 and WebM assets attached below."]
    path = Path("ci/dist/release-notes.md")
    path.write_text("\n".join(lines) + "\n")
    return path


def publish(tag: str, files: dict[str, Path], create: bool, upload: bool, video_dir: Path) -> None:
    extra_assets = [p for p in (
        video_dir / "agent9_demo.mp4",
        video_dir / "agent9_demo.webm",
        video_dir / "agent9_demo_poster.jpg",
    ) if p.exists()]
    notes = write_notes(tag, files, extra_assets)
    if create:
        view = subprocess.run(["gh", "release", "view", tag, "--repo", REPO], capture_output=True)
        if view.returncode != 0:
            subprocess.run([
                "gh", "release", "create", tag, "--repo", REPO,
                "--title", f"agent9 {tag}", "--notes-file", str(notes),
                "--target", "main",
            ], check=True)
        else:
            subprocess.run([
                "gh", "release", "edit", tag, "--repo", REPO,
                "--title", f"agent9 {tag}", "--notes-file", str(notes),
            ], check=True)
    if upload:
        paths = [str(p) for p in files.values()] + [str(p) for p in extra_assets]
        subprocess.run(["gh", "release", "upload", tag, "--repo", REPO, *paths, "--clobber"], check=True)
        print(f"uploaded {len(paths)} assets to release {tag}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True, help="release tag, e.g. v0.2.0")
    ap.add_argument("--create-release", action="store_true", help="gh release create/edit with notes")
    ap.add_argument("--upload", action="store_true", help="gh release upload after Dagger build")
    ap.add_argument("--video-dir", type=Path, default=Path("target/demo-web"))
    ap.add_argument("--build-only", action="store_true", help="skip create/upload even if flags set")
    args = ap.parse_args()

    async def run() -> dict[str, Path]:
        config = dagger.Config()
        async with dagger.Connection(config) as conn:
            return await build_all(conn)

    files = asyncio.run(run())
    if not args.build_only:
        publish(args.tag, files, args.create_release, args.upload, args.video_dir)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
