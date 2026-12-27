#!/usr/bin/env python3
"""agent9 Dagger-only CI gate: workspace tests and clippy in pinned Rust.

No GitHub Actions. Runs locally against the Dagger engine over Podman/Docker.

Usage (from repo root):
  PYTHONPATH= .venv/bin/python ci/dagger/ci.py
"""

import asyncio
import sys

import dagger

RUST_IMAGE = "docker.io/library/rust:1.93.1"
EXCLUDES = ["target", ".git", ".venv", ".env", "ci/dist", ".cargo/config.toml"]


async def run_check(dag: dagger.Client, name: str, cmd: str) -> bool:
    base = (
        dag.container()
        .from_(RUST_IMAGE)
        .with_exec(["rustup", "component", "add", "clippy"])
        .with_directory("/src", dag.host().directory(".", exclude=EXCLUDES))
        .with_workdir("/src")
        .with_mounted_cache("/build", dag.cache_volume("agent9-ci-target"))
        .with_mounted_cache("/usr/local/cargo/registry", dag.cache_volume("agent9-cargo-registry"))
        .with_env_variable("CARGO_TARGET_DIR", "/build")
    )
    cont = base.with_exec([
        "bash", "-c",
        f"{cmd} > /tmp/gate.log 2>&1; rc=$?; cat /tmp/gate.log; echo __AGENT9_RC=$rc",
    ])
    text = await cont.stdout()
    lines = text.splitlines()
    rc = 1
    for line in reversed(lines):
        if line.startswith("__AGENT9_RC="):
            rc = int(line.split("=", 1)[1].strip())
            lines.remove(line)
            break
    print(f"=== {name} (exit {rc}) ===", flush=True)
    for line in lines[-25:]:
        print(line, flush=True)
    return rc == 0


async def main() -> int:
    config = dagger.Config()
    async with dagger.Connection(config) as conn:
        tests_ok = await run_check(
            conn, "cargo test --workspace --all-features",
            "cargo test --workspace --all-features",
        )
        clippy_ok = await run_check(
            conn, "cargo clippy --workspace --all-targets --all-features -- -D warnings",
            "cargo clippy --workspace --all-targets --all-features -- -D warnings",
        )
        if tests_ok and clippy_ok:
            print("DAGGER CI PASS", flush=True)
            return 0
        print("DAGGER CI FAIL", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
