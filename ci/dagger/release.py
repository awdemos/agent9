#!/usr/bin/env python3
"""agent9 release pipeline — Dagger-only cross-arch release builds.

Builds the agent9d release binary for x86_64 and aarch64 inside ONE pinned
Rust toolchain image, so every release asset comes from the same compiler.
No GitHub Actions: this module is the whole CI surface for releases.

Usage (from repo root):
  PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.1.0
  PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.1.0 --upload

Env (RegicideOS dagger convention):
  CONTAINER_HOST / DOCKER_HOST  rootful podman socket
  DAGGER_PROGRESS=plain         readable output
"""

import argparse
import asyncio
import os
import subprocess
import sys

import dagger

RUST_IMAGE = "docker.io/library/rust:1.93.1"  # pinned: one toolchain for all arches
TARGETS = {
    "x86_64-unknown-linux-gnu": "agent9d-x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu": "agent9d-aarch64-unknown-linux-gnu",
}


async def build_all(dag: dagger.Client) -> dict[str, "dagger.File"]:
    """Build both release binaries in the pinned image; return {name: File}."""
    src = dag.container().from_(RUST_IMAGE).with_directory(
        "/src", dag.host().directory(".")
    )
    # aarch64 cross linker + std target; install once.
    src = src.with_exec(
        ["bash", "-c",
         "apt-get update -qq && apt-get install -y -qq gcc-aarch64-linux-gnu && "
         "rustup target add aarch64-unknown-linux-gnu"]
    )
    results: dict[str, "dagger.File"] = {}
    for target, out_name in TARGETS.items():
        linker = "aarch64-linux-gnu-gcc" if target.startswith("aarch64") else "cc"
        stripper = "aarch64-linux-gnu-strip" if target.startswith("aarch64") else "strip"
        env_key = "CARGO_TARGET_" + target.replace("-", "_").upper() + "_LINKER"
        build_cmd = (
            f"set -e; ls /src/Cargo.toml || {{ echo 'NO CARGO.TOML IN /src'; ls -la /src; exit 3; }}; "
            f"cd /src && CARGO_TARGET_DIR=/build cargo build --release "
            f"-p agent9d --target {target} > /tmp/build.log 2>&1 "
            f"|| {{ echo '=== BUILD FAILED ==='; tail -40 /tmp/build.log; exit 4; }}; "
            f"{stripper} /build/{target}/release/agent9d"
        )
        cont = src.with_env_variable(env_key, linker).with_exec(["bash", "-c", build_cmd])
        f = cont.file(f"/build/{target}/release/agent9d")
        digest = await f.digest()
        results[out_name] = f
        print(f"built {out_name} digest={digest[:19]}", flush=True)
    return results


async def export_all(results: dict[str, "dagger.File"], out_dir: str) -> list[str]:
    """Export each binary File to out_dir; return local paths."""
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for name, f in results.items():
        p = os.path.join(out_dir, name)
        await f.export(p)
        paths.append(p)
        print(f"exported {p}", flush=True)
    return paths


def upload(tag: str, paths: list[str]) -> None:
    cmd = ["gh", "release", "upload", tag, *paths, "--clobber"]
    print("uploading:", " ".join(cmd), flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout + r.stderr, file=sys.stderr)
        sys.exit(r.returncode)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True, help="release tag, e.g. v0.1.0")
    ap.add_argument("--upload", action="store_true", help="gh release upload after build")
    ap.add_argument("--out", default="ci/dist")
    args = ap.parse_args()

    async def run():
        # NOTE: do NOT set log_output=sys.stdout — the engine's progress spam
        # would land on the same stream the SDK reads connection params from.
        config = dagger.Config()
        async with dagger.Connection(config) as conn:
            results = await build_all(conn)
            paths = await export_all(results, args.out)
            if args.upload:
                upload(args.tag, paths)
            print("DONE", flush=True)

    asyncio.run(run())


if __name__ == "__main__":
    main()