# AGENTS.md

Read [README.md](README.md) and [DESIGN.md](DESIGN.md) before changing core behavior.
Source doc comments reference `DESIGN.md` section numbers 1-10 and item numbers in
section 8. Do not renumber them without updating every reference.

## CI rule (Dagger only)

Never use GitHub Actions for CI or release builds. Do not create or enable
`.github/workflows/*` for tests, builds, or release packaging.

Required CI gate before pushing code changes (Dagger containers over local Podman):

```sh
PYTHONPATH= .venv/bin/python ci/dagger/ci.py
```

Release builds use Dagger and publish prebuilt artifacts via `gh` (never Actions):

```sh
PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag <tag> --create-release --upload
```

## Local test hygiene

- `--all-features` is required for tests (`test-util` crash recovery and fault-injection seams).
- Prefer bare-metal `cargo test --workspace --all-features` when checking syscall or sandbox changes; `forge test` can return cached pass results from its build store.
- Clippy gate: `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- `.cargo/config.toml` is gitignored for local machine `target-dir` provisioning. Never commit absolute home paths into tracked Cargo config.
- Keep manifest compatibility with Cargo 1.100+ (Spark runs Cargo 1.100): `trim-paths` requires Cargo >= 1.101, so do not set it in `Cargo.toml` without upgrading every build toolchain and pinned Dagger image first.

## Security and cross-host pilot rules

- `agent9-remote` protocol v2 authenticates with keyed BLAKE3 but does not encrypt. Bind `agent9-host` to `127.0.0.1` and reach it through an SSH local-forward tunnel or TLS.
- Run **one** shared `agent9-mcp-bridge` HTTP daemon on loopback (`--http 127.0.0.1:PORT`) so clients share durable grant budgets. Configure `http_auth_token_file` (0600 file, >= 16 chars) and pass `Authorization: Bearer <token>` from clients. `allow_ephemeral_fallback` stays `false`.
- Independent clients that need isolated credentials get separate `extra_identities` entries and their own key files in `host.json`.
- Sandboxed tools default to `landlock: true`, `network_policy: "none"`, 2 GiB `max_memory_bytes`, and 64 MiB `max_file_bytes`. Prefer `network_policy: "tcp_ports"` with explicit `allowed_tcp_ports` over `"full"`. Landlock plus seccomp is not a VM boundary against kernel exploits; use a container or VM for hostile code.
- On shared GPU hosts (such as DGX Spark), never stop, restart, or kill vLLM or SFT training processes to make room. Keep status probes read-only.

## Git hygiene

- Conventional commit subjects. No AI attribution or `Co-authored-by` trailers.
- Keep commits signed with the repo's configured user identity.
- Never commit secrets, API keys, bearer tokens, or `.env` files.
