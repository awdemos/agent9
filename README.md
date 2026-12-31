# agent9

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/awdemos)

**agent9 is a capability-based RPC broker for sandboxed AI tool calls.**

Think of it as **RBAC for agents**. Built in Rust, it gives agents explicit, revocable authority over local and remote tools rather than ambient access: each principal receives grants bundling rights over tools, resource scopes, budgets, expiry, and approval rules, and each task sees only the tools mounted into its namespace. **A namespace path is only a name; authority comes from a separate, unforgeable capability grant.** Remote calls travel over an authenticated RPC protocol with cancellation and idempotent reconciliation, and sandboxed providers run with scrubbed environments. See [DESIGN.md](DESIGN.md) for the design; this repo is the implementation.

Terminal demo generated from real runs of `agent9d` and the cross-host MCP pilot (Fedora to DGX Spark): capability grants, budget enforcement, cascading revocation, the hash-chained audit log, sandboxed remote tools on Spark, environment scrubbing, and Landlock filesystem confinement. Full 36-second 720p recording (under 1 MB): [MP4](https://github.com/awdemos/agent9/releases/download/v0.2.0/agent9_demo.mp4) · [WebM](https://github.com/awdemos/agent9/releases/download/v0.2.0/agent9_demo.webm). Click the preview below to play the MP4.

<p align="center">
  <a href="https://github.com/awdemos/agent9/releases/download/v0.2.0/agent9_demo.mp4"><img src="docs/assets/agent9_demo_preview.gif" alt="agent9 demo: capability grants, budgets, cascading revocation, and sandboxed remote tools on Spark" width="800"></a>
</p>

Rebuild the MP4, WebM, 15-second GIF loop, and poster from recorded real outputs with `python3 scripts/make_demo_video.py` (requires Python 3 with Pillow and NumPy, plus `ffmpeg`; output lands in `target/demo-web/`). Pass `--record` to re-run `agent9d` and refresh the capture, or `--record-mcp-config bridge.json` to record fresh MCP calls against a live `agent9-host`.

## RBAC for agents: what it allows

Classic RBAC answers "which role has which permission on which resource." agent9 enforces that on every tool call and adds the limits autonomous agents need. Policies are expressed as grants (`Rights` plus `GrantLimits`) and derived namespaces rather than a static table of named roles. A derived or delegated child can only narrow its parent's authority, never broaden it.

| RBAC concept | agent9 mechanism | What a human user gets |
|---|---|---|
| Subject | `PrincipalId` and task `TaskId` | Identifies which principal is acting; capability tokens are bound to a specific task and checked on every invocation. |
| Role / permission bundle | Grant with `Rights` (`READ`, `WRITE`, `INVOKE`, `DELEGATE`, `MOUNT`) | Bundles what an agent may do with a tool, including whether it may place it in namespaces or hand it to sub-agents. |
| Role assignment per job | Derived namespaces (`NamespaceBuilder`, `ChildMount`) | Gives a child task only the tools you mount into its namespace. If `/task/tools/deploy` was not mounted, knowing that path gives the agent nothing. |
| Resource scoping | `GrantLimits.scopes` (`ResourcePattern` globs such as `/repo/agent9/**`) | Restricts side-effecting calls to declared `resources` inside the granted paths. Child scopes must fit inside parent scopes. |
| Attribute / argument conditions | `GrantLimits.argument_schema` (JSON Schema) | Narrows allowed call arguments per role, for example `{"properties": {"environment": {"const": "staging"}}}` to allow staging deploys but deny production. |
| Rate, spend, and lifetime limits | `max_calls`, `max_cost` (exact dollar micro-units), `expires_at`, `max_delegation_depth` | Caps how many times a tool can be called, how much budget it can spend, when authority expires, and how deep sub-agents can delegate. |
| Human-in-the-loop gates | `Descriptor.approval` (`ApprovalRequirement`: `Never`, `Always`, `WhenDestructive`, `WhenCostExceeds`) and `Broker::grant_approval` | Requires explicit human approval for sensitive or costly calls. Approvals bind to the principal, grant chain, capability version, argument digest, and expiry. |
| Offboarding / revocation | `ControlPlane::revoke` | Revoking a parent grant cascades to its entire descendant grant tree, revoking descendant grants and signalling their cancellation tokens. |
| Auditability | Hash-chained `EventLog` with durable `SqliteStore` persistence | Records `CapabilityRequested`, `InvocationAuthorized`, `InvocationDenied`, and revocation events, and verifies the log chain on recovery. |

Only the trusted in-process `ControlPlane` issues, delegates, and revokes grants; agents themselves receive only namespaces and opaque tokens (see [Trust boundary](#trust-boundary)). Enforcement points and cross-host pilot details are in [DESIGN.md section 1.1](DESIGN.md#11-rbac-for-agents-access-control-model).

## Getting started

Prerequisites: a Rust toolchain that supports edition 2024 (the workspace declares `edition = "2024"`), and a C toolchain for the bundled SQLite build used by `rusqlite`.

```sh
forge build --workspace
forge test --workspace --all-features
forge run -p agent9d
```

`agent9d` is a demo binary that runs the control plane and broker in process. Persistence is a single SQLite file managed by `agent9-store`. Read [DESIGN.md](DESIGN.md) before the code; the design history is in [docs/superpowers/specs](docs/superpowers/specs).

`--all-features` is required for the standard test run: it enables the `test-util` crash-recovery suite and the gated fault-injection seams used by the regression witnesses. Production builds do not enable it. `.cargo/config.toml` is gitignored so local machine target-dir overrides stay local; fresh clones build into `./target` by default (plain `cargo test --workspace --all-features` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` are supported alongside `forge`).

### CI and releases (Dagger only)

CI and release builds use **Dagger only** (no GitHub Actions workflows). Pipelines live in `ci/dagger/` and run against a pinned Rust container (`rust:1.93.1`) using the local Podman/Docker socket (`DOCKER_HOST`) and the repo `.venv` (`dagger-io`):

```sh
# CI gate: workspace tests plus clippy -D warnings in Dagger
PYTHONPATH= .venv/bin/python ci/dagger/ci.py

# Release build: agent9d, agent9-host, agent9-mcp-bridge for x86_64 and aarch64 + SHA256SUMS
PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.2.0

# Create/update the GitHub Release and upload Dagger-built artifacts via gh
PYTHONPATH= .venv/bin/python ci/dagger/release.py --tag v0.2.0 --create-release --upload
```

## Crates

| crate | role |
|---|---|
| `agent9-types` | Fallible memory or durable ID allocation, agent paths, descriptors, rights, limits |
| `agent9-store` | Shared transactional record storage and exclusive-single-writer SQLite schema v1 |
| `agent9-event` | Persistent or in-memory hash-chained events and content-addressed artifacts |
| `agent9-capability` | `Capability` / `TypedCapability` traits, call context, typed adapter |
| `agent9-grant` | grants, attenuation, cascading revocation, atomic budgets |
| `agent9-namespace` | immutable snapshots, resolution, derived namespaces |
| `agent9-broker` | authorization + invocation state machine, approvals, idempotency |
| `agent9-provider` | in-process test/demo providers |
| `agent9-remote` | remote provider transport with streaming, cancellation, and reconciliation |
| `agent9-sandbox` | native sandboxed provider with scoped child processes and scrubbed environments |
| `agent9-mcp` | MCP (Model Context Protocol) stdio adapter presenting server tools as capabilities |
| `agent9d` | in-process control-plane and broker demo binary |
| `agent9-pilot` | cross-host pilot: `agent9-host` remote sandbox server and `agent9-mcp-bridge` stdio MCP bridge |

## Cross-host MCP pilot (`agent9-pilot`)

Runs sandboxed tool servers on a remote host (for example DGX Spark) and exposes
them to MCP clients through a local broker holding grants, budgets, and a SQLite
audit store. Put the shared key in a 0600 file and point both sides at it:

```sh
cargo build --release -p agent9-pilot --bins
# Remote host (bind loopback on ports 18711+ and forward via SSH):
agent9-host --config host.json --key-file pilot.key
# Shared local MCP daemon over loopback HTTP (recommended for multiple clients):
agent9-mcp-bridge --config bridge.json --http 127.0.0.1:18720
# Or per-client stdio JSON-RPC (spawns one bridge per client):
agent9-mcp-bridge --config bridge.json
```

Versioned templates for this layout live in `deploy/`:
`agent9-host.example.json`, `agent9-bridge.example.json`, and `deploy/systemd/*.service`.
Render them with real local paths using:

```sh
python3 deploy/render_examples.py --agent9-dir /home/you/agent9 --home-dir /home/you --ssh-host spark --out /tmp/agent9-deploy
```

Point MCP clients at the shared daemon URL so all sessions share one broker and
one durable budget per tool (loopback bind only is enforced). When
`http_auth_token_file` is configured in `bridge.json` (0600 file, >= 16 chars),
`/mcp` requires a bearer token; clients pass it in `headers`:

```json
{"mcpServers": {"agent9": {"url": "http://127.0.0.1:18720/mcp", "headers": {"Authorization": "Bearer <token>"}}}}
```

Requests without the header get `401 Unauthorized` (constant-time comparison).
`GET /health` stays unauthenticated and returns only liveness and persistence status.

Bridge grants are durable: reopening against the same SQLite store and state file
rebinds providers and reuses capability tokens, so call budgets persist across
client restarts. The bridge **fails closed** if the SQLite writer lock is held:
it refuses to start rather than minting a fresh in-memory budget, unless
`allow_ephemeral_fallback: true` is set explicitly. Setting `db_synchronous_full: true`
opens the bridge store with `SqliteStore::open_with_sync(..., true)` (`PRAGMA synchronous=FULL`)
for host power-loss durability. If a remote tool's descriptor changes without a
`version` or `capability_id` bump, `Bridge::open` fails with an actionable error
naming the rebind failure; bump the remote `version` or `capability_id`, or use a
fresh `db_path`/`state_path` to issue new grants.

`HostTool` entries configure `program` (run directly, no shell), `base_args` with
`{arg}` slots (caller `args` count must match the slot count), `env_allow`
(default `["PATH"]`), `timeout_secs`, `max_output_bytes`, `landlock` (default
`true`), `extra_ro_paths`, `extra_rw_paths`, and `require_idempotency_key`
(default `false`; when `true` broker deduplicates retries by `idempotency_key`).
Sandbox defaults also apply `network_policy: "none"` (all IP sockets blocked),
`max_memory_bytes` (default 2 GiB, `null` disables for GPU tools), and
`max_file_bytes` (default 64 MiB). Set `network_policy: "tcp_ports"` with
`allowed_tcp_ports` to permit outbound TCP to specific ports only, or
`network_policy: "full"` as an explicit opt-out.

For independent remote clients, `HostConfig.extra_identities` lists additional
`{"identity", "key_file"}` pairs; `agent9-host` accepts any configured identity/key
pair via `RemoteServer::with_credentials_map`, and idempotency outcomes are
namespaced by authenticated identity. The bridge forwards MCP
`_meta.idempotencyKey` into broker idempotency.

Note: `forge test` may reuse cached test results from the build store. Use plain
`cargo test --workspace --all-features` to exercise sandbox syscall tests on the
current bare-metal kernel.

## What the runtime does today

The broker authorizes and executes calls against capability grants, derives namespaces, records events and artifacts, and recovers durable state after a process crash. Remote providers, native sandboxed providers, and MCP interoperability are included. Transport tests live in `crates/agent9-remote/tests/remote.rs`, sandbox tests in `crates/agent9-sandbox/tests/sandbox.rs`, and MCP tests in `crates/agent9-mcp/tests/mcp.rs`.

## Remote provider protocol

`agent9-remote` speaks an authenticated protocol v2.

- `RemoteServer` is configured with a set of broker identities, each with a 32-byte pre-shared key, and `RemoteCapability::connect` requires matching credentials.
- The handshake exchanges random client and server nonces and keyed BLAKE3 (a hash function) proofs bound to the protocol version, both identities, and both nonces. Any operation before a successful handshake is rejected.
- Authentication proves broker identity but does not encrypt traffic, so untrusted networks still need a protected transport.
- Protocol limits (maximum frame size, active invocations, progress bytes) are enforced before allocation. Oversized frames are refused before buffering, and outbound lengths use checked conversion.
- Reconciliation outcomes are namespaced by authenticated identity and bound to a key, invocation, and request digest. Conflicting reuse fails; identical retries replay the original outcome.
- Wire results carry structured `CallError`, actual cost, and artifact payloads with digests. The client verifies them and writes artifacts through the invocation-scoped artifact writer.

## MCP adapter

MCP is the Model Context Protocol; the adapter speaks JSON-RPC 2.0 over stdio.

- Incoming messages carrying a `method` are requests or notifications, never responses.
- A response must be JSON-RPC 2.0, match a pending id, and contain exactly one of `result` or `error`. A malformed terminal frame resolves the request with a protocol error, never null success. Response lines are size bounded while reading.
- Pending waiters are removed on write failure, timeout, receiver loss, and cancellation.
- The reader owns only independent pending state and a shutdown signal, so dropping the last public handle wakes the reader and reaps the child process.
- A definitive tool or JSON-RPC error is a provider failure. EOF, timeout, or a malformed terminal frame after dispatch is `CallError::Unknown`, because a side effect may have committed.

## Native sandbox

- Landlock filesystem confinement is enabled by default on Linux and fails closed if the kernel lacks Landlock. Rules grant read/write on the policy root and `/dev/null`, read-only on system runtime paths (`/usr`, `/lib`, etc.) and `extra_ro_paths`, plus read/write on `extra_rw_paths`. Absolute script files in `base_args` are automatically allowed read-only by `agent9-host`. `with_landlock(false)` or `landlock: false` opts out explicitly (forbidding `TcpPorts` policy).
- Network policy defaults to `NetworkPolicy::None`: a seccomp BPF filter blocks IPv4/IPv6 `socket()` creation (TCP and UDP) and `io_uring_setup`, and Landlock network rules (ABI >= 4) deny all TCP bind/connect. `NetworkPolicy::TcpPorts` blocks non-stream IP sockets via seccomp and uses Landlock `NET_PORT` rules to allow outbound TCP `connect` only to the listed ports (bind denied). `NetworkPolicy::Full` is an explicit opt-out that disables both filters.
- Resource caps are set with `setrlimit` in the child before exec: `RLIMIT_AS` (`max_memory_bytes`, default 2 GiB), `RLIMIT_FSIZE` (`max_file_bytes`, default 64 MiB), and `RLIMIT_CPU` backstop (`max_cpu_secs` or `timeout_secs + 5`). Children also run with `PR_SET_NO_NEW_PRIVS=1` and `PR_SET_DUMPABLE=0`.
- Argument templates consume exactly the supplied argument count. Surplus arguments are a validation error before spawn, and a cancellation present at entry prevents spawn entirely.
- Stdout and stderr are read concurrently by bounded readers that retain at most the configured cap (plus a trimmed one-byte probe), so a runaway producer cannot make the broker buffer an unbounded amount.
- On Unix each child becomes a session leader, and cancellation, timeout, and drop signal the whole process group by negative pid, so background descendants are reaped with the direct child.
- The working directory is opened with `openat2` (`O_PATH`, `RESOLVE_NO_SYMLINKS`) and pinned to an fd; the child `fchdir`s onto that fd before `exec`, so swapping the path after canonicalization cannot redirect the child.
- These controls bound filesystem, network, and resource abuse but are not a VM boundary against kernel exploits or mount namespace isolation. Use a container or VM for hostile binaries.

## Capability and grant invariants

- Capability tokens are random 256-bit values resolved through the broker's private registry, and each capability is bound to a task. Capability mounts require `INVOKE` and a matching task, and invocation checks the task again. A builder with a base snapshot preserves the base task across generations.
- Derived namespaces contain only selected parent mounts. Derivation rejects inconsistent parent capability task identity and checks registered capability identity, target, grant, and provider before issuing a child capability. Grants remain attenuated, with atomic reservations across the complete ancestor chain.
- `Broker::grant_approval` returns `Result<ApprovalId, BrokerError>`. Excessive TTL (time to live) returns `BrokerError::InvalidApprovalExpiry` without insertion. Request digests bind capability ID, capability version, and canonical arguments. Approvals match the principal, exact grant chain, capability identity and version, digest, and expiry. An approval-gated invocation that reaches authorization emits one `ApprovalGranted` with the selected approval ID immediately before `InvocationAuthorized`. Idempotency records are scoped by grant, capability, and key, with request-digest conflict detection.
- Parent JSON schema trees containing plain `$ref` require exact inheritance to prevent duplicate-anchor and resource rebinding. The same equality safeguard covers dynamic references and unevaluated keywords. Scope containment conservatively rejects non-identical child patterns containing nonterminal `**` (recursive glob); identical patterns and terminal recursive children such as `/repo/agent9/**` retain prior behavior.
- Malformed grant schemas return `BrokerError::InvalidGrantSchema`, and an unrepresentable invocation deadline returns `BrokerError::InvalidTimeout`. Both produce denial events without reserving invocation budget.
- Invocation supervision continues settlement after caller abandonment. Successful calls settle actual provider cost across the grant chain. Buffered progress is drained during progress-channel shutdown, including when a provider retains a cloned call context.
- Each invocation has its own cancellation child token. Grant-scoped cancellation selects matching in-flight calls without revoking the grant or preventing later calls. Revocation cancels the live descendant grant tree.
- Completed idempotency replays return the recorded success or error without re-executing the provider. Each replay emits a terminal event for its new invocation ID.
- Every denial after token and provider resolution has a `CapabilityRequested` and an `InvocationDenied` event joined by the same invocation ID. Successful derivation emits `NamespaceConstructed` and `NamespaceDerived`; failed derivation records rollback with `GrantRevoked` and `NamespaceDerivationFailed`. Control-plane revocation emits `GrantRevoked` for every grant in the live revocation tree.

## Persistence and crash recovery

`agent9-store` provides a `Store` trait, transactional `WriteBatch` values, and `SqliteStore`. `SqliteStore::open(path)` returns `Result<Arc<SqliteStore>, StoreError>`, creates or opens schema v1, and rejects a newer schema. One SQLite database is shared by broker state, events, and artifacts so a batch commits their records atomically. The connection uses an exclusive lock with no busy wait: a second live writer fails with `StoreError::WriterLocked`, and process exit releases the lock for a later recovery process. WAL (write-ahead log) with `synchronous=NORMAL` targets process crashes; `SqliteStore::open_with_sync(path, true)` selects `synchronous=FULL` to flush WAL commits for host power-loss durability (and the pilot bridge exposes `db_synchronous_full: true`).

`Broker::recover(store)` validates persisted records and the event hash chain, restores grants, stable capability tokens, approvals, idempotency outcomes, events, artifacts, and the persistent ID high-water mark, then reconciles interrupted invocations. Recovery is fallible and does not execute providers. Provider trait objects are not serialized. `Broker::rebind_provider` installs an implementation only when its complete descriptor equals the persisted descriptor, including ID, version, schemas, effects, approval, idempotency, and declared cost. Existing tokens remain unavailable until their target is rebound. Capability issuance checks both the live registry and persistent records for token uniqueness.

Persistent ID allocation advances the durable high-water mark before returning an ID. A later failure or crash can leave permanent ID gaps, but IDs are not reused. ID allocation, event append, artifact commit, provider registration, approval insertion, and control-plane issuance, delegation, derivation, and revocation return `Result`. Failed commits do not publish new event or artifact cache entries or control-plane mutations. A failed terminal settlement retains the previously committed estimates and surfaces structured `Unknown`. Registration and control-plane errors retain structured ID, storage, event, namespace, and provider-binding failures.

Grant reservation and settlement plan exact snapshots for the full ancestor chain and commit them before publishing counter changes. Revocation uses the same per-grant budget locks as reservation and settlement, as well as the shared tree lock, so committed counters and revocation cannot overwrite one another. The declared estimate and one call attempt are reserved at every ancestor before provider execution. Completed calls adjust the estimate to actual cost atomically with their terminal event and idempotency outcome.

Persistent invocations have `Requested`, `Reserved`, `Started`, and `Completed` stages. On restart, every non-completed record becomes `Unknown` with one terminal event, without provider re-execution. A requested-only interruption has no reserved budget. Reserved or started interruptions retain exactly the declared estimate and consumed call attempt; recovery never infers actual provider cost. A matching idempotency key is completed with structured `CallError::Unknown`, so replay returns that error instead of executing the provider, even when the reserved estimate exhausted the budget. Recovery does not overwrite a newer outcome owned by another invocation for the same key. Completed invocations are left unchanged, and repeated recovery is idempotent.

In-memory constructors remain available for tests and the demo. Multiple live writers, online migration, replication, and authenticated in-process control-plane identities are outside the current scope (`synchronous=FULL` power-loss durability is available via `open_with_sync` / `db_synchronous_full`).

## Trust boundary

`ControlPlane`, provider registration through `Broker::register`, provider rebinding, and approval insertion through `Broker::grant_approval` are trusted in-process APIs. Agents receive only namespaces and opaque tokens. Because in-process Rust callers already share the broker process, separating untrusted tenants should cross a process or network boundary (for example separate `agent9-host` deployments with distinct `extra_identities` keys and per-identity grants on the bridge) rather than passing a `Broker` handle into untrusted plugins.

## Recovery and invariant tests

The `test-util` feature enables the subprocess crash driver and gated crash controls used by `crates/agent9-broker/tests/recovery.rs`. These tests terminate real child processes after requested, reserved, started, provider-side-effect, and completed stages, then verify exact accounting, structured `Unknown` replay, stable tokens, no duplicate provider execution, and idempotent recovery. The crash controls are test support, not production crash hooks.

Property tests in `agent9-grant` check accepted schema narrowing against generated JSON instances and checked reservation arithmetic at generated boundaries. `agent9-types` property-tests that accepted scope containment never broadens the set of matching concrete paths. Store, namespace, and restart suites also cover transaction rollback, writer exclusion, schema rejection, event-chain and artifact validation, token uniqueness, and descriptor-mismatch rejection.

## Demo

The `agent9d` demo derives a child namespace with only the editor capability. It shows one successful child call, `Denied("call budget exhausted")` on the second call, an absent deploy mount, and `Denied("grant is revoked")` after parent revocation. It also checks the resolved child grant's revocation and cancellation state, prints full-tree revocation events, and verifies and prints the validity of the event hash chain.

The recording at the top of this README shows those `agent9d` results alongside real cross-host MCP calls to DGX Spark; the full-resolution 36-second MP4 and WebM are in the v0.2.0 release assets.

## License

See [LICENSE](LICENSE).
