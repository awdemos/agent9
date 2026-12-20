# Security Hardening Design

## Goal

Close every confirmed finding in the 2026-12-19 adversarial review summary while preserving useful provider, persistence, delegation, and artifact behavior. The implementation must fail closed when authority, identity, outcome, or provenance is incomplete.

## Scope

The milestone covers:

- Authenticated remote providers, bounded protocol processing, complete outcomes, and cancellation.
- Strict MCP response handling and process lifecycle.
- Bounded sandbox output and reliable process cleanup.
- Delegated scope enforcement, schema attenuation, capability identity, approvals, deadlines, and provider outcome classification.
- SQLite writer ownership, append-only events, atomic derivation, and stable artifact IDs.
- Invocation-scoped artifact provenance and complete idempotent replay.
- Progress attribution, token redaction, regression coverage, and build documentation.

Documented non-goals remain unchanged: host power-loss durability, online migration, replication, and multiple independent live brokers over one store. A single store and its independently recovered helper handles must nevertheless reject stale writes instead of corrupting records.

## Remote protocol v2

### Authentication

`RemoteServer` requires a configured set of broker identities, each with a 32-byte pre-shared key. `RemoteCapability::connect` requires credentials. The handshake uses random client and server nonces and keyed BLAKE3 proofs over the protocol version, identities, and both nonces. Operations before successful authentication are rejected. Authentication proves broker identity; it does not encrypt traffic, so deployment over untrusted networks still requires a protected transport.

The authenticated identity namespaces reconciliation outcomes. A second identity cannot read, replace, or reserve another identity's records.

### Limits and lifecycle

Protocol v2 has a default maximum frame size, maximum active invocations, maximum progress count, and maximum aggregate progress bytes. Oversized frames are rejected before allocation. Outbound lengths use checked conversion. Excess work is rejected before provider execution.

The server tracks invocation IDs, cancellation tokens, and task ownership. `Cancel` cancels the matching token. Connection closure cancels its outstanding calls. Provider completion records its outcome independently of progress forwarding. Retained progress clones cannot prevent finalization.

Reconciliation records reserve a key before execution and bind it to identity, invocation, and request digest. Conflicting reuse fails. Identical retries replay or share the original outcome instead of executing twice.

### Complete outcomes

Wire results carry structured `CallError`, actual cost, output value, and artifact payloads. Artifact payloads include expected digests and bytes. The client verifies payloads and writes them through the invocation-scoped artifact writer, then returns local artifact IDs. Reconciliation stores the same complete outcome.

Unknown approval and idempotency policy strings, malformed descriptors, and malformed scopes are protocol errors. Cancellation and deadline variants survive transport unchanged.

## MCP boundary

Incoming messages containing `method` are requests or notifications, never responses. A response must use JSON-RPC 2.0, match a pending ID, and contain exactly one of `result` or `error`. Malformed responses resolve the request with a protocol error, never null success.

Response lines have a size limit enforced while reading. Pending waiters use an RAII guard so write failure, timeout, receiver loss, and future cancellation all remove the entry. The reader owns only weak connection state or independent pending state, allowing the last public handle to close stdin and kill the child.

A definitive JSON-RPC or tool error remains a provider failure. EOF, timeout, partial writes, and malformed terminal responses after dispatch become `CallError::Unknown` because side effects may have committed.

## Sandbox boundary

Argument templates consume exactly the supplied argument count by default. Surplus arguments are validation errors before spawn. Cancellation present at provider entry prevents spawn.

Stdout and stderr are read concurrently with incremental bounded readers. Each retains at most its configured cap plus enough information to mark truncation. Excess bytes are drained or the process is terminated without allowing unbounded memory growth.

On Unix, each child receives a new process group. Cancellation, timeout, and future drop terminate the complete group. Working-directory validation canonicalizes the selected directory and passes the canonical path to the child; the path is not re-resolved by the sandbox afterward. A concurrent swap of the canonical directory remains a residual risk bounded by the sandbox root's own write permissions; an open-descriptor pin (openat2/O_PATH plus `fchdir`) is future hardening, not current behavior.

Kill, wait, and post-spawn I/O failures produce `CallError::Unknown` when the command may have executed. Tests use real descendants and output floods as witnesses.

## Authority and invocation

### Delegation and resources

The broker validates descriptor input schemas before authorization and provider execution. Successful output is validated against the descriptor output schema. Invalid post-execution output becomes `Unknown`.

Registration and recovery reject duplicate `(CapabilityId, version)` pairs. This keeps approval and idempotency bindings unambiguous.

Schema trees containing `contains` require exact inheritance of `contains`, `minContains`, and `maxContains`. Draft 7 trees containing `contentEncoding` or `contentMediaType` require exact inheritance of both. Regression tests prove each historical widening witness is parent-invalid and child-valid before requiring delegation rejection.

Invocation arguments use a reserved `resources` array for broker-enforced resource bindings. Every entry must be an absolute concrete `AgentPath`. For a grant chain with scopes, every declared resource must be covered by every scoped ancestor. Side-effecting invocation under scoped grants requires at least one resource binding. Providers that accept resource targets must consume this array rather than a separate unchecked path argument. Request digests already cover the complete arguments, so bindings remain idempotency-bound.

### Time and outcome rules

Approval bindings and expiry are revalidated after all budget locks are acquired and before authorization commits. Expired approvals deny without provider execution or budget consumption.

Deadlines are checked before `Started` commits and immediately before provider entry. An elapsed deadline prevents provider execution.

When a task that entered provider execution is aborted, the outcome is `Unknown`, the declared estimate is retained, and keyed replay returns `Unknown`. Clean cancellation remains possible before provider entry or when the provider definitively returns cancellation.

The broker stamps progress events with the invocation that owns the channel, ignoring provider-supplied invocation identity.

## Persistence and audit integrity

`SqliteStore::open` performs schema work inside a real write transaction on every open, forcing exclusive ownership before returning. Existing stores therefore reject a second opener even if no application write or reconciliation is needed. Empty and `:memory:` paths are rejected because they cannot satisfy durable recovery.

`WriteBatch` gains insert-if-absent semantics. SQLite implements these with plain `INSERT`, while ordinary records retain upsert behavior. Event-owned writes always use insert-if-absent. `append_with` and `append_many_with` reject caller operations targeting the event namespace. A stale recovered log therefore fails without changing durable history or its cache.

Artifact writes use insert-if-absent with deterministic conflict handling. If another handle owns the candidate ID with identical bytes, the caller adopts that record. If the bytes differ, the caller refreshes its view and retries the next candidate. Different bytes never replace an existing artifact ID, and identical bytes retain deduplication.

Namespace derivation prepares all child grants and capabilities privately, commits their records and derivation events in one batch, then publishes live registry and grant state. A crash before that commit leaves no partial authority. A crash after it leaves a complete derivation.

## Artifact provenance and replay

An invocation-scoped artifact context shares a ledger among its clones. Successful writes record IDs in that ledger. Closing the invocation prevents later writes through retained contexts.

The broker accepts only returned artifact IDs present in the invocation ledger. Successful finalization emits one `ArtifactCommitted` event per returned artifact in the same transaction as terminal state. Idempotency outcomes persist the complete output value and artifact vector, with zero replay cost. Backward-compatible decoding supplies an empty artifact vector for older records.

`TypedAdapter` returns artifact IDs written through its call context. Output serialization and output-schema failures after provider execution become `Unknown`.

`CapSnapshot` uses manual `Debug` formatting that omits the raw token.

## Verification

Every production fix follows a red-green cycle with a regression that fails for the original reason. Coverage includes:

- Raw unauthenticated and oversized remote frames, cross-identity reconciliation, nonzero costs, artifacts, structured errors, cancellation, and duplicate keys.
- MCP colliding request IDs, malformed responses, EOF after dispatch, unbounded lines, waiter cancellation, and child exit after handle drop.
- Sandbox surplus arguments, pre-cancellation, output floods, descendant processes, working-directory replacement, and cleanup failure injection.
- Schema widening witnesses, resource binding, duplicate provider identity, descriptor schemas, approval expiry under lock contention, pre-entry deadlines, and post-entry aborts.
- Existing-store second open, dual event and artifact handles, hostile event batch operations, derivation crash points, artifact provenance, retained writers, and replay across reopen.
- Progress attribution and token redaction.

The complete gate is:

```sh
CARGO_TARGET_DIR="$PWD/target" forge test --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge build --workspace --all-features
CARGO_TARGET_DIR="$PWD/target" forge clippy --workspace --all-targets --all-features -- -D warnings
CARGO_TARGET_DIR="$PWD/target" forge doc --workspace --no-deps
CARGO_TARGET_DIR="$PWD/target" forge run -p agent9d
CARGO_TARGET_DIR="$PWD/target" forge fmt --all -- --check
```

README build instructions use `forge test --workspace --all-features` so crash recovery tests are included. After the gate passes, a fresh 10-wave adversarial swarm reviews the final HEAD and any remaining findings are triaged.
