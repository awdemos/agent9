# agent9

A Plan 9-style agent runtime in Rust. See [DESIGN.md](DESIGN.md) for the full
design; this repo is the implementation.

Central rule: **a namespace path is only a name; authority comes from a
separate, unforgeable capability grant.**

## Crates

| crate | role |
|---|---|
| `agent9-types` | IDs, agent paths, descriptors, rights, limits |
| `agent9-event` | in-memory append-only hash-chained event log and content-addressed artifact store |
| `agent9-capability` | `Capability` / `TypedCapability` traits, call context, typed adapter |
| `agent9-grant` | grants, attenuation, cascading revocation, atomic budgets |
| `agent9-namespace` | immutable snapshots, resolution, derived namespaces |
| `agent9-broker` | authorization + invocation state machine, approvals, idempotency |
| `agent9-provider` | in-process test/demo providers |
| `agent9-remote` | remote provider transport with streaming, cancellation, and reconciliation |
| `agent9-sandbox` | native sandboxed provider with scoped child processes and scrubbed environments |
| `agent9-mcp` | MCP stdio adapter presenting server tools as capabilities |
| `agent9d` | in-process control-plane and broker demo binary |

## Implemented delegation boundaries

Slices 1-7 of DESIGN.md section 10 are implemented, including the secure
delegation hardening covered by `crates/agent9-broker/tests/security.rs`,
remote providers with reconciliation, native sandboxed providers, and MCP
interoperability. Transport tests live in `crates/agent9-remote/tests/remote.rs`,
sandbox tests in `crates/agent9-sandbox/tests/sandbox.rs`, and MCP tests in
`crates/agent9-mcp/tests/mcp.rs`.

- Capability tokens are random 256-bit values resolved through the broker's
  private registry. Each capability is bound to a task. Capability mounts
  require `INVOKE` and a matching task, and invocation checks the task again.
  A builder with a base snapshot preserves the base task across generations.
- Derived namespaces contain only selected parent mounts. Derivation rejects
  inconsistent parent capability task identity and checks registered capability
  identity, target, grant, and provider before issuing a child capability.
  Grants remain attenuated, with atomic reservations across the complete
  ancestor chain.
- `Broker::grant_approval` returns `Result<ApprovalId, BrokerError>`. Excessive
  TTL returns `BrokerError::InvalidApprovalExpiry` without insertion. Request
  digests bind capability ID, capability version, and canonical arguments.
  Approvals match the principal, exact grant chain, capability identity and
  version, digest, and expiry. An approval-gated invocation that reaches
  authorization emits one `ApprovalGranted` with the selected approval ID
  immediately before `InvocationAuthorized`. Idempotency records are scoped by
  grant, capability, and key, with request-digest conflict detection.
- Parent schema trees containing plain `$ref` require exact inheritance to
  prevent duplicate-anchor and resource rebinding. The same equality safeguard
  covers dynamic references and unevaluated keywords. Scope containment
  conservatively rejects non-identical child patterns containing nonterminal
  `**`; identical patterns and terminal recursive children such as
  `/repo/agent9/**` retain prior behavior.
- Malformed grant schemas return `BrokerError::InvalidGrantSchema`, and an
  unrepresentable invocation deadline returns `BrokerError::InvalidTimeout`.
  Both produce denial events without reserving invocation budget.
- Invocation supervision continues settlement after caller abandonment.
  Successful calls settle actual provider cost across the grant chain.
  Buffered progress is drained during progress-channel shutdown, including
  when a provider retains a cloned call context.
- Each invocation has its own cancellation child token. Grant-scoped
  cancellation selects matching in-flight calls without revoking the grant or
  preventing later calls. Revocation cancels the live descendant grant tree.
- Completed idempotency replays return the recorded success or error without
  re-executing the provider. Each replay emits a terminal event for its new
  invocation ID.
- Every denial after token and provider resolution has a
  `CapabilityRequested` and an `InvocationDenied` event joined by the same
  invocation ID. Successful derivation emits `NamespaceConstructed` and
  `NamespaceDerived`; failed derivation records rollback with `GrantRevoked`
  and `NamespaceDerivationFailed`. Control-plane revocation emits
  `GrantRevoked` for every grant in the live revocation tree.

## Trust boundary and scope

`ControlPlane`, provider registration through `Broker::register`, and approval
insertion through `Broker::grant_approval` are trusted in-process APIs. Agents
receive only namespaces and opaque tokens.

Event logs and artifact stores are in memory. Durable storage and authenticated
control-plane identities remain future work. Remote provider transport, native
sandboxing, and MCP interoperability are implemented.

## Demo

The `agent9d` demo derives a child namespace with only the editor capability.
It shows one successful child call, `Denied("call budget exhausted")` on the
second call, an absent deploy mount, and `Denied("grant is revoked")` after
parent revocation. It also checks the resolved child grant's revocation and
cancellation state, prints full-tree revocation events, and verifies and
prints the validity of the event hash chain.

## Build

```sh
forge build --workspace
forge test --workspace
forge run -p agent9d
```
