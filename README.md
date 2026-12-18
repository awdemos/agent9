# agent9

A Plan 9-style agent runtime in Rust. See [DESIGN.md](DESIGN.md) for the full
design; this repo is the implementation.

Central rule: **a namespace path is only a name; authority comes from a
separate, unforgeable capability grant.**

## Crates

| crate | role |
|---|---|
| `agent9-types` | IDs, agent paths, descriptors, rights, limits |
| `agent9-event` | append-only event log (hash-chained), content-addressed artifact store |
| `agent9-capability` | `Capability` / `TypedCapability` traits, call context, typed adapter |
| `agent9-grant` | grants, attenuation, cascading revocation, atomic budgets |
| `agent9-namespace` | immutable snapshots, resolution, derived namespaces |
| `agent9-broker` | authorization + invocation state machine, approvals, idempotency |
| `agent9-provider` | in-process test/demo providers |
| `agent9d` | control-plane + broker daemon demo binary |

## Status

Slices 1-5 of DESIGN.md section 10: in-process providers, immutable namespace
snapshots, broker-authenticated opaque tokens, grants with attenuation and
cascading revocation, derived child namespaces, aggregate ancestor budgets,
broker-mediated invocation with structured events, exact-chain approvals, and
idempotency-key reservation. Security tests live in
`crates/agent9-broker/tests/security.rs`.

## Build

```sh
forge build --workspace
forge test --workspace
forge run -p agent9d
```
