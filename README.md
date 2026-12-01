# Genesis_v1

GENESIS is a decentralized, adaptive cybersecurity system inspired by biological immune systems. It is designed to monitor, detect, respond to, and learn from cyber threats while collaborating with other instances across a network.

## Nexus_X agent (Rust workspace)

The host agent is a Rust workspace under `crates/`:

| Crate | Purpose |
| --- | --- |
| `nexus-core` | Shared domain types (`MacAddr`, `Device`, `DeviceId`) |
| `nexus-parsers` | Bounds-checked parsers for untrusted network input (ARP first) |
| `nexus-inventory` | Device inventory and identity |
| `nexus-policy` | Typed response actions and safety guardrails |
| `nexus-collector` | The site collector binary (scaffold) |

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Read `CONTRIBUTING.md` and `docs/engineering/` before contributing.
