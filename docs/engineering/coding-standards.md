# Coding standards

Applies to all code in this repository. The goal is code that is safe to run next to
fragile equipment, easy to review, and cheap to change.

## General

- Prefer clarity over cleverness. Small functions, explicit names, no hidden global state.
- Every public item has a doc comment saying what it does and its failure modes.
- Comments explain why, not what. Remove dead code; do not comment it out.
- No `TODO` without an issue link: `TODO(#123): ...`.
- Handle every error. No silently swallowed errors, no bare `except`, no `unwrap()` in
  non-test Rust.
- All time is UTC, stored as integers or RFC 3339 strings. Never rely on local time.
- Logs are structured (key-value), never contain secrets or payload contents, and use
  levels consistently (error = needs action, warn = degraded, info = lifecycle, debug = detail).
- Configuration comes from validated config files and environment; no magic constants.
- Public API and plugin interfaces are versioned; breaking them requires a major bump.

## Rust (collector, parsers, data path)

- Edition 2021 or later, pinned toolchain in `rust-toolchain.toml`.
- Format with `rustfmt`; lint with `clippy` using `-D warnings`.
- `#![forbid(unsafe_code)]` in every crate by default. An `unsafe` block needs a
  `// SAFETY:` comment, a dedicated module, and approval from a second reviewer.
- Errors: `thiserror` for libraries, `anyhow` only at binary entry points.
- No panics on external input. Parsers return `Result`, enforce size and depth limits, and
  are fuzzed (`cargo-fuzz`) with a corpus kept in the repository.
- Async code uses one runtime (`tokio`); never block inside async tasks.
- Dependencies: `cargo deny` (licences, advisories, bans) and `cargo audit` in CI; commit
  `Cargo.lock`; justify each new crate in the PR.
- Tests: unit tests beside code, integration tests in `tests/`, property tests (`proptest`)
  for parsers and identity merging, replay tests for detectors.

## Python (plugins, tooling, test harness)

- Python 3.12 or later; dependencies managed with `uv` and a committed lockfile.
- Format and lint with `ruff` (format and lint rules enabled); type-check with `mypy --strict`
  or `pyright` strict mode. No untyped public functions.
- Never use `eval`, `exec`, `pickle`, `shell=True`, or `yaml.load` without a safe loader.
  CI fails on these (rule SEC-2).
- Plugins declare a manifest with permissions and run out of process; they never read secrets.
- Tests with `pytest`; use fixtures and recorded data, not live networks.

## Web UI (TypeScript)

- TypeScript `strict`, ESLint and Prettier, no `any` without a comment.
- UI talks only to the local API (FR-U1). WCAG 2.2 AA checks run in CI (FR-U4).
- No inline scripts; set a strict Content Security Policy; escape all device-supplied text
  (hostnames, banners are untrusted).

## API and data

- REST and event stream described by an OpenAPI document that is the source of truth.
- Schemas are versioned; migrations are forward-only, tested, and reversible by backup.
- Never store raw payloads by default (NFR-8). Retention is configurable and enforced by code.

## Testing

- Test pyramid: many unit tests, fewer integration tests, a replay and attack-set suite for
  detection quality (FR-T1, FR-T2), and benchmark runs for release candidates (FR-T3).
- Tests are deterministic: no sleeps for timing, no real network, fixed seeds.
- A flaky test is a bug; fix or quarantine it within 2 working days with an issue link.
- Coverage is a signal, not a target. New or changed parsers and detectors need tests
  covering malformed input and boundary values.

## Documentation

- Design notes for non-trivial changes live in `docs/` and are linked from the PR.
- Decisions that are hard to reverse are recorded as ADRs in `docs/adr/NNNN-title.md`.
