# Agent instructions for Genesis_v1

Read `CONTRIBUTING.md`, `docs/engineering/coding-standards.md` and
`docs/engineering/security-rules.md` before changing code. They are binding.

## Project context

- Genesis_v1 is a decentralised, adaptive cybersecurity system. Nexus_X 2026 is the host
  agent (the sensing and response layer); the requirements spec defines FR-, NFR-, SEC-
  and GEN- IDs. Link work to those IDs.
- Chosen direction: SMB sites through MSPs; Rust core with Python plugins; per-site
  subscription with MSP wholesale; this repository is the home for the new work.

## Rules for agents

- Work on the branch assigned to the session; never push to `main`.
- Follow Conventional Commits and the PR template. Open PRs as drafts.
- Never use `eval`, `exec`, `pickle`, `shell=True`, or `unsafe` Rust without the approval
  rules in the coding standards.
- Do not add dependencies without stating why in the PR.
- Never commit secrets, real network captures, or customer data. Use the simulator
  and synthetic data.
- Do not approve or merge pull requests; never skip, disable, or delete a failing test to
  get green.
- Prefer small, reviewable changes. If a task needs a large change, write a design note
  first.
- Before finishing: format, lint, run the tests, and report results honestly, including
  failures.
