# Contributing to Genesis_v1

These rules apply to everyone, human or AI agent. Product requirements live in the
Nexus_X 2026 requirements spec; requirement IDs (`FR-`, `NFR-`, `SEC-`, `GEN-`) are used
in commits, PRs and tests to link work to the spec.

## Workflow

- `main` is always releasable and protected: no direct pushes, no force pushes.
- Work happens on short-lived branches (merge within 3 working days where possible).
- Every change goes through a pull request with at least one approving review.
- PRs are **squash-merged**; the PR title becomes the commit message on `main`.
- Branch names: `<type>/<short-description>` or `<type>/<req-id>-<description>`,
  e.g. `feat/fr-d1-passive-arp`, `fix/inventory-merge-crash`.
  Agent branches may use the `claude/` prefix assigned to the session.

## Commits

Conventional Commits, enforced by CI on the PR title and by a commit-msg check locally.

```
<type>(<scope>): <summary in imperative mood, 72 characters or fewer>

<body: what and why, wrapped at 80 columns; not how>

Refs: FR-D1, SEC-1
```

- Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `security`, `revert`.
- Scopes: `collector`, `parsers`, `inventory`, `detect`, `policy`, `api`, `ui`, `cli`,
  `plugins`, `mgmt`, `genesis`, `ai`, `infra`, `docs`.
- Breaking changes: add `!` after the scope and a `BREAKING CHANGE:` footer.
- One logical change per commit; each commit builds and passes tests.
- Commits must be signed (SSH or GPG). Unsigned commits are rejected on `main`.
- Never commit secrets, captured customer traffic, pcaps with real data, or model weights
  without a recorded licence and provenance.

## Pull requests

- Keep PRs small: aim for under 400 changed lines excluding generated files and lockfiles.
  Larger changes need a design note in `docs/` linked from the PR.
- Use the PR template. Fill in every section; write "n/a" with a reason, never leave blank.
- Open as **draft** until CI is green and you have self-reviewed the diff.
- Required to merge: all CI checks green, one approval (two for `security`, `policy`,
  `plugins` sandboxing, update-signing or crypto code, per CODEOWNERS), all threads resolved,
  branch up to date with `main`.
- Authors do not merge their own PR without a second person's approval. An agent never
  approves or merges.
- Review within one working day. Reviewers check correctness, tests, security impact,
  readability, and that the change matches a spec requirement.
- Fix review feedback with new commits; they are squashed on merge.

## Definition of done

1. Code, tests and docs are in the same PR.
2. New behaviour is covered by tests; bug fixes include a regression test that fails first.
3. Detectors ship with replay or attack-set coverage (FR-T1, FR-T2).
4. No new warnings, lint errors, `unsafe`, or dependency without justification.
5. Security checklist in the PR template is complete.
6. User-visible changes update docs and the changelog fragment (`changes/<pr>.md`).

## Releases

- Semantic Versioning. Release candidates are tagged `vX.Y.Z-rc.N`, final tags `vX.Y.Z`.
- Tags are signed. Every release publishes an SBOM, signed artifacts and release notes.
- A release ships only if the Gate criteria for its phase in the spec pass.

## Reporting security issues

Do not open a public issue. Follow `SECURITY.md`.
