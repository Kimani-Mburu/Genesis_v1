## Summary
<!-- What changes and why, in 2 to 4 sentences. -->

## Linked requirements
<!-- e.g. FR-D1, SEC-1, NFR-2. Write "n/a" and why if none. -->

## Changes
<!-- Bullet list of the main changes. -->

## Testing
<!-- What you ran and the results: unit, replay, attack set, manual steps. -->

## Security checklist
- [ ] No `eval`, shell-string execution, or unsafe deserialisation added
- [ ] Network input is parsed only inside the sandboxed parser process
- [ ] No secrets, customer data, or real captures committed
- [ ] New dependencies are justified, pinned, and licence-checked
- [ ] Any automated action goes through the typed allowlist, dry-run, and audit log
- [ ] Threat-model impact considered (note below if relevant)

## Risk and rollback
<!-- Impact on running sites, migration steps, how to roll back. -->

## Checklist
- [ ] PR title follows Conventional Commits
- [ ] Tests and docs updated; changelog fragment added
- [ ] Self-reviewed the diff; CI is green
