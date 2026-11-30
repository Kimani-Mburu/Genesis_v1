# Security rules for contributors

These turn the spec's product security requirements (SEC-1 to SEC-12) into daily rules.
A change that breaks one needs an explicit exception approved in the PR by a security owner.

1. **Hostile input.** Everything from the network (packets, hostnames, banners, device
   names) is untrusted. Parse it only in the sandboxed parser; never pass it to a shell, a
   query string, a file path, or an AI prompt as an instruction.
2. **No code from data.** No `eval`, no shell strings, no `pickle`-style deserialisation, no
   loading code from config, models, or plugins that are not signed.
3. **Signed artifacts.** Updates, plugins, models, rule sets, and playbooks are signed and
   verified, with rollback protection against downgrade.
4. **Secrets.** Never in source, logs, diagnostics, prompts, or test fixtures. Use the OS key
   store or a vault. Rotate any secret that is ever committed, even if removed later.
5. **Least privilege.** Components and plugins run with only the permissions in their
   manifest. The collector runs as an unprivileged user with capture capabilities only.
6. **Safe response.** Automated actions come from the typed allowlist, run dry-run first,
   are audited and reversible, and respect the protected-device list and hourly cap.
7. **AI boundaries.** The assistant reaches the system only through the typed tool layer; it
   has no tool that reads secrets or runs arbitrary commands; every tool call is logged.
8. **Data minimisation.** Collect allowlisted fields only; do not collect environment
   variables, file contents, or credentials; strip identifiers before any cloud call.
9. **Supply chain.** Pin and lock dependencies, review new ones, generate an SBOM per
   release, and keep CI actions pinned to commit SHAs.
10. **Disclosure.** Security fixes are developed privately, released with an advisory, and
    credited per `SECURITY.md`.
