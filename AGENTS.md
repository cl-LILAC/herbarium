# Agent Instructions (`cl-LILAC/herbarium`)

`herbarium` is the Ed25519-signed Common Lisp generation and Tier 2 package registry daemon (`herbariumd`) for LILAC OS and Generix.

## Engineering Rules

1. **Work in a dedicated git worktree** on a feature branch; never edit directly on `main`.
2. Preserve signature verification (`*read-eval* nil`, Ed25519 index integrity, SHA-256 blob verification) and backward compatibility with `lilac-ctl` / `lilac-build` clients.

## Generix Handbook (Required on Every Change)

Whenever you add, modify, refactor, or remove user-visible behavior, apps, commands, settings, keybindings, Lisp APIs, wire protocols, or host/OS tools:

1. Check drift in the sibling [`cl-LILAC/generix-handbook`](https://github.com/cl-LILAC/generix-handbook) checkout (`make drift`, `make drift-os`, `make drift-repo REPO=<repo>`, or `bin/lilac-handbook which ...`).
2. Update, add, refactor, or remove the affected chapters under `generix-handbook/pages/` (plus `covers`, typed refs, `command-lines.sexp`, and `INVESTIGATIONS.md` when applicable) following `generix-handbook/CONTRIBUTING.md`.
3. Verify with `make test lint` and `make check` (plus the relevant volume/integration tests). Only advance a chapter's `verified` commit after running its checks against that revision.

Use `make drift-repo REPO=herbarium` in `../generix-handbook` to keep `pages/system/` accurate.

## Post-Merge Coordination

- If wire formats, index schemas, or Tier 1/Tier 2 package metadata change, update `../lilac-os` (`lilac-build` / `lilac-ctl`) and `../generix` (Epoch) in lockstep, run fixture + preflight verification via `../lilac-os/scripts/lilac-release`, and confirm with the operator before publishing or upgrading a live registry daemon.
