---
name: redgreen
description: Use when scanning a repo for security issues with redgreen and turning confirmed findings into regression tests (scan/prove/lock/verify/report).
---

# redgreen

Use `redgreen` to find security findings, prove them with non-AI oracles, and lock confirmed ones with regression tests.

## Install

Needs Go 1.23+ and Docker.

```sh
go install github.com/Munawarhussain729/redgreen/cmd/redgreen@latest
```

## Workflow

Run in order, passing the project directory as `<dir>`:

1. `redgreen scan <dir>` — run scanners in Docker, write `.redgreen/findings.sarif`.
2. `redgreen prove <dir>` — re-check findings with non-AI oracles, write `.redgreen/proofs.json`.
3. `redgreen lock <dir>` — write a red shell test per confirmed finding in `.redgreen/tests/` (a test that passes on the current tree is rejected).
4. Fix the issue.
5. `redgreen lock --verify <dir>` — re-run saved tests; green means fixed, red means still there.
6. `redgreen report <dir>` — write `.redgreen/report.md` and `.redgreen/report.sarif`.
7. Rescan after fixing (`redgreen scan ...`) to confirm the finding is gone and catch regressions.

`redgreen triage <dir>` is optional; it writes `.redgreen/triaged.json`.

## Reading verdicts

- `confirmed`: the oracle proved the finding is real. Treat as actionable.
- `refuted`: the oracle disproved it.
- `inconclusive`: no oracle could judge it. **Never call inconclusive safe.** It needs manual review.

## Safety rules

- Ask the user before running `redgreen triage`: it sends redacted finding details to an AI CLI (the CLI may read files in the scanned dir with read-only tools).
- Ask the user before running `redgreen lock --verify` on code they did not write: it executes shell scripts from the project's `.redgreen/tests/`.
- Never edit or delete a generated test just to make it pass/green. Fix the code instead.
- A green test means only that specific check passes. Rescan after fixing.
- Secret/pattern tests count matching lines in the whole file (not a fixed line): moving lines won't green them, but removing any identical line can, so rescan to confirm. Regenerate old-version tests with `scan`, `prove`, `lock`.
- Read generated tests before running them in CI or on untrusted code. `redgreen` refuses to run if `.redgreen` or anything inside it is a symlink.
