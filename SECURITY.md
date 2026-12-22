# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's "Report a vulnerability" button
on the Security tab of this repository. Do not open a public issue for them.

Include what you found, how to reproduce it, and the version or commit. You can expect a
first reply within a week. Fixes for confirmed issues are released as soon as they are
ready, and reporters are credited unless they ask not to be.

## Scope

In scope: the redgreen CLI and its packages, including how it runs scanner containers,
handles the project directory, runs generated tests, and calls an AI CLI.

Out of scope: vulnerabilities in the third-party scanners it runs (gitleaks, trivy,
osv-scanner, checkov, opengrep). Report those to their own projects.

## Design points worth knowing

- Scanner containers get the source mounted read-only, all capabilities dropped, resource
  limits, and no network unless the tool needs it.
- The prove and lock stages make no AI or network calls.
- redgreen refuses to run if `.redgreen` or anything inside it is a symlink.
- Generated regression tests are plain shell scripts that read project files. Read them
  before you run them in CI. `redgreen lock --verify` runs only `sh` on scripts inside
  `.redgreen/tests/` and ignores any command stored in `status.json`; the scripts still come
  from the project, so read them before running on code you do not trust.
- The AI triage package sends redacted finding details to an AI CLI you are already logged
  into. That CLI has read-only file tools inside the scanned directory, so it may read files
  there; redaction covers the prompt, not what the tool reads. redgreen never reads or
  forwards your login tokens. The scanned project's own
  Claude settings, hooks and MCP servers are not loaded; your user settings still apply.
- The MCP `redgreen_triage` and `redgreen_verify` tools are off by default. `--allow-triage`
  exposes triage (shares redacted findings with an AI CLI); `--allow-verify` exposes verify
  (executes `.redgreen/tests/` scripts), so enable it only for repos you trust.
