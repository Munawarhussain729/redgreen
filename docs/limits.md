# Known limits

- opengrep runs from an image we build ourselves (see docker/opengrep/) and its
  container has no network access. redgreen downloads the registry ruleset itself,
  pins it in the user cache and reuses it for 7 days, so network access is only
  needed for the first scan and for a refresh once the cached copy is older than
  that; if a refresh fails, the last good cached ruleset is used.
- Oracles cover secrets, dependency versions, simple patterns and a few configuration rules
  (Dockerfile `USER` and `HEALTHCHECK`, GitHub workflow permissions). Other findings stay
  inconclusive.
- Routes that write data with no visible session or owner check (redgreen's `auth` opengrep
  rules) are reported as `inconclusive`, with evidence starting `suspected:`. A static rule cannot
  show that the request succeeds, or that middleware outside the file enforces the check, so
  these are never confirmed and get no lock test. Review each one.
  `redgreen sandbox` can replay them in Docker; see above.
- Published documentation keys (ending in `EXAMPLE` or `EXAMPLEKEY`) are not reported when
  nothing else on the line is assigned or quoted. A line that also holds a URL or a second
  setting of 8 characters or more is reported, so that a secret cannot hide beside an example
  key. Accept a false positive with `redgreen baseline`.
- Finding ids come from the flagged code, so they survive line moves. Editing that line, renaming
  the file, or adding an identical line above it gives a new id. Ids from 0.5.x do not carry over:
  run `scan`, `prove` and `lock` again after upgrading.
- A baseline accepts a flagged line, not a particular value or position. Replacing a baselined
  secret with another on the same line, or fixing one of several identical lines while adding the
  same line elsewhere in the file, is not reported as new.
- Generated tests are POSIX shell and read files; they do not exercise a running app.
- Generated secret and pattern tests count matching lines in the whole file, not a fixed line
  number, so adding or moving lines does not turn them green. When several identical lines
  are flagged, fixing one turns one test green, but the test cannot tell which copy was
  fixed, and removing an unflagged identical line also counts; rescan to confirm. Adding a
  new matching line turns a test red. Tests made by older versions must be regenerated with
  `scan`, `prove` and `lock`.
- `redgreen lock --verify` runs only `sh` on regular files inside `.redgreen/tests/` and
  ignores any command stored in `status.json`. The scripts still come from the project, so read
  them before running on code you do not trust: they run with an empty `HOME` but with your
  permissions, and a child can read its parent's environment. It exits non-zero while any test
  is red or cannot run, so it can gate CI.
- Scanner ignore and suppression files in the scanned project do not apply. gitleaks, osv-scanner
  and checkov run with redgreen's own configs, so `.gitleaks.toml`, `.gitleaksignore`, inline
  `gitleaks:allow`, `osv-scanner.toml`, `.checkov.yaml`, inline `trivy:ignore`, `tfsec:ignore`,
  `checkov:skip` and the `checkov.io/skip` annotation cannot hide a finding or lower its severity. Trivy's and
  opengrep's ignore files were not honoured in testing either, so do not rely on them. To accept
  a finding, use the redgreen baseline (`redgreen baseline`).
  A committed secret under `.redgreen/` is still reported, with one exception. The second line
  of a saved secret test, `# secret-regex: <finding ID>`, is skipped when the ID matches the file
  name, because gitleaks reads the ID as an API key. A 32-character lowercase hex credential
  used as both the file name and that ID would therefore not be reported, so review new files
  under `.redgreen/tests/`.
- `triage` reuses an earlier AI verdict for a finding whose redacted context, model and prompt
  version are unchanged. Verdicts are kept in redgreen's user cache, not in the project, so a
  committed file cannot dismiss a finding. A verdict can outlive a change to code outside the
  finding's context, so use `triage` again after such a change.
- `report` applies `.redgreen/triaged.json` only when this machine's `triage` wrote it (a digest
  is kept in the user cache). A triaged file committed in the project is ignored, so it cannot
  set a status or severity in `report.md` or `report.sarif`. Editing the file by hand also
  makes `report` ignore it; run `triage` again.
- A flagged file that is renamed or moved keeps its finding: the secret or code is searched for
  across the project, and while it remains the finding is `inconclusive` and a saved test stays
  red. A file that is deleted, with nothing like the flagged value or code left in the working
  tree, is `refuted`. That covers the working tree only: a deleted secret may still be in git
  history, so rotate it.
- Secret values are not written under `.redgreen/`: findings, proofs, triage state, reports
  and generated tests hold a `<redacted>` placeholder in place of a detected value. State
  written by 0.5.1 may still hold one, so delete `.redgreen/` and run `scan`, `prove` and
  `lock` again after upgrading.
- Redaction is pattern-based. A value with no label is removed only when it looks random:
  a base64 value with `+`, `/` or `=`, or a bare token of 20 or more characters with
  letters, digits and high entropy. A token without `+` or `=` that is mostly word-like
  path segments is kept, so a path or package name is not removed. A short or low-entropy value without a label is not
  removed. A URL password may contain `/`; a port followed by a path is not taken for one.
  Paths, package names, versions and hex hashes are kept where proofs and reports need them,
  though a long mixed-case path with digits can still be replaced in a code snippet.
- `.redgreen/` holds scan results and generated tests for the project. Add it to your
  `.gitignore` unless you want to commit the tests.

