# Using redgreen

Commands, the baseline, and exit codes. The short version is in the [README](../README.md).

## Try it

```
redgreen scan .
redgreen triage .
redgreen prove .
redgreen report .
redgreen lock .
# fix something, then
redgreen lock --verify .
```

While a command runs, its steps are printed to stderr, and a long step repeats every 10 seconds
that it is still running. Results go to stdout. Scanning requires Docker; check with
`docker info` if it cannot start. An incomplete scan keeps an existing findings report
and does not create a new one.

Everything is written under `.redgreen/` in the scanned directory. Add it to `.gitignore`,
or commit `.redgreen/tests/` if you want the regression tests in your repo. redgreen refuses
to run if `.redgreen` or anything inside it is a symlink.

## Baseline and check

`scan`, `baseline`, and `check` accept `--scanner-timeout duration` (for example,
`--scanner-timeout 20m`) to raise the per-scanner limit from its 10-minute default. The same
flag is available on `mcp` for its scan and check tools. Values must be positive Go durations.

`lock`, `check`, and `mcp` accept `--test-timeout duration` (default `30s`) to set the time limit
for each saved test they run. `mcp` applies it to its lock, verify and check tools.

`redgreen baseline <dir>` scans the project and writes `.redgreen-baseline.json` at its root.
Commit that file. It lists each finding by id, rule and path, never by snippet or value.
Running it again keeps the `suppress` list. A suppression needs a reason:

Findings that the proof step refutes are not recorded. Dependency findings are proven for
`go.mod`, `go.sum`, `requirements.txt`, `Pipfile.lock`, `package.json`, `package-lock.json`,
`npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock` and `Cargo.lock`. The report lists the
dependency manifests it could not check, and puts malicious packages (`MAL-` advisories) in their
own section.

```json
{
  "version": 1,
  "findings": [{ "id": "9b05ff442f358703d04b433036a2c43d", "rule": "aws-access-token", "path": "config.env" }],
  "suppress": [{ "id": "d58f49dfbdb34bb439c77e28684893f3", "reason": "test fixture, not a real key" }]
}
```

`redgreen check <dir>` scans, runs the proof oracles and re-runs any saved tests, then
judges each finding. It writes `.redgreen/report.md` and `.redgreen/report.sarif` and exits:

- `0` pass: every finding is in the baseline, suppressed or refuted, and no saved test is red
  outside the baseline.
- `1` fail: a new finding (not baselined, suppressed or refuted), or a saved test still red
  for a finding that is not accepted. Each failure prints its file, line, rule, verdict and
  evidence.
- `2` could not complete: a scanner did not run, the baseline is invalid, or a step failed.
  A baseline never turns an incomplete scan into a pass.

With no baseline file, every finding that is not refuted counts as new. `--no-verify` skips
running the saved tests and judges findings only. The baseline file is read as untrusted
input: it must be at most 1 MiB, must not be a symlink, and must match the schema exactly.

Saved tests live in `.redgreen/tests/`, and `status.json` there says which finding each one
covers. If the tests are committed without `status.json`, `check` exits `2` rather than
guess. On a fresh checkout with no `.redgreen/`, `check` finds no saved tests and judges
findings only.

Scanner SARIF reports are limited to 256 MiB each. A larger report marks that scanner as
skipped, so it cannot make the scan appear complete. The MCP stdio server accepts request
lines up to 4 MiB; it reports an oversized line as an invalid request and continues with
the next line.

Saved tests are shell scripts, so running `check` or `lock --verify` runs code from the
repository with your permissions. Each test has a 30-second timeout (`--test-timeout` changes it) and a 64 KiB combined stdout/stderr limit.
Exceeding either limit is an execution error, not a red or green result; the error names the test.
Each script gets an empty `HOME` and a short environment
(`PATH`, `TMPDIR`, `LANG`, `LC_ALL`). A child process can still read its parent's environment,
so that is not a sandbox. Before either command runs scripts, it prints a warning that names
`.redgreen/tests/`. On a repository you did not write, use `--no-verify`. A symbolic link in
`.redgreen/tests/` is refused.

