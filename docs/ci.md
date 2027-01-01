# Running redgreen in CI

## CI

The repository ships a composite GitHub Action at `action.yml`. It builds redgreen from its own
source at the action's ref, then runs `redgreen check` on a path. It uploads
`.redgreen/report.sarif` to code scanning, adds `.redgreen/report.md` to the job summary, and
fails the job with check's exit code: `0` pass, `1` new or still-red findings, `2` could not
complete.

| Input         | Default | Meaning                                                                                  |
|---------------|---------|------------------------------------------------------------------------------------------|
| `path`        | `.`     | Directory to check, relative to the workspace                                            |
| `verify`      | `true`  | `true` runs the saved lock tests too; `false` passes `--no-verify`. On pull requests the saved tests come from the base branch |
| `category`    | `redgreen` | SARIF category. Set a different value for each scan (e.g. `api` and `web`) so uploads do not replace one another. |
| `upload-sarif`| `true`  | Upload the SARIF report to code scanning (needs `security-events: write`)                |
| `scanner-timeout` | empty | Time limit for each scanner, a positive Go duration such as `20m` or `1h30m`. Empty keeps redgreen's 10m default. Passed as `--scanner-timeout`; any other value fails the job with exit 2 |

The output `exit-code` holds check's exit code.

```yaml
name: redgreen

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: Munawarhussain729/redgreen@v0.7.1
        with:
          path: .
```

Pin the action to a release tag or to a full commit SHA.

**Do not use `v0.6.0` with `verify: true` on pull requests.** That version runs the pull request's
own `.redgreen/tests/` scripts on the runner. Use v0.7.0 or later, which has the protection
described below.

Permissions: `contents: read` is enough to check. `security-events: write` is needed only for the
SARIF upload. On pull requests from forks the token cannot write code scanning results, so the
upload step logs a warning and the job result still follows check's exit code.

On pull requests the action takes the baseline and the saved tests from the base branch. A pull
request cannot accept its own findings, and the saved tests it runs are the base branch's
copies. A script the pull request adds, edits or deletes under `.redgreen/tests/` is never run,
and neither is its `status.json`. `trust-head-baseline: "true"` changes only the baseline; it
does not change where the saved tests come from. Protect `.redgreen-baseline.json` and
`.redgreen/tests/` with CODEOWNERS, because what the base branch contains is what runs.

The example sets `persist-credentials: false` on the checkout step. The base-branch scripts run
inside the pull request's checkout, so a token left in `.git/config` would be readable by them.
The action fetches the base commit with the job token on the command line and stores nothing, so
the checkout does not need stored credentials.

What changes for pull requests:

- A test that a pull request adds does not run on that pull request. It runs once it is on the
  base branch.
- A pull request that fixes a locked bug turns the base branch's saved test green in its own
  checkout, as before.
- If the base branch has no saved tests, no saved test runs on the pull request. The log says so.
- The redgreen process gets only `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, the Docker settings
  (`DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CONTEXT`, `DOCKER_TLS_VERIFY`,
  `DOCKER_CERT_PATH`), proxy variables and `XDG_RUNTIME_DIR`. Runner tokens are not passed on.
- Symbolic links under the base branch's `.redgreen/tests/` are dropped.

What still runs: a base-branch script can read any file in the pull request's checkout, and a
script that runs a tool on that tree (for example `go test ./...` or `npm test`) would run the
pull request's code. The generated tests use only `sh`, `find`, `grep` and `awk` on project
files, which is what the generator in this version writes. The action cannot check a script you
wrote by hand, so review saved tests as code. Do not run this action from
`pull_request_target`; it would run base-branch scripts with a write-scoped token against a
fork's checkout.

### Install in CI without the action

Use the release binary in a job when you do not want the composite action. Follow the
[release binary steps](../README.md#install) and then run `redgreen check <path>` yourself.

