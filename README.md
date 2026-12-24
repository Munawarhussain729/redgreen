# redgreen

Find, prove, fix, lock. A local security pipeline that ends in regression tests.

Most security tools stop at a list of maybe-problems. redgreen keeps going: it runs free
scanners, confirms each finding with ordinary code (no AI in the verdict), and turns every
confirmed finding into a small test that fails while the bug exists and passes once you
fix it. Red to green.

> Status: early (v0.5). Expect rough edges.

## How it works

```
redgreen scan <dir>            # run scanners in Docker, merge into .redgreen/findings.sarif
redgreen triage <dir>          # judge findings with a local AI CLI -> .redgreen/triaged.json
redgreen prove <dir>           # re-check each finding with a non-AI oracle -> .redgreen/proofs.json
redgreen lock <dir>            # write a red test per confirmed finding into .redgreen/tests/
redgreen lock --verify <dir>   # re-run the saved tests: green means fixed, red means still there
redgreen report <dir>          # write .redgreen/report.md and .redgreen/report.sarif
```

1. **Find.** gitleaks, trivy, osv-scanner, checkov and opengrep run as containers with the
   source mounted read-only, all capabilities dropped, and no network unless the tool needs it
   (trivy, osv-scanner and opengrep do). Results merge into one deduplicated SARIF file.
2. **Prove.** Oracles re-read the code and lockfiles to decide whether a finding is real:
   secrets by rule shape and entropy, dependencies by installed version against the affected
   range, patterns by re-checking the flagged construct. Findings no oracle can judge stay
   `inconclusive`; nothing is marked confirmed without proof. An AI
   verdict from `triage` never confirms a finding; it can only mark it `triaged` or `dismissed`.
3. **Lock.** Each confirmed finding becomes a self-contained shell test. It must fail on the
   current tree; a test that passes on a vulnerable tree is rejected, not kept.
4. **Fix, then verify.** Fix the issue and run `redgreen lock --verify`. The tests flip to green.

## Install

Needs Go 1.23+ and Docker.

```
go install github.com/Munawarhussain729/redgreen/cmd/redgreen@latest
```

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
that it is still running. Results go to stdout.

Everything is written under `.redgreen/` in the scanned directory. Add it to `.gitignore`,
or commit `.redgreen/tests/` if you want the regression tests in your repo. redgreen refuses
to run if `.redgreen` or anything inside it is a symlink.

## MCP server

`redgreen mcp` runs the pipeline as MCP tools over stdio, so an agent can drive it
directly:

```
claude mcp add redgreen -- redgreen mcp --root ~/Projects/yourrepo
```

Tools: `redgreen_scan`, `redgreen_prove`, `redgreen_lock` and
`redgreen_report`. Each takes a `dir` and returns a short summary plus structured
counts. `--root` bounds which directories the tools may touch (default: the working
directory); relative `dir` values resolve against the root and anything outside it
is refused. `redgreen_triage` is off by default because it sends redacted findings
to an AI CLI — start with `--allow-triage` to expose it. `redgreen_verify` is off
by default because it executes shell scripts in the project's `.redgreen/tests/`
directory — start with `--allow-verify` only for repos you trust.

## What leaves your machine

- Scanners run locally in containers. trivy fetches its vulnerability database, osv-scanner
  queries osv.dev with package names and versions, and opengrep downloads its rule set.
- The prove and lock stages make no AI calls and no network calls.
- `redgreen triage` sends redacted finding details and a redacted slice of the flagged code to
  an AI CLI you already use and are logged into (currently Claude Code). That CLI runs with
  read-only file tools inside a temporary redacted copy of the project, not the project itself.
  The copy leaves out `.env*`, key and credential files, symlinks, binaries and large files, and
  is deleted after the run. Redaction is pattern-based and can miss a secret with an unusual
  format or name, so skip `triage` on code you cannot share with that provider. redgreen never reads or forwards your login tokens. The scanned
  project's own Claude settings, hooks and MCP servers are not loaded; your user settings are,
  so permissions you granted there still apply.
- With `--local-model`, `redgreen triage` first sends the same redacted prompt to a model on
  your machine through Ollama (`http://127.0.0.1:11434` by default). Only findings the local
  model is unsure about, or rates high or critical, go on to Claude. The local model can
  record a verdict and raise severity, but it never dismisses or confirms a finding. A host
  that is not on this machine is refused unless you also pass `--allow-remote-ollama`, because
  the prompt would then leave the machine.

## Local model tier (optional)

Triage can run a local model before Claude. It is off by default.

```
ollama pull qwen3:8b
redgreen triage --local-model qwen3:8b .
```

Only `triage` uses the local model. Prove and lock still make no AI calls.

## Footprint

Measured on an Apple M1 with 16 GB RAM, scanning a 225-file TypeScript monorepo. Your numbers
will vary with project size and network speed.

| | |
|---|---|
| Binary | about 5 MB from `go install` (3.5 MB stripped), no third-party Go dependencies |
| Source | about 4,400 lines of Go, about 3,000 lines of tests |
| Memory, redgreen itself | 31 MB peak during `scan`, 8 MB for `prove`, `lock` and `report` |
| Memory, scanners | each runs in its own container, capped at 2 GB RAM, 2 CPUs and 256 processes |
| First `scan` | 80-90 s, including the one-time trivy vulnerability database download |
| Next project, first `scan` | about 35 s, the database is already there |
| Repeat `scan`, no files changed | 0.2 s, served from the cache |
| `prove`, `lock`, `lock --verify`, `report` | under 0.1 s each, no network and no AI calls |
| Docker images | 1.9 GB in total: gitleaks 57 MB, trivy 199 MB, opengrep 326 MB, osv-scanner 458 MB, checkov 897 MB |
| Results on disk | tens of KB per project: findings, proofs and tests were 12 KB, 16 KB and 32 KB |
| trivy database | 1.8 GB, downloaded once and shared by every project (`~/Library/Caches/redgreen` on macOS, `~/.cache/redgreen` on Linux, or `$REDGREEN_CACHE_DIR`) |

## Known limits

- opengrep runs from an image we build ourselves (see docker/opengrep/); it needs
  network access to download its ruleset on each scan.
- Oracles cover secrets, dependency versions, simple patterns and a few configuration rules
  (Dockerfile `USER` and `HEALTHCHECK`, GitHub workflow permissions). Other findings stay
  inconclusive.
- Routes that write data with no visible session or owner check (redgreen's `auth` opengrep
  rules) are reported as `inconclusive`, with evidence starting `suspected:`. A static rule cannot
  show that the request succeeds, or that middleware outside the file enforces the check, so
  these are never confirmed and get no lock test. Review each one.
  `redgreen sandbox` can replay them in Docker; see above.
- Generated tests are POSIX shell and read files; they do not exercise a running app.
- Generated secret and pattern tests count matching lines in the whole file, not a fixed line
  number, so adding or moving lines does not turn them green. When several identical lines
  are flagged, fixing one turns one test green, but the test cannot tell which copy was
  fixed, and removing an unflagged identical line also counts; rescan to confirm. Adding a
  new matching line turns a test red. Tests made by older versions must be regenerated with
  `scan`, `prove` and `lock`.
- `redgreen lock --verify` runs only `sh` on scripts inside `.redgreen/tests/` and ignores
  any command stored in `status.json`; the scripts themselves still come from the project,
  so read them before running on code you do not trust.
- `.redgreen/` holds scan results and generated tests for the project. Add it to your
  `.gitignore` unless you want to commit the tests.

## Sandbox proof for suspected missing-auth routes (opt-in)

`redgreen sandbox` is a separate, explicit command. `scan`, `prove` and `lock` never run it.
It takes the findings that `prove` left as `suspected:` (unguarded Express write routes) and
replays the same write with no credentials in Docker. Only Express apps are supported for now.

```
redgreen sandbox install <dir>   # copy the project, npm ci --ignore-scripts (uses the network)
redgreen sandbox run <dir>       # replay the writes on an internal-only network, no network access
```

- A finding is `confirmed` only when the unauthenticated write returns 2xx and a GET on the same
  path changes (status or body). A 2xx alone is not enough. A rejected write is `inconclusive`,
  because that does not show the route is protected in general.
- Results go to `.redgreen/sandbox.json`. `proofs.json` is not changed, and `lock` makes no test from them.
- The app and probe containers run as your user, read-only, with no capabilities, no new
  privileges, memory, CPU and pid limits, and no host env or `.env` files. The app is on a
  network created with `--internal`, and only the probe reaches it, as the host `app`.
- Install is the only step with network access: npm fetches packages, so the install container
  can reach whatever npm can. Install scripts are disabled.
- The staged copy lives in your user cache (`REDGREEN_CACHE_DIR` or the OS cache dir), not in `.redgreen`.
- Limits: one write per finding, a body of `{}` and path parameters set to `1`, no seeded data,
  and the app must answer on port 3000. Routes mounted under a prefix elsewhere usually come back `inconclusive`.

## Claude Code skill

A skill that teaches an agent the redgreen workflow ships in `skills/redgreen/`. To install it:

```
cp -r skills/redgreen ~/.claude/skills/
```

## Roadmap

More oracles and test generators.

## Contribute and give feedback

- Tried it? Tell us how it went in [Discussions](https://github.com/Munawarhussain729/redgreen/discussions),
  good or bad.
- Found a wrong result? [Open an issue](https://github.com/Munawarhussain729/redgreen/issues/new/choose).
- Want to add an oracle or a fix? Read [CONTRIBUTING.md](CONTRIBUTING.md).
- If redgreen is useful to you, a star helps others find it.
- Interested in backing or investing in the project? Start a discussion.

## License

Apache-2.0
