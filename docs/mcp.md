# MCP server and the Claude Code skill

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
directory — start with `--allow-verify` only for repos you trust. With `--allow-verify`
it also serves `redgreen_check`, which returns `pass` and the `failures` still open (new
findings and red tests, with file, line and evidence); the agent is done when `pass` is true.
`redgreen_verify` lists its still-red tests the same way. `--scanner-timeout` (default 10m) and
`--test-timeout` (default 30s) set the time limits.

Every tool declares annotations and an output schema. The annotations are hints for the client,
not a security control. The server speaks MCP revisions 2024-11-05, 2025-03-26, 2025-06-18 and
2026-07-28.


## Claude Code skill

A skill that teaches an agent the redgreen workflow ships in `skills/redgreen/`. To install it:

```
cp -r skills/redgreen ~/.claude/skills/
```

