# Sandbox proof for suspected missing-auth routes (opt-in)


`redgreen sandbox` is a separate, explicit command. `scan`, `prove` and `lock` never run it.
It takes the findings that `prove` left as `suspected:` (unguarded Express write routes) and
replays the same write with no credentials in Docker. Only Express apps are supported for now.

```
redgreen sandbox install <dir>   # copy the project, npm ci --ignore-scripts (uses the network)
redgreen sandbox install --allow-url-dependencies <dir>   # accept dependency URLs and the project's .npmrc
redgreen sandbox run <dir>       # replay the writes on an internal-only network, no network access
```

- A finding is `confirmed` only when the unauthenticated write returns 2xx and a GET on the same
  path changes (status or body). A 2xx alone is not enough. A rejected write is `inconclusive`,
  because that does not show the route is protected in general.
- Results go to `.redgreen/sandbox.json`. `proofs.json` is not changed, and `lock` makes no test from them.
- The app and probe containers run as your user, read-only, with no capabilities, no new
  privileges, memory, CPU and pid limits, and no host env or `.env` files. The app is on a
  network created with `--internal`, and only the probe reaches it, as the host `app`.
- Install is the only step with network access. Install scripts are disabled.
- Install accepts only the public npm registry (`https://registry.npmjs.org/`). It refuses, before
  any container starts, any `package.json` in the project, or a root `package-lock.json` or
  `npm-shrinkwrap.json`, that names a
  URL, a git address (`git+`, `github:` and similar), a private host, or another registry. A range,
  tag, `npm:` alias, or `file:`/`link:`/`workspace:` path is accepted. Install also ignores the
  project's `.npmrc` and sets npm's registry to the public one, so a config file cannot redirect a scope.
  `--allow-url-dependencies` turns these checks off and uses the project's `.npmrc`. Use it only for
  a project you already trust.
- **Private and metadata addresses are reachable.** The install container runs on Docker's default
  bridge network, not the internal one used for `run`. It can reach the machine's local network
  (for example `10.x`, `172.16`–`31.x`, `192.168.x`, `localhost` services) and cloud metadata
  addresses such as `169.254.169.254`. The URL check stops a project from naming those addresses
  directly in its dependencies. It does not filter the network. Run install on a machine, or a CI
  runner, that has no internal service or metadata credential it cares about.
- Not protected, even without the flag: redirects from the registry or a tarball host are followed
  and not checked; a name that resolves to a private address is not blocked; without a lockfile,
  npm picks versions at install time and transitive package metadata is not inspected (only the
  lockfile's `resolved` fields are checked); and the checks read only `package.json` files and the
  root lockfiles, not any other file npm might read. Install is not a sandbox for hostile network traffic.
- The staged copy lives in your user cache (`REDGREEN_CACHE_DIR` or the OS cache dir), not in `.redgreen`.
- Limits: one write per finding, a body of `{}` and path parameters set to `1`, no seeded data,
  and the app must answer on port 3000. Routes mounted under a prefix elsewhere usually come back `inconclusive`.

