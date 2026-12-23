# Contributing

Thanks for helping. Bug reports about wrong results matter most: a test that turns green while
the problem is still there, or a real finding marked `refuted`.

## Set up

You need Go (see `go.mod` for the version) and Docker.

```
git clone https://github.com/Munawarhussain729/redgreen
cd redgreen
go test ./...
```

## Making a change

1. Open an issue first for anything larger than a small fix.
2. Fork, and branch from `main`.
3. Add a test that fails before your change. For lock tests, run the generated script with `sh`.
4. Run `gofmt -l .`, `go vet ./...` and `go test ./...`.
5. Open a pull request with a short description of what was wrong and how you checked it.

## Rules

- The prove and lock stages make no AI calls and no network calls.
- A finding is confirmed only with proof. When in doubt, return `inconclusive`.
- The core uses the Go standard library only.
- Never put real secrets in tests or issues. Build fake ones by joining strings.

Security problems go through [SECURITY.md](SECURITY.md), not public issues.

Contributions are licensed under Apache-2.0.
