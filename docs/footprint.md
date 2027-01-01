# Footprint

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
| Repeat `scan`, no files changed | 0.2 s, served from the cache (in the user cache, keyed by project path, never in the project) |
| `prove`, `lock`, `lock --verify`, `report` | under 0.1 s each, no network and no AI calls |
| Docker images | 1.9 GB in total: gitleaks 57 MB, trivy 199 MB, opengrep 326 MB, osv-scanner 458 MB, checkov 897 MB |
| Results on disk | tens of KB per project: findings, proofs and tests were 12 KB, 16 KB and 32 KB |
| trivy database | 1.8 GB, downloaded once and shared by every project (`~/Library/Caches/redgreen` on macOS, `~/.cache/redgreen` on Linux, or `$REDGREEN_CACHE_DIR`) |

