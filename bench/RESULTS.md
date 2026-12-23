# Benchmark results

## Per app

| App | Vuln found/total | Traps flagged | Vuln confirmed | Vuln refuted | Traps confirmed | Locked red | Turned green | Still red | Scan seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| deploy-config | 1/3 | 0/2 | 1 | 0 | 0 | 1 | 1 | 0 | 53.23 |
| express-api | 7/8 | 0/2 | 7 | 1 | 0 | 7 | 7 | 0 | 14.28 |
| next-shop | 4/6 | 1/3 | 4 | 0 | 0 | 4 | 4 | 0 | 14.14 |
| total | 12/17 | 1/7 | 12 | 1 | 0 | 12 | 12 | 0 | 81.66 |

## Missed vulnerable items

- deploy-config/healthcheck-none (Dockerfile.worker:4 class=config)
- deploy-config/write-all (.github/workflows/release.yml:3 class=config)
- express-api/db-password (settings.js:3 class=secret)
- next-shop/delete-without-auth (app/api/orders/[id]/route.ts:3 class=auth)
- next-shop/sql-concat (app/api/search/route.ts:5 class=injection)

## Wrong verdicts

- express-api/minimist: vulnerable item refuted (package-lock.json:0 minimist)

## Unlisted findings

- deploy-config/CKV2_GHA_1 checkov src/.github/workflows/release.yml:3 (Ensure top-level permissions are not set to write-all)
- deploy-config/CKV_DOCKER_8 checkov src/Dockerfile:5 (Ensure the last USER is not root)
- express-api/javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage opengrep server.js:9 (A CSRF middleware was not detected in your express application. Ensure you are either using one such as `csurf` or `csrf` (see rule references) and/or you ar...)
