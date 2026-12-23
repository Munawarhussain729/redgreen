# Benchmark results

## Per app

| App | Vuln found/total | Traps flagged | Vuln confirmed | Vuln refuted | Traps confirmed | Locked red | Turned green | Still red | Scan seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| deploy-config | 2/3 | 0/2 | 2 | 0 | 0 | 2 | 2 | 0 | 14.44 |
| express-api | 7/8 | 0/2 | 7 | 1 | 0 | 7 | 7 | 0 | 14.60 |
| next-shop | 4/6 | 1/3 | 4 | 0 | 0 | 4 | 4 | 0 | 15.71 |
| total | 13/17 | 1/7 | 13 | 1 | 0 | 13 | 13 | 0 | 44.74 |

## Missed vulnerable items

- deploy-config/healthcheck-none (Dockerfile.worker:4 class=config)
- express-api/db-password (settings.js:3 class=secret)
- next-shop/delete-without-auth (app/api/orders/[id]/route.ts:3 class=auth)
- next-shop/sql-concat (app/api/search/route.ts:5 class=injection)

## Wrong verdicts

- express-api/minimist: vulnerable item refuted (package-lock.json:0 minimist)
- next-shop/example-key: trap flagged by scan (lib/docs.ts:2, aws-access-token)

## Unlisted findings

- express-api/javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage opengrep server.js:9 (A CSRF middleware was not detected in your express application. Ensure you are either using one such as `csurf` or `csrf` (see rule references) and/or you ar...)
