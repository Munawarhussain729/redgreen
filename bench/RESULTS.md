# Benchmark results

## Per app

| App | Vuln found/total | Traps flagged | Vuln confirmed | Vuln refuted | Traps confirmed | Locked red | Turned green | Still red | Scan seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| deploy-config | 3/3 | 0/2 | 3 | 0 | 0 | 3 | 3 | 0 | 14.34 |
| express-api | 8/8 | 0/2 | 8 | 0 | 0 | 8 | 8 | 0 | 17.84 |
| next-shop | 6/6 | 1/3 | 5 | 0 | 0 | 5 | 5 | 0 | 25.76 |
| total | 17/17 | 1/7 | 16 | 0 | 0 | 16 | 16 | 0 | 57.94 |

## Missed vulnerable items

- none

## Wrong verdicts

- next-shop/example-key: trap flagged by scan (lib/docs.ts:2, aws-access-token)

## Unlisted findings

- express-api/javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage opengrep server.js:9 (A CSRF middleware was not detected in your express application. Ensure you are either using one such as `csurf` or `csrf` (see rule references) and/or you ar...)
