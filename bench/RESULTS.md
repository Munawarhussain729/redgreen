# Benchmark results

## Per app

| App | Vuln found/total | Traps flagged | Vuln confirmed | Vuln refuted | Traps confirmed | Locked red | Turned green | Still red | Scan seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| deploy-config | 3/3 | 0/2 | 3 | 0 | 0 | 3 | 3 | 0 | 4.13 |
| express-api | 8/8 | 0/2 | 8 | 0 | 0 | 8 | 8 | 0 | 3.91 |
| go-gateway | 7/8 | 2/4 | 7 | 0 | 2 | 7 | 7 | 0 | 8.24 |
| next-shop | 6/6 | 0/3 | 5 | 0 | 0 | 5 | 5 | 0 | 3.26 |
| python-notes | 7/8 | 0/4 | 7 | 0 | 0 | 7 | 7 | 0 | 16.30 |
| total | 31/33 | 2/15 | 30 | 0 | 2 | 30 | 30 | 0 | 35.84 |

## Missed vulnerable items

- go-gateway/path-traversal (server.go:47 class=path)
- python-notes/md5-password (app.py:51 class=crypto)

## Wrong verdicts

- go-gateway/sha256-etag: trap confirmed (server.go:61)
- go-gateway/sha256-etag: trap flagged by scan (server.go:61, go.lang.security.audit.xss.no-fprintf-to-responsewriter.no-fprintf-to-responsewriter)
- go-gateway/uptime-fixed-args: trap confirmed (server.go:22)
- go-gateway/uptime-fixed-args: trap flagged by scan (server.go:22, go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter)

## Unlisted findings

- express-api/javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage opengrep server.js:9 (A CSRF middleware was not detected in your express application. Ensure you are either using one such as `csurf` or `csrf` (see rule references) and/or you ar...)
- go-gateway/go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter opengrep server.go:52 (Detected directly writing or similar in 'http.ResponseWriter.write()'. This bypasses HTML escaping that prevents cross-site scripting vulnerabilities. Instea...)
- python-notes/CVE-2020-14343 osv-scanner requirements.txt package=pyyaml (Package 'pyyaml@5.3.1' is vulnerable to 'CVE-2020-14343' (also known as 'PYSEC-2021-142', 'GHSA-8q59-q68h-6hv4').)
- python-notes/CVE-2026-27205 osv-scanner requirements.txt package=flask (Package 'flask@3.0.3' is vulnerable to 'CVE-2026-27205' (also known as 'PYSEC-2026-2151', 'GHSA-68rp-wp8r-4726').)
- python-notes/CVE-2026-27205 trivy requirements.txt package=Flask (Package: Flask Installed Version: 3.0.3 Vulnerability CVE-2026-27205 Severity: LOW Fixed Version: 3.1.3 Link: [CVE-2026-27205](https://avd.aquasec.com/nvd/cv...)
