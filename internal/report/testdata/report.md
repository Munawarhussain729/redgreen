# Security Findings Report

## Summary

- Total findings: 3
- Triaged: 2
- Confirmed: 1
- Dismissed: 1
- Untriaged: 1

### By Severity

| Severity | Count |
| --- | ---: |
| critical | 1 |
| high | 1 |
| medium | 1 |
| low | 0 |
| info | 0 |

## Findings

### AWS access key

- ID: `f-1`
- Tool: gitleaks
- Rule: aws-access-key
- Severity: high
- Status: confirmed
- Location: config/aws.yml:12
- Message: Potential AWS access key found
- Exploitable: true
- Reachable: true
- Triage severity: high
- Rationale: Key is loaded at startup.

### SQL string concatenation

- ID: `f-3`
- Tool: semgrep
- Rule: go.sql.string-concat
- Severity: critical
- Status: raw
- Location: internal/db/query.go:44-48
- Message: Query built from user input

## Dismissed Findings

### Vulnerable dependency

- ID: `f-2`
- Tool: trivy
- Rule: CVE-2024-0001
- Severity: medium
- Status: dismissed
- Location: go.mod:5
- Message: Outdated package with known issue
- Exploitable: false
- Reachable: false
- Triage severity: low
- Rationale: Dependency is not used in reachable code.
