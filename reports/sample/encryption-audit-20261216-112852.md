# Encryption audit report

Account: `<account-id>`  
Run at: 2026-12-16 00:28 UTC

| Severity | Count |
|---|---|
| HIGH | 0 |
| MEDIUM | 1 |
| LOW | 1 |
| INFO | 0 |

## Findings

| Severity | Check | Resource | Detail | CIS |
|---|---|---|---|---|
| MEDIUM | S3 HTTPS only | `cloud-security-lab-audit-target-<account-id>` | Bucket policy does not deny plain HTTP requests | 2.1.1 |
| LOW | S3 encryption key | `cloud-security-lab-audit-target-<account-id>` | Uses SSE-S3 (AWS owned key). No control over the key or audit trail of its use |  |
