# Security Policy Gate Report

- **Decision:** `BLOCK`
- **Timestamp (UTC):** `2026-12-10T13:30:41.375991+00:00`
- **Pipeline Run:** `demo-sast-live`
- **Tools Executed:** semgrep
- **Total Findings:** 1 (Active: 1, Exempted: 0)

## Severity Breakdown (Active Findings)

| Severity | Count |
| :--- | ---: |
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |

## Findings Detail

| Tool | Severity | ID | Component | Status | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| semgrep | HIGH | `security.semgrep.webmail.python.sql-string-formatting` | `application/webmail/app/demo_vuln_sample.py:6` | `BLOCKED` | Possible SQL injection via dynamic string formatting in SQL execute(). Use parameterized queries. |
