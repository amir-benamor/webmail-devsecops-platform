# Security Policy Gate Report

- **Decision:** `BLOCK`
- **Timestamp (UTC):** `2026-12-10T13:31:07.167706+00:00`
- **Pipeline Run:** `demo-gitleaks-live`
- **Tools Executed:** gitleaks
- **Total Findings:** 1 (Active: 1, Exempted: 0)

## Severity Breakdown (Active Findings)

| Severity | Count |
| :--- | ---: |
| CRITICAL | 1 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 0 |
| INFO | 0 |

## Findings Detail

| Tool | Severity | ID | Component | Status | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| gitleaks | CRITICAL | `webmail-generic-api-key` | `sample.py:1` | `BLOCKED` | Detects hardcoded test or production API keys and secret tokens |
