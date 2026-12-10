# Security Policy Gate Report

- **Decision:** `BLOCK`
- **Timestamp (UTC):** `2026-12-10T13:31:06.335050+00:00`
- **Pipeline Run:** `demo-sca-live`
- **Tools Executed:** trivy-sca
- **Total Findings:** 13 (Active: 13, Exempted: 0)

## Severity Breakdown (Active Findings)

| Severity | Count |
| :--- | ---: |
| CRITICAL | 0 |
| HIGH | 3 |
| MEDIUM | 7 |
| LOW | 3 |
| INFO | 0 |

## Findings Detail

| Tool | Severity | ID | Component | Status | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| trivy-sca | MEDIUM | `CVE-2024-56201` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja has a sandbox breakout through malicious filenames |
| trivy-sca | MEDIUM | `CVE-2024-56326` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja has a sandbox breakout through indirect reference to format method |
| trivy-sca | MEDIUM | `CVE-2025-27516` | `application/webmail/requirements.txt (jinja2@3.1.4)` | `WARNING` | jinja2: Jinja sandbox breakout through attr filter selecting format method |
| trivy-sca | MEDIUM | `CVE-2026-114603` | `application/webmail/requirements.txt (opentelemetry-api@1.28.2)` | `WARNING` | opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking in header parsing |
| trivy-sca | MEDIUM | `CVE-2026-126360` | `application/webmail/requirements.txt (opentelemetry-api@1.28.2)` | `WARNING` | opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking |
| trivy-sca | MEDIUM | `CVE-2025-71176` | `application/webmail/requirements.txt (pytest@8.3.4)` | `WARNING` | pytest: pytest: Denial of Service or Privilege Escalation via insecure temporary directory handling |
| trivy-sca | HIGH | `CVE-2026-24486` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: Python-Multipart: Arbitrary file write via path traversal vulnerability |
| trivy-sca | HIGH | `CVE-2026-42561` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: python-multipart: Denial of Service via excessive multipart part headers |
| trivy-sca | HIGH | `CVE-2026-53539` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `BLOCKED` | python-multipart: Python-Multipart: Denial of Service via crafted form-urlencoded bodies |
| trivy-sca | MEDIUM | `CVE-2026-40347` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `WARNING` | python-multipart: Python-Multipart: Denial of Service via crafted multipart/form-data requests |
| trivy-sca | LOW | `CVE-2026-53537` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | multipart: Python-Multipart: Information disclosure via header parsing discrepancy |
| trivy-sca | LOW | `CVE-2026-53538` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | python-multipart: Python-Multipart: Information disclosure due to parser differential in form data handling |
| trivy-sca | LOW | `CVE-2026-53540` | `application/webmail/requirements.txt (python-multipart@0.0.19)` | `ALLOWED` | python-multipart: Python-Multipart: Negative Content-Length in parse_form buffers the entire body in memory |
