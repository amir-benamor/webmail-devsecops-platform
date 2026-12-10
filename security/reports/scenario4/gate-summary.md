# Security Policy Gate Report

- **Decision:** `ALLOW_WITH_WARNINGS`
- **Timestamp (UTC):** `2026-12-10T13:31:07.298296+00:00`
- **Pipeline Run:** `demo-zap-live`
- **Tools Executed:** owasp-zap
- **Total Findings:** 9 (Active: 9, Exempted: 0)

## Severity Breakdown (Active Findings)

| Severity | Count |
| :--- | ---: |
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 2 |
| LOW | 3 |
| INFO | 4 |

## Findings Detail

| Tool | Severity | ID | Component | Status | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| owasp-zap | MEDIUM | `ZAP-10202` | `http://webmail:8000` | `WARNING` | Absence of Anti-CSRF Tokens |
| owasp-zap | MEDIUM | `ZAP-10055` | `http://webmail:8000` | `WARNING` | CSP: Failure to Define Directive with No Fallback |
| owasp-zap | LOW | `ZAP-90004` | `http://webmail:8000` | `ALLOWED` | Cross-Origin-Embedder-Policy Header Missing or Invalid |
| owasp-zap | LOW | `ZAP-90004` | `http://webmail:8000` | `ALLOWED` | Cross-Origin-Opener-Policy Header Missing or Invalid |
| owasp-zap | LOW | `ZAP-90004` | `http://webmail:8000` | `ALLOWED` | Cross-Origin-Resource-Policy Header Missing or Invalid |
| owasp-zap | INFO | `ZAP-10111` | `http://webmail:8000/login` | `ALLOWED` | Authentication Request Identified |
| owasp-zap | INFO | `ZAP-10109` | `http://webmail:8000` | `ALLOWED` | Modern Web Application |
| owasp-zap | INFO | `ZAP-10049` | `http://webmail:8000` | `ALLOWED` | Non-Storable Content |
| owasp-zap | INFO | `ZAP-10049` | `http://webmail:8000/static/css/style.css` | `ALLOWED` | Storable and Cacheable Content |
