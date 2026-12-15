# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 1.1.x | Yes |
| < 1.1 | No |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities. Instead, use the repository's
private **Security → Report a vulnerability** (GitHub Security Advisory) workflow. Include affected
version/commit, reproduction steps, impact and any suggested remediation. You can expect an initial
acknowledgement within a few days.

## Security Model of This Repository

This project is a local, single-node reference platform for demonstrating DevSecOps and observability
practices. It contains **no real user data or production credentials**. Seeded accounts
(`*@webmail.local`), the local SMTP sink (Mailpit) and `.env.example` placeholder values are for
isolated testing only.

Controls implemented in the repository:

- **CI security gates:** Semgrep SAST, Trivy SCA/image scanning, Gitleaks secret scanning (redacted),
  OWASP ZAP baseline DAST, CodeQL and dependency review on pull requests.
- **Fail-closed policy gate:** missing or malformed required scanner reports become blocking findings;
  exceptions require justification, reviewer and an unexpired date.
- **Application hardening:** PBKDF2-HMAC-SHA256 passwords, HMAC sessions, login and session CSRF
  tokens, brute-force rate limiting, strict CSP/COOP/COEP/CORP headers, parameterized SQL, output
  autoescaping.
- **Container hardening:** unprivileged UID 10001, read-only root filesystem, dropped capabilities,
  `no-new-privileges`, pinned base image with Debian updates and pip upgrade applied at build time.
- **Supply chain:** pinned Python dependencies, CycloneDX SBOM generation, SARIF upload to the GitHub
  Security tab, grouped Dependabot updates.

## Secrets Hygiene

- Never commit a populated `.env` file, tokens or private keys.
- `.env.example` contains placeholders only and is covered by the Gitleaks allowlist.
- If a credential is ever exposed, rotate it immediately and remove it from history; the policy gate
  treats secret findings as `CRITICAL` and blocks the pipeline.
