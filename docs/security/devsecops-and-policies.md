# DevSecOps Pipeline & Security Policy Gate

## 1. Workflows

| Workflow | File | Trigger | What it does |
| :--- | :--- | :--- | :--- |
| **CI Pipeline** | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | Push (`main`, `test/**`, `feat/**`), PR to `main`, manual | Ruff lint + format check, repository asset validation, shell/Compose syntax checks, unit tests, integration tests with coverage, hardened image build, non-root UID assertion |
| **DevSecOps Security Pipeline** | [`.github/workflows/security.yml`](../../.github/workflows/security.yml) | Push, PR, manual (with `manual_approval` input) | Semgrep SAST (JSON + SARIF), Trivy SCA (JSON + SARIF), Trivy image (JSON + SARIF), CycloneDX SBOM, Gitleaks (redacted), SARIF upload, fail-closed policy gate, artifact upload |
| **Dependency Review** | job inside `security.yml` | Pull requests only | `actions/dependency-review-action` fails PRs introducing high-severity dependencies |
| **CodeQL Static Analysis** | [`.github/workflows/codeql.yml`](../../.github/workflows/codeql.yml) | Push/PR to `main`, weekly schedule, manual | CodeQL `security-extended` analysis for `python` and `javascript-typescript` |
| **CD & Runtime DAST Pipeline** | [`.github/workflows/cd.yml`](../../.github/workflows/cd.yml) | `workflow_run` completion of the Security Pipeline on `main`, manual | Re-runs lint and tests as a pre-deploy gate, creates ephemeral `.env` secrets, deploys `postgres`, `mailpit`, `webmail`, runs smoke tests, executes OWASP ZAP baseline DAST, re-evaluates the gate on DAST findings, collects logs on failure, uploads artifacts, tears down |

### Deployment gating

`cd.yml` no longer runs in parallel with the security checks. It uses:

```yaml
on:
  workflow_run:
    workflows: ["DevSecOps Security Pipeline"]
    types: [completed]
    branches: [main]
```

and the deploy job only runs when the triggering run concluded `success` (and was not a pull
request). A blocking finding in the Security Pipeline therefore prevents deployment.

## 2. Scanner Configuration

| Tool | Type | Configuration | Output |
| :--- | :--- | :--- | :--- |
| **Semgrep** | SAST | [`security/semgrep/rules.yml`](../../security/semgrep/rules.yml) (hardcoded secrets, SQL string formatting, subprocess `shell=True`, weak hashes, DOM `innerHTML`) + `p/python`, `p/javascript`, `p/owasp-top-ten` | `semgrep.json`, `semgrep.sarif` |
| **Trivy FS** | SCA | [`security/trivy/trivy.yaml`](../../security/trivy/trivy.yaml) | `trivy-sca.json`, `trivy-sca.sarif` |
| **Trivy image** | Container | Same config, `--ignore-unfixed` | `trivy-image.json`, `trivy-image.sarif` |
| **Trivy SBOM** | Supply chain | `format: cyclonedx` on the repository | `sbom.cdx.json` artifact |
| **Gitleaks** | Secrets | [`security/gitleaks/.gitleaks.toml`](../../security/gitleaks/.gitleaks.toml), `--redact`, full history (`fetch-depth: 0`) | `gitleaks.json` (secret values never stored) |
| **OWASP ZAP** | DAST | [`security/zap/zap-baseline.conf`](../../security/zap/zap-baseline.conf) against `http://webmail:8000` | `zap-dast.json`, `zap-dast.html` |

### Trivy unfixed-CVE policy

`security/trivy/trivy.yaml` sets `ignore-unfixed: true`. The gate blocks on **actionable**
vulnerabilities — those with an upstream fix — while unfixed Debian base-image CVEs remain visible in
the CycloneDX SBOM and base-image inventory and are re-evaluated on every rebuild. After moving the
runtime image to `python:3.12-slim-trixie`, applying `apt-get upgrade` at build time, upgrading all
Python dependencies and uninstalling pip/setuptools/wheel from the runtime stage after installing
the application wheels, Trivy reports **zero actionable vulnerabilities** for both the repository and
the built image.

## 3. Normalized Finding Schema

Every finding written to `security/reports/normalized-findings.json` conforms to:

- `id`: CVE, Semgrep rule ID, Gitleaks rule ID, ZAP plugin ID or `PIPELINE-REPORT-MISSING-*`
- `tool`: `semgrep` | `trivy-sca` | `trivy-image` | `gitleaks` | `owasp-zap` | `policy-gate`
- `component`: file/line, `package@version`, target URL or report path
- `severity`: `CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`
- `description` / `remediation`: sanitized text (secrets never copied)
- `scan_timestamp`: UTC ISO-8601
- `pipeline_status`: `BLOCKED` | `APPROVAL_REQUIRED` | `APPROVED_WITH_WARNINGS` | `WARNING` | `ALLOWED` | `EXEMPTED`

The gate also writes `history.jsonl` (decision history consumed by Dashboard 03 and the
`security-exporter`), `gate-summary.md` (appended to the GitHub Actions job summary) and
`gate-summary.html`.

## 4. Policy & Exception Governance

Policies live in [`security/policies/policy.yml`](../../security/policies/policy.yml) — never
hardcoded in workflow YAML.

| Severity / condition | Action | Pipeline behaviour |
| :--- | :--- | :--- |
| `CRITICAL`, `HIGH` | `block` | Exit `2`, deployment blocked |
| Secrets (elevated to `CRITICAL`) | `block` | Exit `2`, deployment blocked; values redacted |
| Missing / empty / malformed required report | `block` (`CRITICAL`) | Exit `2`; a `policy-gate` finding names the failed scanner |
| `MEDIUM` | `warn` | Exit `0` with warning; blocks if active MEDIUM count exceeds `max_medium_before_block` (25) |
| `LOW`, `INFO` | `allow` | Recorded, exit `0` |
| `require_approval` (customizable per severity) | `require_approval` | Exits `2` unless `SECURITY_MANUAL_APPROVAL=true` / `--approve-required` |

### Fail-closed scanner enforcement

`evaluate_policy.py --require-tools semgrep,trivy-sca,trivy-image,gitleaks` (plus `owasp-zap` for CD)
turns a missing, empty or invalid JSON report into a blocking `policy-gate` finding:

```text
| policy-gate | CRITICAL | PIPELINE-REPORT-MISSING-SEMGREP | semgrep (security/reports/semgrep.json) | BLOCKED | ... failing closed ... |
```

Semgrep steps in `security.yml` avoid `|| true` masking by asserting the JSON/SARIF files exist and
are non-empty; the workflow-level `test -s` checks do the same for Gitleaks and ZAP reports.

### Exception registry

Exceptions in [`security/policies/exceptions.yml`](../../security/policies/exceptions.yml) require
`id`, `tool`, `component`, `justification`, `expiration_date` (`YYYY-MM-DD`) and `reviewer`. Entries
that are incomplete, malformed or expired are ignored automatically (the finding blocks again).

## 5. Verified Security Results

### Remediation outcome (15 December 2026)

The baseline five-tool run on 11 December 2026 blocked deployment with **440 findings** (2 CRITICAL,
95 HIGH, 183 MEDIUM, 139 LOW, 21 INFO), including 3 HIGH `python-multipart` CVEs and container base
image vulnerabilities. Remediation performed:

1. Upgraded Python dependencies (FastAPI 0.168.1, Starlette 1.10.0, python-multipart 0.0.34,
   Jinja2 3.1.6, Uvicorn 0.57.0, psycopg 3.3.10, OpenTelemetry 1.46.1, prometheus-client 0.26.0).
2. Moved the container runtime to `python:3.12-slim-trixie`, applied Debian updates during build and
   uninstalled pip/setuptools/wheel from the runtime stage after installing application wheels;
   rebuilt and rescanned with Trivy 0.70.0 (matching CI).
3. Hardened HTTP responses with stricter CSP directives, COOP/COEP/CORP headers and HSTS in
   production; added login CSRF protection (double-submit token) and brute-force rate limiting.
4. Adopted the documented fixed-vulnerability gate policy (`ignore-unfixed: true`) with SBOM
   tracking for unfixed base-image packages.

Re-run of `bash scripts/security/run_local_scans.sh --with-dast` on 15 December 2026:

| Scanner | Findings | Detail |
| :--- | ---: | :--- |
| Semgrep SAST | 0 | Clean codebase |
| Trivy SCA | 0 | `requirements.txt` clean |
| Trivy image | 0 | Actionable vulnerabilities only; unfixed OS CVEs tracked via SBOM |
| Gitleaks | 0 | Full history, `no leaks found` |
| OWASP ZAP baseline | 5 INFO | 0 failures, 4 informational warnings, 64 passes; all 5 findings are informational passive-scan observations (10049, 10109, 10111, 10112) |
| **Policy gate** | **ALLOW** | Exit `0`; 0 CRITICAL / HIGH / MEDIUM / LOW; 5 INFO |

Earlier ZAP warnings were also resolved by the hardening: `Absence of Anti-CSRF Tokens` (10202)
disappeared after adding login CSRF tokens; `CSP: Failure to Define Directive with No Fallback`
(10055) and `Cross-Origin-Embedder-Policy Header Missing or Invalid` (90004) disappeared after the
header changes.

### Negative-path verification

| Scenario | Command | Observed result |
| :--- | :--- | :--- |
| SAST (controlled SQL formatting sample on isolated branch) | `bash scripts/demo/run_scenarios.sh sast` | Semgrep 1 HIGH → gate `BLOCK`, exit `2` |
| SCA (isolated `python-multipart==0.0.19` manifest) | `bash scripts/demo/run_scenarios.sh sca` | Trivy 7 findings (3 HIGH, 1 MEDIUM, 3 LOW) → gate `BLOCK`, exit `2` |
| Secrets (synthetic token in throw-away repo) | `bash scripts/demo/run_scenarios.sh secrets` | Gitleaks 1 finding elevated to `CRITICAL` → gate `BLOCK`, exit `2` |
| Missing required report | Unit-tested in `test_policy_gate_unit.py` | `policy-gate` CRITICAL finding → `BLOCK` |

Demonstration outputs are written to `security/reports/scenarios/<name>/` so they never overwrite
the baseline reports consumed by the security dashboard.

## 6. Application Security Controls

- **Authentication:** PBKDF2-HMAC-SHA256 (200,000 iterations, random salt), constant-time verification,
  dummy-hash verification for unknown emails to reduce user-enumeration timing differences.
- **Sessions:** HMAC-SHA256 signed tokens in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in
  production), with expiry enforcement.
- **CSRF:** login double-submit cookie token (`webmail_login_csrf`, scoped to `/login`, 15-minute
  TTL) and session-bound HMAC tokens on all state-changing HTML forms.
- **Brute-force protection:** `LoginRateLimiter` sliding window per (IP, email), `429` with
  `Retry-After`, Prometheus counter `webmail_login_rate_limited_total` and alert
  `WebmailLoginBruteForceDetected`.
- **Input handling:** strict email validation, CR/LF stripped from mail header inputs, Pydantic
  bounds on API payloads, parameterized SQL only, Jinja2 autoescaping.
- **Headers:** strict CSP without `unsafe-inline`, COOP/COEP/CORP, `X-Frame-Options: DENY`,
  `nosniff`, `no-store` for dynamic content, HSTS in production.
- **Container:** UID 10001, read-only root filesystem, tmpfs `/tmp`, `cap_drop: ALL`,
  `no-new-privileges`, no server header, multi-stage build.

## 7. Running the Gate Locally

```bash
bash scripts/security/run_local_scans.sh             # SAST + SCA + secrets + image
bash scripts/security/run_local_scans.sh --with-dast # also live ZAP + combined gate
```

Individual scenario runs:

```bash
bash scripts/demo/run_scenarios.sh sast|sca|secrets|dast
```
