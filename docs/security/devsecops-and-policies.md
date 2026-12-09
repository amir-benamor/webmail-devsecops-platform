# DevSecOps CI/CD Pipeline & Security Policy Gate

## 1. Pipeline Overview

Three GitHub Actions workflows enforce SSDLC controls on commits, pull requests, pushes to `main`, and manual runs:

- **CI Pipeline** ([ci.yml](file:///home/amir/.gemini/antigravity/scratch/webmail-devsecops-platform/.github/workflows/ci.yml)): Runs Python unit tests (`*_unit.py`), FastAPI integration tests (`test_webmail_integration.py`), and builds the hardened non-root Docker image.
- **Security Pipeline** ([security.yml](file:///home/amir/.gemini/antigravity/scratch/webmail-devsecops-platform/.github/workflows/security.yml)):
  - **SAST**: Semgrep (`security/semgrep/rules.yml` + `p/python`, `p/javascript`, `p/owasp-top-ten`) -> JSON & SARIF.
  - **SCA**: Trivy filesystem scan (`security/trivy/trivy.yaml`) -> JSON & SARIF.
  - **Secret Scanning**: Gitleaks (`security/gitleaks/.gitleaks.toml` with `--redact`) -> JSON (zero secret values stored).
  - **Container Scanning**: Trivy image scan against `webmail-app` -> JSON & SARIF.
  - **Policy Gate**: Runs `scripts/security/evaluate_policy.py` and uploads SARIF/reports.
- **CD & Runtime DAST Pipeline** ([cd.yml](file:///home/amir/.gemini/antigravity/scratch/webmail-devsecops-platform/.github/workflows/cd.yml)): Boots the isolated Docker Compose stack, runs `smoke_test.sh`, executes **OWASP ZAP** (`zap-baseline.py` with `security/zap/zap-baseline.conf`), and re-runs the policy gate with DAST results.

---

## 2. Normalized Finding Schema

Every finding emitted to `security/reports/normalized-findings.json` conforms to:

- `id`: CVE, Semgrep rule ID, Gitleaks rule ID, or ZAP plugin ID
- `tool`: `semgrep` | `trivy-sca` | `trivy-image` | `gitleaks` | `owasp-zap`
- `component`: File/line, dependency package@version, or target URL
- `severity`: `CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`
- `description`: Sanitized description (secret values never exposed)
- `remediation`: Actionable fix guidance
- `scan_timestamp`: UTC ISO-8601 timestamp
- `pipeline_status`: `BLOCKED` | `APPROVAL_REQUIRED` | `WARNING` | `ALLOWED` | `EXEMPTED`

---

## 3. Configurable Policy & Exception Governance

Policies live in `security/policies/policy.yml` (never hardcoded in workflows):

| Severity / Type | Default Action | Pipeline Behavior |
| :--- | :--- | :--- |
| `CRITICAL` & Secrets | `block` | Exits `2` and blocks deployment |
| `HIGH` | `block` | Exits `2` and blocks deployment |
| `MEDIUM` | `warn` | Exits `0` with warning (blocks if count > `max_medium_before_block`) |
| `LOW` / `INFO` | `allow` | Recorded in reports, exits `0` |

Exceptions in `security/policies/exceptions.yml` require `id`, `tool`, `component`, `justification`, `expiration_date` (`YYYY-MM-DD`), and `reviewer`. Expired or incomplete exceptions are automatically rejected by `evaluate_policy.py`.

---

## 4. Running the Security Gate Locally

```bash
bash scripts/security/run_local_scans.sh           # SAST + SCA + Gitleaks + Container Image
bash scripts/security/run_local_scans.sh --with-dast  # Includes live OWASP ZAP against running stack
```
