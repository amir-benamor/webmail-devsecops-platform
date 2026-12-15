# Webmail DevSecOps & Observability Platform

[![CI Pipeline](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/ci.yml)
[![DevSecOps Security Pipeline](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/security.yml)
[![CD & Runtime DAST Pipeline](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/cd.yml/badge.svg?branch=main)](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/cd.yml)
[![CodeQL](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/amir-benamor/webmail-devsecops-platform/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An end-to-end **DevSecOps, application security and observability platform** built around an
instrumented **FastAPI webmail service**. Every change can be tested, scanned by five complementary
security tools, adjudicated by a fail-closed policy gate, deployed only if the gate passes, exercised
with load tests and a real browser, and observed through metrics, traces, logs and alerts — all in a
reproducible 15-service Docker Compose stack.

<p align="center">
  <img src="docs/assets/screenshots/grafana-security-gate.png" alt="Grafana security gate dashboard" width="100%">
</p>

## Highlights

- **One security gate, five scanners.** Semgrep (SAST), Trivy (SCA + container image), Gitleaks
  (secrets, redacted) and OWASP ZAP (DAST) write different report formats that are normalized into a
  single schema by [`evaluate_policy.py`](scripts/security/evaluate_policy.py). One decision
  (`ALLOW`, `ALLOW_WITH_WARNINGS`, `APPROVAL_REQUIRED`, `BLOCK`) drives the pipeline and the security
  dashboard.
- **Fail-closed by design.** Missing or corrupt reports for required scanners become blocking
  findings (`--require-tools`); exceptions require a justification, reviewer and expiry date and are
  rejected automatically once expired.
- **Deployment depends on security.** The CD workflow is triggered by a successful run of the
  DevSecOps Security Pipeline (`workflow_run`), then deploys the stack, runs functional smoke tests,
  performs live OWASP ZAP DAST and re-evaluates the gate before the run can succeed.
- **Real remediation, not just detection.** The initial five-tool baseline blocked on **440 findings
  (2 CRITICAL, 95 HIGH)**. After upgrading the runtime image and Python dependencies, adding strict
  browser security headers and CSRF protection, and defining an explicit fixed-vulnerability policy,
  the gate passes with **0 CRITICAL / HIGH / MEDIUM / LOW findings** across all five scanners.
- **Production-minded application security.** PBKDF2-HMAC-SHA256 (200k iterations) password hashing,
  HMAC-signed `HttpOnly` sessions, login + session CSRF tokens, constant-time comparisons, timing
  equalization for unknown accounts, sliding-window login rate limiting (`429` + `Retry-After`), and
  strict CSP / COOP / COEP / CORP headers. The container runs as UID `10001` with a read-only root
  filesystem, all capabilities dropped and `no-new-privileges`.
- **Full-stack observability.** Prometheus metrics from the app and 7 exporters, OpenTelemetry traces
  to Grafana Tempo, structured JSON logs with `trace_id` correlation in Loki, 5 provisioned Grafana
  dashboards, 12 alert rules and Alertmanager email notifications verified through Mailpit.
- **Real User Monitoring vs. synthetic data.** A vanilla JS agent captures Navigation Timing, FCP,
  LCP, INP, CLS and JavaScript errors from real browsers (`source="rum"`), kept separate from k6 and
  blackbox measurements (`source="synthetic"`).
- **Supply chain and CI hygiene.** Ruff lint/format, 22 unit/integration tests at 88% application
  coverage, repository asset validation, CycloneDX SBOM generation, CodeQL (`python` and
  `javascript-typescript`), SARIF upload to the GitHub Security tab, dependency review on pull
  requests, grouped Dependabot updates and ephemeral secrets in CI.

## Verified Results

All figures below were observed on the live stack (Windows 11, Docker Desktop 29.9.2, Compose
v5.6.1, Python 3.12.10) on **15 December 2026** unless noted otherwise.

| Check | Observed result |
| :--- | :--- |
| Unit + integration tests | `22 passed`, **88%** application statement coverage |
| Local five-tool policy gate | `ALLOW` — 0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW, 5 INFO (ZAP passive observations) |
| Semgrep SAST | 0 findings on a clean tree; controlled SQL-injection branch demo → `BLOCK` (exit 2) |
| Trivy SCA | 0 findings; isolated `python-multipart==0.0.19` manifest → 3 HIGH + 1 MEDIUM → `BLOCK` |
| Trivy container image | 0 actionable vulnerabilities after moving to `python:3.12-slim-trixie`, applying Debian updates at build time, upgrading Python packages and removing pip/setuptools/wheel from the runtime image |
| Gitleaks | 0 leaks in repository history; synthetic throw-away secret → `CRITICAL` → `BLOCK` |
| OWASP ZAP baseline DAST | 0 failures, 4 informational warnings, 64 passes → `ALLOW` |
| Smoke test | 6/6 checks passed, outbound mail delivered to Mailpit |
| Stack health | 15/15 services running, 13/13 Prometheus scrape targets `UP` |
| k6 `normal` profile | 381 iterations, 2,444 requests, 23.23 req/s, 0% failed, P95 **45.72 ms**, 2,825/2,825 checks passed |
| Real User Monitoring | Browser beacons recorded for `/login`, `/inbox`, `/compose`, `/sent` with non-zero LCP/INP/CLS series |
| Distributed tracing & logs | `GET /api/debug/slow` spans visible in Tempo and correlated `trace_id` found in Loki |
| Incident simulation (11 Dec 2026) | `WebmailApplicationDown` fired → `[CRITICAL - FIRING]` email in Mailpit → service restored → `[RESOLVED]` email; alert returned to `inactive` |
| GitHub Actions | CI, DevSecOps Security, CodeQL and CD & Runtime DAST pipelines all green on `main` |

> **Policy note on unfixed CVEs.** The Trivy configuration (`ignore-unfixed: true`) blocks on
> *actionable* vulnerabilities — those with an upstream fix. Unfixed Debian base-image CVEs are still
> captured in the CycloneDX SBOM and raw scan artifacts and are re-evaluated on every build. This is a
> deliberate, documented risk decision rather than silently lowering the bar.

## Architecture

```mermaid
flowchart LR
    Dev["Developer / Pull Request"] --> GH["GitHub Actions"]
    GH --> CI["CI: Ruff, Tests, Config Validation, Container Build"]
    GH --> Sec["Security: Semgrep, Trivy SCA/Image, Gitleaks, SBOM"]
    GH --> CQL["CodeQL: Python + JavaScript"]
    Sec --> Gate{"Fail-Closed Policy Gate"}
    Gate -- "BLOCK / APPROVAL_REQUIRED" --> Stop["Pipeline Blocked"]
    Gate -- "ALLOW" --> CD["CD: Compose Deploy + Smoke Test + ZAP DAST"]
    CD --> Gate
    CD --> Webmail["Webmail (FastAPI + OTel + RUM)"]
    Webmail --> PG["PostgreSQL 16"]
    Webmail --> Mailpit["Mailpit SMTP"]
    Webmail -- "OTLP" --> OTel["OTel Collector"] --> Tempo["Tempo"]
    OTel -- "SpanMetrics" --> Prom["Prometheus"]
    Webmail -- "JSON logs (trace_id)" --> Promtail["Promtail"] --> Loki["Loki"]
    Webmail -- "/metrics" --> Prom
    Exporters["node-exporter, cAdvisor, blackbox, postgres-exporter"] --> Prom
    Gate -- "normalized-findings.json" --> SecExp["security-exporter"] --> Prom
    Prom --> Grafana["Grafana (5 dashboards, 12 alerts)"]
    Loki --> Grafana
    Tempo --> Grafana
    Prom --> AM["Alertmanager"] --> Mailpit
```

| Layer | Components |
| :--- | :--- |
| **Application** | FastAPI 0.168, Uvicorn 0.57, Jinja2, PostgreSQL 16, Mailpit; PBKDF2 auth, CSRF, rate limiting, OpenTelemetry SDK, Prometheus client, RUM JS agent |
| **CI/CD & Security** | GitHub Actions (CI, Security, CodeQL, CD/DAST), Semgrep, Trivy, Gitleaks, OWASP ZAP, GitHub Dependency Review, Dependabot |
| **Observability** | Prometheus, Alertmanager, Grafana, Loki, Promtail, Tempo, OpenTelemetry Collector, node-exporter, cAdvisor, Blackbox Exporter, postgres-exporter, custom `security-exporter` |
| **Performance** | k6 multi-profile load scripts (`normal`, `increased`, `stress`, `sustained`) with Prometheus remote-write |

## Screenshots

| Application Performance & k6 Load | User Experience (RUM vs Synthetic) |
| :--- | :--- |
| ![Application performance dashboard](docs/assets/screenshots/grafana-application-performance.png) | ![UX monitoring dashboard](docs/assets/screenshots/grafana-ux-monitoring.png) |

| Logs & Distributed Tracing | Baseline: gate correctly blocks 440 findings |
| :--- | :--- |
| ![Logs and tracing dashboard](docs/assets/screenshots/grafana-logs-tracing.png) | ![Baseline blocked security dashboard](docs/assets/screenshots/baseline-gate-blocked.png) |

| Webmail application | Alertmanager → Mailpit incident email |
| :--- | :--- |
| ![Webmail inbox](docs/assets/screenshots/webmail-inbox.png) | ![Mailpit alert email](docs/assets/screenshots/mailpit-alert-firing.png) |

More evidence (Prometheus targets, Tempo trace search, Loki trace correlation) is available in
[`docs/assets/screenshots/`](docs/assets/screenshots) and
[`docs/demonstrations/scenarios.md`](docs/demonstrations/scenarios.md).

## How the Security Gate Works

```
Semgrep ─┐
Trivy SCA ─┤
Trivy Image ─┼─► evaluate_policy.py ─► normalized-findings.json / history.jsonl
Gitleaks ─┤        │                      │
ZAP DAST ─┘        ▼                      ▼
             policy.yml + exceptions.yml   gate-summary.md/html + CI exit code
             (severity actions, expiry,   security-exporter → Prometheus → Dashboard 03 / alerts
              fail-closed rules)
```

| Severity / condition | Policy action | Pipeline behaviour |
| :--- | :--- | :--- |
| `CRITICAL`, `HIGH`, secrets, missing required report | `block` | Exit code `2`, deployment blocked |
| `MEDIUM` | `warn` | Exit code `0` with warning (blocks above configured threshold) |
| `LOW`, `INFO` | `allow` | Recorded in reports, exit code `0` |
| Valid exception (id, tool, component, justification, reviewer, future expiry) | exempted | Excluded from active findings; expired exceptions are ignored |

See [DevSecOps & Security Policies](docs/security/devsecops-and-policies.md) for the full policy
reference and remediation history.

## Quick Start

**Prerequisites:** Docker Engine 24+ with Compose v2, Git, Python 3.12+ (for tests and the policy
gate), ~6 GB RAM available for the full stack.

```bash
git clone https://github.com/amir-benamor/webmail-devsecops-platform.git
cd webmail-devsecops-platform

cp .env.example .env
# Generate strong local secrets (never commit .env):
#   WEBMAIL_SECRET_KEY      -> python -c "import secrets; print(secrets.token_hex(32))"
#   POSTGRES_PASSWORD       -> any strong random value
#   GRAFANA_ADMIN_PASSWORD  -> any strong random value

docker compose up -d --build --wait
bash scripts/deploy/smoke_test.sh
```

Open the platform:

| Service | URL | Notes |
| :--- | :--- | :--- |
| Webmail | http://localhost:8000 | Sign in as `alice@webmail.local` / `WebmailTest!2026` (local seed account) |
| Grafana | http://localhost:3000 | `admin` / value from `.env`; dashboards under **Webmail DevSecOps** |
| Prometheus | http://localhost:9090 | Targets, alerts, metrics explorer |
| Alertmanager | http://localhost:9093 | Alert routing and silences |
| Mailpit | http://localhost:8025 | Captures outbound webmail and alert emails |
| Loki / Tempo | http://localhost:3100 / http://localhost:3200 | Log and trace APIs (explore via Grafana) |

### Tests, Lint and Security Scans

```bash
python -m pip install -r application/webmail/requirements-dev.txt
ruff check application scripts monitoring/exporters
ruff format --check application scripts monitoring/exporters
python scripts/ci/validate_repository.py
pytest -v --cov=application/webmail/app --cov-report=term-missing application/tests

# Full local security pipeline (Semgrep, Trivy SCA + image, Gitleaks, policy gate)
bash scripts/security/run_local_scans.sh
# Include live OWASP ZAP DAST against the running stack
bash scripts/security/run_local_scans.sh --with-dast
```

### Load Testing and Demonstrations

```bash
# k6 profiles: normal | increased | stress | sustained
K6_PROFILE=normal docker compose --profile loadtest run --rm k6

# Reproducible negative-path and incident demonstrations
bash scripts/demo/run_scenarios.sh sca
bash scripts/demo/run_scenarios.sh secrets
bash scripts/demo/run_scenarios.sh sast
bash scripts/demo/run_scenarios.sh dast
```

The `Makefile` wraps the most common commands (`make up`, `make test`, `make lint`, `make scan`,
`make smoke`, `make load`).

## Repository Structure

```text
├── .github/workflows/        ci.yml · security.yml · codeql.yml · cd.yml
├── .github/dependabot.yml    grouped pip / docker / actions updates
├── application/
│   ├── webmail/              FastAPI app, templates, static RUM agent, Dockerfile, requirements*.txt
│   └── tests/                unit tests + FastAPI integration/security tests
├── security/
│   ├── semgrep/ trivy/ gitleaks/ zap/   scanner configurations
│   ├── policies/             policy.yml (actions, thresholds, fail-closed) · exceptions.yml (time-bounded registry)
│   └── reports/              generated artifacts (git-ignored, uploaded by CI)
├── monitoring/
│   ├── prometheus/ alertmanager/ loki/ promtail/ tempo/ opentelemetry/
│   ├── exporters/            blackbox + custom security-exporter
│   └── grafana/              5 provisioned dashboards + datasources + alerting contact point
├── performance/k6/           multi-profile load script and thresholds
├── scripts/
│   ├── security/             evaluate_policy.py · run_local_scans.sh
│   ├── demo/                 controlled SAST/SCA/secret/DAST/perf/incident scenarios
│   ├── deploy/               smoke_test.sh
│   └── ci/                   validate_repository.py
├── docs/                     architecture, deployment, security, observability, scenarios, screenshots
├── docker-compose.yml        15 services + k6 load-test profile
├── pyproject.toml            Ruff and pytest configuration
└── Makefile
```

## Documentation

- [Architecture & Design](docs/architecture/architecture.md)
- [Installation & Deployment Guide](docs/installation/deployment-guide.md)
- [DevSecOps Pipeline & Security Policies](docs/security/devsecops-and-policies.md)
- [Observability, UX Monitoring & Alerting](docs/monitoring/observability-and-alerting.md)
- [Reproducible Demonstrations & Verification Log](docs/demonstrations/scenarios.md)
- [Security Policy](SECURITY.md)

## Design Decisions & Known Limitations

This is a portfolio-grade, single-node reference platform — deliberately reproducible rather than a
production deployment. Key boundaries:

- **Local HTTP only.** TLS termination and HSTS are expected at a reverse proxy in production; the
  app emits HSTS and `Secure` cookies when `WEBMAIL_ENV=production`.
- **Single replica.** The login rate limiter is in-process; horizontal scaling would move it to a
  shared Redis store. Sessions are stateless HMAC tokens and are not individually revocable before
  expiry.
- **DAST depth.** ZAP runs an unauthenticated baseline scan. Authenticated full-active scanning of
  mailbox flows is the next step.
- **Supply-chain provenance.** Dependencies and base images are pinned and scanned, with SBOM
  generation in CI; image signing (Cosign) and SLSA provenance are natural extensions.
- **Unfixed upstream CVEs.** The image policy blocks on fixable vulnerabilities; unfixed Debian
  packages are tracked via the SBOM and re-evaluated on each build.

## License

[MIT](LICENSE) © 2026 Amir Ben Amor
