# Integrated Application Security, UX Monitoring, and Performance Observability Platform

A unified, automated DevSecOps, Application Security, Real User Monitoring (RUM), and Full-Stack Observability platform built around an instrumented **Webmail** application.

## Architecture Overview

```mermaid
flowchart LR
    Dev["Developer (Git Commit / PR)"] --> GH["GitHub Actions CI/CD"]
    GH --> Scans["Semgrep + Trivy + Gitleaks"]
    Scans --> Gate{"Policy Gate (policy.yml + exceptions.yml)"}
    Gate -- "Block" --> Fail["Pipeline Blocked"]
    Gate -- "Pass" --> Compose["Docker Compose Stack"]
    Compose --> Webmail["Webmail (FastAPI + OTel + RUM)"]
    Compose --> ZAP["OWASP ZAP DAST"]
    ZAP --> Gate
    Webmail --> PG["PostgreSQL"]
    Webmail --> Mailpit["Mailpit SMTP"]
    Webmail -- "OTLP" --> OTel["OTel Collector"] --> Tempo["Tempo"]
    Webmail -- "JSON Logs" --> Promtail["Promtail"] --> Loki["Loki"]
    Webmail -- "/metrics" --> Prom["Prometheus"]
    Gate -- "Reports" --> SecExp["Security Exporter"] --> Prom
    Prom --> Grafana["Grafana (5 Dashboards)"]
    Loki --> Grafana
    Tempo --> Grafana
    Prom --> AM["Alertmanager"] --> Mailpit
```

## Quickstart

```bash
cp .env.example .env
# Edit .env and set local secrets before starting
docker compose up -d --build
bash scripts/deploy/smoke_test.sh
```

Run local security scans & policy gate:

```bash
bash scripts/security/run_local_scans.sh --with-dast
```

Run k6 load test (`normal`, `increased`, `stress`, `sustained`):

```bash
K6_PROFILE=normal docker compose --profile loadtest run --rm k6
```

## Repository Structure

- `application/webmail/`: FastAPI Webmail service, PBKDF2/HMAC auth, PostgreSQL repository, Mailpit SMTP relay, OpenTelemetry tracing, Prometheus `/metrics`, and browser `rum.js`.
- `application/tests/`: Unit tests (`*_unit.py`) and FastAPI integration tests (`test_webmail_integration.py`).
- `.github/workflows/`: Automated CI (`ci.yml`), DevSecOps security scans + policy gate (`security.yml`), and CD + OWASP ZAP DAST (`cd.yml`).
- `security/`: Semgrep rules, Trivy config, Gitleaks config, ZAP baseline config, configurable `policy.yml` & `exceptions.yml`.
- `monitoring/`: Prometheus, alert rules, Alertmanager, Loki, Promtail, Tempo, OpenTelemetry Collector, Blackbox Exporter, `security-exporter`, and 5 provisioned Grafana dashboards.
- `performance/k6/`: Multi-profile k6 load scripts (`webmail-load.js`, `profiles.json`).
- `scripts/`: Security policy gate (`evaluate_policy.py`), local scan runner, smoke tests, and demonstration scenarios.
- `docs/`:
  - [Architecture & Phase 1 Analysis](docs/architecture/architecture.md)
  - [Installation & Deployment Guide](docs/installation/deployment-guide.md)
  - [DevSecOps & Security Policies](docs/security/devsecops-and-policies.md)
  - [Observability, UX & Alerting Guide](docs/monitoring/observability-and-alerting.md)
  - [Demonstration Scenarios](docs/demonstrations/scenarios.md)
