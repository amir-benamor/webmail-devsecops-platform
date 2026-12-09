# Platform Architecture & Phase 1 Analysis

## 1. Executive Summary & Existing Repository State

The workspace was initialized as a greenfield directory at `/home/amir/.gemini/antigravity/scratch/webmail-devsecops-platform` with an empty Git repository (`main` branch). No legacy application or monitoring manifests existed prior to Phase 1.

The mission of this platform is to deliver a **fully integrated DevSecOps, Application Security, Real User Monitoring (RUM), and Performance Observability Platform** centered on a **Webmail application**, where CI/CD security gates, runtime DAST, application telemetry, distributed traces, centralized logs, load tests, and automated alerting operate inside one cohesive architecture.

---

## 2. Three-Layer Target Architecture

### Layer A — Development & DevSecOps (CI/CD + Policy Gate)
- **Triggers**: Git commits, pull requests, pushes to `main`, and manual `workflow_dispatch`.
- **Pipeline Stages**:
  1. Source checkout & environment hygiene validation.
  2. Automated unit and integration tests (`pytest` / `unittest`).
  3. **SAST**: Semgrep (`p/python`, `p/javascript`, `p/docker`, `p/owasp-top-ten`, plus custom Webmail rules in `security/semgrep/rules.yml`).
  4. **SCA**: Trivy filesystem/dependency scan against `application/webmail/requirements.txt`.
  5. **Secret Scanning**: Gitleaks with `.gitleaks.toml` and secret redaction enabled (`--redact`) so no secrets appear in logs or reports.
  6. **Container Build & Scan**: Multi-stage hardened Docker image build (`non-root`, pinned base image) followed by Trivy image vulnerability scan.
  7. **Centralized Policy Gate**: `scripts/security/evaluate_policy.py` normalizes SARIF/JSON reports against `security/policies/policy.yml` and time-bounded `security/policies/exceptions.yml` (requiring justification, expiration date, and reviewer).
  8. **Isolated Test Deployment & DAST**: Deploys via Docker Compose into an isolated test network, executes **OWASP ZAP** baseline/API scan against the live Webmail target, feeds DAST findings back into the policy gate, and blocks or approves deployment.

### Layer B — Webmail Application & Runtime Environment
- **Webmail Application (`webmail`)**: Purpose-built FastAPI (Python 3.12) + Jinja2/HTML/JS Webmail service with PostgreSQL persistence and Mailpit SMTP relay.
  - Features: Authentication (PBKDF2-SHA256 hashing, HMAC-signed `HttpOnly` session cookies, CSRF protection), Inbox/Sent/Drafts/Trash folders, message reading, compose/send/reply/forward, search, and deterministic test accounts.
  - Native Instrumentation:
    - **Prometheus `/metrics`**: HTTP request counts, status codes, latency histograms (`P95`/`P99`), error rates, DB query duration histograms, auth attempt counters, message throughput, and RUM Web Vitals metrics.
    - **OpenTelemetry SDK**: Exports OTLP HTTP spans (`FastAPI` requests, auth verification, SQL queries, SMTP dispatch) to the **OpenTelemetry Collector**.
    - **Structured JSON Logs**: Emits `trace_id` and `span_id` on every log record for trace-to-log correlation in Grafana.
    - **Real User Monitoring (`static/js/rum.js`)**: Captures browser `PerformanceNavigationTiming`, `FCP`, `LCP`, `INP`, `CLS`, and `window.onerror`/`unhandledrejection` events, reporting to `/api/rum/collect`.
- **Supporting Runtime Services**:
  - `postgres` (`postgres:16-alpine`) + `postgres-exporter` for real database telemetry.
  - `mailpit` (`axllent/mailpit`) as an isolated SMTP/Webmail sink and alert-email verification inbox.
  - `otel-collector` (`otel/opentelemetry-collector-contrib`) receiving OTLP telemetry and exporting traces to `tempo` and metrics to `prometheus`.
  - `loki` + `promtail` for centralized container & structured application logs.
  - `tempo` for distributed tracing and trace-to-logs/metrics correlation.
  - `node-exporter`, `cadvisor`, `blackbox-exporter` for host, container, and synthetic HTTP availability probing.
  - `security-exporter` reading actual generated security reports (`security/reports/normalized-findings.json` and `history.jsonl`) into Prometheus without fabricating metrics.
  - `prometheus` + `alertmanager` + `grafana` as the unified monitoring, alerting, and visualization control plane.

### Layer C — Monitoring, Analytics & Security Visualization
Five provisioned Grafana dashboards:
1. **Infrastructure Monitoring**: Host CPU, RAM, disk, network, per-container resource consumption, container health, uptime.
2. **Application Performance**: HTTP RPS, avg/P95/P99 latency, HTTP 4xx/5xx error rate, Blackbox availability, PostgreSQL performance.
3. **Application Security**: Real SAST, SCA, Secrets, Container, and DAST findings by severity, scan history, active exceptions, and pipeline gate decisions.
4. **User Experience Monitoring**: Real User Monitoring (Page load, Navigation timing, FCP, LCP, INP, CLS, JS errors) distinctly separated from Synthetic Monitoring (Blackbox + k6).
5. **Logs & Distributed Tracing**: Centralized application and infrastructure logs, error log stream, `trace_id` correlation, Tempo trace exploration, and slow-request analysis.

---

## 3. Architecture Diagrams

### End-to-End DevSecOps, Application & Observability Flow

```mermaid
flowchart LR
    Dev["Developer (Git Commit / PR)"] --> GH["GitHub Repository"]
    GH --> CI["GitHub Actions CI/CD"]
    CI --> Scans["Semgrep (SAST) + Trivy (SCA/Image) + Gitleaks (Secrets)"]
    Scans --> Gate{"Security Policy Gate (policy.yml + exceptions.yml)"}
    Gate -- "Critical / High Unapproved" --> Block["Block Deployment & Notify"]
    Gate -- "Pass / Approved" --> Deploy["Docker Compose Test Environment"]
    Deploy --> Webmail["Webmail App (FastAPI + OTel + RUM JS)"]
    Deploy --> ZAP["OWASP ZAP (DAST)"]
    ZAP --> Gate
    Webmail --> PG["PostgreSQL"]
    Webmail --> Mailpit["Mailpit SMTP Sink"]
    Webmail -- "OTLP Traces" --> OTel["OTel Collector"]
    OTel --> Tempo["Grafana Tempo"]
    Webmail -- "JSON Logs (trace_id)" --> Promtail["Promtail"]
    Promtail --> Loki["Grafana Loki"]
    Webmail -- "/metrics" --> Prom["Prometheus"]
    Exporters["Node Exporter + cAdvisor + Blackbox + Postgres Exporter"] --> Prom
    Gate -- "Normalized Findings JSON" --> SecExp["Security Exporter"]
    SecExp --> Prom
    Prom --> Grafana["Grafana (5 Dashboards + Alerting)"]
    Loki --> Grafana
    Tempo --> Grafana
    Prom --> AM["Alertmanager"]
    AM --> Mailpit
```

### Security Scan Results to Centralized Security Dashboard Flow

```mermaid
flowchart TD
    S1["Semgrep SAST (JSON/SARIF)"] --> Norm["evaluate_policy.py (Normalizer & Gate)"]
    S2["Trivy SCA (JSON/SARIF)"] --> Norm
    S3["Gitleaks Secrets (Redacted JSON)"] --> Norm
    S4["Trivy Container Image (JSON/SARIF)"] --> Norm
    S5["OWASP ZAP DAST (JSON/HTML)"] --> Norm
    Pol["policy.yml (Thresholds)"] --> Norm
    Exc["exceptions.yml (Justification, Expiry, Reviewer)"] --> Norm
    Norm --> Out1["security/reports/normalized-findings.json"]
    Norm --> Out2["security/reports/history.jsonl"]
    Norm --> Out3["security/reports/gate-summary.md"]
    Out1 --> Exp["security-exporter (/metrics)"]
    Out2 --> Exp
    Exp --> Prom["Prometheus Scrape"]
    Prom --> Dash["Grafana Dashboard 3: Application Security"]
    Prom --> SecAlert["Critical Finding / Gate Failure Alert"]
```

---

## 4. Technology Stack & Justification

| Layer | Component | Choice | Justification |
| :--- | :--- | :--- | :--- |
| Application | Webmail App | **Custom FastAPI + Jinja2/JS** | Provides native OpenTelemetry spans, `/metrics` Prometheus instrumentation, DB query histograms, structured JSON logs with `trace_id`, and genuine browser RUM (`web-vitals` APIs), which off-the-shelf PHP webmails cannot expose cleanly without invasive patching. |
| Data & Mail | Database & Relay | **PostgreSQL 16 + Mailpit** | Production-grade RDBMS with `postgres_exporter` observability; Mailpit provides an isolated SMTP server and web UI for inspecting both Webmail deliveries and Alertmanager notification emails safely. |
| CI/CD | Automation | **GitHub Actions** | Native Git event triggers (`push`, `pull_request`, `workflow_dispatch`), SARIF security tab integration, artifact retention, and environment gating. |
| Security | SAST | **Semgrep** | Fast, rule-driven AST analysis for Python, JS, and Dockerfiles with custom rule support and SARIF/JSON outputs. |
| Security | SCA & Container | **Trivy** | Single unified scanner for Python dependencies (`requirements.txt`) and container OS/library CVEs with rich JSON/SARIF output. |
| Security | Secret Scan | **Gitleaks** | Accurate Git commit and working-tree secret detection with built-in `--redact` flag to prevent credential leakage in reports. |
| Security | DAST | **OWASP ZAP** | Industry-standard automated dynamic web scanner capable of baseline and full active scans against containerized test targets. |
| Observability | Metrics | **Prometheus + Exporters** | Pull-based TSDB scraping app `/metrics`, `node-exporter`, `cadvisor`, `blackbox-exporter`, `postgres-exporter`, and `security-exporter`. |
| Observability | Tracing | **OpenTelemetry + Tempo** | Vendor-neutral OTLP instrumentation and collector pipeline feeding Tempo for distributed trace inspection and log correlation. |
| Observability | Logging | **Loki + Promtail** | Label-indexed centralized log aggregation with `trace_id` regex extraction linking directly to Tempo traces in Grafana. |
| Visualization | Dashboards & Alerts | **Grafana + Alertmanager** | Unified query/visualization plane across Prometheus, Loki, and Tempo plus alert routing to Mailpit/webhooks. |
| Load Testing | Performance | **k6** | Scriptable JS load testing supporting realistic multi-step Webmail flows, thresholds, and Prometheus remote-write/JSON export. |

---

## 5. Proposed Directory Structure

```text
webmail-devsecops-platform/
├── application/
│   ├── webmail/
│   │   ├── app/
│   │   │   ├── main.py
│   │   │   ├── config.py
│   │   │   ├── db.py
│   │   │   ├── auth.py
│   │   │   ├── mail_service.py
│   │   │   ├── telemetry.py
│   │   │   ├── logging_utils.py
│   │   │   ├── templates/
│   │   │   └── static/js/rum.js
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   ├── tests/
│   │   ├── test_auth.py
│   │   ├── test_mailbox.py
│   │   └── test_security_headers.py
│   └── instrumentation/
├── .github/
│   └── workflows/
│       ├── ci.yml
│       ├── security.yml
│       └── cd.yml
├── security/
│   ├── semgrep/rules.yml
│   ├── trivy/trivy.yaml
│   ├── gitleaks/.gitleaks.toml
│   ├── zap/zap-baseline.conf
│   ├── policies/
│   │   ├── policy.yml
│   │   └── exceptions.yml
│   └── reports/
├── monitoring/
│   ├── prometheus/
│   │   ├── prometheus.yml
│   │   └── alert-rules.yml
│   ├── grafana/
│   │   ├── provisioning/
│   │   │   ├── datasources/datasources.yml
│   │   │   ├── dashboards/dashboards.yml
│   │   │   └── alerting/alerting.yml
│   │   └── dashboards/
│   │       ├── 01-infrastructure-monitoring.json
│   │       ├── 02-application-performance.json
│   │       ├── 03-application-security.json
│   │       ├── 04-user-experience-monitoring.json
│   │       └── 05-logs-and-tracing.json
│   ├── loki/loki-config.yml
│   ├── promtail/promtail-config.yml
│   ├── tempo/tempo-config.yml
│   ├── alertmanager/alertmanager.yml
│   ├── opentelemetry/otel-collector-config.yml
│   └── exporters/
│       ├── blackbox/blackbox.yml
│       └── security_exporter/
│           ├── exporter.py
│           └── Dockerfile
├── performance/
│   └── k6/
│       ├── webmail-load.js
│       ├── profiles.json
│       └── results/
├── scripts/
│   ├── security/evaluate_policy.py
│   ├── demo/run_scenarios.sh
│   └── deploy/smoke_test.sh
├── docs/
│   ├── architecture/architecture.md
│   ├── installation/deployment-guide.md
│   ├── security/devsecops-and-policies.md
│   ├── monitoring/observability-and-alerting.md
│   └── demonstrations/scenarios.md
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

---

## 6. Implementation Roadmap

1. **Phase 1 — Repository Analysis & Architecture** *(Current Phase)*: Baseline setup, `.env.example`, `.gitignore`, architectural blueprint, risk review.
2. **Phase 2 — Webmail Application & Containerization**: Implement FastAPI Webmail, PostgreSQL schema, Mailpit integration, OTel/Prometheus/RUM instrumentation, unit/integration tests, hardened `Dockerfile`, and core `docker-compose.yml` services.
3. **Phase 3 — DevSecOps CI/CD Pipeline**: Build `.github/workflows/{ci,security,cd}.yml`, Semgrep/Trivy/Gitleaks configurations, `evaluate_policy.py`, `policy.yml`, and `exceptions.yml`.
4. **Phase 4 — Runtime Security (DAST & Vulnerability Management)**: Configure OWASP ZAP target configs, integrate ZAP results into `evaluate_policy.py`, and wire `security-exporter`.
5. **Phase 5 — Observability Stack & Dashboards**: Configure Prometheus, Node Exporter, cAdvisor, Blackbox Exporter, Postgres Exporter, OTel Collector, Loki, Promtail, Tempo, and all 5 Grafana dashboards.
6. **Phase 6 — UX Monitoring & k6 Performance Testing**: Validate `rum.js` Web Vitals collection + Synthetic checks, author multi-profile `k6` scripts (normal, increased, stress, sustained), and connect results to Grafana.
7. **Phase 7 — Alerting & Incident Management**: Configure Prometheus & Grafana alert rules, Alertmanager routing to Mailpit/webhook, and validate alert firing/recovery.
8. **Phase 8 — End-to-End Validation & Documentation**: Execute reproducible demonstration scripts for Scenarios 1–6, capture real outputs, finalize all documentation, and verify acceptance criteria.

---

## 7. Technical Risks, Assumptions & Environment Constraints

- **Sandboxed Execution Environment**: Inside the current agent sandbox, `git`, `python3` (3.12.3 stdlib), and `curl` are available, while `docker`, `pip`, `semgrep`, `trivy`, `gitleaks`, `k6`, and outbound network access are restricted unless run on the host via Docker Desktop / external environment.
  - **Mitigation**: All Python code, policies, tests, Dockerfiles, Compose manifests, Grafana dashboards, and workflows will be authored cleanly and validated locally using Python 3.12 stdlib tests/linters where possible. Any step requiring Docker Engine, container image pulls, or CLI scanners will explicitly be attempted via host Docker access (with user approval) or clearly reported if unavailable.
- **GitHub Actions Execution**: Remote GitHub Actions triggers cannot execute inside a local directory without a pushed GitHub remote; workflows will be validated structurally and mirrored locally via reproducible scripts (`scripts/security/run_local_scans.sh` + `evaluate_policy.py`).
- **RUM vs. Synthetic Monitoring**: Real browser RUM (`PerformanceObserver` for LCP/FCP/INP/CLS) requires an actual browser rendering the Webmail frontend; automated headless/k6 runs measure synthetic HTTP timings and submit synthetic beacons clearly tagged `source=synthetic` while real browser sessions emit `source=rum`.
- **cAdvisor on WSL2 / Docker Desktop**: On Docker Desktop / WSL2 hosts, cAdvisor requires `/var/run/docker.sock` and cgroup mounts (`/sys`, `/var/lib/docker`), and rootless/Desktop setups occasionally restrict per-container blkio metrics. Compose definitions will include compatible volume mounts and document WSL2 specifics.
