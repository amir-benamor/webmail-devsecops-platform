# Architecture & Design

## 1. Overview

The platform demonstrates the complete lifecycle of a software change in one reproducible
environment: code is linted and tested, scanned by complementary security tools, evaluated by a
centralized policy gate, deployed only when the gate passes, exercised by smoke tests and live DAST,
loaded with k6, and observed through metrics, traces, logs, dashboards and alerts.

It is organized in three layers around a compact but realistic **FastAPI webmail application**:

1. **Delivery & Security** — GitHub Actions workflows, five scanners, SBOM generation, fail-closed
   policy gate and gated deployment.
2. **Application Runtime** — Webmail service, PostgreSQL, Mailpit, OpenTelemetry instrumentation,
   Prometheus metrics and browser Real User Monitoring.
3. **Observability & Alerting** — Prometheus, Grafana, Loki, Tempo, Alertmanager, exporters and
   provisioned dashboards.

## 2. End-to-End Flow

```mermaid
flowchart LR
    Dev["Developer / PR"] --> GH["GitHub Actions"]
    GH --> CI["CI: Ruff, tests, validation, image build"]
    GH --> Sec["Security: Semgrep, Trivy SCA/Image, Gitleaks, SBOM"]
    GH --> CQL["CodeQL: Python + JS"]
    Sec --> Gate{"Policy Gate (policy.yml + exceptions.yml)"}
    Gate -- "BLOCK" --> Block["Deployment blocked"]
    Gate -- "ALLOW" --> Deploy["CD: Compose deploy + smoke test + ZAP DAST"]
    Deploy --> Gate
    Deploy --> Webmail["Webmail (FastAPI + OTel + RUM)"]
    Webmail --> PG["PostgreSQL 16"]
    Webmail --> Mailpit["Mailpit SMTP"]
    Webmail -- "OTLP HTTP" --> OTel["OTel Collector"]
    OTel --> Tempo["Tempo"]
    OTel -- "SpanMetrics" --> Prom["Prometheus"]
    Webmail -- "JSON logs with trace_id" --> Promtail["Promtail"] --> Loki["Loki"]
    Webmail -- "/metrics" --> Prom
    Exporters["node-exporter · cAdvisor · blackbox · postgres-exporter"] --> Prom
    Gate -- "normalized-findings.json" --> SecExp["security-exporter"] --> Prom
    Prom --> Grafana["Grafana: 5 dashboards, 12 alerts"]
    Loki --> Grafana
    Tempo --> Grafana
    Prom --> AM["Alertmanager"] --> Mailpit
```

### Delivery and security flow

1. A push or pull request triggers **CI** (lint, configuration validation, unit/integration tests with
   coverage, container build) and the **DevSecOps Security Pipeline** in parallel. Pull requests also
   run **Dependency Review** and **CodeQL**.
2. Semgrep (custom Webmail rules + `p/python`, `p/javascript`, `p/owasp-top-ten`), Trivy (filesystem
   dependencies and the built container image), Gitleaks (full git history, redacted) and a CycloneDX
   SBOM are produced as artifacts. JSON and SARIF exports are uploaded to the GitHub Security tab.
3. `evaluate_policy.py` normalizes five report formats into one finding schema, applies
   `security/policies/policy.yml` and time-bounded `exceptions.yml`, and exits non-zero on
   `BLOCK` / `APPROVAL_REQUIRED`. Required scanners are enforced with `--require-tools`, so a missing
   or corrupt report becomes a blocking finding instead of a silent gap.
4. **CD** is triggered through `workflow_run` only when the Security Pipeline completes successfully
   on `main`. It generates ephemeral secrets, deploys the test stack, runs the functional smoke test,
   executes an OWASP ZAP baseline DAST scan, and re-evaluates the gate with the DAST findings before
   tearing the stack down.

### Why four workflows instead of one

The four workflow files (`ci.yml`, `security.yml`, `codeql.yml`, `cd.yml`) are one logical pipeline
split along privilege and lifecycle boundaries, not four independent pipelines:

```text
push / PR to main
   ├─ CI Pipeline ──────────────┐
   ├─ Security Pipeline ────────┼─ run concurrently on the same commit
   └─ CodeQL Static Analysis ───┘
                 │
                 │ workflow_run (only if Security succeeded on main)
                 ▼
        CD & Runtime DAST Pipeline
```

- **Deployment privilege boundary.** `pull_request` runs, including from forks, execute with a
  read-only token. CD is not triggered by the pull request itself but by `workflow_run`, and checks
  out the exact `head_sha` that the Security Pipeline validated. Untrusted PR code can therefore
  never reach the deploy job.
- **Different trigger lifecycles.** CodeQL also runs on a weekly schedule, Dependency Review only
  runs on pull requests, and CD only runs on `main` after the static gate passes. A single `on:`
  block would need conditional guards on nearly every job.
- **Different concurrency semantics.** GitHub Actions concurrency is workflow-level only. CI and
  CodeQL cancel superseded runs on the same ref (`cancel-in-progress: true`), whereas Security and
  CD must never cancel an in-flight run (`false`) so a gate verdict or DAST report cannot be dropped.
- **Independent signals.** A weekly CodeQL finding or a flaky DAST run does not mark unrelated pull
  requests red; each workflow keeps its own run history, status and artifacts.
- **Least privilege per workflow.** Only the Security and CodeQL workflows request
  `security-events: write`; CI and CD stay at `contents: read`.

Trade-off: the container image is built in both CI and Security (sharing the GitHub Actions build
cache), and CD re-runs lint/tests in its pre-deploy job instead of trusting a previous run's result.
That duplication is deliberate: each workflow remains independently runnable and auditable, and CD
verifies the exact revision it is about to deploy.

### Security results to dashboard flow

```mermaid
flowchart TD
    S1["Semgrep SAST (JSON/SARIF)"] --> Norm["evaluate_policy.py"]
    S2["Trivy SCA (JSON/SARIF)"] --> Norm
    S3["Gitleaks (redacted JSON)"] --> Norm
    S4["Trivy Image (JSON/SARIF)"] --> Norm
    S5["OWASP ZAP DAST (JSON/HTML)"] --> Norm
    Pol["policy.yml"] --> Norm
    Exc["exceptions.yml"] --> Norm
    Norm --> Out1["normalized-findings.json"]
    Norm --> Out2["history.jsonl"]
    Norm --> Out3["gate-summary.md / .html"]
    Out1 --> Exp["security-exporter /metrics"]
    Out2 --> Exp
    Exp --> Prom["Prometheus"]
    Prom --> Dash["Grafana Dashboard 03"]
    Prom --> Alerts["CriticalSecurityFindingDetected · SecurityPipelineBlocked"]
```

## 3. Service Inventory

All services share the `webmail-platform-net` bridge network. Only operator-facing interfaces are
published on the host.

| Service | Image | Role | Host port |
| :--- | :--- | :--- | :--- |
| `postgres` | `postgres:16-alpine` | Users and messages persistence | internal |
| `postgres-exporter` | `prometheuscommunity/postgres-exporter:v0.15.0` | Database metrics | internal |
| `mailpit` | `axllent/mailpit:v1.21` | SMTP sink, web inbox and alert-mail verification | `8025` |
| `webmail` | built from `application/webmail` | FastAPI service, APIs, `/health`, `/metrics` | `8000` |
| `otel-collector` | `otel/opentelemetry-collector-contrib:0.114.0` | OTLP receiver, batch processor, SpanMetrics connector | internal |
| `tempo` | `grafana/tempo:2.6.1` | Distributed trace storage | `3200` |
| `loki` | `grafana/loki:3.2.1` | Log storage | `3100` |
| `promtail` | `grafana/promtail:3.2.1` | Ships the app JSON log file and Compose container logs to Loki | internal |
| `node-exporter` | `prom/node-exporter:v1.8.2` | Host CPU, memory, disk, network | internal |
| `cadvisor` | `gcr.io/cadvisor/cadvisor:v0.49.1` | Per-container resource usage and health | internal |
| `blackbox-exporter` | `prom/blackbox-exporter:v0.25.0` | External HTTP probes for `/health` and `/login` | internal |
| `security-exporter` | built from `monitoring/exporters/security_exporter` | Exposes real scan/gate metrics from report files | internal |
| `prometheus` | `prom/prometheus:v2.55.1` | Metrics TSDB, rule evaluation, remote-write receiver | `9090` |
| `alertmanager` | `prom/alertmanager:v0.27.0` | Alert grouping and email routing to Mailpit | `9093` |
| `grafana` | `grafana/grafana:11.3.1` | 5 dashboards, datasource correlation, alerting contact point | `3000` |
| `k6` (profile `loadtest`) | `grafana/k6:0.55.0` | On-demand load testing with Prometheus remote-write | none |

## 4. Webmail Application Design

### Request lifecycle

Every HTTP request passes through a middleware that records latency and route labels (derived from
the FastAPI route template, not the raw URL, to keep cardinality bounded), increments Prometheus
metrics, emits a structured JSON log line and attaches security headers:

- `Content-Security-Policy`: `default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'self'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`
- `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin`
- `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, `Cache-Control: no-store` for dynamic responses
- `Strict-Transport-Security` when `WEBMAIL_ENV=production`

### Authentication and session security

- **Passwords:** PBKDF2-HMAC-SHA256, 200,000 iterations, random 16-byte salt, constant-time
  verification. Unknown accounts are verified against a dummy hash so response timing does not
  reveal whether an email exists.
- **Sessions:** stateless HMAC-SHA256 signed tokens (`uid`, `email`, `name`, `iat`, `exp`, `nonce`)
  stored in `HttpOnly`, `SameSite=Lax` cookies (`Secure` in production).
- **CSRF:** login uses a double-submit cookie token embedded in the form; authenticated forms use an
  HMAC token bound to the session cookie. JSON endpoints rely on `SameSite=Lax` and are not
  credentialed cross-site.
- **Brute-force protection:** `LoginRateLimiter` applies a per-(client IP, email) sliding window
  (default 10 failures / 5 minutes → 5-minute lockout) and returns `429` with `Retry-After`.
  Throttled attempts are exported as `webmail_login_rate_limited_total` and alerted on.
- **Session-aware pages:** inbox/sent/drafts/trash listing and search, message view with read state,
  compose/send (HTML form with CSRF and JSON API), move to trash / restore, unread counter.

### Data and mail flow

PostgreSQL stores `users` and `messages`; all queries are parameterized. Sending a message stores a
copy in the sender's Sent folder and the recipient's Inbox, then relays it to Mailpit via SMTP inside
a traced span. If SMTP is unavailable the message remains stored and the failure is counted in
`webmail_messages_sent_total{status="relay_unavailable"}`.

### Health and controlled fault injection

- `/health` checks database connectivity and returns `503` if the database is unreachable or an
  availability override is active. `/ready` is an alias used by orchestration and probes.
- `/api/debug/slow?delay_ms=N` and `/api/chaos/availability?down=true|false` are disabled by default
  and require `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true` plus the `X-Chaos-Token` header. They exist only
  for reproducible tracing and alerting demonstrations.

### Container hardening

Multi-stage build on `python:3.12-slim-trixie`: wheels are built in a builder stage, the runtime
stage applies Debian security updates, creates UID/GID `10001`, installs only from the built wheels,
then uninstalls pip/setuptools/wheel so no package manager ships in production, and runs as the
unprivileged `webmail` user. Compose additionally enforces
`read_only: true` (with `/tmp` tmpfs and the log volume as the only writable paths), `cap_drop: [ALL]`
and `no-new-privileges:true`. Uvicorn runs with `--no-server-header`.

### Instrumentation

| Signal | Implementation | Destination |
| :--- | :--- | :--- |
| HTTP metrics | `prometheus_client` counters/histograms (route-template labels) | Prometheus `/metrics` |
| Database metrics | Repository timing wrapper (`db_query_duration_seconds`, `db_queries_total`) | Prometheus `/metrics` |
| Auth/mail/UX metrics | Auth attempts, rate-limit rejections, messages sent, active sessions, RUM histograms | Prometheus `/metrics` |
| Traces | OpenTelemetry SDK + FastAPI instrumentation, custom spans (`auth.login`, `db.*`, `smtp.send`, `chaos.*`) | OTel Collector → Tempo (+ SpanMetrics → Prometheus) |
| Logs | JSON formatter with `trace_id` / `span_id` and recursive secret redaction | stdout + `/var/log/webmail/app.log` → Promtail → Loki |
| RUM | `static/js/rum.js`: Navigation Timing, FCP, LCP, INP, CLS, JS errors via `sendBeacon` | `POST /api/rum/collect` → Prometheus (`source="rum"`) |

## 5. Technology Choices

| Layer | Choice | Rationale |
| :--- | :--- | :--- |
| Application | FastAPI + Jinja2 + vanilla JS | Native OpenTelemetry/Prometheus hooks and real browser Web Vitals collection, with a small, auditable codebase. |
| Data & mail | PostgreSQL 16 + Mailpit | Production-grade RDBMS with exporter metrics; Mailpit keeps all email local while allowing inspection of both user mail and alert notifications. |
| CI/CD | GitHub Actions | Native Git events, SARIF Security tab integration, artifacts, `workflow_run` gating, dependency review and Dependabot. |
| SAST / SCA / Secrets / DAST | Semgrep, Trivy, Gitleaks, OWASP ZAP | Complementary coverage from source patterns to dependencies, images, credentials and running HTTP behavior, all producing machine-readable reports. |
| Policy | Custom normalizer + YAML policy | Keeps thresholds and exception governance versioned, reviewable and testable without hardcoding rules in workflow YAML. |
| Metrics / Traces / Logs | Prometheus, Tempo, Loki (+ OTel Collector, Promtail) | Open standards with native Grafana correlation between logs, traces and metrics through shared `trace_id`. |
| Dashboards & Alerting | Grafana + Alertmanager | Single visualization plane across all data sources with provisioned dashboards and email-routed alerts. |
| Load testing | k6 | Scriptable multi-profile HTTP load tests with thresholds and Prometheus remote-write. |

## 6. Repository Layout

```text
application/
  webmail/app/         main.py, auth.py, rate_limit.py, db.py, mail_service.py,
                       telemetry.py, logging_utils.py, config.py, templates/, static/
  webmail/Dockerfile   multi-stage hardened runtime image
  tests/               unit tests + integration/security tests
.github/workflows/     ci.yml, security.yml, codeql.yml, cd.yml
security/              semgrep, trivy, gitleaks, zap configs; policies; generated reports (ignored)
monitoring/            prometheus, alertmanager, loki, promtail, tempo, opentelemetry,
                       exporters (blackbox, security_exporter), grafana provisioning + dashboards
performance/k6/        webmail-load.js, profiles.json
scripts/               security/, demo/, deploy/, ci/
docs/                  architecture, installation, security, monitoring, demonstrations, assets
```

## 7. Constraints and Trade-offs

- Single-node Compose stack for local reproducibility; state lives in named Docker volumes.
- The login rate limiter is in-process and assumes a single webmail replica.
- The ZAP baseline scan is unauthenticated; authenticated active scanning is a future extension.
- TLS is terminated externally in a real deployment; local traffic is plain HTTP.
- Unfixed base-image CVEs are excluded from gate blocking by policy (`ignore-unfixed: true`) and
  tracked through the SBOM and raw reports for periodic re-evaluation.
