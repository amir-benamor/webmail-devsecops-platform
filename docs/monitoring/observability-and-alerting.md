# Observability, UX Monitoring & Alerting Guide

## 1. Telemetry Collection Matrix

| Signal | Source | Collector / Exporter | Backend |
| :--- | :--- | :--- | :--- |
| Host CPU, RAM, Disk, Net | Linux host | `node-exporter` | Prometheus |
| Container CPU, Mem, Health | Docker engine | `cadvisor` | Prometheus |
| App HTTP RPS, Latency, Errors | Webmail `/metrics` | Prometheus scrape | Prometheus |
| DB Queries & Connections | Webmail + PostgreSQL | App histogram + `postgres-exporter` | Prometheus |
| Availability Probes | `/health`, `/login` | `blackbox-exporter` | Prometheus |
| Real User Monitoring (RUM) | `static/js/rum.js` | `POST /api/rum/collect` (`source="rum"`) | Prometheus + Loki |
| Synthetic UX & Load Metrics | `k6` + Blackbox | Remote write + `source="synthetic"` | Prometheus |
| Distributed Traces | Webmail OTel SDK | `otel-collector` | Tempo + SpanMetrics |
| Structured & Infra Logs | `/var/log/webmail/app.log` + Docker | `promtail` | Loki |
| Security Findings & Gates | `security/reports/*.json` | `security-exporter` | Prometheus |

---

## 2. Real User Monitoring (RUM) vs. Synthetic Monitoring

- **RUM (`source="rum"`)**: Collected directly in browsers by `application/webmail/app/static/js/rum.js` using `PerformanceNavigationTiming` and `PerformanceObserver` (`first-contentful-paint`, `largest-contentful-paint`, `event` for INP, `layout-shift` for CLS) plus `window.onerror` / `unhandledrejection`.
- **Synthetic (`source="synthetic"`)**: Collected by `blackbox-exporter` HTTP probes and `k6` load iterations. Both Dashboard 04 and Prometheus labels explicitly separate `source="rum"` from `source="synthetic"` so synthetic probes are never misreported as real end-user measurements.

---

## 3. Provisioned Grafana Dashboards

1. `01 - Infrastructure Monitoring`: Host CPU/RAM/Disk/Network, container CPU & memory working set, scrape target health.
2. `02 - Application Performance & k6 Load`: Blackbox availability, RPS, Avg/P95/P99 latency, 4xx/5xx error rate, DB query latency, PostgreSQL connections/commits, k6 throughput & VUs.
3. `03 - Application Security & DevSecOps Gate`: Scan execution status, blocking decisions, severity breakdown, per-scanner findings, active exceptions, and run history.
4. `04 - User Experience Monitoring (RUM & Synthetic)`: Page load P95, FCP, LCP, INP, CLS, frontend JS errors, and synthetic probe latency.
5. `05 - Logs and Distributed Tracing`: Log volume by level, OTel SpanMetrics P95, structured app logs with `TraceID` deep links to Tempo, error logs, and Tempo TraceQL explorer.

---

## 4. Alerting Rules & Notification Testing

Configured in `monitoring/prometheus/alert-rules.yml` and `monitoring/alertmanager/alertmanager.yml`:

- **Infrastructure**: `HighHostCPUUsage`, `HighHostMemoryUsage`, `DiskSpaceLow`, `ContainerScrapeTargetDown`
- **Application**: `WebmailApplicationDown`, `WebmailHttp5xxSpike`, `WebmailHighP95Latency`, `WebmailAuthFailureSpike`, `WebmailFrontendJsErrors`
- **Security**: `CriticalSecurityFindingDetected`, `SecurityPipelineBlocked`

Every alert routes via Alertmanager to `mailpit:1025` (`sre-alerts@webmail.local` / `sre-oncall@webmail.local`) for immediate verification in Mailpit UI (`http://localhost:8025`).
