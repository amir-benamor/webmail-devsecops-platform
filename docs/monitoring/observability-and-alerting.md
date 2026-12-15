# Observability, UX Monitoring & Alerting Guide

## 1. Telemetry Collection Matrix

| Signal | Source | Collector / Exporter | Backend |
| :--- | :--- | :--- | :--- |
| Host CPU, RAM, disk, network | Host (Docker Desktop / Linux) | `node-exporter` | Prometheus |
| Container CPU, memory, health | Docker engine | `cadvisor` | Prometheus |
| App HTTP RPS, latency, errors | Webmail `/metrics` (route-template labels) | Prometheus scrape | Prometheus |
| DB queries & connections | Webmail repository timing + `postgres-exporter` | Prometheus scrape | Prometheus |
| Availability probes | `/health`, `/login` | `blackbox-exporter` | Prometheus |
| Real User Monitoring | `static/js/rum.js` (`source="rum"`) | `POST /api/rum/collect` | Prometheus + logs |
| Synthetic UX & load metrics | k6 + Blackbox (`source="synthetic"` / `k6_*`) | Prometheus remote-write + scrape | Prometheus |
| Distributed traces | Webmail OpenTelemetry SDK | `otel-collector` → Tempo + SpanMetrics connector | Tempo + Prometheus |
| Structured & infrastructure logs | `/var/log/webmail/app.log` + Compose container logs | `promtail` | Loki |
| Security findings & gate state | `security/reports/*.json` / `history.jsonl` | `security-exporter` | Prometheus |

## 2. Real User Monitoring vs. Synthetic Monitoring

- **RUM (`source="rum"`)** is emitted by real browsers. `rum.js` uses
  `PerformanceNavigationTiming` and `PerformanceObserver` for FCP, LCP, INP (`event` entries with
  `durationThreshold: 16`) and CLS (`layout-shift` entries without recent input), captures
  `error` / `unhandledrejection` events, and flushes beacons on `visibilitychange` (hidden) and
  `pagehide` through `navigator.sendBeacon`.
- **Synthetic (`source="synthetic"`)** covers k6 iterations (which also post synthetic navigation
  timings to `/api/rum/collect`) and blackbox probes. Dashboard 04 and Prometheus labels keep
  `source="rum"` separate from synthetic measurements so robot traffic is never presented as real
  user experience.

Verified on 15 December 2026 with a headless Chrome browser session (Playwright): real beacons were
recorded for `/login` (2), `/inbox` (3), `/compose` (2) and `/sent` (1), with non-zero
`webmail_rum_lcp_seconds_sum{source="rum"}` for all four pages and populated CLS/INP series.

## 3. Provisioned Grafana Dashboards

All five dashboards are provisioned in the **Webmail DevSecOps** folder:

1. **`01 - Infrastructure Monitoring`** — host CPU, memory, disk, network, per-container CPU/memory,
   target health.
2. **`02 - Application Performance & k6 Load`** — availability, request rate, error rate,
   Avg/P95/P99 latency, requests by route/status, DB query latency, PostgreSQL connections/commits,
   k6 throughput and virtual users.
3. **`03 - Application Security & DevSecOps Gate`** — scan executed status, pipeline gate decision,
   active exceptions, last scan timestamp, active findings by severity, findings by scanner tool, and
   gate decision history.
4. **`04 - User Experience Monitoring (RUM & Synthetic)`** — RUM vs synthetic page-load P95, FCP,
   LCP, INP, CLS, frontend JS errors and blackbox probe latency.
5. **`05 - Logs and Distributed Tracing`** — log volume by level, OTel SpanMetrics P95 latency by
   span, structured application logs with `TraceID` links, error/infra logs, and a Tempo trace search
   table (`{resource.service.name="webmail-app"}`).

Datasource correlation in `datasources.yml` links Loki → Tempo via
`"trace_id":\s*"([0-9a-f]{32})"` and Tempo → Loki via trace ID filter, so an operator can jump from a
log line to the exact trace and back.

> Dashboard 05 was corrected during the 15 December review: the SpanMetrics query now uses the
> actual metric name `otel_traces_span_metrics_duration_milliseconds_bucket`, and the Tempo panel was
> changed from a single-trace `traces` panel to a `table` panel (Grafana's `traces` panel only renders
> one trace, while TraceQL search returns many). Both panels now display live data.

## 4. Alert Rules & Routing

Twelve Prometheus alert rules are defined in `monitoring/prometheus/alert-rules.yml`:

- **Infrastructure:** `HighHostCPUUsage`, `HighHostMemoryUsage`, `DiskSpaceLow`
- **Availability & platform:** `WebmailApplicationDown`, `ContainerScrapeTargetDown`
- **Application:** `WebmailHttp5xxSpike`, `WebmailHighP95Latency`, `WebmailAuthFailureSpike`,
  `WebmailLoginBruteForceDetected`, `WebmailFrontendJsErrors`
- **Security:** `CriticalSecurityFindingDetected`, `SecurityPipelineBlocked`

Alertmanager routes all alerts to Mailpit (`mailpit:1025`), with critical alerts also delivered to
the on-call address (`sre-oncall@webmail.local`) and resolved notifications enabled. Grafana has an
additional provisioned contact point (`monitoring/grafana/provisioning/alerting/alerting.yml`).

### Verified incident flow (11 December 2026)

| Event | Observed result |
| :--- | :--- |
| `POST /api/chaos/availability?down=true` | `200 {"force_unhealthy": true}`, `/health` → `503` |
| Prometheus | `WebmailApplicationDown` → `firing` |
| Alertmanager | alert active, critical route to on-call receiver |
| Mailpit | `[CRITICAL - FIRING] WebmailApplicationDown on webmail-app` email delivered |
| Restore (`?down=false`) | `/health` → `200`, alert resolved |
| Mailpit | `[CRITICAL - RESOLVED] WebmailApplicationDown on webmail-app` email delivered |

## 5. Load Testing Results

`performance/k6/webmail-load.js` drives a realistic flow (login form + CSRF token → authenticate →
browse/search mailbox → synthetic UX beacon → compose/send for every fifth iteration) with thresholds:

```js
http_req_failed:        ["rate<0.05"]
http_req_duration:      ["p(95)<750", "p(99)<1500"]
webmail_workflow_errors:["rate<0.05"]
```

Fresh `normal` profile run on 15 December 2026 (381 iterations, max 5 VUs, 1m45s):

| Metric | Value |
| :--- | ---: |
| HTTP requests | 2,444 (23.23 req/s) |
| Failed requests | 0.00% |
| P95 / max latency | 45.72 ms / 71.00 ms |
| Login P95 / Inbox P95 / Send P95 | 56.39 ms / 27.10 ms / 34.77 ms |
| Checks | 2,825 / 2,825 passed |

All thresholds passed and results were written to `performance/k6/results/summary.json` as well as
remote-written to Prometheus (`k6_*` series). Earlier verification runs of the other profiles
(`increased`, `stress`, `sustained`) are recorded in
[`docs/demonstrations/scenarios.md`](../demonstrations/scenarios.md).

## 6. Logging & Trace Correlation

The application emits one JSON object per request/event with `trace_id` and `span_id`. Promtail ships
the shared `webmail-logs` volume to Loki and labels entries by `level` and `service`. Verified trace
and log correlation (11–15 December 2026):

- `GET /api/debug/slow?delay_ms=600` with the chaos token produces Tempo spans around 609 ms.
- Querying Loki for the corresponding `trace_id` returns the structured log entry
  `"Artificial slow request executed"` with the same 32-hex trace ID and matching span ID.
- Dashboard 05 displays live SpanMetrics latency by span and a searchable Tempo trace table from
  `{resource.service.name="webmail-app"}`.

## 7. Security Telemetry

`security-exporter` reads `security/reports/normalized-findings.json` and `history.jsonl` and exposes
only real report data (no fabricated values):

- `security_scan_executed`, `security_gate_blocked`, `security_last_scan_timestamp_seconds`
- `security_gate_decision{decision=...}` (one-hot)
- `security_findings_by_severity{severity=...}`
- `security_findings_total{tool=...,severity=...}`
- `security_findings_exempted_total`
- `security_pipeline_runs_total{decision=...}`

Observed after the 15 December remediation scan: `security_gate_decision{decision="ALLOW"} 1`,
`security_gate_blocked 0`, severity counts CRITICAL 0 / HIGH 0 / MEDIUM 0 / LOW 0 / INFO 5. If the
report file is missing, corrupt or partially written, the exporter serves a safe zero state until
the next valid scrape.
