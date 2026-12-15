# Reproducible Demonstrations & Verification Log

All scenarios are designed for isolated local/staging environments. Automated orchestration is in
[`scripts/demo/run_scenarios.sh`](../../scripts/demo/run_scenarios.sh); full local scans run through
[`scripts/security/run_local_scans.sh`](../../scripts/security/run_local_scans.sh).

Every "observed" value below comes from a real execution on the stack (Windows 11, Docker Desktop
29.9.2, Compose v5.6.1, Python 3.12.10, pinned scanner images). The platform was re-verified after the
v1.1 hardening and dependency remediation on **15 December 2026**; the alerting incident was verified
on **11 December 2026** and its configuration is unchanged.

---

## 1. Environment Baseline (15 December 2026)

| Check | Observed result |
| :--- | :--- |
| `docker compose up -d --build --wait` | 15/15 services running and healthy |
| Prometheus targets | 13/13 `UP` |
| `bash scripts/deploy/smoke_test.sh` | 6/6 checks passed; login CSRF token extracted; Mailpit reachable |
| `pytest --cov=application/webmail/app application/tests` | `22 passed`, **88%** coverage |
| `ruff check` + `ruff format --check` | clean |
| `python scripts/ci/validate_repository.py` | passed (23 structured files) |

### Platform baseline hardening applied during the review

1. **Dependencies:** upgraded FastAPI, Starlette, python-multipart, Jinja2, Uvicorn, psycopg,
   OpenTelemetry, prometheus-client and pytest stack; split runtime and development requirements.
   `python-multipart==0.0.19` (3 HIGH CVEs) was replaced by `0.0.34`.
2. **Container:** moved from `python:3.12-slim-bookworm` to `python:3.12-slim-trixie`, apply Debian
   updates during build, uninstall pip/setuptools/wheel from the runtime stage after installing
   wheels, added OCI labels and `.dockerignore`, enforced read-only rootfs, `cap_drop: ALL`,
   `no-new-privileges` in Compose.
3. **Application security:** strict CSP additions, COOP/COEP/CORP headers, HSTS in production, login
   CSRF double-submit token, brute-force limiter with `429` + `Retry-After` and Prometheus alert,
   timing-equalized unknown-account verification.
4. **Observability:** fixed Dashboard 05 SpanMetrics metric name and replaced the single-trace Tempo
   panel with a TraceQL search table; added `WebmailLoginBruteForceDetected` alert (12 rules total).
5. **CI/CD:** CD now waits for a successful Security Pipeline (`workflow_run`); policy gate fails
   closed on missing/corrupt required reports; SBOM generation; CodeQL; dependency review;
   Dependabot; non-root container assertion; coverage artifact.

---

## 2. Scenario 1 — SAST Detection & Policy Gate Blocking

Controlled SQL string-formatting sample added to an isolated branch `demo/sast-validation`, scanned
with Semgrep custom rules, evaluated by the gate, then removed and the branch restored.

**Observed result (15 December 2026, `bash scripts/demo/run_scenarios.sh sast`):**

- Semgrep: 1 finding — `security.semgrep.webmail.python.sql-string-formatting` (`HIGH`) at
  `application/webmail/app/demo_vuln_sample.py:6`.
- Policy gate: `Decision: BLOCK`, exit code `2`, 1 active finding → "Policy gate blocked deployment
  as expected."
- Artifacts: `security/reports/scenarios/sast/{semgrep.json,normalized-findings.json,gate-summary.md,gate-summary.html,history.jsonl}`.

---

## 3. Scenario 2 — SCA Dependency Vulnerability Detection

An isolated throw-away manifest pinning `python-multipart==0.0.19` is scanned with Trivy FS; the
repository itself is clean under the upgraded dependencies.

**Observed result (15 December 2026, `bash scripts/demo/run_scenarios.sh sca`):**

- Trivy: 7 findings for `python-multipart@0.0.19` — 3 `HIGH` (`CVE-2026-24486`, `CVE-2026-42561`,
  `CVE-2026-53539`), 1 `MEDIUM` (`CVE-2026-40347`), 3 `LOW` (`CVE-2026-53537`, `CVE-2026-53538`,
  `CVE-2026-53540`).
- Policy gate: `Decision: BLOCK`, exit code `2` (the 3 HIGH findings are `BLOCKED`).
- Artifacts: `security/reports/scenarios/sca/`.
- Baseline repository scan (`run_local_scans.sh`): `trivy-sca.json` → **0 findings**.

---

## 4. Scenario 3 — Secret Detection (Synthetic Placeholder)

A throw-away Git repository contains `api_key = "demo_fake_token_1234567890abcdef"`. Gitleaks runs
with `--redact`; the synthetic literal is non-functional test data and never touches this repository.

**Observed result (15 December 2026, `bash scripts/demo/run_scenarios.sh secrets`):**

- Gitleaks: 1 finding in the temporary repository — rule `webmail-generic-api-key`, `sample.py:1`;
  secret value redacted (`"Secret": "REDACTED"`).
- Policy gate: secret elevated to `CRITICAL` → `Decision: BLOCK`, exit code `2`.
- Repository baseline scan (full git history, same config): `no leaks found`, report `[]`.
- The normalizer never copies `Match` / `Secret` fields into normalized findings.
- Artifacts: `security/reports/scenarios/secrets/`.

---

## 5. Scenario 4 — OWASP ZAP Baseline DAST

ZAP runs against `http://webmail:8000` on the Compose network (`scripts/security/run_local_scans.sh
--with-dast` and `scripts/demo/run_scenarios.sh dast`).

**Observed result (15 December 2026):**

- ZAP: `FAIL-NEW: 0`, `WARN-NEW: 4`, `PASS: 64`, `IGNORE: 0`.
- Warnings are all informational (risk code `0`): Non-Storable Content (`10049`, 7 instances),
  Modern Web Application (`10109`, 3), Authentication Request Identified (`10111`, 1), Session
  Management Response Identified (`10112`, 3).
- Previously observed warnings `10202` (Absence of Anti-CSRF Tokens), `10055` (CSP fallback
  directive) and `90004` (COEP header) no longer appear after the application hardening.
- Normalized findings: 5 `INFO` → `Decision: ALLOW`, exit code `0`.
- Combined five-tool gate (Semgrep + Trivy SCA + Trivy image + Gitleaks + ZAP): **ALLOW**, 0
  CRITICAL / HIGH / MEDIUM / LOW, 5 INFO.

---

## 6. Scenario 5 — k6 Performance & Load Testing

Profiles are defined in `performance/k6/profiles.json`. The k6 script now performs the full login
flow including extracting and submitting the login CSRF token.

**Observed result (15 December 2026, `K6_PROFILE=normal`):**

| Profile | Max VUs | Iterations | HTTP requests | Throughput | Failed | P95 latency | Max latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `normal` | 5 | 381 | 2,444 | 23.23 req/s | 0.00% | 45.72 ms | 71.00 ms |

- Checks: `2,825 / 2,825` passed, including `login form has csrf token`.
- Login P95 `56.39 ms`, inbox P95 `27.10 ms`, send P95 `34.77 ms`.
- All thresholds passed (`http_req_failed < 5%`, P95 < 750 ms, P99 < 1500 ms, workflow errors < 5%)
  and `performance/k6/results/summary.json` was written.

Earlier full-profile verification (10 December 2026, same script logic before CSRF token submission):

| Profile | Max VUs | Iterations | HTTP requests | Throughput | Failed requests | P95 latency | Max latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `normal` | 5 | 376 | 2,410 | 22.76 req/s | 0.00% | 66.26 ms | 109.41 ms |
| `increased` | 25 | 2,573 | 16,488 | 91.18 req/s | 0.00% | 76.39 ms | 152.10 ms |
| `stress` | 90 | 4,665 | 29,938 | 165.72 req/s | 0.00% | 421.11 ms | 851.02 ms |
| `sustained` | 20 | 11,107 | 71,100 | 102.93 req/s | 0.00% | 79.95 ms | 228.56 ms |

---

## 7. Scenario 6 — Availability Incident Detection & Resolution

1. Enable chaos endpoints (`WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true`) in the isolated environment.
2. Trigger outage: `POST /api/chaos/availability?down=true` with `X-Chaos-Token`.
3. Restore: `POST /api/chaos/availability?down=false`.

**Observed result (11 December 2026):**

| Event | Observed value |
| :--- | :--- |
| Chaos call | `200 {"force_unhealthy":true}`, `/health` → `503` |
| Prometheus `WebmailApplicationDown` | `firing` |
| Alertmanager | alert active, critical email route triggered |
| Mailpit | `[CRITICAL - FIRING] WebmailApplicationDown on webmail-app` |
| Restore call | `200 {"force_unhealthy":false}`, `/health` → `200` |
| Mailpit | `[CRITICAL - RESOLVED] WebmailApplicationDown on webmail-app` |
| Final state | alert returned to `inactive` |

Evidence screenshots: `docs/assets/screenshots/mailpit-alert-firing.png`,
`prometheus-targets.png`.

---

## 8. Observability Verification (RUM, Traces, Logs, Security Dashboard)

### Real-user Web Vitals (`source="rum"`, 15 December 2026)

A headless Chrome session (Playwright) signed in as `alice@webmail.local`, opened Inbox and Compose,
sent a message and navigated to Sent. Prometheus recorded genuine browser beacons:

| Page | `webmail_rum_page_load_seconds_count{source="rum"}` | `webmail_rum_lcp_seconds_sum{source="rum"}` |
| :--- | ---: | ---: |
| `/login` | 2 | 0.767 s |
| `/inbox` | 3 | 0.230 s |
| `/compose` | 2 | 0.669 s |
| `/sent` | 1 | 0.110 s |

CLS and INP series with `source="rum"` were populated; Dashboard 04 shows RUM and synthetic series
side by side.

### Traces and logs

- Tempo contains `webmail-app` traces for every HTTP request plus `db.*`, `auth.login`, `smtp.send`
  and `chaos.artificial_delay` child spans.
- `GET /api/debug/slow?delay_ms=600` produced traces around `609 ms` (e.g. trace
  `5f089ba25112bc4caa682b32f295dfb0`, 11 December 2026) and the exact matching JSON log line was
  retrieved from Loki via `{job="webmail-app"} |= "<trace_id>"`:
  `"message": "Artificial slow request executed"`, same `trace_id` and `span_id`.
- Dashboard 05 now displays SpanMetrics latency by span and a Tempo trace search table with real
  traces (`db.ping`, `GET /login`, `GET /static`, `GET /inbox`, …).

### Security dashboard data

`security-exporter` serves real report metrics; after the 15 December scan:

```text
security_scan_executed 1
security_gate_blocked 0
security_gate_decision{decision="ALLOW"} 1
security_findings_by_severity{severity="CRITICAL"} 0
security_findings_by_severity{severity="HIGH"} 0
security_findings_by_severity{severity="MEDIUM"} 0
security_findings_by_severity{severity="LOW"} 0
security_findings_by_severity{severity="INFO"} 5
```

### Baseline before remediation (11 December 2026)

The initial five-tool gate returned `BLOCK`, exit `2`, **440 findings** — 2 CRITICAL, 95 HIGH, 183
MEDIUM, 139 LOW, 21 INFO (Trivy SCA 13, Trivy image 418, ZAP 9; Semgrep and Gitleaks 0). The 2
CRITICAL findings were base-image CVEs (`CVE-2025-7458` SQLite, `CVE-2023-45853` zlib). This result is
preserved in `docs/assets/screenshots/baseline-gate-blocked.png` and motivated the remediation work
described in Section 1.

---

## 9. GitHub Actions Verification (15 December 2026)

Push `771224a` on `main` (public repository) triggered all workflows on GitHub-hosted runners:

| Workflow | Run | Result | Key observations |
| :--- | :--- | :--- | :--- |
| **CI Pipeline** | [`49564655842`](https://github.com/amir-benamor/webmail-devsecops-platform/actions/runs/49564655842) | **success** | Ruff, asset validation, shell/Compose checks, unit + integration tests, hardened image build, non-root UID 10001 assertion |
| **DevSecOps Security Pipeline** | [`49564655813`](https://github.com/amir-benamor/webmail-devsecops-platform/actions/runs/49564655813) | **success** | Semgrep, Trivy SCA, Gitleaks, Trivy image and SARIF uploads succeeded; policy gate **ALLOW** with **0 findings** (0 CRITICAL/HIGH/MEDIUM/LOW/INFO); artifacts include CycloneDX SBOM |
| **CodeQL Static Analysis** | [`49564655914`](https://github.com/amir-benamor/webmail-devsecops-platform/actions/runs/49564655914) | **success** | `security-extended` analysis for `python` and `javascript-typescript` |
| **CD & Runtime DAST Pipeline** | [`49565091059`](https://github.com/amir-benamor/webmail-devsecops-platform/actions/runs/49565091059) | **success** | Triggered automatically by the successful Security run (`workflow_run`); pre-deploy lint/tests passed, Compose stack deployed with ephemeral secrets, smoke test passed, ZAP baseline `FAIL-NEW: 0`, `WARN-NEW: 4` (informational), `PASS: 64`; DAST policy gate **ALLOW** with 5 INFO findings; stack torn down |

Observations from the first CI iterations were fixed in follow-up commits and are worth noting as
part of the engineering process:

- CI's newer Trivy (0.70.0) flagged the base image's bundled `setuptools 70.3.0` (CVE-2025-47273)
  even after upgrading it in a later layer; uninstalling `pip`, `setuptools` and `wheel` from the
  runtime stage after installing wheels removed the finding and shrank the attack surface.
- Uploading a directory of three SARIF files under one category was rejected by CodeQL Action v4;
  each scanner now uploads with its own category (`semgrep`, `trivy-sca`, `trivy-image`).
- The ZAP container runs as its own unprivileged UID and could not write reports into the runner's
  mounted `security/` directory; the CD workflow now grants write permission to that mount first.
