# Agent Handoff & Remaining Execution Guide

## Project Location

- Source created at: `/home/amir/.gemini/antigravity/scratch/webmail-devsecops-platform`
- Intended Desktop location (once copied from Windows PowerShell): `C:\Users\Privat\Desktop\webmail-devsecops-platform`

---

## 1. What Has Already Been Built & Verified

All configuration, application code, policies, dashboards, k6 scripts, and documentation have been implemented:

1. **Webmail Application (`application/webmail/`)**:
   - FastAPI + Jinja2 + JS Webmail app (`app/main.py`, `app/auth.py`, `app/db.py`, `app/mail_service.py`, `app/config.py`).
   - Security defaults: PBKDF2-HMAC-SHA256 passwords, HMAC-SHA256 `HttpOnly` session cookies, CSRF tokens, CSP/XFO/nosniff headers, non-root multi-stage `Dockerfile`.
   - Instrumentation: Prometheus `/metrics` (`app/telemetry.py`), OpenTelemetry OTLP tracing, structured JSON logs with `trace_id`/`span_id` and secret redaction (`app/logging_utils.py`), and browser RUM (`app/static/js/rum.js` for Navigation Timing, FCP, LCP, INP, CLS, and JS errors).
   - Controlled chaos/incident endpoints (`/api/debug/slow`, `/api/chaos/availability`) gated behind `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true` and `X-Chaos-Token`.
2. **DevSecOps Pipeline & Policy Gate (`.github/workflows/`, `security/`, `scripts/security/`)**:
   - GitHub Actions workflows: `ci.yml`, `security.yml`, `cd.yml`.
   - Scanner configs: `security/semgrep/rules.yml`, `security/trivy/trivy.yaml`, `security/gitleaks/.gitleaks.toml`, `security/zap/zap-baseline.conf`.
   - Configurable policy engine: `security/policies/policy.yml`, `security/policies/exceptions.yml`, `scripts/security/evaluate_policy.py` (generates `normalized-findings.json`, `history.jsonl`, `gate-summary.md`, `gate-summary.html`).
3. **Observability, Security Exporter & Alerting (`monitoring/`, `docker-compose.yml`)**:
   - 15-service `docker-compose.yml`: `postgres`, `postgres-exporter`, `mailpit`, `webmail`, `otel-collector`, `tempo`, `loki`, `promtail`, `node-exporter`, `cadvisor`, `blackbox-exporter`, `security-exporter`, `prometheus` (remote-write enabled), `alertmanager` (routed to Mailpit), `grafana`, plus `k6` (`--profile loadtest`).
   - 5 provisioned Grafana dashboards (`monitoring/grafana/dashboards/01-*.json` to `05-*.json`) + datasources with Loki↔Tempo trace correlation.
   - 11 Prometheus alert rules (`monitoring/prometheus/alert-rules.yml`) + Alertmanager (`monitoring/alertmanager/alertmanager.yml`) + Grafana contact point (`monitoring/grafana/provisioning/alerting/alerting.yml`).
4. **Performance & Documentation (`performance/k6/`, `scripts/`, `docs/`)**:
   - k6 multi-profile load test (`performance/k6/webmail-load.js`, `profiles.json`).
   - Smoke test (`scripts/deploy/smoke_test.sh`), local scan runner (`scripts/security/run_local_scans.sh`), and scenario runner (`scripts/demo/run_scenarios.sh`).
   - Full docs under `docs/` and `README.md`.

### Verified in Sandbox (Before Handoff)
- `bash -n` on `scripts/deploy/smoke_test.sh`, `scripts/security/run_local_scans.sh`, `scripts/demo/run_scenarios.sh`: **passed**.
- `python3 -m py_compile` on all `.py` files: **passed**.
- `json.load` on all 5 Grafana dashboards + `performance/k6/profiles.json`: **passed**.
- `python3 -m unittest discover -s application/tests -p "*_unit.py" -v`: **9/9 unit tests passed**.
- Isolated `/tmp` CLI + HTTP test of `evaluate_policy.py` and `monitoring/exporters/security_exporter/exporter.py`: **passed**.

---

## 2. Prompt / Instructions for the Next Agent

Copy-paste or give the following instructions to the next agent along with this project folder path (`C:\Users\Privat\Desktop\webmail-devsecops-platform`):

> Inspect `HANDOFF.md` and the entire project in this folder. Docker Desktop is running on Windows. Complete all remaining **live execution, integration testing, fixing any runtime issues, and capturing real outputs**:
>
> 1. **Environment & Integration Tests**:
>    - Create `.env` from `.env.example` with strong generated local test secrets (`WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true` for testing Scenarios 5/6, then set back to `false` for clean baseline if desired).
>    - Install or run `pytest -v application/tests/test_webmail_integration.py` (either in a Python venv with `application/webmail/requirements.txt` or inside the built `webmail` Docker container) and fix any issues.
>
> 2. **Live Docker Compose Build & Runtime Validation**:
>    - Run `docker compose up -d --build` and verify every container is running/healthy (`docker compose ps`).
>    - Note: on Docker Desktop Windows/WSL2, verify `node-exporter`, `cadvisor`, and `promtail` volume mounts (`/var/run/docker.sock`, `/sys`, `/var/lib/docker/`) start cleanly; adjust `docker-compose.yml` if Windows/WSL2 mount paths require changes.
>    - Execute `scripts/deploy/smoke_test.sh` (or PowerShell equivalent) against `http://localhost:8000` and verify Mailpit (`http://localhost:8025`) receives outbound test email.
>
> 3. **Execute Security Scans & Policy Gate (Scenarios 1–4)**:
>    - Run Semgrep, Trivy FS, Gitleaks (`--redact`), Trivy container image scan, and OWASP ZAP baseline DAST against the running `webmail` container (`scripts/security/run_local_scans.sh --with-dast` or PowerShell `docker run` commands).
>    - Run Scenario 1 (controlled SQL-formatting vuln on an isolated test branch -> Semgrep detects -> `evaluate_policy.py` blocks with exit 2 -> clean up branch), Scenario 2 (Trivy SCA check), Scenario 3 (harmless synthetic token in temp git repo -> Gitleaks `--redact` + policy block), and Scenario 4 (OWASP ZAP HTML/JSON report + policy gate).
>    - Verify `security-exporter` serves real metrics at `:9115/metrics` and Grafana Dashboard 03 (`03 - Application Security & DevSecOps Gate`) renders real scan counts, history, and gate status.
>
> 4. **Verify Observability, Real User Monitoring (RUM), Traces & Logs**:
>    - Open `http://localhost:8000` in a real browser (or headless Playwright/Chrome), log in as `alice@webmail.local` / `WebmailTest!2026`, browse Inbox/Compose/Send so `static/js/rum.js` emits genuine `source="rum"` Web Vitals beacons (`navigation_ms`, `fcp_ms`, `lcp_ms`, `inp_ms`, `cls`) to `/api/rum/collect`.
>    - Verify all Prometheus targets are `UP` at `http://localhost:9090/targets`.
>    - Trigger `/api/debug/slow?delay_ms=600` (with `X-Chaos-Token`) and verify traces appear in Tempo (`Dashboard 05`), correlated with `trace_id` JSON logs in Loki.
>
> 5. **Execute k6 Performance Profiles (Scenario 5)**:
>    - Run `k6` profiles (`normal`, `increased`, `stress`, `sustained` as appropriate) via `docker compose --profile loadtest run --rm k6` (setting `K6_PROFILE`).
>    - Verify `performance/k6/results/summary.json` and Dashboards 01, 02, and 04 show throughput, P95/P99 latency, error rate, CPU, and RAM.
>
> 6. **Validate Alerting & Incident Simulation (Scenario 6)**:
>    - Trigger outage via `POST http://localhost:8000/api/chaos/availability?down=true` with header `X-Chaos-Token: local-chaos-test-token`.
>    - Confirm `WebmailApplicationDown` transitions to `FIRING` in Prometheus/Alertmanager and delivers an alert email to Mailpit (`http://localhost:8025`).
>    - Restore service (`?down=false`) and confirm `[RESOLVED]` email arrives in Mailpit.
>
> 7. **GitHub Actions Verification (Optional if Remote Provided) & Final Report**:
>    - If a GitHub repository remote is configured, push `main` and a test branch to verify `.github/workflows/{ci,security,cd}.yml` run automatically in GitHub Actions.
>    - Record actual observed scan reports, test outputs, and incident resolution notes in `docs/demonstrations/scenarios.md` (only real observed outputs—never fabricated metrics).
