# Reproducible Demonstration Scenarios

All demonstration scenarios are designed for isolated local/staging test environments only. Automated orchestration is provided in `scripts/demo/run_scenarios.sh`.

> **Live execution record.** Everything in the "Observed result" sections below was produced by real runs on 2026-12-10 against this stack on Windows 11 with Docker Desktop 29.9.2 (Compose v5.6.1), Python 3.12.10, and the pinned scanner images from `scripts/security/run_local_scans.sh`. Timestamps are UTC unless marked otherwise.

---

## Environment Baseline

| Check | Observed result |
| :--- | :--- |
| `pytest -v application/tests/test_webmail_integration.py` (venv, Python 3.12.10) | `3 passed, 1 warning in 4.31s` |
| `docker compose up -d --build` | 15/15 services running; 8 healthchecks `healthy` (`postgres`, `mailpit`, `webmail`, `loki`, `prometheus`, `grafana`, `cadvisor`, `security-exporter`), the other 7 running without a healthcheck |
| Prometheus targets | 13/13 `up` (`prometheus`, `webmail-app`, `postgres-exporter`, `node-exporter`, `cadvisor`, 2× `blackbox-http`, 2× `otel-collector`, `security-exporter`, `loki`, `tempo`, `alertmanager`) |
| `bash scripts/deploy/smoke_test.sh` | Steps 1–6 all passed; Mailpit API reachable; 2 × `Smoke Test Message` observed in Mailpit immediately after the run |

The integration test emitted a non-fatal OpenTelemetry export warning (`otel-collector` is not resolvable from the host venv). It does not affect any assertion; the same suite runs without the warning inside the Compose network.

### Windows / WSL2 runtime fixes applied during the live run

1. **`node-exporter`** – Docker Desktop rejects `rslave` propagation on `/` (`path / is mounted on / but it is not a shared or slave mount`). The mount was changed to `/:/host:ro`, and `--collector.filesystem.mount-points-exclude` was added for the Docker Desktop bind-mount trees (`/run`, `/mnt/host`, `/parent-distro`, …) which otherwise emit duplicate `node_filesystem_*` series.
2. **`promtail`** – Docker Desktop exposes every container on the host, including unrelated containers with old log history. Loki rejected those batches (`entry ... has timestamp too old`). `docker_sd_configs` now filters on `com.docker.compose.project=webmail-devsecops-platform`, so only this stack is tailed.

---

## Scenario 1: SAST Detection & Policy Gate Blocking

1. Create an isolated branch (`demo/sast-validation`) and add a controlled SQL string-formatting sample (`cur.execute(f"...")`).
2. Run Semgrep with `security/semgrep/rules.yml`.
3. Evaluate with `scripts/security/evaluate_policy.py`.

**Observed result (live):**

- Branch `demo/sast-validation` created from `main`; the working tree was restored to `main` afterwards.
- Semgrep: `Ran 4 rules on 1 file: 1 finding.`
- Finding: `semgrep` / `HIGH` / `security.semgrep.webmail.python.sql-string-formatting` at `application/webmail/app/demo_vuln_sample.py:6` — "Possible SQL injection via dynamic string formatting in SQL.execute(). Use parameterized queries."
- Policy gate: `Decision: BLOCK`, exit code `2`, 1 active finding, status `BLOCKED`. Script printed `Policy gate blocked deployment as expected.`
- Report copies: `security/reports/scenario1/gate-summary.md`, `normalized-findings.json`, `semgrep.json`.

```bash
bash scripts/demo/run_scenarios.sh sast
```

---

## Scenario 2: SCA Dependency Vulnerability Detection

1. Run Trivy FS (`security/trivy/trivy.yaml`) against the repository (including `application/webmail/requirements.txt`).
2. Evaluate findings via `evaluate_policy.py`.

**Observed result (live):**

- Trivy FS (`aquasec/trivy:0.57.1`): 13 findings from `application/webmail/requirements.txt` — 3 `HIGH`, 7 `MEDIUM`, 3 `LOW`.
- All 3 `HIGH` findings are `python-multipart@0.0.19`: `CVE-2026-24486` (path traversal / arbitrary file write), `CVE-2026-42561` (DoS via excessive multipart headers), `CVE-2026-53539` (DoS via crafted form-urlencoded bodies).
- Policy gate: `Decision: BLOCK`, exit code `2`, 13 active findings.
- Report copies: `security/reports/scenario2/gate-summary.md`, `trivy-sca.json`.

```bash
bash scripts/demo/run_scenarios.sh sca
```

---

## Scenario 3: Secret Detection (Zero Real Credentials)

1. Generate an isolated temporary Git repository containing a harmless synthetic test string (`api_key = "demo_fake_token_1234567890abcdef"`).
2. Run Gitleaks with `--config=security/gitleaks/.gitleaks.toml --redact`.
3. Evaluate with `evaluate_policy.py`.

**Observed result (live):**

- Gitleaks (`zricethezav/gitleaks:v8.21.2`): 1 leak in the throw-away repo, rule `webmail-generic-api-key`, `sample.py:1`.
- Report fields: `"Secret": "REDACTED"`. The surrounding `"Match"` context still contains the synthetic demo literal (`demo_fake_token_1234567890abcdef`) because Gitleaks redacts only the matched secret group; that string is intentionally non-functional test data.
- The policy normalizer never copies `Match`/`Secret` into its output: `normalized-findings.json` records only rule id, `file:line`, severity, and description.
- Policy gate: secrets elevated to `CRITICAL` → `Decision: BLOCK`, exit code `2`.
- Repository baseline scan of this project (same config, `--redact`): `no leaks found`, report `[]`. The demo script's own synthetic literal is allow-listed by path (`^scripts/demo/run_scenarios\.sh$`) so it cannot mask a real leak elsewhere.
- Report copies: `security/reports/scenario3/gate-summary.md`.

```bash
bash scripts/demo/run_scenarios.sh secrets
```

---

## Scenario 4: Runtime DAST Scan with OWASP ZAP

1. Deploy the isolated test stack (`docker compose up -d`).
2. Run OWASP ZAP baseline scan against `http://webmail:8000` on `webmail-platform-net`.
3. Inspect `security/reports/zap-dast.html` / `zap-dast.json`, then pass them to `evaluate_policy.py`.

**Observed result (live):**

- ZAP baseline: `Total of 9 URLs`; final tally `FAIL-NEW: 0  FAIL-INPROG: 0  WARN-NEW: 6  WARN-INPROG: 0  INFO: 0  IGNORE: 0  PASS: 62`.
- Warnings observed: Non-Storable Content (`10049`), CSP: Failure to Define Directive with No Fallback (`10055`), Modern Web Application (`10109`), Authentication Request Identified (`10111`), Absence of Anti-CSRF Tokens (`10202`), Cross-Origin-Embedder-Policy Header Missing or Invalid (`90004`).
- Policy gate: 9 active findings (2 `MEDIUM`, 3 `LOW`, 4 `INFO`) → `Decision: ALLOW_WITH_WARNINGS`, exit code `0`.
- Report copies: `security/reports/scenario4/gate-summary.md`; raw `security/reports/zap-dast.json` / `zap-dast.html`.

```bash
bash scripts/demo/run_scenarios.sh dast
```

---

## Scenario 5: k6 Performance & Load Testing

Profiles are defined in `performance/k6/profiles.json` and run through Compose:

```bash
K6_PROFILE=normal    docker compose --profile loadtest run --rm k6
K6_PROFILE=increased docker compose --profile loadtest run --rm k6
K6_PROFILE=stress    docker compose --profile loadtest run --rm k6
```

**Observed result (live, all runs exit code `0` — every k6 threshold passed):**

| Profile | Max VUs | Iterations | HTTP requests | Throughput | Failed requests | P95 latency | Max latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `normal` | 5 | 376 | 2,410 | 22.76 req/s | 0.00 % | 66.26 ms | 109.41 ms |
| `increased` | 25 | 2,573 | 16,488 | 91.18 req/s | 0.00 % | 76.39 ms | 152.10 ms |
| `stress` | 90 | 4,665 | 29,938 | 165.72 req/s | 0.00 % | 421.11 ms | 851.02 ms |
| `sustained` | 20 | 11,107 | 71,100 | 102.93 req/s | 0.00 % | 79.95 ms | 228.56 ms |

- k6 checks: `2,410/2,410` (normal), `16,488/16,488` (increased), `29,938/29,938` (stress), `71,100/71,100` (sustained) passed.
- Workflow error rate: `0` in all three runs.
- k6 remote-write confirmed in Prometheus: 8 k6 series present; `sum(k6_http_reqs_total)` was `29938` right after the stress run and `71100` after the sustained run.
- Each run wrote `performance/k6/results/summary.json`; Dashboards 01/02/04 consume the remote-written `k6_*` series.

---

## Scenario 6: Availability Incident Detection & Resolution

1. Enable chaos endpoints in the isolated test `.env`: `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true`.
2. Trigger a simulated outage with `POST /api/chaos/availability?down=true` and `X-Chaos-Token`.
3. Restore with `?down=false`.

**Observed result (live):**

| Event | Observed value |
| :--- | :--- |
| Chaos call | `200 {"force_unhealthy":true}`, `/health` → `503` |
| Prometheus `WebmailApplicationDown` | `firing`, `activeAt 2026-12-10T13:59:06Z`, value `0` |
| Alertmanager | alert `WebmailApplicationDown` active, `startsAt 2026-12-10T13:59:36Z` |
| Mailpit email | `[CRITICAL - FIRING] WebmailApplicationDown on webmail-app` at `2026-12-10T13:59:46Z` |
| Restore call | `200 {"force_unhealthy":false}`, `/health` → `200` |
| Mailpit email | `[CRITICAL - RESOLVED] WebmailApplicationDown on webmail-app` at `2026-12-10T14:01:46Z` |
| Final Prometheus state | `WebmailApplicationDown` → `inactive` |

```bash
bash scripts/demo/run_scenarios.sh incident
```

---

## Observability Verification (RUM, Traces, Logs)

### Real-user Web Vitals (`source="rum"`)

A headless Edge session (Playwright) signed in as `alice@webmail.local`, opened Inbox, Compose, sent a message, and visited Sent. `static/js/rum.js` flushed genuine browser beacons; Prometheus shows:

| Page | `webmail_rum_page_load_seconds_count{source="rum"}` |
| :--- | ---: |
| `/login` | 5 |
| `/inbox` | 5 |
| `/compose` | 4 |
| `/sent` | 2 |

`webmail_rum_lcp_seconds_sum{source="rum"}` was non-zero for all four pages (e.g. `/login` 1.684 s, `/inbox` 0.52 s, `/compose` 0.392 s, `/sent` 0.124 s), and `webmail_rum_cls_score_*{source="rum"}` has 4 series.

### Traces and log correlation

`GET /api/debug/slow?delay_ms=600` returned `200 {"delayed_ms":600,"status":"ok"}`. Tempo then held `GET /api/debug/slow` traces with durations `609 ms`, `709 ms`, and `610 ms`. For trace `699016f71b679d209a5745a4c9373016`, Loki returned exactly the matching structured log entry:

```json
{"timestamp": "2026-12-10T13:44:34.154282+00:00", "level": "INFO", "service": "webmail-app", "message": "Artificial slow request executed", "trace_id": "699016f71b679d209a5745a4c9373016", "span_id": "a31835360e7d4487", "delay_ms": 600, "chaos": true}
```

Grafana's Loki datasource derives `TraceID` from `"trace_id":\s*"([0-9a-f]{32})"` and links to the Tempo datasource, which is what Dashboard 05 ("Webmail Structured Application Logs (with TraceID Correlation)" and "Tempo Trace Explorer") uses.

### Security dashboard data

All five dashboards are provisioned under the `Webmail DevSecOps` folder (`webmail-infra`, `webmail-apm`, `webmail-security`, `webmail-ux`, `webmail-logs-tracing`). Dashboard 03 exposes: Security Scan Executed, Pipeline Gate Blocked Status, Active Policy Exceptions, Last Scan Timestamp, Active Findings by Severity, Findings by Scanner Tool & Severity, Pipeline Gate Decision History.

Querying through Grafana's Prometheus proxy returned `security_gate_blocked = 1`; the `security-exporter` endpoint served `security_scan_executed 1`, `security_gate_blocked 1`, `security_gate_decision{decision="BLOCK"} 1`, and severity counts `CRITICAL 2 / HIGH 95 / MEDIUM 183 / LOW 139 / INFO 21` for the combined five-tool baseline.

### Combined baseline gate result

Running all five scanners over the current tree and evaluating them together produced:

- `Decision: BLOCK`, exit code `2`
- `Total Findings: 440` — `2 CRITICAL`, `95 HIGH`, `183 MEDIUM`, `139 LOW`, `21 INFO`
- Tools executed: `semgrep, trivy-sca, trivy-image, gitleaks, owasp-zap`
- Per tool: `trivy-sca 13`, `trivy-image 418`, `owasp-zap 9`; Semgrep and Gitleaks reported no findings on the clean tree.
- The 2 `CRITICAL` findings are container-image CVEs: `CVE-2025-7458` (SQLite integer overflow, `libsqlite3-0`) and `CVE-2023-45853` (zlib heap overflow, `zlib1g`).

Reports: `security/reports/gate-summary.md`, `gate-summary.html`, `normalized-findings.json`, `history.jsonl`.

> After Scenario 6 the stack was returned to `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=false`; the chaos endpoints are therefore unavailable in the default baseline configuration.

---

## GitHub Actions (remote) Verification

The repository is published as a private GitHub repo (`amir-benamor/webmail-devsecops-platform`). Pushing `main` triggered all three workflows on the same commit:

| Workflow | Result | What happened |
| :--- | :--- | :--- |
| CI Pipeline | **success** (run `48628257042`) | Python 3.12 setup, unit tests, integration tests, hardened image build |
| CD & Runtime DAST Pipeline | **success** (run `48628257043`) | Isolated Compose deployment, smoke test, OWASP ZAP baseline, DAST policy gate, teardown |
| DevSecOps Security Pipeline | **failure at the policy gate** (run `48628256914`) | Semgrep, Trivy SCA, Gitleaks, Trivy image and SARIF upload all succeeded; the gate returned `BLOCK` |

Remote gate output for that run: `Decision: BLOCK`, 432 findings — `2 CRITICAL`, `95 HIGH`, `181 MEDIUM`, `136 LOW`, `18 INFO` — from `trivy-sca (13)` and `trivy-image (419)`. Semgrep and Gitleaks reported no findings. This red result is the gate working as designed: unexempted `CRITICAL`/`HIGH` base-image CVEs block the pipeline.

Two CI-only fixes were required and are committed:

- `aquasecurity/trivy-action` was pinned to the existing `v0.28.0` tag and then to `v0.36.0`, because the old `0.28.0` tag does not exist and its internal `setup-trivy@v0.2.1` reference is no longer resolvable.
- Generated files under `security/reports/` are no longer versioned. Committing the large Trivy JSON report caused Gitleaks to flag two false-positive "generic API key" matches inside package metadata; the reports are now build artifacts (`.gitkeep` only) and `security/reports/` is allow-listed in the Gitleaks config.

