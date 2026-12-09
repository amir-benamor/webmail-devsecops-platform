# Reproducible Demonstration Scenarios

All demonstration scenarios are designed for isolated local/staging test environments only. Automated orchestration is provided in `scripts/demo/run_scenarios.sh`.

---

## Scenario 1: SAST Detection & Policy Gate Blocking

1. Create an isolated branch (`demo/sast-validation`) and add a controlled SQL string-formatting sample (`cur.execute(f"...")`).
2. Run Semgrep with `security/semgrep/rules.yml`.
3. Evaluate with `scripts/security/evaluate_policy.py`.
4. **Expected Result**: Semgrep flags `webmail.python.sql-string-formatting` (`CWE-89`, severity `HIGH`). The policy gate outputs `BLOCK`, exits `2`, records the finding in `normalized-findings.json` / `history.jsonl`, and prevents deployment.

```bash
bash scripts/demo/run_scenarios.sh sast
```

---

## Scenario 2: SCA Dependency Vulnerability Detection

1. Run Trivy FS (`security/trivy/trivy.yaml`) against `application/webmail/requirements.txt` (or introduce a pinned vulnerable test package on an isolated branch).
2. Evaluate findings via `evaluate_policy.py`.
3. **Expected Result**: CVEs are normalized with affected package version and fixed-version remediation; any `CRITICAL`/`HIGH` finding triggers a gate `BLOCK` unless covered by a valid, unexpired entry in `security/policies/exceptions.yml`.

```bash
bash scripts/demo/run_scenarios.sh sca
```

---

## Scenario 3: Secret Detection (Zero Real Credentials)

1. Generate an isolated temporary commit containing a harmless synthetic test string (`api_key = "demo_fake_token_1234567890abcdef"`).
2. Run Gitleaks with `--config=security/gitleaks/.gitleaks.toml --redact`.
3. **Expected Result**: Gitleaks detects `webmail-generic-api-key` without printing the secret value. `evaluate_policy.py` elevates secrets to `CRITICAL` and blocks deployment (`exit 2`).

```bash
bash scripts/demo/run_scenarios.sh secrets
```

---

## Scenario 4: Runtime DAST Scan with OWASP ZAP

1. Deploy the isolated test stack (`docker compose up -d`).
2. Run OWASP ZAP baseline scan against `http://webmail:8000` on `webmail-platform-net`.
3. Inspect generated `security/reports/zap-dast.html` and `zap-dast.json`, then pass to `evaluate_policy.py`.
4. **Expected Result**: `security-exporter` updates Prometheus metrics and Dashboard 03 displays actual ZAP findings alongside SAST/SCA/Secret results.

```bash
bash scripts/demo/run_scenarios.sh dast
```

---

## Scenario 5: k6 Performance & Load Testing

Run any of the 4 profiles defined in `performance/k6/profiles.json` (`normal`, `increased`, `stress`, `sustained`):

```bash
K6_PROFILE=normal docker compose --profile loadtest run --rm k6
K6_PROFILE=stress docker compose --profile loadtest run --rm k6
```

**Expected Result**:
- `k6` exercises `/login`, `POST /login`, `/inbox`, `/api/messages`, search, `/compose`, `POST /api/messages`, and synthetic `/api/rum/collect`.
- Dashboards 01, 02, and 04 display real-time RPS, P95/P99 latency, container CPU/memory, PostgreSQL activity, and synthetic UX timings.
- Under `stress` or `/api/debug/slow`, `WebmailHighP95Latency` fires and routes an alert email to Mailpit.

---

## Scenario 6: Availability Incident Detection & Resolution

1. Enable chaos endpoints in isolated test `.env`: `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true`.
2. Trigger simulated outage:
   ```bash
   curl -X POST "http://127.0.0.1:8000/api/chaos/availability?down=true" -H "X-Chaos-Token: local-chaos-test-token"
   ```
3. **Expected Incident Flow**:
   - `/health` returns `503 Service Unavailable`.
   - `blackbox-exporter` sets `probe_success{job="blackbox-http"} = 0`.
   - `WebmailApplicationDown` fires in Prometheus/Alertmanager and sends `[CRITICAL - FIRING]` email to Mailpit (`http://localhost:8025`).
   - Dashboard 02 shows Availability `DOWN`, Dashboard 05 surfaces correlated logs and traces.
4. Restore service (`?down=false`) and observe `[RESOLVED]` notification in Mailpit.

```bash
bash scripts/demo/run_scenarios.sh incident
```
