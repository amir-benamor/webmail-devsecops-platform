# Installation & Deployment Guide

## 1. Prerequisites

- Docker Engine 24+ with Compose v2 (`docker compose version`)
- Git 2.40+
- Python 3.12+ for running the tests, linters and policy gate locally
- Recommended: 4 CPU cores, 6 GB RAM free for the full 15-service stack
- Optional: `bash` (Git Bash / WSL2 on Windows) for the shell scripts, `make` for the Makefile shortcuts

## 2. Configuration

```bash
cp .env.example .env
```

Generate strong local values for at least these variables in `.env`:

| Variable | How to generate |
| :--- | :--- |
| `WEBMAIL_SECRET_KEY` | `python -c "import secrets; print(secrets.token_hex(32))"` |
| `POSTGRES_PASSWORD` | `python -c "import secrets; print(secrets.token_urlsafe(24))"` |
| `GRAFANA_ADMIN_PASSWORD` | `python -c "import secrets; print(secrets.token_urlsafe(16))"` |

Never commit `.env` (it is git-ignored). Other relevant settings:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBMAIL_ENV` | `development` | Set to `production` to enable `Secure` cookies and HSTS headers |
| `WEBMAIL_LOGIN_MAX_ATTEMPTS` / `WEBMAIL_LOGIN_WINDOW_SECONDS` / `WEBMAIL_LOGIN_LOCKOUT_SECONDS` | `10` / `300` / `300` | Sliding-window login brute-force protection |
| `WEBMAIL_ENABLE_CHAOS_ENDPOINTS` | `false` | Enables `/api/debug/slow` and `/api/chaos/availability` only when `true` |
| `WEBMAIL_CHAOS_TOKEN` | local default | Required `X-Chaos-Token` value when chaos endpoints are enabled |
| `DEMO_USER_PASSWORD` | `WebmailTest!2026` | Password for the four seeded local accounts (only used when `WEBMAIL_SEED_DEMO_DATA=true`) |
| `APP_VERSION` | `1.1.0` | Build arg / runtime version exposed by `/health` and `webmail_app_info` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://otel-collector:4318` (Compose) | Leave empty to disable trace export for local runs |

## 3. Deploy the Platform

```bash
docker compose up -d --build --wait
docker compose ps
bash scripts/deploy/smoke_test.sh
curl -fsS http://localhost:8000/health
```

`docker compose --wait` returns once healthchecks pass. The Compose project is explicitly named
`webmail-devsecops-platform`, which keeps Promtail's Docker discovery filter stable regardless of
the checkout directory name.

### Endpoints

| Service | URL | Purpose |
| :--- | :--- | :--- |
| Webmail | http://localhost:8000 | UI, APIs, `/health`, `/ready`, `/metrics` |
| Mailpit | http://localhost:8025 | Isolated SMTP inbox for webmail and Alertmanager emails |
| Grafana | http://localhost:3000 | Dashboards under **Webmail DevSecOps** folder |
| Prometheus | http://localhost:9090 | Targets, alerts, PromQL |
| Alertmanager | http://localhost:9093 | Alert routing and silences |
| Loki | http://localhost:3100 | Log query API |
| Tempo | http://localhost:3200 | Trace query API |

### Seeded local accounts

When `WEBMAIL_SEED_DEMO_DATA=true`, the app creates four local-only users with password
`DEMO_USER_PASSWORD` (default `WebmailTest!2026`):

`alice@webmail.local`, `bob@webmail.local`, `charlie@webmail.local`, `loadtest@webmail.local`.

## 4. Local Verification

```bash
# Python tooling
python -m pip install -r application/webmail/requirements-dev.txt
ruff check application scripts monitoring/exporters
ruff format --check application scripts monitoring/exporters
python scripts/ci/validate_repository.py
python -m unittest discover -s application/tests -p "*_unit.py" -v
pytest -v --cov=application/webmail/app --cov-report=term-missing application/tests

# Security scans + policy gate (requires Docker)
bash scripts/security/run_local_scans.sh
bash scripts/security/run_local_scans.sh --with-dast   # needs running stack
```

### Controlled incident simulation

```bash
# 1. Enable chaos endpoints for the webmail service
WEBMAIL_ENABLE_CHAOS_ENDPOINTS=true docker compose up -d --force-recreate webmail

# 2. Trigger an availability outage (token must match WEBMAIL_CHAOS_TOKEN)
curl -X POST "http://localhost:8000/api/chaos/availability?down=true" \
  -H "X-Chaos-Token: ${WEBMAIL_CHAOS_TOKEN}"
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/health   # 503

# 3. After ~45s Prometheus fires WebmailApplicationDown and Alertmanager emails Mailpit
# 4. Restore and return to the safe default
curl -X POST "http://localhost:8000/api/chaos/availability?down=false" \
  -H "X-Chaos-Token: ${WEBMAIL_CHAOS_TOKEN}"
docker compose up -d --force-recreate webmail
```

## 5. Windows / WSL2 Notes

- **node-exporter**: Docker Desktop rejects `rslave` propagation for `/`; the Compose file mounts
  `/:/host:ro` and excludes Docker Desktop bind-mount trees to avoid duplicate filesystem series.
- **Promtail**: Docker Desktop exposes unrelated containers with old logs; Promtail filters on
  `com.docker.compose.project=webmail-devsecops-platform` to avoid Loki `timestamp too old` errors.
- **Trivy database mirror**: local scripts use `TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db`
  with a persistent `webmail-trivy-cache` volume; GitHub Actions uses `trivy-action` defaults.
- **Line endings**: `.gitattributes` forces LF for shell scripts so they execute cleanly in Linux
  containers and GitHub runners.
- **Docker builds via Git Bash**: avoid requiring an external Dockerfile frontend; the Dockerfile
  uses the built-in syntax so builds work without registry credential helpers.

## 6. Operations

```bash
docker compose ps                       # health overview
docker compose logs -f webmail          # follow application logs
docker compose down                     # stop, keep volumes
docker compose down -v                  # stop and remove all state (clean slate)
```

To run the k6 load profiles (requires the stack to be healthy):

```bash
K6_PROFILE=normal docker compose --profile loadtest run --rm k6
```

To run the policy gate manually against existing reports:

```bash
python scripts/security/evaluate_policy.py \
  --semgrep security/reports/semgrep.json \
  --trivy-sca security/reports/trivy-sca.json \
  --trivy-image security/reports/trivy-image.json \
  --gitleaks security/reports/gitleaks.json \
  --zap security/reports/zap-dast.json \
  --require-tools semgrep,trivy-sca,trivy-image,gitleaks,owasp-zap \
  --policy security/policies/policy.yml \
  --exceptions security/policies/exceptions.yml \
  --output-dir security/reports
```
