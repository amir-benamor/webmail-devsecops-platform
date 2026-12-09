# Installation & Deployment Guide

## 1. Prerequisites

- Docker Engine 24+ and Docker Compose v2 (`docker compose version`)
- Git 2.40+
- Python 3.12+ (for local unit tests and policy gate scripts)
- At least 4 CPU cores / 6 GB RAM recommended for the full 15-container observability + Webmail stack

---

## 2. Environment Configuration

1. Copy the template environment file:
   ```bash
   cp .env.example .env
   ```
2. Replace all placeholder secrets in `.env`:
   - `WEBMAIL_SECRET_KEY` (generate via `python3 -c "import secrets; print(secrets.token_hex(32))"`)
   - `POSTGRES_PASSWORD`
   - `GRAFANA_ADMIN_PASSWORD`
3. Keep `WEBMAIL_ENABLE_CHAOS_ENDPOINTS=false` outside isolated incident-simulation exercises.

---

## 3. Deploying the Platform

Start all core services (Webmail, PostgreSQL, Mailpit, Observability, and Security Exporter):

```bash
docker compose up -d --build
```

Verify container health:

```bash
docker compose ps
```

Run the automated end-to-end functional smoke test:

```bash
bash scripts/deploy/smoke_test.sh
```

---

## 4. Service Endpoints

| Service | Local URL | Purpose |
| :--- | :--- | :--- |
| Webmail Application | `http://localhost:8000` | Webmail UI, APIs, `/health`, `/metrics` |
| Mailpit Web UI | `http://localhost:8025` | Isolated SMTP inbox & Alertmanager emails |
| Grafana | `http://localhost:3000` | 5 provisioned dashboards + Alerting UI |
| Prometheus | `http://localhost:9090` | Metrics TSDB & alert evaluation |
| Alertmanager | `http://localhost:9093` | Alert routing & silencing |
| Loki | `http://localhost:3100` | Log aggregation API |
| Tempo | `http://localhost:3200` | Distributed trace query API |

---

## 5. Seeded Isolated Test Accounts

When `WEBMAIL_SEED_DEMO_DATA=true`, the application initializes four isolated test users on first boot (using `DEMO_USER_PASSWORD`, defaulting to `WebmailTest!2026` in `.env.example`):

- `alice@webmail.local`
- `bob@webmail.local`
- `charlie@webmail.local`
- `loadtest@webmail.local`

---

## 6. Known Platform Assumptions & WSL2 Notes

- **cAdvisor on Docker Desktop / WSL2**: `/var/lib/docker/` and `/sys` mounts are configured for standard Linux Docker hosts; on some rootless/WSL2 setups cAdvisor may omit block-IO metrics while still reporting CPU, memory, and network stats.
- **Zero Fabricated Metrics**: `security-exporter` reports `security_scan_executed = 0` until a real scan produces `security/reports/normalized-findings.json` via CI/CD or `scripts/security/run_local_scans.sh`.
