#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPORTS_DIR="${ROOT_DIR}/security/reports"
SCENARIO="${1:-all}"
CHAOS_TOKEN="${WEBMAIL_CHAOS_TOKEN:-local-chaos-test-token}"
WEBMAIL_URL="${WEBMAIL_URL:-http://127.0.0.1:8000}"
TRIVY_IMAGE="aquasec/trivy:0.70.0"
SEMGREP_IMAGE="semgrep/semgrep:1.96.0"
mkdir -p "$REPORTS_DIR"

run_sast_branch_demo() {
  echo "=== Scenario 1: Controlled SAST Detection on Isolated Branch ==="
  OUT_DIR="${REPORTS_DIR}/scenarios/sast"
  mkdir -p "$OUT_DIR"
  CURRENT_BRANCH="$(git -C "$ROOT_DIR" rev-parse --abbrev-ref HEAD)"
  git -C "$ROOT_DIR" checkout -B demo/sast-validation
  cat > "${ROOT_DIR}/application/webmail/app/demo_vuln_sample.py" <<'EOF'
import sqlite3

def insecure_lookup(conn: sqlite3.Connection, user_input: str):
    cur = conn.cursor()
    # Controlled SAST demo sample (never merged to main)
    return cur.execute(f"SELECT id FROM users WHERE email = '{user_input}'").fetchall()
EOF
  docker run --rm -v "${ROOT_DIR}:/src" -w /src "$SEMGREP_IMAGE" \
    semgrep --config security/semgrep/rules.yml \
    --json --output security/reports/scenarios/sast/semgrep.json \
    application/webmail/app/demo_vuln_sample.py || true
  python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
    --semgrep "${OUT_DIR}/semgrep.json" \
    --require-tools semgrep \
    --output-dir "${OUT_DIR}" \
    --pipeline-run-id "demo-sast" || echo "Policy gate blocked deployment as expected."
  rm -f "${ROOT_DIR}/application/webmail/app/demo_vuln_sample.py"
  git -C "$ROOT_DIR" checkout "$CURRENT_BRANCH"
}

run_sca_demo() {
  echo "=== Scenario 2: Controlled SCA Detection on an Isolated Vulnerable Manifest ==="
  OUT_DIR="${REPORTS_DIR}/scenarios/sca"
  mkdir -p "$OUT_DIR"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' RETURN
  # Throw-away manifest only; the repository itself is scanned clean by run_local_scans.sh.
  printf 'python-multipart==0.0.19\n' > "${TMP_DIR}/requirements.txt"
  docker run --rm -v "${ROOT_DIR}:/src" -v "${TMP_DIR}:/scan:ro" \
    -v webmail-trivy-cache:/root/.cache/trivy \
    -e TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db -w /src "$TRIVY_IMAGE" \
    fs --config security/trivy/trivy.yaml --ignore-unfixed --format json \
    --output security/reports/scenarios/sca/trivy-sca.json /scan
  python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
    --trivy-sca "${OUT_DIR}/trivy-sca.json" \
    --require-tools trivy-sca \
    --output-dir "${OUT_DIR}" \
    --pipeline-run-id "demo-sca" || echo "Policy gate blocked vulnerable dependency as expected."
}

run_secret_demo() {
  echo "=== Scenario 3: Controlled Secret Detection (Synthetic Placeholder) ==="
  OUT_DIR="${REPORTS_DIR}/scenarios/secrets"
  mkdir -p "$OUT_DIR"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' RETURN
  git -C "$TMP_DIR" init -q
  # Synthetic invalid prefix designed solely to verify Gitleaks pattern matching
  printf 'api_key = "demo_fake_token_1234567890abcdef"\n' > "${TMP_DIR}/sample.py"
  cp "${ROOT_DIR}/security/gitleaks/.gitleaks.toml" "${TMP_DIR}/.gitleaks.toml"
  git -C "$TMP_DIR" add sample.py && git -C "$TMP_DIR" -c user.name=demo -c user.email=demo@webmail.local commit -q -m "test secret"
  docker run --rm -v "${TMP_DIR}:/repo" zricethezav/gitleaks:v8.21.2 \
    detect --source=/repo --config=/repo/.gitleaks.toml --redact \
    --report-format=json --report-path=/repo/gitleaks.json --exit-code=0
  python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
    --gitleaks "${TMP_DIR}/gitleaks.json" \
    --require-tools gitleaks \
    --output-dir "${OUT_DIR}" \
    --pipeline-run-id "demo-gitleaks" || echo "Policy gate blocked secret as expected."
}

run_dast_demo() {
  echo "=== Scenario 4: OWASP ZAP DAST Against Deployed Webmail ==="
  OUT_DIR="${REPORTS_DIR}/scenarios/dast"
  mkdir -p "$OUT_DIR"
  chmod a+rwx "${ROOT_DIR}/security" "${REPORTS_DIR}" 2>/dev/null || true
  docker run --rm --network webmail-platform-net \
    -v "${ROOT_DIR}/security:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t http://webmail:8000 -c zap/zap-baseline.conf \
    -J reports/zap-dast.json -r reports/zap-dast.html -I || true
  python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
    --zap "${REPORTS_DIR}/zap-dast.json" \
    --require-tools owasp-zap \
    --output-dir "${OUT_DIR}" \
    --pipeline-run-id "demo-zap"
}

run_perf_demo() {
  echo "=== Scenario 5: k6 Load Test (normal profile) ==="
  K6_PROFILE=normal docker compose -f "${ROOT_DIR}/docker-compose.yml" --profile loadtest run --rm k6
}

run_incident_demo() {
  echo "=== Scenario 6: Availability Incident Simulation & Recovery ==="
  echo "Triggering 503 availability outage via chaos endpoint..."
  curl -fsS -X POST "${WEBMAIL_URL}/api/chaos/availability?down=true" \
    -H "X-Chaos-Token: ${CHAOS_TOKEN}"
  echo "Current /health status code: $(curl -s -o /dev/null -w '%{http_code}' "${WEBMAIL_URL}/health")"
  echo "Wait 45s for Blackbox Exporter & WebmailApplicationDown alert to fire in Prometheus/Alertmanager..."
  sleep 45
  echo "Restoring Webmail availability..."
  curl -fsS -X POST "${WEBMAIL_URL}/api/chaos/availability?down=false" \
    -H "X-Chaos-Token: ${CHAOS_TOKEN}"
  echo "Recovered /health status code: $(curl -s -o /dev/null -w '%{http_code}' "${WEBMAIL_URL}/health")"
}

case "$SCENARIO" in
  sast) run_sast_branch_demo ;;
  sca) run_sca_demo ;;
  secrets) run_secret_demo ;;
  dast) run_dast_demo ;;
  perf) run_perf_demo ;;
  incident) run_incident_demo ;;
  all)
    run_sast_branch_demo
    run_sca_demo
    run_secret_demo
    run_dast_demo
    run_perf_demo
    run_incident_demo
    ;;
  *)
    echo "Usage: $0 {sast|sca|secrets|dast|perf|incident|all}"
    exit 1
    ;;
esac
