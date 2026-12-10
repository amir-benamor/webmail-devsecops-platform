#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPORTS_DIR="${ROOT_DIR}/security/reports"
WITH_DAST="${1:-}"
mkdir -p "$REPORTS_DIR"

echo "[1/5] Running Semgrep SAST (JSON report)..."
docker run --rm -v "${ROOT_DIR}:/src" -w /src semgrep/semgrep:1.96.0 \
  semgrep --config security/semgrep/rules.yml \
  --config p/python --config p/javascript --config p/owasp-top-ten \
  --json --output security/reports/semgrep.json \
  application/ scripts/ || true

echo "[1/5] Running Semgrep SAST (SARIF report)..."
docker run --rm -v "${ROOT_DIR}:/src" -w /src semgrep/semgrep:1.96.0 \
  semgrep --config security/semgrep/rules.yml \
  --config p/python --config p/javascript --config p/owasp-top-ten \
  --sarif --sarif-output security/reports/semgrep.sarif \
  application/ scripts/ || true

echo "[2/5] Running Trivy SCA (filesystem dependencies)..."
docker run --rm -v "${ROOT_DIR}:/src" -w /src aquasec/trivy:0.57.1 \
  fs --config security/trivy/trivy.yaml --format json --output security/reports/trivy-sca.json .

echo "[3/5] Running Gitleaks secret scan (redacted)..."
docker run --rm -v "${ROOT_DIR}:/repo" zricethezav/gitleaks:v8.21.2 \
  detect --source=/repo \
  --config=/repo/security/gitleaks/.gitleaks.toml \
  --redact --report-format=json --report-path=/repo/security/reports/gitleaks.json \
  --exit-code=0

echo "[4/5] Building Webmail image and running Trivy container scan..."
docker build -t webmail-app:local "${ROOT_DIR}/application/webmail"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${ROOT_DIR}:/src" \
  aquasec/trivy:0.57.1 \
  image --format json --output /src/security/reports/trivy-image.json webmail-app:local

ZAP_ARG=()
if [[ "$WITH_DAST" == "--with-dast" ]]; then
  echo "[5/5] Running OWASP ZAP baseline DAST against http://webmail:8000..."
  docker run --rm --network webmail-platform-net \
    -v "${ROOT_DIR}/security:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t http://webmail:8000 \
    -c zap/zap-baseline.conf \
    -J reports/zap-dast.json \
    -r reports/zap-dast.html -I || true
  ZAP_ARG=(--zap "${REPORTS_DIR}/zap-dast.json")
else
  echo "[5/5] Skipping live OWASP ZAP DAST (pass --with-dast when Webmail container is running)."
fi

python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
  --semgrep "${REPORTS_DIR}/semgrep.json" \
  --trivy-sca "${REPORTS_DIR}/trivy-sca.json" \
  --trivy-image "${REPORTS_DIR}/trivy-image.json" \
  --gitleaks "${REPORTS_DIR}/gitleaks.json" \
  "${ZAP_ARG[@]}" \
  --policy "${ROOT_DIR}/security/policies/policy.yml" \
  --exceptions "${ROOT_DIR}/security/policies/exceptions.yml" \
  --output-dir "${REPORTS_DIR}" \
  --pipeline-run-id "local-$(date -u +%Y%m%dT%H%M%SZ)"
