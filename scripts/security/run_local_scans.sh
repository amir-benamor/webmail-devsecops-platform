#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPORTS_DIR="${ROOT_DIR}/security/reports"
WITH_DAST="${1:-}"
TRIVY_IMAGE="aquasec/trivy:0.70.0"
SEMGREP_IMAGE="semgrep/semgrep:1.96.0"
mkdir -p "$REPORTS_DIR"

require_report() {
  local report="$1"
  if [[ ! -s "$report" ]]; then
    echo "ERROR: expected scanner report was not created: $report" >&2
    exit 1
  fi
}

echo "[1/6] Running Semgrep SAST (JSON report)..."
docker run --rm -v "${ROOT_DIR}:/src" -w /src "$SEMGREP_IMAGE" \
  semgrep --config security/semgrep/rules.yml \
  --config p/python --config p/javascript --config p/owasp-top-ten \
  --json --output security/reports/semgrep.json \
  application/ scripts/ || true
require_report "${REPORTS_DIR}/semgrep.json"

echo "[2/6] Running Semgrep SAST (SARIF report)..."
docker run --rm -v "${ROOT_DIR}:/src" -w /src "$SEMGREP_IMAGE" \
  semgrep --config security/semgrep/rules.yml \
  --config p/python --config p/javascript --config p/owasp-top-ten \
  --sarif --sarif-output security/reports/semgrep.sarif \
  application/ scripts/ || true
require_report "${REPORTS_DIR}/semgrep.sarif"

echo "[3/6] Running Trivy SCA (filesystem dependencies, fixed vulnerabilities only)..."
docker run --rm -v "${ROOT_DIR}:/src" -v webmail-trivy-cache:/root/.cache/trivy \
  -e TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db -w /src "$TRIVY_IMAGE" \
  fs --config security/trivy/trivy.yaml --ignore-unfixed \
  --format json --output security/reports/trivy-sca.json .
require_report "${REPORTS_DIR}/trivy-sca.json"

echo "[4/6] Running Gitleaks secret scan (redacted)..."
docker run --rm -v "${ROOT_DIR}:/repo" zricethezav/gitleaks:v8.21.2 \
  detect --source=/repo \
  --config=/repo/security/gitleaks/.gitleaks.toml \
  --redact --report-format=json --report-path=/repo/security/reports/gitleaks.json \
  --exit-code=0
require_report "${REPORTS_DIR}/gitleaks.json"

echo "[5/6] Building Webmail image and running Trivy container scan..."
docker build -q -t webmail-app:local "${ROOT_DIR}/application/webmail"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${ROOT_DIR}:/src" \
  -v webmail-trivy-cache:/root/.cache/trivy \
  -e TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db \
  "$TRIVY_IMAGE" \
  image --ignore-unfixed --severity CRITICAL,HIGH,MEDIUM,LOW \
  --format json --output /src/security/reports/trivy-image.json webmail-app:local
require_report "${REPORTS_DIR}/trivy-image.json"

REQUIRED_TOOLS="semgrep,trivy-sca,trivy-image,gitleaks"
ZAP_ARG=()
if [[ "$WITH_DAST" == "--with-dast" ]]; then
  echo "[6/6] Running OWASP ZAP baseline DAST against http://webmail:8000..."
  # ZAP runs as an unprivileged user inside its container and writes zap.yaml
  # and the reports into the mounted security directory.
  chmod a+rwx "${ROOT_DIR}/security" "${REPORTS_DIR}" 2>/dev/null || true
  docker run --rm --network webmail-platform-net \
    -v "${ROOT_DIR}/security:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t http://webmail:8000 \
    -c zap/zap-baseline.conf \
    -J reports/zap-dast.json \
    -r reports/zap-dast.html -I || true
  require_report "${REPORTS_DIR}/zap-dast.json"
  ZAP_ARG=(--zap "${REPORTS_DIR}/zap-dast.json")
  REQUIRED_TOOLS="${REQUIRED_TOOLS},owasp-zap"
else
  echo "[6/6] Skipping live OWASP ZAP DAST (pass --with-dast when Webmail container is running)."
fi

python3 "${ROOT_DIR}/scripts/security/evaluate_policy.py" \
  --semgrep "${REPORTS_DIR}/semgrep.json" \
  --trivy-sca "${REPORTS_DIR}/trivy-sca.json" \
  --trivy-image "${REPORTS_DIR}/trivy-image.json" \
  --gitleaks "${REPORTS_DIR}/gitleaks.json" \
  "${ZAP_ARG[@]}" \
  --require-tools "${REQUIRED_TOOLS}" \
  --policy "${ROOT_DIR}/security/policies/policy.yml" \
  --exceptions "${ROOT_DIR}/security/policies/exceptions.yml" \
  --output-dir "${REPORTS_DIR}" \
  --pipeline-run-id "local-$(date -u +%Y%m%dT%H%M%SZ)"
