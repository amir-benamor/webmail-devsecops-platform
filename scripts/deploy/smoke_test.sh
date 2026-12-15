#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${WEBMAIL_URL:-http://127.0.0.1:8000}"
MAILPIT_URL="${MAILPIT_URL:-http://127.0.0.1:8025}"
TEST_EMAIL="${TEST_EMAIL:-alice@webmail.local}"
TEST_PASSWORD="${DEMO_USER_PASSWORD:-WebmailTest!2026}"
COOKIE_JAR="$(mktemp)"
trap 'rm -f "$COOKIE_JAR"' EXIT

echo "[1/6] Checking Webmail /health..."
curl -fsS "${BASE_URL}/health" | grep -q '"healthy"'

echo "[2/6] Checking /metrics Prometheus exposition..."
curl -fsS "${BASE_URL}/metrics" | grep -q "http_requests_total"

echo "[3/6] Authenticating test user (${TEST_EMAIL}) with login CSRF token..."
LOGIN_HTML="$(curl -fsS -c "$COOKIE_JAR" "${BASE_URL}/login")"
CSRF_TOKEN="$(printf '%s' "$LOGIN_HTML" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -n 1)"
if [[ -z "$CSRF_TOKEN" ]]; then
  echo "Failed to extract login CSRF token from /login form"
  exit 1
fi
STATUS=$(curl -sS -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  -X POST "${BASE_URL}/login" \
  --data-urlencode "email=${TEST_EMAIL}" \
  --data-urlencode "password=${TEST_PASSWORD}" \
  --data-urlencode "csrf_token=${CSRF_TOKEN}")
if [[ "$STATUS" != "302" ]]; then
  echo "Unexpected login status: $STATUS"
  exit 1
fi

echo "[4/6] Querying /api/messages?folder=inbox..."
curl -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/messages?folder=inbox" | grep -q '"messages"'

echo "[5/6] Sending test message via /api/messages..."
curl -fsS -b "$COOKIE_JAR" -X POST "${BASE_URL}/api/messages" \
  -H "Content-Type: application/json" \
  -d '{"recipient":"bob@webmail.local","subject":"Smoke Test Message","body":"End-to-end verification."}' \
  | grep -q '"sent"'

echo "[6/6] Submitting synthetic UX beacon to /api/rum/collect..."
curl -fsS -X POST "${BASE_URL}/api/rum/collect" \
  -H "Content-Type: application/json" \
  -d '{"page":"/inbox","source":"synthetic","navigation_ms":120,"fcp_ms":75,"lcp_ms":110,"inp_ms":15,"cls":0.01}' \
  | grep -q '"accepted":true'

if curl -fsS "${MAILPIT_URL}/api/v1/messages" >/dev/null 2>&1; then
  echo "[bonus] Mailpit API reachable at ${MAILPIT_URL}"
fi

echo "All smoke tests passed."
