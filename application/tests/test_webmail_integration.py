import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

WEBMAIL_DIR = Path(__file__).resolve().parents[1] / "webmail"
if str(WEBMAIL_DIR) not in sys.path:
    sys.path.insert(0, str(WEBMAIL_DIR))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

CSRF_PATTERN = re.compile(r'name="csrf_token" value="([0-9a-f]+)"')


def build_settings(tmp_path: Path, **overrides: object) -> Settings:
    settings = Settings(
        env="testing",
        host="127.0.0.1",
        port=8000,
        secret_key="integration-test-secret-0123456789abcdef",
        session_ttl_seconds=3600,
        log_level="WARNING",
        log_file="",
        db_backend="sqlite",
        sqlite_path=str(tmp_path / "webmail_test.sqlite3"),
        postgres_host="localhost",
        postgres_port=5432,
        postgres_db="webmail",
        postgres_user="webmail_app",
        postgres_password="test_password",
        smtp_host="127.0.0.1",
        smtp_port=1025,
        smtp_from_domain="webmail.local",
        otel_service_name="webmail-test",
        otel_exporter_endpoint="",
        enable_chaos_endpoints=True,
        chaos_token="test-chaos-token",
        seed_demo_data=True,
        demo_user_password="WebmailTest!2026",
    )
    return replace(settings, **overrides) if overrides else settings


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(build_settings(tmp_path))
    with TestClient(app) as test_client:
        yield test_client


def login(
    client: TestClient, email: str = "alice@webmail.local", password: str = "WebmailTest!2026"
):
    form = client.get("/login")
    assert form.status_code == 200, "expected the sign-in form for an anonymous client"
    csrf = extract_csrf(form.text)
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )


def extract_csrf(html: str) -> str:
    match = CSRF_PATTERN.search(html)
    assert match, "CSRF token hidden input not found"
    return match.group(1)


def test_health_and_security_headers(client: TestClient, tmp_path: Path) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert resp.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    csp = resp.headers["Content-Security-Policy"]
    for directive in (
        "default-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'none'",
    ):
        assert directive in csp
    assert "Strict-Transport-Security" not in resp.headers

    (tmp_path / "prod").mkdir()
    prod_app = create_app(build_settings(tmp_path / "prod", env="production"))
    with TestClient(prod_app) as prod_client:
        prod_resp = prod_client.get("/health")
        assert "Strict-Transport-Security" in prod_resp.headers


def test_login_rejects_missing_csrf_token(client: TestClient) -> None:
    resp = client.post(
        "/login",
        data={"email": "alice@webmail.local", "password": "WebmailTest!2026"},
        follow_redirects=False,
    )
    assert resp.status_code == 403
    assert "expired" in resp.text.lower()
    assert "webmail_session" not in resp.cookies


def test_login_mailbox_send_and_metrics(client: TestClient) -> None:
    unauth = client.get("/api/messages")
    assert unauth.status_code == 401
    assert client.get("/inbox", follow_redirects=False).status_code == 302

    bad_login = login(client, password="wrong")
    assert bad_login.status_code == 401

    good_login = login(client)
    assert good_login.status_code == 302
    assert good_login.headers["location"] == "/inbox"
    assert "httponly" in good_login.headers["set-cookie"].lower()

    inbox = client.get("/api/messages?folder=inbox")
    assert inbox.status_code == 200
    assert inbox.json()["count"] >= 2

    sent_resp = client.post(
        "/api/messages",
        json={
            "recipient": "bob@webmail.local",
            "subject": "Integration Test Email",
            "body": "Verifying mailbox persistence.",
        },
    )
    assert sent_resp.status_code == 201

    invalid_recipient = client.post(
        "/api/messages",
        json={"recipient": "not-an-email", "subject": "x", "body": "y"},
    )
    assert invalid_recipient.status_code == 400

    rum_resp = client.post(
        "/api/rum/collect",
        json={
            "page": "/inbox",
            "source": "synthetic",
            "navigation_ms": 145.5,
            "fcp_ms": 80.2,
            "lcp_ms": 120.4,
            "inp_ms": 18.0,
            "cls": 0.01,
        },
    )
    assert rum_resp.status_code == 202

    js_error = client.post(
        "/api/rum/collect",
        json={
            "page": "/inbox",
            "source": "rum",
            "js_error": {"type": "TypeError", "message": "boom"},
        },
    )
    assert js_error.status_code == 202

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    body = metrics.text
    assert "http_requests_total" in body
    assert "db_query_duration_seconds" in body
    assert "webmail_rum_lcp_seconds" in body
    assert "webmail_messages_sent_total" in body


def test_html_forms_csrf_and_message_lifecycle(client: TestClient) -> None:
    assert login(client).status_code == 302

    compose = client.get("/compose")
    assert compose.status_code == 200
    csrf = extract_csrf(compose.text)

    rejected = client.post(
        "/messages/send",
        data={
            "recipient": "bob@webmail.local",
            "subject": "No CSRF",
            "body": "Should fail",
            "csrf_token": "0" * 64,
        },
    )
    assert rejected.status_code == 403

    sent = client.post(
        "/messages/send",
        data={
            "recipient": "bob@webmail.local",
            "subject": "CSRF Protected Message",
            "body": "Sent from the HTML compose form.",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert sent.status_code == 302
    assert sent.headers["location"] == "/sent"

    inbox_api = client.get("/api/messages?folder=inbox").json()
    target = next(
        m
        for m in inbox_api["messages"]
        if m["subject"] == "Welcome to Integrated Webmail DevSecOps"
    )

    detail = client.get(f"/messages/{target['id']}")
    assert detail.status_code == 200
    assert "Welcome to Integrated Webmail DevSecOps" in detail.text
    detail_csrf = extract_csrf(detail.text)

    deleted = client.post(
        f"/messages/{target['id']}/delete",
        data={"csrf_token": detail_csrf},
        follow_redirects=False,
    )
    assert deleted.status_code == 302
    assert deleted.headers["location"] == "/inbox"

    trash = client.get("/api/messages?folder=trash").json()
    assert any(m["id"] == target["id"] for m in trash["messages"])

    restored = client.post(
        f"/messages/{target['id']}/restore",
        data={"csrf_token": detail_csrf},
        follow_redirects=False,
    )
    assert restored.status_code == 302
    assert restored.headers["location"] == "/trash"

    logout = client.post("/logout", data={"csrf_token": detail_csrf}, follow_redirects=False)
    assert logout.status_code == 302
    assert logout.headers["location"] == "/login"


def test_login_rate_limiting_locks_out_bruteforce(client: TestClient) -> None:
    # The default limiter allows 10 failures; trigger a lockout and verify 429.
    for _ in range(10):
        resp = login(client, password="wrong-password")
        assert resp.status_code == 401

    blocked = login(client, password="WebmailTest!2026")
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0
    assert "Too many failed sign-in attempts" in blocked.text

    # A different account is not affected by the first account's lockout.
    other = login(client, email="bob@webmail.local", password="WebmailTest!2026")
    assert other.status_code == 302

    metrics = client.get("/metrics").text
    assert "webmail_login_rate_limited_total 1.0" in metrics
    assert 'webmail_auth_attempts_total{result="rate_limited"}' in metrics


def test_chaos_availability_toggle_requires_token(client: TestClient) -> None:
    denied = client.post("/api/chaos/availability?down=true")
    assert denied.status_code == 403

    down = client.post(
        "/api/chaos/availability?down=true",
        headers={"X-Chaos-Token": "test-chaos-token"},
    )
    assert down.status_code == 200
    assert client.get("/health").status_code == 503

    slow_denied = client.get("/api/debug/slow?delay_ms=10")
    assert slow_denied.status_code == 403
    slow = client.get(
        "/api/debug/slow?delay_ms=10",
        headers={"X-Chaos-Token": "test-chaos-token"},
    )
    assert slow.status_code == 200
    assert slow.json() == {"delayed_ms": 10, "status": "ok"}

    up = client.post(
        "/api/chaos/availability?down=false",
        headers={"X-Chaos-Token": "test-chaos-token"},
    )
    assert up.status_code == 200
    assert client.get("/health").status_code == 200


def test_chaos_endpoints_hidden_when_disabled(tmp_path: Path) -> None:
    app = create_app(build_settings(tmp_path, enable_chaos_endpoints=False))
    with TestClient(app) as disabled_client:
        resp = disabled_client.post(
            "/api/chaos/availability?down=true",
            headers={"X-Chaos-Token": "test-chaos-token"},
        )
        assert resp.status_code == 404
