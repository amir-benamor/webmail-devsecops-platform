import sys
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

WEBMAIL_DIR = Path(__file__).resolve().parents[1] / "webmail"
if str(WEBMAIL_DIR) not in sys.path:
    sys.path.insert(0, str(WEBMAIL_DIR))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "webmail_test.sqlite3"
    settings = Settings(
        env="testing",
        host="127.0.0.1",
        port=8000,
        secret_key="integration-test-secret-0123456789abcdef",
        session_ttl_seconds=3600,
        log_level="WARNING",
        log_file="",
        db_backend="sqlite",
        sqlite_path=str(db_file),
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
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


def test_health_and_security_headers(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_login_mailbox_send_and_metrics(client: TestClient) -> None:
    unauth = client.get("/api/messages")
    assert unauth.status_code == 401

    bad_login = client.post(
        "/login",
        data={"email": "alice@webmail.local", "password": "wrong"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 401

    login = client.post(
        "/login",
        data={"email": "alice@webmail.local", "password": "WebmailTest!2026"},
        follow_redirects=False,
    )
    assert login.status_code == 302
    assert login.headers["location"] == "/inbox"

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

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    body = metrics.text
    assert "http_requests_total" in body
    assert "db_query_duration_seconds" in body
    assert "webmail_rum_lcp_seconds" in body


def test_chaos_availability_toggle_requires_token(client: TestClient) -> None:
    denied = client.post("/api/chaos/availability?down=true")
    assert denied.status_code == 403

    down = client.post(
        "/api/chaos/availability?down=true",
        headers={"X-Chaos-Token": "test-chaos-token"},
    )
    assert down.status_code == 200
    assert client.get("/health").status_code == 503

    up = client.post(
        "/api/chaos/availability?down=false",
        headers={"X-Chaos-Token": "test-chaos-token"},
    )
    assert up.status_code == 200
    assert client.get("/health").status_code == 200
