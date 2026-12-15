import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Application configuration loaded from environment variables."""

    env: str
    host: str
    port: int
    secret_key: str
    session_ttl_seconds: int
    log_level: str
    log_file: str
    db_backend: str
    sqlite_path: str
    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_user: str
    postgres_password: str
    smtp_host: str
    smtp_port: int
    smtp_from_domain: str
    otel_service_name: str
    otel_exporter_endpoint: str
    enable_chaos_endpoints: bool
    chaos_token: str
    seed_demo_data: bool
    demo_user_password: str
    app_version: str = "1.1.0"
    login_max_attempts: int = 10
    login_window_seconds: int = 300
    login_lockout_seconds: int = 300

    @property
    def postgres_dsn(self) -> str:
        return (
            f"host={self.postgres_host} port={self.postgres_port} "
            f"dbname={self.postgres_db} user={self.postgres_user} "
            f"password={self.postgres_password}"
        )


def load_settings() -> Settings:
    """Load runtime configuration with safe defaults for local test environments."""
    return Settings(
        env=os.getenv("WEBMAIL_ENV", "development"),
        host=os.getenv("WEBMAIL_HOST", "0.0.0.0"),
        port=int(os.getenv("WEBMAIL_PORT", "8000")),
        secret_key=os.getenv("WEBMAIL_SECRET_KEY", "dev-only-change-in-env-0123456789abcdef"),
        session_ttl_seconds=int(os.getenv("WEBMAIL_SESSION_TTL_SECONDS", "3600")),
        log_level=os.getenv("WEBMAIL_LOG_LEVEL", "INFO").upper(),
        log_file=os.getenv("WEBMAIL_LOG_FILE", ""),
        db_backend=os.getenv("WEBMAIL_DB_BACKEND", "postgres").lower(),
        sqlite_path=os.getenv("WEBMAIL_SQLITE_PATH", ":memory:"),
        postgres_host=os.getenv("POSTGRES_HOST", "postgres"),
        postgres_port=int(os.getenv("POSTGRES_PORT", "5432")),
        postgres_db=os.getenv("POSTGRES_DB", "webmail"),
        postgres_user=os.getenv("POSTGRES_USER", "webmail_app"),
        postgres_password=os.getenv("POSTGRES_PASSWORD", "webmail_dev_pass"),
        smtp_host=os.getenv("SMTP_HOST", "mailpit"),
        smtp_port=int(os.getenv("SMTP_PORT", "1025")),
        smtp_from_domain=os.getenv("SMTP_FROM_DOMAIN", "webmail.local"),
        otel_service_name=os.getenv("OTEL_SERVICE_NAME", "webmail-app"),
        # Tracing is opt-in: Compose sets the collector endpoint explicitly, while
        # local runs and tests default to no exporter to avoid noisy export retries.
        otel_exporter_endpoint=os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
        enable_chaos_endpoints=(
            os.getenv("WEBMAIL_ENABLE_CHAOS_ENDPOINTS", "false").lower() == "true"
        ),
        chaos_token=os.getenv("WEBMAIL_CHAOS_TOKEN", "local-chaos-test-token"),
        seed_demo_data=os.getenv("WEBMAIL_SEED_DEMO_DATA", "true").lower() == "true",
        demo_user_password=os.getenv("DEMO_USER_PASSWORD", "WebmailTest!2026"),
        app_version=os.getenv("APP_VERSION", "1.1.0"),
        login_max_attempts=int(os.getenv("WEBMAIL_LOGIN_MAX_ATTEMPTS", "10")),
        login_window_seconds=int(os.getenv("WEBMAIL_LOGIN_WINDOW_SECONDS", "300")),
        login_lockout_seconds=int(os.getenv("WEBMAIL_LOGIN_LOCKOUT_SECONDS", "300")),
    )
