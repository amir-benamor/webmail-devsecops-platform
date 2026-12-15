import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - optional in sqlite-only unit tests
    psycopg = None
    dict_row = None

from .auth import hash_password
from .config import Settings
from .telemetry import DB_QUERIES_TOTAL, DB_QUERY_DURATION_SECONDS, traced_span

DEMO_USERS = [
    ("alice@webmail.local", "Alice Mercer"),
    ("bob@webmail.local", "Bob Vance"),
    ("charlie@webmail.local", "Charlie Kim"),
    ("loadtest@webmail.local", "Load Test Account"),
]


class MailRepository:
    """Database repository supporting PostgreSQL (runtime) and SQLite (tests)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.is_sqlite = settings.db_backend == "sqlite"
        self._sqlite_conn: sqlite3.Connection | None = None
        if self.is_sqlite:
            self._sqlite_conn = sqlite3.connect(settings.sqlite_path, check_same_thread=False)
            self._sqlite_conn.row_factory = sqlite3.Row

    def _sql(self, query: str) -> str:
        return query.replace("%s", "?") if self.is_sqlite else query

    @contextmanager
    def _connection(self) -> Iterator[Any]:
        if self.is_sqlite:
            assert self._sqlite_conn is not None
            yield self._sqlite_conn
            return
        if psycopg is None:
            raise RuntimeError("psycopg is required when WEBMAIL_DB_BACKEND=postgres")
        with psycopg.connect(
            self.settings.postgres_dsn, row_factory=dict_row, connect_timeout=5
        ) as conn:
            yield conn

    def _execute(
        self,
        operation: str,
        table: str,
        query: str,
        params: tuple[Any, ...] = (),
        fetch: str = "none",
    ) -> Any:
        start = time.perf_counter()
        status = "ok"
        sql = self._sql(query)
        with traced_span(
            f"db.{operation}",
            {"db.system": "sqlite" if self.is_sqlite else "postgresql", "db.table": table},
        ):
            try:
                with self._connection() as conn:
                    cur = conn.cursor()
                    cur.execute(sql, params)
                    result: Any = None
                    if fetch == "one":
                        row = cur.fetchone()
                        result = dict(row) if row is not None else None
                    elif fetch == "all":
                        rows = cur.fetchall()
                        result = [dict(r) for r in rows]
                    elif fetch == "lastrowid":
                        if self.is_sqlite:
                            result = cur.lastrowid
                        else:
                            row = cur.fetchone()
                            result = dict(row)["id"] if row else None
                    conn.commit()
                    return result
            except Exception:
                status = "error"
                raise
            finally:
                elapsed = time.perf_counter() - start
                DB_QUERY_DURATION_SECONDS.labels(operation=operation, table=table).observe(elapsed)
                DB_QUERIES_TOTAL.labels(operation=operation, table=table, status=status).inc()

    def ping(self) -> bool:
        """Check database connectivity."""
        row = self._execute("ping", "system", "SELECT 1 AS ok", fetch="one")
        return bool(row and row.get("ok") == 1)

    def init_schema(self) -> None:
        """Create required tables and indexes if they do not exist."""
        if self.is_sqlite:
            users_ddl = """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
            messages_ddl = """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_email TEXT NOT NULL,
                sender_email TEXT NOT NULL,
                recipient_email TEXT NOT NULL,
                folder TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        else:
            users_ddl = """
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                email VARCHAR(255) UNIQUE NOT NULL,
                display_name VARCHAR(255) NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL
            )
            """
            messages_ddl = """
            CREATE TABLE IF NOT EXISTS messages (
                id SERIAL PRIMARY KEY,
                owner_email VARCHAR(255) NOT NULL,
                sender_email VARCHAR(255) NOT NULL,
                recipient_email VARCHAR(255) NOT NULL,
                folder VARCHAR(32) NOT NULL,
                subject VARCHAR(500) NOT NULL,
                body TEXT NOT NULL,
                is_read BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL
            )
            """
        self._execute("ddl", "users", users_ddl)
        self._execute("ddl", "messages", messages_ddl)
        self._execute(
            "ddl",
            "messages",
            "CREATE INDEX IF NOT EXISTS idx_messages_owner_folder ON messages (owner_email, folder)",
        )
        if self.settings.seed_demo_data:
            self.seed_demo_users_and_messages()

    def seed_demo_users_and_messages(self) -> None:
        """Populate deterministic isolated test accounts and sample messages."""
        existing = self._execute(
            "select", "users", "SELECT COUNT(*) AS cnt FROM users", fetch="one"
        )
        if existing and int(existing["cnt"]) > 0:
            return

        now = datetime.now(UTC).isoformat()
        pw_hash = hash_password(self.settings.demo_user_password)
        for email, display_name in DEMO_USERS:
            self._execute(
                "insert",
                "users",
                "INSERT INTO users (email, display_name, password_hash, created_at) VALUES (%s, %s, %s, %s)",
                (email, display_name, pw_hash, now),
            )

        starter_messages = [
            (
                "alice@webmail.local",
                "bob@webmail.local",
                "alice@webmail.local",
                "inbox",
                "Welcome to Integrated Webmail DevSecOps",
                "Hi Alice,\n\nYour Webmail environment is connected to Prometheus, Loki, Tempo, and Mailpit.\n\nBest,\nBob",
                False,
            ),
            (
                "alice@webmail.local",
                "charlie@webmail.local",
                "alice@webmail.local",
                "inbox",
                "Q4 Security Gate Review",
                "All SAST, SCA, secret scanning, and DAST gates are configured in policy.yml.",
                True,
            ),
            (
                "alice@webmail.local",
                "alice@webmail.local",
                "bob@webmail.local",
                "sent",
                "Re: Deployment Readiness",
                "Confirmed: OpenTelemetry tracing and RUM metrics are live.",
                True,
            ),
            (
                "alice@webmail.local",
                "alice@webmail.local",
                "charlie@webmail.local",
                "drafts",
                "Draft: Incident Runbook Notes",
                "Remember to correlate trace_id in Loki logs when investigating P95 latency spikes.",
                True,
            ),
            (
                "bob@webmail.local",
                "alice@webmail.local",
                "bob@webmail.local",
                "inbox",
                "Load Test Baseline Window",
                "Scheduled k6 load profile execution against the staging Webmail container.",
                False,
            ),
            (
                "loadtest@webmail.local",
                "alice@webmail.local",
                "loadtest@webmail.local",
                "inbox",
                "Synthetic Performance Fixture",
                "This fixture message supports automated k6 mailbox read and search scenarios.",
                False,
            ),
        ]
        for owner, sender, recipient, folder, subject, body, is_read in starter_messages:
            read_val = (1 if is_read else 0) if self.is_sqlite else is_read
            self._execute(
                "insert",
                "messages",
                (
                    "INSERT INTO messages "
                    "(owner_email, sender_email, recipient_email, folder, subject, body, is_read, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
                ),
                (owner, sender, recipient, folder, subject, body, read_val, now),
            )

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        return self._execute(
            "select",
            "users",
            "SELECT id, email, display_name, password_hash, created_at FROM users WHERE email = %s",
            (email.strip().lower(),),
            fetch="one",
        )

    def list_messages(
        self, owner_email: str, folder: str = "inbox", search: str = ""
    ) -> list[dict[str, Any]]:
        if search.strip():
            like = f"%{search.strip()}%"
            return self._execute(
                "select",
                "messages",
                (
                    "SELECT id, owner_email, sender_email, recipient_email, folder, subject, body, is_read, created_at "
                    "FROM messages WHERE owner_email = %s AND folder = %s "
                    "AND (subject LIKE %s OR body LIKE %s OR sender_email LIKE %s) "
                    "ORDER BY id DESC LIMIT 100"
                ),
                (owner_email, folder, like, like, like),
                fetch="all",
            )
        return self._execute(
            "select",
            "messages",
            (
                "SELECT id, owner_email, sender_email, recipient_email, folder, subject, body, is_read, created_at "
                "FROM messages WHERE owner_email = %s AND folder = %s ORDER BY id DESC LIMIT 100"
            ),
            (owner_email, folder),
            fetch="all",
        )

    def count_unread(self, owner_email: str) -> int:
        val = 0 if self.is_sqlite else False
        row = self._execute(
            "select",
            "messages",
            "SELECT COUNT(*) AS cnt FROM messages WHERE owner_email = %s AND folder = 'inbox' AND is_read = %s",
            (owner_email, val),
            fetch="one",
        )
        return int(row["cnt"]) if row else 0

    def get_message(self, owner_email: str, message_id: int) -> dict[str, Any] | None:
        return self._execute(
            "select",
            "messages",
            (
                "SELECT id, owner_email, sender_email, recipient_email, folder, subject, body, is_read, created_at "
                "FROM messages WHERE id = %s AND owner_email = %s"
            ),
            (message_id, owner_email),
            fetch="one",
        )

    def mark_read(self, owner_email: str, message_id: int, is_read: bool = True) -> None:
        val = (1 if is_read else 0) if self.is_sqlite else is_read
        self._execute(
            "update",
            "messages",
            "UPDATE messages SET is_read = %s WHERE id = %s AND owner_email = %s",
            (val, message_id, owner_email),
        )

    def move_folder(self, owner_email: str, message_id: int, folder: str) -> None:
        self._execute(
            "update",
            "messages",
            "UPDATE messages SET folder = %s WHERE id = %s AND owner_email = %s",
            (folder, message_id, owner_email),
        )

    def store_sent_and_inbox(
        self, sender_email: str, recipient_email: str, subject: str, body: str
    ) -> int:
        now = datetime.now(UTC).isoformat()
        read_true = 1 if self.is_sqlite else True
        read_false = 0 if self.is_sqlite else False

        insert_sql = (
            "INSERT INTO messages "
            "(owner_email, sender_email, recipient_email, folder, subject, body, is_read, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        )
        if not self.is_sqlite:
            insert_sql += " RETURNING id"

        sent_id = self._execute(
            "insert",
            "messages",
            insert_sql,
            (sender_email, sender_email, recipient_email, "sent", subject, body, read_true, now),
            fetch="lastrowid",
        )
        self._execute(
            "insert",
            "messages",
            insert_sql,
            (
                recipient_email,
                sender_email,
                recipient_email,
                "inbox",
                subject,
                body,
                read_false,
                now,
            ),
            fetch="lastrowid",
        )
        return int(sent_id or 0)
