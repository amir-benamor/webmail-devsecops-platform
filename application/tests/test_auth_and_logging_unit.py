import json
import logging
import sys
import unittest
from pathlib import Path

WEBMAIL_DIR = Path(__file__).resolve().parents[1] / "webmail"
if str(WEBMAIL_DIR) not in sys.path:
    sys.path.insert(0, str(WEBMAIL_DIR))

from app.auth import (
    create_session_token,
    generate_csrf_token,
    hash_password,
    verify_csrf_token,
    verify_password,
    verify_session_token,
)
from app.logging_utils import JsonTraceFormatter


class AuthAndLoggingUnitTests(unittest.TestCase):
    def test_password_hashing_and_verification(self) -> None:
        hashed = hash_password("WebmailTest!2026")
        self.assertTrue(hashed.startswith("pbkdf2_sha256$"))
        self.assertTrue(verify_password("WebmailTest!2026", hashed))
        self.assertFalse(verify_password("wrong-password", hashed))
        self.assertFalse(verify_password("WebmailTest!2026", "malformed-hash"))

    def test_session_token_roundtrip_and_tamper_rejection(self) -> None:
        secret = "unit-test-secret-key-0123456789"
        token = create_session_token(
            user_id=7,
            email="alice@webmail.local",
            display_name="Alice Mercer",
            secret_key=secret,
            ttl_seconds=300,
        )
        user = verify_session_token(token, secret)
        self.assertIsNotNone(user)
        assert user is not None
        self.assertEqual(user.user_id, 7)
        self.assertEqual(user.email, "alice@webmail.local")

        tampered = token[:-4] + "dead"
        self.assertIsNone(verify_session_token(tampered, secret))
        self.assertIsNone(verify_session_token(token, "wrong-secret"))

    def test_csrf_token_binding(self) -> None:
        secret = "unit-test-secret-key-0123456789"
        csrf = generate_csrf_token("sess-abc", secret)
        self.assertTrue(verify_csrf_token("sess-abc", csrf, secret))
        self.assertFalse(verify_csrf_token("sess-xyz", csrf, secret))

    def test_json_logger_redacts_sensitive_fields(self) -> None:
        formatter = JsonTraceFormatter(service_name="webmail-test")
        record = logging.LogRecord(
            name="webmail.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="User login event",
            args=(),
            exc_info=None,
        )
        record.extra_fields = {
            "email": "alice@webmail.local",
            "password": "super-secret-value",
            "api_token": "tok-12345",
        }
        rendered = json.loads(formatter.format(record))
        self.assertEqual(rendered["service"], "webmail-test")
        self.assertEqual(rendered["email"], "alice@webmail.local")
        self.assertEqual(rendered["password"], "[REDACTED]")
        self.assertEqual(rendered["api_token"], "[REDACTED]")
        self.assertEqual(len(rendered["trace_id"]), 32)


if __name__ == "__main__":
    unittest.main()
