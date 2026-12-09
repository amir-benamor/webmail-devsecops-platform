import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Optional


PBKDF2_ITERATIONS = 200_000


@dataclass(frozen=True)
class SessionUser:
    user_id: int
    email: str
    display_name: str
    issued_at: int
    expires_at: int


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt_hex = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_hex}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-SHA256 hash."""
    try:
        scheme, iter_str, salt_hex, expected_digest = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
    except ValueError:
        return False

    computed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(computed, expected_digest)


def create_session_token(
    user_id: int,
    email: str,
    display_name: str,
    secret_key: str,
    ttl_seconds: int = 3600,
) -> str:
    """Create an HMAC-SHA256 signed session token."""
    now = int(time.time())
    payload = {
        "uid": user_id,
        "email": email,
        "name": display_name,
        "iat": now,
        "exp": now + ttl_seconds,
        "nonce": secrets.token_hex(8),
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(
        secret_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{encoded}.{sig}"


def verify_session_token(token: str, secret_key: str) -> Optional[SessionUser]:
    """Validate an HMAC-SHA256 session token and enforce expiration."""
    if not token or "." not in token:
        return None
    try:
        encoded, sig = token.rsplit(".", 1)
    except ValueError:
        return None

    expected_sig = hmac.new(
        secret_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None

    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8"))
        now = int(time.time())
        if int(payload["exp"]) < now:
            return None
        return SessionUser(
            user_id=int(payload["uid"]),
            email=str(payload["email"]),
            display_name=str(payload["name"]),
            issued_at=int(payload["iat"]),
            expires_at=int(payload["exp"]),
        )
    except (ValueError, KeyError, TypeError):
        return None


def generate_csrf_token(session_token: str, secret_key: str) -> str:
    """Derive a deterministic CSRF token bound to the current session token."""
    return hmac.new(
        secret_key.encode("utf-8"),
        f"csrf:{session_token}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(session_token: str, csrf_token: str, secret_key: str) -> bool:
    """Validate a submitted CSRF token against the active session token."""
    if not session_token or not csrf_token:
        return False
    expected = generate_csrf_token(session_token, secret_key)
    return hmac.compare_digest(csrf_token, expected)
