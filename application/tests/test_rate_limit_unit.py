import sys
import unittest
from pathlib import Path

WEBMAIL_DIR = Path(__file__).resolve().parents[1] / "webmail"
if str(WEBMAIL_DIR) not in sys.path:
    sys.path.insert(0, str(WEBMAIL_DIR))

from app.rate_limit import LoginRateLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class LoginRateLimiterUnitTests(unittest.TestCase):
    def test_locks_after_threshold_and_unlocks_after_lockout(self) -> None:
        clock = FakeClock()
        limiter = LoginRateLimiter(
            max_attempts=3, window_seconds=60, lockout_seconds=30, clock=clock
        )
        key = ("10.0.0.1", "alice@webmail.local")

        self.assertEqual(limiter.retry_after(key), 0)
        limiter.record_failure(key)
        limiter.record_failure(key)
        self.assertEqual(limiter.retry_after(key), 0)

        limiter.record_failure(key)
        self.assertEqual(limiter.retry_after(key), 30)

        clock.advance(12)
        self.assertEqual(limiter.retry_after(key), 18)

        clock.advance(18)
        self.assertEqual(limiter.retry_after(key), 0)

        # Window is clean after lockout expiry.
        limiter.record_failure(key)
        self.assertEqual(limiter.retry_after(key), 0)

    def test_failures_outside_window_do_not_accumulate(self) -> None:
        clock = FakeClock()
        limiter = LoginRateLimiter(
            max_attempts=2, window_seconds=60, lockout_seconds=30, clock=clock
        )
        key = ("10.0.0.2", "bob@webmail.local")

        limiter.record_failure(key)
        clock.advance(61)
        limiter.record_failure(key)
        self.assertEqual(limiter.retry_after(key), 0)

    def test_reset_clears_history_and_keys_are_independent(self) -> None:
        clock = FakeClock()
        limiter = LoginRateLimiter(
            max_attempts=2, window_seconds=60, lockout_seconds=30, clock=clock
        )
        alice = ("10.0.0.3", "alice@webmail.local")
        bob = ("10.0.0.3", "bob@webmail.local")

        limiter.record_failure(alice)
        limiter.reset(alice)
        limiter.record_failure(alice)
        self.assertEqual(limiter.retry_after(alice), 0)

        limiter.record_failure(bob)
        limiter.record_failure(bob)
        self.assertEqual(limiter.retry_after(bob), 30)
        self.assertEqual(limiter.retry_after(alice), 0)


if __name__ == "__main__":
    unittest.main()
