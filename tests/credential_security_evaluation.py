import sqlite3
from unittest.mock import patch
import password_limiter as limiter

db = sqlite3.connect(":memory:")
db.row_factory = sqlite3.Row

class TestConnection:
    def __getattr__(self, name):
        return getattr(db, name)

    def close(self):
        pass

with patch.object(
    limiter, "get_db",
    side_effect=TestConnection
):
    limiter.init_password_limiter()

    rejected = 0
    blocked = 0

    print("=== CREDENTIAL SECURITY EVALUATION ===")

    for account in ("Synthetic01", "Synthetic02"):
        for attempt in range(1, 7):
            locked, _ = limiter.check_password_lockout(account)

            if locked or limiter.record_password_failure(account):
                blocked += 1
            else:
                rejected += 1

    print("Total simulated failures:", rejected + blocked)
    print("Below lockout threshold:", rejected)
    print("Rate limited:", blocked)

    assert rejected == 8
    assert blocked == 4

    print("Rate limiting evaluation: PASS")

db.close()
