import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database

from password_limiter import (
    init_password_limiter,
    check_password_lockout,
    record_password_failure,
    reset_password_attempts
)


class TestPasswordLimiter(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.original_db = database.DB_NAME
        database.DB_NAME = Path(self.folder.name) / "test.db"
        init_password_limiter()
        self.username = "synthetic_test_user"

    def tearDown(self):
        database.DB_NAME = self.original_db
        self.folder.cleanup()

    def test_lockout_threshold(self):
        with patch("password_limiter.time.time", return_value=1000):
            for attempt in range(4):
                self.assertFalse(record_password_failure(self.username))

            self.assertTrue(record_password_failure(self.username))
            self.assertEqual(
                check_password_lockout(self.username),
                (True, 60)
            )

    def test_lockout_expiration(self):
        with patch("password_limiter.time.time", return_value=1000):
            for attempt in range(5):
                record_password_failure(self.username)

        with patch("password_limiter.time.time", return_value=1030):
            self.assertEqual(
                check_password_lockout(self.username),
                (True, 30)
            )

        with patch("password_limiter.time.time", return_value=1061):
            self.assertEqual(
                check_password_lockout(self.username),
                (False, 0)
            )
            self.assertFalse(record_password_failure(self.username))

    def test_counter_reset(self):
        for attempt in range(4):
            record_password_failure(self.username)

        reset_password_attempts(self.username)

        for attempt in range(4):
            self.assertFalse(record_password_failure(self.username))


if __name__ == "__main__":
    unittest.main()
