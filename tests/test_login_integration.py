import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database
import app as gameguard


class TestLoginIntegration(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.original_db = database.DB_NAME
        database.DB_NAME = Path(
            self.folder.name
        ) / "integration.db"

        gameguard.init_db()
        gameguard.update_database()
        gameguard.init_activity_db()
        gameguard.init_trusted_devices()
        gameguard.init_password_limiter()

        self.client = gameguard.app.test_client()

    def tearDown(self):
        database.DB_NAME = self.original_db
        self.folder.cleanup()

    def test_unauthorized_dashboard(self):
        response = self.client.get(
            "/player",
            base_url="https://localhost"
        )

        self.assertEqual(response.status_code, 302)
        print("\nUnauthorized dashboard: BLOCKED")

    def test_locked_account(self):
        with patch.object(
            gameguard,
            "check_password_lockout",
            return_value=(True, 60)
        ):
            with self.client.session_transaction() as session:
                session["csrf_token"] = "integration-test"

            response = self.client.post(
                "/login",
                base_url="https://localhost",
                data={
                    "username": "SyntheticUser",
                    "password": "SyntheticPassword",
                    "csrf_token": "integration-test"
                }
            )

            self.assertEqual(response.status_code, 429)
            print("\nLocked account: HTTP 429")


if __name__ == "__main__":
    unittest.main(verbosity=2)
