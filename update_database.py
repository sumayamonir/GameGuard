
from database import get_db


def update_database():

    conn = get_db()

    try:
        columns = [
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)")
        ]

        new_columns = {
            "mfa_secret": "TEXT",
            "mfa_enabled": "INTEGER NOT NULL DEFAULT 0",
            "last_otp_step": "INTEGER DEFAULT -1",
            "mfa_failed_attempts": "INTEGER NOT NULL DEFAULT 0",
            "mfa_locked_until": "INTEGER NOT NULL DEFAULT 0"
        }

        for name, definition in new_columns.items():

            if name not in columns:
                conn.execute(
                    f"ALTER TABLE users ADD COLUMN {name} {definition}"
                )
                print(f"Added column: {name}")

        conn.commit()

        print("MFA database upgrade successful!")

    finally:
        conn.close()


if __name__ == "__main__":
    update_database()
