import time
from database import get_db

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


def init_password_limiter():
    conn = get_db()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS password_attempts (
                username TEXT PRIMARY KEY,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0
            )
        """)
        conn.commit()
    finally:
        conn.close()


def check_password_lockout(username):
    conn = get_db()

    try:
        row = conn.execute("""
            SELECT locked_until
            FROM password_attempts
            WHERE username = ?
        """, (username,)).fetchone()

        if row:
            remaining = row["locked_until"] - int(time.time())

            if remaining > 0:
                return True, remaining

        return False, 0

    finally:
        conn.close()


def record_password_failure(username):
    conn = get_db()

    try:
        conn.execute("BEGIN IMMEDIATE")
        now = int(time.time())

        row = conn.execute("""
            SELECT failed_attempts, locked_until
            FROM password_attempts
            WHERE username = ?
        """, (username,)).fetchone()

        if row and row["locked_until"] > now:
            conn.commit()
            return True

        attempts = 1

        if row and row["locked_until"] == 0:
            attempts = row["failed_attempts"] + 1

        locked_until = 0

        if attempts >= MAX_FAILED_ATTEMPTS:
            locked_until = now + LOCKOUT_SECONDS

        conn.execute("""
            INSERT INTO password_attempts
            (username, failed_attempts, locked_until)
            VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                failed_attempts = excluded.failed_attempts,
                locked_until = excluded.locked_until
        """, (username, attempts, locked_until))

        conn.commit()

        return locked_until > now

    finally:
        conn.close()


def reset_password_attempts(username):
    conn = get_db()

    try:
        conn.execute("""
            DELETE FROM password_attempts
            WHERE username = ?
        """, (username,))

        conn.commit()

    finally:
        conn.close()
