
import sqlite3
from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash
from database import get_db


def register_user(username, password):

    username = username.strip()

    if not 3 <= len(username) <= 30:
        return False, "Username must be 3-30 characters."

    if not 15 <= len(password) <= 128:
        return False, "Password must be 15-128 characters."

    password_hash = generate_password_hash(password)

    conn = get_db()

    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash)
        )

        conn.commit()

        return True, "Account created successfully!"

    except sqlite3.IntegrityError:
        return False, "Username already exists."

    finally:
        conn.close()


def verify_user(username, password):

    conn = get_db()

    try:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):
            return True

        return False

    finally:
        conn.close()
