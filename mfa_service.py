
import time
import pyotp

from database import get_db
from mfa import generate_secret, verify_otp
from secret_manager import encrypt_secret, decrypt_secret


def get_mfa_status(username):
    conn = get_db()

    try:
        user = conn.execute(
            "SELECT mfa_enabled FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        return bool(user and user["mfa_enabled"])

    finally:
        conn.close()


def prepare_mfa(username):
    conn = get_db()

    try:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            "SELECT mfa_secret, mfa_enabled FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if not user or user["mfa_enabled"]:
            return None

        if user["mfa_secret"]:
            return decrypt_secret(user["mfa_secret"])

        secret = generate_secret()

        conn.execute(
            "UPDATE users SET mfa_secret = ? WHERE username = ?",
            (encrypt_secret(secret), username)
        )

        conn.commit()

        return secret

    finally:
        conn.close()


def validate_mfa(username, code, activate=False):
    conn = get_db()

    try:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if not user or not user["mfa_secret"]:
            return False, "MFA is not configured."

        if activate == bool(user["mfa_enabled"]):
            return False, "Invalid MFA operation."

        now = int(time.time())
        step = now // 30

        if user["mfa_locked_until"] > now:
            return False, "Too many attempts. Try again later."

        secret = decrypt_secret(user["mfa_secret"])

        valid = (
            verify_otp(secret, code)
            and step == int(time.time()) // 30
            and step > user["last_otp_step"]
        )

        if not valid:
            attempts = user["mfa_failed_attempts"] + 1
            locked_until = 0

            if attempts >= 5:
                locked_until = now + 60
                attempts = 0

            conn.execute("""
                UPDATE users
                SET mfa_failed_attempts = ?,
                    mfa_locked_until = ?
                WHERE username = ?
            """, (attempts, locked_until, username))

            conn.commit()

            return False, "Invalid or expired verification code."

        conn.execute("""
            UPDATE users
            SET mfa_enabled = 1,
                last_otp_step = ?,
                mfa_failed_attempts = 0,
                mfa_locked_until = 0
            WHERE username = ?
        """, (step, username))

        conn.commit()

        return True, "MFA verification successful."

    finally:
        conn.close()
