import time

from database import get_db
from adaptive_auth import generate_device_token, get_device_id


TRUST_DURATION = 7 * 24 * 60 * 60


def init_trusted_devices():
    conn = get_db()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS trusted_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                device_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                UNIQUE(username, device_hash)
            )
        """)

        conn.commit()
    finally:
        conn.close()


def trust_device(username):
    token = generate_device_token()
    device_hash = get_device_id(token)

    now = int(time.time())
    expires_at = now + TRUST_DURATION

    conn = get_db()

    try:
        conn.execute("""
            INSERT INTO trusted_devices (
                username,
                device_hash,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            username,
            device_hash,
            now,
            expires_at
        ))

        conn.commit()
        return token

    finally:
        conn.close()


def is_trusted_device(username, token):
    if not token:
        return False

    device_hash = get_device_id(token)
    now = int(time.time())

    conn = get_db()

    try:
        device = conn.execute("""
            SELECT id
            FROM trusted_devices
            WHERE username = ?
            AND device_hash = ?
            AND expires_at > ?
        """, (
            username,
            device_hash,
            now
        )).fetchone()

        return device is not None

    finally:
        conn.close()


def revoke_device(username, token):
    if not token:
        return

    conn = get_db()

    try:
        conn.execute("""
            DELETE FROM trusted_devices
            WHERE username = ?
            AND device_hash = ?
        """, (
            username,
            get_device_id(token)
        ))

        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_trusted_devices()
    print("Trusted device database initialized successfully!")
