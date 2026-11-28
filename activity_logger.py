import json
from database import get_db


def init_activity_db():
    conn = get_db()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                device_id TEXT NOT NULL,
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'LOW',
                outcome TEXT NOT NULL,
                reasons TEXT DEFAULT '[]',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_login_activity
            ON login_activity(username, created_at)
        """)

        conn.commit()
    finally:
        conn.close()


def log_activity(
    username,
    ip_address,
    device_id,
    outcome,
    risk_score=0,
    risk_level="LOW",
    reasons=None
):
    conn = get_db()

    try:
        conn.execute("""
            INSERT INTO login_activity (
                username,
                ip_address,
                device_id,
                outcome,
                risk_score,
                risk_level,
                reasons
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            username,
            ip_address,
            device_id,
            outcome,
            risk_score,
            risk_level,
            json.dumps(reasons or [])
        ))

        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_activity_db()
    print("Login activity database initialized successfully!")
