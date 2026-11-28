from datetime import datetime
from database import get_db
from risk_engine import calculate_risk


def detect_suspicious_login(username, ip_address, device_id):
    conn = get_db()

    try:
        last_login = conn.execute("""
            SELECT ip_address, device_id
            FROM login_activity
            WHERE username = ?
            AND outcome = 'SUCCESS'
            ORDER BY id DESC
            LIMIT 1
        """, (username,)).fetchone()

        known_device = conn.execute("""
            SELECT id FROM login_activity
            WHERE username = ?
            AND device_id = ?
            AND outcome = 'SUCCESS'
            LIMIT 1
        """, (username, device_id)).fetchone()

        failed_attempts = conn.execute("""
            SELECT COUNT(*) AS total
            FROM login_activity
            WHERE username = ?
            AND outcome = 'FAILED'
            AND created_at >= datetime('now', '-15 minutes')
        """, (username,)).fetchone()["total"]

        first_login = last_login is None
        unknown_device = known_device is None

        changed_ip = (
            last_login is not None
            and last_login["ip_address"] != ip_address
        )

        current_hour = datetime.now().hour
        unusual_time = 0 <= current_hour < 5

        result = calculate_risk(
            unknown_device=unknown_device,
            changed_ip=changed_ip,
            failed_attempts=failed_attempts,
            unusual_time=unusual_time
        )

        result["first_login"] = first_login
        result["failed_attempts"] = failed_attempts

        if first_login:
            result["require_mfa"] = True
            result["reasons"].append("First login")

        return result

    finally:
        conn.close()
