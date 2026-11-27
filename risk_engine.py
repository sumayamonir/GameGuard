# GameGuard Risk-Based Authentication Engine
# MAC 246 - Advanced Network Security

RISK_WEIGHTS = {
    "unknown_device": 30,
    "changed_ip": 25,
    "failed_attempts": 35,
    "unusual_time": 10
}


def calculate_risk(
    unknown_device=False,
    changed_ip=False,
    failed_attempts=0,
    unusual_time=False
):
    score = 0
    reasons = []

    if unknown_device:
        score += RISK_WEIGHTS["unknown_device"]
        reasons.append("Unknown device")

    if changed_ip:
        score += RISK_WEIGHTS["changed_ip"]
        reasons.append("Changed IP address")

    if failed_attempts >= 3:
        score += RISK_WEIGHTS["failed_attempts"]
        reasons.append("Repeated failed login attempts")

    if unusual_time:
        score += RISK_WEIGHTS["unusual_time"]
        reasons.append("Unusual login time")

    score = min(score, 100)

    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": score,
        "level": level,
        "require_mfa": level != "LOW",
        "reasons": reasons
    }

