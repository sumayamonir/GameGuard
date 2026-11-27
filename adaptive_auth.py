import secrets
import hashlib

from suspicious_login import detect_suspicious_login

AUTH_MODES = {
    "password_only",
    "mandatory_mfa",
    "adaptive_mfa"
}


def generate_device_token():
    return secrets.token_urlsafe(32)


def get_device_id(device_token):
    if not device_token:
        return "unknown"

    return hashlib.sha256(
        device_token.encode("utf-8")
    ).hexdigest()


def assess_login(username, ip_address, device_id):
    return detect_suspicious_login(
        username,
        ip_address,
        device_id
    )


def authentication_decision(
    mode,
    risk,
    mfa_enabled=False,
    trusted_device=False
):
    if mode not in AUTH_MODES:
        raise ValueError("Invalid authentication mode")

    if mode == "password_only":
        return "ALLOW"

    if not mfa_enabled:
        return "MFA_SETUP"

    if mode == "mandatory_mfa":
        return "MFA_REQUIRED"

    if risk.get("first_login", True):
        return "MFA_REQUIRED"

    if not trusted_device:
        return "MFA_REQUIRED"

    if risk.get("require_mfa", True):
        return "MFA_REQUIRED"

    if risk.get("level") != "LOW":
        return "MFA_REQUIRED"

    return "ALLOW"
