import time
import secrets
import pyotp

from auth import register_user
from database import init_db
from update_database import update_database
from mfa_service import prepare_mfa, validate_mfa


def test_otp_replay():
    init_db()
    update_database()

    username = "ReplayTest_" + secrets.token_hex(3)
    password = secrets.token_urlsafe(24)

    success, message = register_user(username, password)
    assert success, message

    secret = prepare_mfa(username)
    assert secret, "MFA preparation failed"

    totp = pyotp.TOTP(secret)

    while time.time() % 30 > 5:
        time.sleep(0.2)

    start_step = int(time.time()) // 30
    code = totp.now()

    first, _ = validate_mfa(username, code, activate=True)
    second, _ = validate_mfa(username, code)

    same_window = start_step == int(time.time()) // 30

    print("\n=== GAMEGUARD OTP REPLAY TEST ===")
    print("First attempt:", first)
    print("Replay attempt:", second)
    print("Same OTP window:", same_window)

    assert first, "Valid OTP was rejected"
    assert same_window, "Test crossed OTP validity window"
    assert not second, "Replayed OTP was accepted"

    print("RESULT: PASS")


if __name__ == "__main__":
    test_otp_replay()
