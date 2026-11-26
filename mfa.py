
import pyotp
import qrcode
import io
import base64


def generate_secret():
    return pyotp.random_base32()


def generate_qr_code(username, secret):

    totp = pyotp.TOTP(secret)

    uri = totp.provisioning_uri(
        name=username,
        issuer_name="GameGuard"
    )

    image = qrcode.make(uri)

    buffer = io.BytesIO()

    image.save(buffer, format="PNG")

    return base64.b64encode(
        buffer.getvalue()
    ).decode("utf-8")


def verify_otp(secret, code):

    code = code.strip()

    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return False

    totp = pyotp.TOTP(secret)

    return totp.verify(code, valid_window=0)

