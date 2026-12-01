from flask import Flask, render_template, request
from flask import redirect, url_for, session

from database import init_db
from update_database import update_database
from auth import register_user, verify_user
from mfa import generate_qr_code
from mfa_service import get_mfa_status
from mfa_service import prepare_mfa, validate_mfa

import secrets
import hmac
import time
import os

from password_limiter import (
    init_password_limiter,
    check_password_lockout,
    record_password_failure,
    reset_password_attempts
)

from activity_logger import init_activity_db, log_activity

from adaptive_auth import (
    assess_login,
    authentication_decision,
    get_device_id
)

from trusted_device import (
    init_trusted_devices,
    trust_device,
    is_trusted_device,
    TRUST_DURATION
)


app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

AUTH_MODE = os.getenv(
    "GAMEGUARD_AUTH_MODE", "mandatory_mfa"
)

if AUTH_MODE not in {
    "password_only",
    "mandatory_mfa",
    "adaptive_mfa"
}:
    raise ValueError("Invalid authentication mode")


app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


@app.context_processor
def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return {"csrf_token": session["csrf_token"]}


@app.before_request
def protect_forms():
    if request.method == "POST":
        expected = session.get("csrf_token", "")
        received = request.form.get("csrf_token", "")

        if not expected or not hmac.compare_digest(
            expected.encode(), received.encode()
        ):
            return "Invalid security token.", 400


@app.after_request
def prevent_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/")
def home():
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if password != confirm:
            return render_template(
                "register.html",
                error="Passwords do not match."
            )

        success, message = register_user(username, password)

        if success:
            return redirect(url_for("home"))

        return render_template(
            "register.html", error=message
        )

    return render_template("register.html")


@app.route("/login", methods=["POST"])
def login():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    session.clear()

    ip_address = request.remote_addr or "unknown"
    device_token = request.cookies.get("gameguard_device")
    device_id = get_device_id(device_token)

    locked, remaining = check_password_lockout(username)

    if locked:
        return render_template(
            "login.html",
            error=f"Too many failed attempts. Try again in {remaining} seconds."
        ), 429

    risk = assess_login(
        username, ip_address, device_id
    )

    trusted = is_trusted_device(
        username, device_token
    )

    if not verify_user(username, password):

        log_activity(
            username,
            ip_address,
            device_id,
            "FAILED",
            risk["score"],
            risk["level"],
            risk["reasons"]
        )

        if record_password_failure(username):
            return render_template(
                "login.html",
                error="Too many failed attempts. Try again in 60 seconds."
            ), 429

        return render_template(
            "login.html",
            error="Invalid username or password."
        )

    reset_password_attempts(username)

    decision = authentication_decision(
        AUTH_MODE,
        risk,
        mfa_enabled=get_mfa_status(username),
        trusted_device=trusted
    )


    if decision == "ALLOW":

        log_activity(
            username,
            ip_address,
            device_id,
            "SUCCESS",
            risk["score"],
            risk["level"],
            risk["reasons"]
        )

        session.clear()
        session["username"] = username
        session["auth_complete"] = True
        session["auth_mode"] = AUTH_MODE
        session["mfa_verified"] = False

        return redirect(url_for("player"))

    session["pending_risk"] = risk
    session["pending_device_id"] = device_id
    session["pending_ip"] = ip_address
    session["pending_decision"] = decision

    session["pending_user"] = username
    session["pending_since"] = int(time.time())

    if decision == "MFA_REQUIRED":
        return redirect(url_for("mfa_verify"))

    if decision == "MFA_SETUP":
        return redirect(url_for("mfa_setup"))

    session.clear()
    return redirect(url_for("home"))


def complete_mfa_login(username):

    risk = session.get("pending_risk", {})
    ip_address = request.remote_addr or "unknown"

    token = trust_device(username)
    device_id = get_device_id(token)

    log_activity(
        username,
        ip_address,
        device_id,
        "SUCCESS",
        risk.get("score", 0),
        risk.get("level", "LOW"),
        risk.get("reasons", [])
    )

    session.clear()
    session["username"] = username
    session["mfa_verified"] = True
    session["auth_complete"] = True
    session["auth_mode"] = AUTH_MODE

    response = redirect(url_for("player"))

    response.set_cookie(
        "gameguard_device",
        token,
        max_age=TRUST_DURATION,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure
    )

    return response


def pending_user():

    username = session.get("pending_user")
    started = session.get("pending_since", 0)

    if not username or time.time() - started > 300:
        session.clear()
        return None

    return username


@app.route("/mfa/setup", methods=["GET", "POST"])
def mfa_setup():

    username = pending_user()

    if not username:
        return redirect(url_for("home"))

    if get_mfa_status(username):
        return redirect(url_for("mfa_verify"))

    secret = prepare_mfa(username)

    if not secret:
        session.clear()
        return redirect(url_for("home"))

    error = None

    if request.method == "POST":

        code = request.form.get("otp", "")

        success, message = validate_mfa(
            username, code, activate=True
        )

        if success:
            return complete_mfa_login(username)

        error = message

    return render_template(
        "mfa_setup.html",
        qr_code=generate_qr_code(username, secret),
        error=error
    )


@app.route("/mfa/verify", methods=["GET", "POST"])
def mfa_verify():

    username = pending_user()

    if not username:
        return redirect(url_for("home"))

    if not get_mfa_status(username):
        return redirect(url_for("mfa_setup"))

    if request.method == "POST":

        code = request.form.get("otp", "")

        success, message = validate_mfa(username, code)

        if success:
            return complete_mfa_login(username)

        return render_template(
            "mfa_verify.html", error=message
        )

    return render_template("mfa_verify.html")


@app.route("/player")
def player():

    if not session.get("username"):
        return redirect(url_for("home"))

    if not session.get("auth_complete"):
        return redirect(url_for("home"))

    if session.get("auth_mode") != AUTH_MODE:
        return redirect(url_for("home"))

    if AUTH_MODE == "mandatory_mfa":
        if not session.get("mfa_verified"):
            return redirect(url_for("home"))

    if AUTH_MODE == "adaptive_mfa":
        if not session.get("mfa_verified"):

            token = request.cookies.get(
                "gameguard_device"
            )

            if not is_trusted_device(
                session["username"], token
            ):
                session.clear()
                return redirect(url_for("home"))

    return render_template(
        "player.html",
        username=session["username"],
        mfa_enabled=get_mfa_status(session["username"])
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":

    init_db()
    update_database()
    init_activity_db()
    init_trusted_devices()
    init_password_limiter()

    app.run(
        host="127.0.0.1",
        port=5000,
        ssl_context=("certs/cert.pem", "certs/key.pem")
    )
