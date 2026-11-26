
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

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

app.config.update(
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

    if not verify_user(username, password):
        return render_template(
            "login.html",
            error="Invalid username or password."
        )

    session["pending_user"] = username
    session["pending_since"] = int(time.time())

    if get_mfa_status(username):
        return redirect(url_for("mfa_verify"))

    return redirect(url_for("mfa_setup"))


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
            session.clear()
            session["username"] = username
            session["mfa_verified"] = True

            return redirect(url_for("player"))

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
            session.clear()
            session["username"] = username
            session["mfa_verified"] = True

            return redirect(url_for("player"))

        return render_template(
            "mfa_verify.html", error=message
        )

    return render_template("mfa_verify.html")


@app.route("/player")
def player():

    if not session.get("username"):
        return redirect(url_for("home"))

    if not session.get("mfa_verified"):
        return redirect(url_for("home"))

    return render_template(
        "player.html",
        username=session["username"],
        mfa_enabled=True
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    init_db()
    update_database()
    app.run(host="127.0.0.1", port=5000)










