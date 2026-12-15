import os
import secrets
import smtplib
import ssl
import time
from email.message import EmailMessage
from functools import wraps

from flask import current_app, flash, redirect, session, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from config import Config, EmailTemplates
from database import get_user_by_id

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESET_SALT = "password-reset"
RESET_MAX_AGE = 30 * 60  # 30 minutes
OTP_TTL = 3 * 60         # 3 minutes
OTP_MAX_ATTEMPTS = 5     # wrong guesses per registration, across resends


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def is_valid_email(email):
    return len(email) <= 254 and "@" in email and "." in email.split("@")[-1]


# ---------- Email ----------

def send_email(to_address, subject, body):
    if os.getenv("EMAIL_DEV_MODE") == "1":
        if os.getenv("APP_ENV") == "production":
            raise RuntimeError("EMAIL_DEV_MODE cannot be used in production.")
        # Saved to a local file, not printed, so codes and links stay out of logs.
        outbox = os.path.join(BASE_DIR, "dev_mail")
        os.makedirs(outbox, exist_ok=True)
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}.txt"
        with open(os.path.join(outbox, name), "w", encoding="utf-8") as f:
            f.write(f"To: {to_address}\nSubject: {subject}\n\n{body}\n")
        return

    if not Config.FROM_EMAIL or not Config.EMAIL_APP_PASSWORD:
        raise RuntimeError("FROM_EMAIL or EMAIL_APP_PASSWORD is missing in .env")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = Config.FROM_EMAIL
    msg["To"] = to_address
    msg.set_content(body)

    password = Config.EMAIL_APP_PASSWORD.replace(" ", "")
    context = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=20) as server:
        server.login(Config.FROM_EMAIL, password)
        server.send_message(msg)


def send_reset_email(email, link, username="there"):
    send_email(email, "Reset your CareerCanvas password",
               EmailTemplates.reset_password(username, link, RESET_MAX_AGE // 60))


def send_otp_email(email, username, otp):
    send_email(email, "Your CareerCanvas verification code",
               EmailTemplates.registration_otp(username, otp, OTP_TTL // 60))


# ---------- OTP ----------

def generate_otp():
    return f"{secrets.randbelow(1_000_000):06d}"


# ---------- Password reset tokens ----------

def _serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def make_reset_token(user):
    # Part of the password hash is included, so the link stops working after a password change.
    payload = {"uid": user["id"], "h": user["password_hash"][-12:]}
    return _serializer().dumps(payload, salt=RESET_SALT)


def read_reset_token(token):
    try:
        data = _serializer().loads(token, salt=RESET_SALT, max_age=RESET_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    user = get_user_by_id(data["uid"])
    if user and user["password_hash"][-12:] == data["h"]:
        return user
    return None