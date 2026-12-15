import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time

from dotenv import load_dotenv
from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_file, session, url_for)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

from database import (RESUME_FIELDS, RESUME_LIMITS, SECTIONS, TEMPLATES, close_db,
                      create_challenge, create_user, delete_challenge,
                      delete_challenges_for_email, delete_expired_challenges,
                      field_max_len, get_challenge, get_resume, get_resume_by_slug,
                      get_user_by_email, get_user_by_id, get_version, init_db,
                      insert_section_item, list_section, list_versions,
                      record_attempt, remove_section_item, restore_snapshot,
                      save_resume, save_version, set_sharing, take_snapshot,
                      update_challenge_code, update_password, update_section_row)
from pdf_export import build_resume_pdf
from utils import (OTP_MAX_ATTEMPTS, OTP_TTL, generate_otp, is_valid_email,
                   login_required, make_reset_token, read_reset_token,
                   send_otp_email, send_reset_email)

load_dotenv()
log = logging.getLogger(__name__)

MIN_PASSWORD = 6
MAX_PASSWORD = 128
MAX_NAME = 100
OTP_RESEND_COOLDOWN = 60          # seconds between codes
OTP_MAX_RESENDS_PER_HOUR = 5
EDITABLE_SECTIONS = {"education", "projects"}  # add more names here to enable Edit

app = Flask(__name__)

secret_key = os.getenv("SECRET_KEY", "")
if len(secret_key) < 32:
    raise RuntimeError(
        "Set SECRET_KEY in .env to a random value of at least 32 characters. Generate one with: "
        "python -c \"import secrets; print(secrets.token_hex(32))\""
    )

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)
csrf = CSRFProtect(app)
app.teardown_appcontext(close_db)
init_db()


# ---------- Helpers ----------

def _otp_mac(email, code):
    # Keyed hash, so a stored code can't be checked without SECRET_KEY.
    return hmac.new(app.config["SECRET_KEY"].encode(), f"{email}|{code}".encode(),
                    hashlib.sha256).hexdigest()


def _normalize_url(value):
    if not value:
        return ""
    if re.match(r"^https?://", value, re.I):
        return value
    return "https://" + value


def _sections(uid):
    return {table: list_section(table, uid) for table in SECTIONS}


def _form_context(uid, resume):
    return {"resume": resume, "sections": _sections(uid),
            "specs": SECTIONS, "editable": EDITABLE_SECTIONS}


def _keep_version(uid):
    """Save the current resume and sections before they are changed."""
    snap = take_snapshot(uid)
    if snap["resume"] is not None or any(snap[t] for t in SECTIONS):
        save_version(uid, json.dumps(snap))


def _read_section_form(spec):
    """Returns (data, None) on success or (None, error message)."""
    data = {c: request.form.get(c, "").strip() for c in spec["cols"]}
    if "url" in data:
        data["url"] = _normalize_url(data["url"])
    if not data[spec["required"]]:
        label = spec["required"].replace("_", " ").capitalize()
        return None, f"{label} is required."
    too_long = [c for c in spec["cols"] if len(data[c]) > field_max_len(c)]
    if too_long:
        return None, f"These fields are too long: {', '.join(too_long)}."
    return data, None


def _public_resume(row):
    """Copy of the resume as visitors see it. The phone number is removed unless shown."""
    data = dict(row)
    if not data.get("show_phone"):
        data["phone"] = ""
    return data


def _render_public(row, preview):
    sections = {table: list_section(table, row["user_id"]) for table in SECTIONS}
    return render_template("portfolio.html", resume=_public_resume(row),
                           sections=sections, preview=preview)


# ---------- Error handlers ----------

@app.errorhandler(404)
def not_found(err):
    return render_template("404.html"), 404


@app.errorhandler(CSRFError)
def csrf_failed(err):
    flash("Your form expired. Please reload the page and try again.", "error")
    return redirect(url_for("home"))


# ---------- Public pages ----------

@app.route("/")
def home():
    return render_template("home.html")


def _current_challenge():
    cid = session.get("challenge_id")
    challenge = get_challenge(cid)
    if challenge and time.time() > challenge["expires_at"]:
        delete_challenge(challenge["id"])
        challenge = None
    if not challenge:
        session.pop("challenge_id", None)
    return challenge


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        error = None
        if not name or len(name) > MAX_NAME:
            error = f"Enter your name (up to {MAX_NAME} characters)."
        elif not is_valid_email(email):
            error = "Enter a valid email address."
        elif not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            error = f"Password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters."
        elif get_user_by_email(email):
            error = "That email is already registered."

        if error:
            flash(error, "error")
            return render_template("auth.html", mode="register"), 400

        otp = generate_otp()
        try:
            send_otp_email(email, name, otp)
        except Exception:
            log.exception("Could not send OTP email")
            flash("We could not send the verification email. Check the email settings and try again.", "error")
            return render_template("auth.html", mode="register"), 503

        # Only after the email is sent: replace any earlier pending registration.
        delete_expired_challenges(time.time())
        delete_challenges_for_email(email)
        now = time.time()
        cid = secrets.token_urlsafe(32)
        create_challenge(cid, name, email, generate_password_hash(password),
                         _otp_mac(email, otp), now + OTP_TTL, now)
        session["challenge_id"] = cid
        flash("We sent a 6-digit code to your email.", "success")
        return redirect(url_for("verify_otp"))

    return render_template("auth.html", mode="register")


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    challenge = _current_challenge()
    if not challenge:
        flash("This code has expired or was not found. Please register again.", "error")
        return redirect(url_for("register"))

    if request.method == "POST":
        code = request.form.get("otp", "").strip()
        if not re.fullmatch(r"\d{6}", code):
            flash("Enter the 6-digit code from your email.", "error")
            return render_template("verify_otp.html", email=challenge["email"]), 400

        attempts = record_attempt(challenge["id"])

        if hmac.compare_digest(challenge["otp_mac"], _otp_mac(challenge["email"], code)):
            delete_challenge(challenge["id"])
            session.pop("challenge_id", None)
            if get_user_by_email(challenge["email"]):
                flash("That email is already registered.", "error")
                return redirect(url_for("login"))
            create_user(challenge["name"], challenge["email"], challenge["password_hash"])
            flash("Email verified. Your account is ready. Please log in.", "success")
            return redirect(url_for("login"))

        if attempts is None or attempts >= OTP_MAX_ATTEMPTS:
            delete_challenge(challenge["id"])
            session.pop("challenge_id", None)
            flash("Too many wrong codes. Please register again.", "error")
            return redirect(url_for("register"))

        left = OTP_MAX_ATTEMPTS - attempts
        flash(f"Wrong code. {left} attempt{'s' if left != 1 else ''} left.", "error")
        return render_template("verify_otp.html", email=challenge["email"]), 400

    return render_template("verify_otp.html", email=challenge["email"])


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    challenge = _current_challenge()
    if not challenge:
        flash("Start registration first.", "error")
        return redirect(url_for("register"))

    now = time.time()
    since_last = now - challenge["last_sent_at"]
    if since_last < OTP_RESEND_COOLDOWN:
        wait = int(OTP_RESEND_COOLDOWN - since_last) + 1
        flash(f"Please wait {wait} seconds before requesting another code.", "error")
        return redirect(url_for("verify_otp"))

    window_start = challenge["window_started_at"]
    resends = challenge["resend_count"]
    if now - window_start >= 3600:
        window_start, resends = now, 0
    if resends >= OTP_MAX_RESENDS_PER_HOUR:
        flash("You have requested too many codes. Try again later.", "error")
        return redirect(url_for("verify_otp"))

    otp = generate_otp()
    try:
        send_otp_email(challenge["email"], challenge["name"], otp)
    except Exception:
        log.exception("Could not resend OTP email")
        flash("We could not send a new code. Try again.", "error")
        return redirect(url_for("verify_otp"))

    update_challenge_code(challenge["id"], _otp_mac(challenge["email"], otp),
                          now + OTP_TTL, now, resends + 1, window_start)
    flash("A new code has been sent.", "success")
    return redirect(url_for("verify_otp"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_user_by_email(email)

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")
        return render_template("auth.html", mode="login"), 401

    return render_template("auth.html", mode="login")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = get_user_by_email(email) if is_valid_email(email) else None
        if user:
            link = url_for("reset_password", token=make_reset_token(user), _external=True)
            try:
                send_reset_email(email, link, user["name"])
            except Exception:
                log.exception("Could not send reset email")
        # Same message either way, so people can't discover which emails are registered.
        flash("If that email is registered, a reset link has been sent.", "success")
        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    user = read_reset_token(token)
    if user is None:
        flash("This reset link is invalid or has expired.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            flash(f"Password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters.", "error")
        else:
            update_password(user["id"], generate_password_hash(password))
            flash("Password reset. Please log in.", "success")
            return redirect(url_for("login"))

    return render_template("reset_password.html", token=token)


@app.route("/portfolio/<slug>")
def public_portfolio(slug):
    # No login. The random slug is the only way in, and it stops working when sharing is off.
    row = get_resume_by_slug(slug)
    if not row:
        return render_template("portfolio_missing.html"), 404
    return _render_public(row, preview=False)


# ---------- Logged-in pages ----------

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", resume=get_resume(session["user_id"]))


@app.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = get_user_by_id(session["user_id"])
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if len(current) > MAX_PASSWORD or not check_password_hash(user["password_hash"], current):
            flash("Current password is incorrect.", "error")
        elif not MIN_PASSWORD <= len(new) <= MAX_PASSWORD:
            flash(f"New password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters.", "error")
        else:
            update_password(user["id"], generate_password_hash(new))
            flash("Password changed.", "success")
            return redirect(url_for("dashboard"))
    return render_template("password.html")


@app.route("/form", methods=["GET", "POST"])
@login_required
def resume_form():
    uid = session["user_id"]
    if request.method == "POST":
        data = {f: request.form.get(f, "").strip() for f in RESUME_FIELDS}
        if data["template"] not in TEMPLATES:
            data["template"] = "classic"
        too_long = [f for f, limit in RESUME_LIMITS.items() if len(data[f]) > limit]

        if not data["full_name"]:
            flash("Full name is required.", "error")
        elif too_long:
            flash(f"These fields are too long: {', '.join(too_long)}.", "error")
        else:
            _keep_version(uid)
            save_resume(uid, data)
            flash("Resume saved.", "success")
            return redirect(url_for("resume_view"))
        return render_template("form.html", **_form_context(uid, data)), 400

    return render_template("form.html", **_form_context(uid, get_resume(uid)))


@app.route("/builder/<section>/add", methods=["POST"])
@login_required
def add_section_item(section):
    spec = SECTIONS.get(section)
    if not spec:
        abort(404)
    uid = session["user_id"]
    data, error = _read_section_form(spec)
    if error:
        flash(error, "error")
    else:
        _keep_version(uid)
        insert_section_item(section, uid, data)
        flash(f"{spec['label']} entry added.", "success")
    return redirect(url_for("resume_form"))


@app.route("/builder/<section>/<int:item_id>/update", methods=["POST"])
@login_required
def update_section_item(section, item_id):
    spec = SECTIONS.get(section)
    if not spec or section not in EDITABLE_SECTIONS:
        abort(404)
    uid = session["user_id"]
    data, error = _read_section_form(spec)
    if error:
        flash(error, "error")
    else:
        _keep_version(uid)
        if update_section_row(section, uid, item_id, data):
            flash(f"{spec['label']} entry updated.", "success")
        else:
            flash("That entry was not found.", "error")
    return redirect(url_for("resume_form"))


@app.route("/builder/<section>/<int:item_id>/delete", methods=["POST"])
@login_required
def delete_section_item(section, item_id):
    if section not in SECTIONS:
        abort(404)
    uid = session["user_id"]
    _keep_version(uid)
    remove_section_item(section, uid, item_id)
    flash("Entry removed.", "success")
    return redirect(url_for("resume_form"))


@app.route("/resume")
@login_required
def resume_view():
    uid = session["user_id"]
    resume = get_resume(uid)
    if not resume:
        flash("Fill in your details first.", "error")
        return redirect(url_for("resume_form"))
    return render_template("resume.html", resume=resume, user=get_user_by_id(uid),
                           sections=_sections(uid))


@app.route("/resume/preview")
@login_required
def public_preview():
    resume = get_resume(session["user_id"])
    if not resume:
        flash("Fill in your details first.", "error")
        return redirect(url_for("resume_form"))
    return _render_public(resume, preview=True)


@app.route("/resume/download")
@login_required
def resume_download():
    uid = session["user_id"]
    resume = get_resume(uid)
    if not resume:
        flash("Fill in your details first.", "error")
        return redirect(url_for("resume_form"))
    user = get_user_by_id(uid)
    buf = build_resume_pdf(resume, user["email"], _sections(uid),
                           template=resume.get("template", "classic"))
    safe_name = re.sub(r"[^\w\-]+", "_", resume.get("full_name") or "").strip("_") or "resume"
    return send_file(buf, mimetype="application/pdf", as_attachment=True,
                     download_name=f"{safe_name}.pdf")


@app.route("/portfolio/share", methods=["POST"])
@login_required
def share_portfolio():
    uid = session["user_id"]
    turn_on = request.form.get("enable") == "1"
    show_phone = request.form.get("show_phone") == "1"
    ok = set_sharing(uid, turn_on, show_phone, secrets.token_urlsafe(16))
    if not ok:
        flash("Save your resume before creating a public link.", "error")
    elif turn_on:
        flash("Your public link is on.", "success")
    else:
        flash("Your public link is off. The old link no longer works.", "success")
    return redirect(url_for("resume_view"))


@app.route("/versions")
@login_required
def versions():
    return render_template("versions.html", versions=list_versions(session["user_id"]))


@app.route("/versions/<int:version_id>/restore", methods=["POST"])
@login_required
def restore_version(version_id):
    uid = session["user_id"]
    row = get_version(uid, version_id)
    if not row:
        flash("That version was not found.", "error")
        return redirect(url_for("versions"))
    try:
        restore_snapshot(uid, json.loads(row["snapshot"]))
    except Exception:
        log.exception("Restore failed for user %s", uid)
        flash("The restore failed, so your current resume was not changed.", "error")
        return redirect(url_for("versions"))
    flash("Version restored. Your previous version was saved.", "success")
    return redirect(url_for("resume_view"))


if __name__ == "__main__":
    app.run(debug=False)