"""TrustGate — Enterprise Domain, Website & Threat Intelligence Flask Application."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path
from typing import Any

from flask import Flask, Response, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.utils import secure_filename

from auth import (
    build_otpauth_uri,
    clear_session,
    evaluate_password_strength,
    generate_backup_codes,
    generate_totp_secret,
    get_or_create_secret_key,
    hash_password,
    login_required,
    set_logged_in_user,
    validate_password_change,
    validate_registration,
    verify_password,
    verify_totp_code,
)
from database.db import (
    add_allowlist_entry,
    consume_backup_code,
    consume_password_reset_token,
    create_password_reset_token,
    create_user,
    create_user_session,
    delete_user_account,
    get_overview_stats,
    get_remaining_backup_codes_count,
    get_scan_by_id,
    get_user_auth_by_id,
    get_user_by_id,
    get_user_by_identifier,
    init_db,
    is_session_active,
    list_allowlist_entries,
    list_all_user_findings,
    list_login_history,
    list_recent_scans,
    list_user_sessions,
    mark_email_verified,
    record_login_event,
    remove_allowlist_entry,
    revoke_other_sessions,
    revoke_user_session,
    save_scan,
    set_user_totp,
    touch_user_session,
    update_user_avatar,
    update_user_password,
    update_user_preferences,
    update_user_profile,
    verify_password_reset_token,
)
from tools.dns_checker import check_dns_records
from tools.domain_info import check_domain_info
from tools.ip_resolver import resolve_ip_addresses
from tools.port_scanner import scan_open_ports
from tools.remediation_engine import RECOMMENDED_HEADERS, build_guided_recommendations, generate_auto_fix_configs
from tools.scanner import run_full_assessment
from tools.ssl_tls_checker import inspect_ssl_tls
from tools.subdomain_checker import discover_subdomains
from tools.threat_intel import build_stix_indicator, build_taxii_bundle, classify_indicator, score_threat_indicator
from tools.web_checker import check_cookie_security, check_security_headers
from tools.web_scanner import run_web_assessment

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
ALLOWED_AVATAR_EXTS = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = get_or_create_secret_key(BASE_DIR / "database" / ".secret_key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024  # 4 MB upload cap
app.config["TRUSTGATE_AUTO_HEADERS"] = True

init_db()


@app.after_request
def apply_auto_security_headers(response):
    """Apply automatic Flask security headers (#17) when enabled."""
    if app.config.get("TRUSTGATE_AUTO_HEADERS"):
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", RECOMMENDED_HEADERS["Referrer-Policy"])
        response.headers.setdefault("Permissions-Policy", RECOMMENDED_HEADERS["Permissions-Policy"])
    return response


def _safe_next_url(candidate: str | None) -> str:
    """Allow only local relative redirect paths to prevent open redirects."""
    if candidate and candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return url_for("overview")


def _client_meta() -> tuple[str, str]:
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    ua = request.headers.get("User-Agent", "Unknown")
    return ip_addr, ua


def _complete_login(user_id: int, identifier: str) -> None:
    ip_addr, ua = _client_meta()
    sess_token = create_user_session(user_id, ip_addr, ua)
    record_login_event(identifier, ip_addr, ua, "success", user_id=user_id)
    set_logged_in_user(user_id, sess_token)


@app.before_request
def load_authenticated_user() -> None:
    """Attach the logged-in user record from SQLite to flask.g."""
    user_id = session.get("user_id")
    if user_id is None:
        g.current_user = None
        return
    sess_token = session.get("session_token")
    if not is_session_active(int(user_id), sess_token):
        session.clear()
        g.current_user = None
        return
    user = get_user_by_id(int(user_id))
    if user is None:
        session.clear()
        g.current_user = None
        return
    touch_user_session(sess_token)
    g.current_user = user


@app.context_processor
def inject_user() -> dict[str, Any]:
    """Expose current_user and active theme to all Jinja templates."""
    user = g.get("current_user")
    theme = user.get("theme", "dark") if user else request.cookies.get("tg_theme", "dark")
    if theme not in ("dark", "light"):
        theme = "dark"
    return {"current_user": user, "active_theme": theme}


# --- Public & Authentication Routes ---

@app.route("/landing")
def landing() -> str:
    """Render the public TrustGate landing page."""
    return render_template("landing.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new TrustGate user account in SQLite."""
    if g.current_user is not None:
        return redirect(url_for("overview"))

    form_data = {"username": "", "email": "", "full_name": ""}
    if request.method == "POST":
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        full_name = request.form.get("full_name", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_data = {"username": username.strip(), "email": email.strip(), "full_name": full_name.strip()}

        errors = validate_registration(username, email, password, confirm_password)
        if not errors:
            if get_user_by_identifier(username) is not None:
                errors.append("That username is already registered.")
            if get_user_by_identifier(email) is not None:
                errors.append("That email address is already registered.")

        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("register.html", form_data=form_data), 400

        try:
            user = create_user(username, email, hash_password(password), full_name=full_name)
        except sqlite3.IntegrityError:
            flash("An account with that username or email already exists.", "error")
            return render_template("register.html", form_data=form_data), 400

        _complete_login(user["id"], user["username"])
        flash(f"Welcome to TrustGate, {user['display_name']}!", "success")
        return redirect(url_for("overview"))

    return render_template("register.html", form_data=form_data)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing TrustGate user (with optional TOTP 2FA verification)."""
    if g.current_user is not None:
        return redirect(url_for("overview"))

    next_url = request.args.get("next") or request.form.get("next")
    identifier = ""
    pending_2fa_user_id = session.get("pending_2fa_user_id")

    if request.method == "POST":
        # Step 2: 2FA verification challenge
        if pending_2fa_user_id and request.form.get("otp_code") is not None:
            otp_code = request.form.get("otp_code", "").strip()
            auth_user = get_user_auth_by_id(int(pending_2fa_user_id))
            if not auth_user:
                session.pop("pending_2fa_user_id", None)
                flash("Authentication session expired. Please sign in again.", "error")
                return redirect(url_for("login"))

            ok = verify_totp_code(auth_user.get("totp_secret", ""), otp_code) or consume_backup_code(auth_user["id"], otp_code)
            if not ok:
                ip_addr, ua = _client_meta()
                record_login_event(auth_user["username"], ip_addr, ua, "failed_2fa", user_id=auth_user["id"])
                flash("Invalid authenticator or backup code.", "error")
                return render_template("login.html", identifier=auth_user["email"], next_url=next_url, require_2fa=True), 401

            saved_next = session.pop("pending_2fa_next", None) or next_url
            session.pop("pending_2fa_user_id", None)
            _complete_login(auth_user["id"], auth_user["username"])
            return redirect(_safe_next_url(saved_next))

        # Step 1: Primary credentials
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_identifier(identifier)
        if user is None or not verify_password(user["password_hash"], password):
            ip_addr, ua = _client_meta()
            record_login_event(identifier or "unknown", ip_addr, ua, "failed", user_id=user["id"] if user else None)
            flash("Invalid username/email or password.", "error")
            return render_template("login.html", identifier=identifier, next_url=next_url), 401

        if user.get("totp_enabled") and user.get("totp_secret"):
            session["pending_2fa_user_id"] = user["id"]
            if next_url:
                session["pending_2fa_next"] = next_url
            return render_template("login.html", identifier=identifier, next_url=next_url, require_2fa=True)

        _complete_login(user["id"], identifier)
        return redirect(_safe_next_url(next_url))

    return render_template("login.html", identifier=identifier, next_url=next_url, require_2fa=bool(pending_2fa_user_id))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Initiate local password recovery with a 30-minute SQLite reset token."""
    reset_link = None
    submitted_email = ""
    if request.method == "POST":
        submitted_email = request.form.get("email", "").strip()
        user = get_user_by_identifier(submitted_email)
        if user:
            token = create_password_reset_token(user["id"])
            reset_link = url_for("reset_password", token=token, _external=False)
        flash("If that account exists, a password recovery link has been prepared below.", "info")
    return render_template("forgot_password.html", reset_link=reset_link, email=submitted_email)


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    """Complete password reset using a valid recovery token."""
    token = request.args.get("token") or request.form.get("token", "")
    record = verify_password_reset_token(token) if token else None
    if not record:
        flash("This password reset link is invalid or has expired.", "error")
        return render_template("reset_password.html", token="", invalid_token=True), 400

    if request.method == "POST":
        new_pw = request.form.get("password", "")
        confirm_pw = request.form.get("confirm_password", "")
        errors = validate_password_change(True, new_pw, confirm_pw)
        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("reset_password.html", token=token, invalid_token=False), 400

        update_user_password(record["user_id"], hash_password(new_pw))
        consume_password_reset_token(token)
        flash("Your password has been updated. Please sign in with your new password.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html", token=token, invalid_token=False)


@app.route("/verify-email", methods=["GET", "POST"])
@login_required
def verify_email():
    """Local email verification confirmation page."""
    user = g.current_user
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        expected = session.get("email_verify_code")
        if expected and code == expected:
            mark_email_verified(user["id"])
            session.pop("email_verify_code", None)
            flash("Email address marked as verified.", "success")
            return redirect(url_for("settings"))
        flash("Invalid verification code. Please check the generated code below.", "error")

    demo_code = session.get("email_verify_code")
    if not demo_code and not user["email_verified"]:
        demo_code = f"{secrets.randbelow(900000) + 100000}"
        session["email_verify_code"] = demo_code
    return render_template("verify_email.html", demo_code=demo_code)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Log out the current user, revoke tracked session, and clear cookie."""
    revoke_user_session(g.current_user["id"], session_token=session.get("session_token"))
    clear_session()
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


# --- Workspace & Security Module Pages ---

@app.route("/")
@app.route("/overview")
@login_required
def overview() -> str:
    """Render the real accumulated Overview Dashboard from SQLite."""
    user_id = g.current_user["id"]
    stats = get_overview_stats(user_id)
    recent = list_recent_scans(limit=15, user_id=user_id)
    return render_template("overview.html", stats=stats, recent_scans=recent, active_nav="overview")


@app.route("/assess")
@login_required
def assess_workspace() -> str:
    """Render the interactive Domain or Website Assessment Workspace."""
    user_id = g.current_user["id"]
    recent = list_recent_scans(limit=10, user_id=user_id)
    scan_id = request.args.get("scan_id", type=int)
    initial_report = get_scan_by_id(scan_id, user_id=user_id) if scan_id else None
    mode = request.args.get("mode", "domain")
    if initial_report and initial_report.get("assessment_type") == "web":
        mode = "web"
    resolved_mode = mode if mode in ("domain", "web") else "domain"
    return render_template(
        "dashboard.html",
        recent_scans=recent,
        initial_report=initial_report,
        initial_mode=resolved_mode,
        active_nav="website" if resolved_mode == "web" else "domain",
    )


@app.route("/domain-intelligence")
@login_required
def domain_intelligence() -> str:
    """Dedicated entry route for Domain Intelligence (WHOIS, DNS, Subdomains, IP, Ports)."""
    user_id = g.current_user["id"]
    recent = list_recent_scans(limit=10, user_id=user_id)
    return render_template(
        "dashboard.html",
        recent_scans=recent,
        initial_report=None,
        initial_mode="domain",
        active_nav="domain",
    )


@app.route("/website-assessment")
@login_required
def website_assessment() -> str:
    """Dedicated entry route for Website Assessment (SSL/TLS, Headers, Cookies, Directory/Disclosure, ZAP)."""
    user_id = g.current_user["id"]
    recent = list_recent_scans(limit=10, user_id=user_id)
    return render_template(
        "dashboard.html",
        recent_scans=recent,
        initial_report=None,
        initial_mode="web",
        active_nav="website",
    )


@app.route("/remediation")
@login_required
def remediation() -> str:
    """Render automatic security config fixes (#17) and guided remediation recommendations (#18)."""
    user_id = g.current_user["id"]
    findings = list_all_user_findings(user_id, limit=50)
    recent = list_recent_scans(limit=10, user_id=user_id)
    scan_id = request.args.get("scan_id", type=int) or (recent[0]["id"] if recent else None)
    selected_report = get_scan_by_id(scan_id, user_id=user_id) if scan_id else None
    recommendations = build_guided_recommendations(findings)
    configs = generate_auto_fix_configs(selected_report)
    return render_template(
        "remediation.html",
        recommendations=recommendations,
        configs=configs,
        recent_scans=recent,
        selected_scan_id=scan_id,
        auto_headers_enabled=bool(app.config.get("TRUSTGATE_AUTO_HEADERS")),
        active_nav="remediation",
    )


@app.route("/remediation/toggle-auto-headers", methods=["POST"])
@login_required
def remediation_toggle_auto_headers():
    """Toggle TrustGate's automatic Flask security headers middleware (#17)."""
    current = bool(app.config.get("TRUSTGATE_AUTO_HEADERS"))
    app.config["TRUSTGATE_AUTO_HEADERS"] = not current
    state = "enabled" if app.config["TRUSTGATE_AUTO_HEADERS"] else "disabled"
    flash(f"Automatic Flask security header middleware {state}.", "success")
    return redirect(url_for("remediation"))


@app.route("/remediation/download/<fmt>")
@login_required
def remediation_download(fmt: str):
    """Download auto-generated Flask, Nginx, or Apache security configuration fixes (#17)."""
    user_id = g.current_user["id"]
    scan_id = request.args.get("scan_id", type=int)
    report = get_scan_by_id(scan_id, user_id=user_id) if scan_id else None
    configs = generate_auto_fix_configs(report)
    mapping = {
        "flask": ("trustgate_flask_security.py", configs["flask"]),
        "nginx": ("trustgate_nginx_security.conf", configs["nginx"]),
        "apache": ("trustgate_apache.htaccess", configs["apache"]),
    }
    if fmt not in mapping:
        return jsonify({"error": "Unknown config format."}), 404
    filename, content = mapping[fmt]
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/threat-intelligence")
@login_required
def threat_intelligence() -> str:
    """Render STIX 2.1 validation, confidence scoring, SQLite allowlist, and TAXII 2.1 sharing."""
    user_id = g.current_user["id"]
    allowlist = list_allowlist_entries(user_id)
    recent_scans = list_recent_scans(limit=10, user_id=user_id)
    return render_template(
        "threat_intelligence.html",
        allowlist=allowlist,
        recent_scans=recent_scans,
        active_nav="threat",
    )


@app.route("/history-reports")
@login_required
def history_reports() -> str:
    """Render complete assessment history and report export center."""
    user_id = g.current_user["id"]
    scans = list_recent_scans(limit=50, user_id=user_id)
    return render_template("history_reports.html", scans=scans, active_nav="history")


@app.route("/reports/<int:scan_id>")
@login_required
def report_print(scan_id: int):
    """Render printable/PDF-ready executive report for a saved scan."""
    report = get_scan_by_id(scan_id, user_id=g.current_user["id"])
    if report is None:
        flash("Assessment report not found.", "error")
        return redirect(url_for("history_reports"))
    return render_template("report_print.html", report=report)


# --- User Settings & Account Security Pages ---

@app.route("/settings")
@login_required
def settings() -> str:
    """Render User Settings (profile, avatar, theme, notifications, privacy)."""
    return render_template("settings.html", active_nav="settings")


@app.route("/settings/profile", methods=["POST"])
@login_required
def settings_profile():
    """Update profile name, email, and job title."""
    user = g.current_user
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    job_title = request.form.get("job_title", "").strip()

    if not full_name:
        flash("Full name cannot be empty.", "error")
        return redirect(url_for("settings"))
    if "@" not in email or "." not in email.split("@")[-1]:
        flash("Please enter a valid work email address.", "error")
        return redirect(url_for("settings"))

    existing = get_user_by_identifier(email)
    if existing and existing["id"] != user["id"]:
        flash("That email address is already linked to another account.", "error")
        return redirect(url_for("settings"))

    update_user_profile(user["id"], full_name, email, job_title)
    flash("Profile settings saved.", "success")
    return redirect(url_for("settings"))


@app.route("/settings/avatar", methods=["POST"])
@login_required
def settings_avatar():
    """Upload and save a user profile picture locally."""
    file = request.files.get("avatar")
    if not file or not file.filename:
        flash("Please select an image file to upload.", "error")
        return redirect(url_for("settings"))

    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_AVATAR_EXTS:
        flash("Supported formats: PNG, JPG, JPEG, or WEBP.", "error")
        return redirect(url_for("settings"))

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = secure_filename(f"user_{g.current_user['id']}_{secrets.token_hex(4)}.{ext}")
    file.save(UPLOAD_DIR / safe_name)
    update_user_avatar(g.current_user["id"], f"uploads/{safe_name}")
    flash("Profile picture updated.", "success")
    return redirect(url_for("settings"))


@app.route("/settings/preferences", methods=["POST"])
@login_required
def settings_preferences():
    """Save theme and notification preferences."""
    theme = request.form.get("theme", g.current_user.get("theme", "dark"))
    notify_alerts = request.form.get("notify_alerts") == "on"
    notify_reports = request.form.get("notify_reports") == "on"
    notify_threat_feed = request.form.get("notify_threat_feed") == "on"
    update_user_preferences(
        g.current_user["id"],
        theme=theme,
        notify_alerts=notify_alerts,
        notify_reports=notify_reports,
        notify_threat_feed=notify_threat_feed,
    )
    flash("Notification & appearance preferences updated.", "success")
    return redirect(url_for("settings"))


@app.route("/settings/theme", methods=["POST"])
@login_required
def settings_theme():
    """Toggle between dark and light appearance."""
    current = g.current_user.get("theme", "dark")
    requested = request.form.get("theme") or (request.get_json(silent=True) or {}).get("theme")
    new_theme = requested if requested in ("dark", "light") else ("light" if current == "dark" else "dark")
    update_user_preferences(g.current_user["id"], theme=new_theme)
    if request.is_json:
        return jsonify({"theme": new_theme})
    flash(f"Switched to {new_theme} mode.", "success")
    return redirect(request.referrer or url_for("settings"))


@app.route("/settings/delete-account", methods=["POST"])
@login_required
def settings_delete_account():
    """Permanently delete user account after verifying password."""
    password = request.form.get("confirm_password", "")
    auth_user = get_user_auth_by_id(g.current_user["id"])
    if not auth_user or not verify_password(auth_user["password_hash"], password):
        flash("Account deletion cancelled: password did not match.", "error")
        return redirect(url_for("settings"))

    delete_user_account(g.current_user["id"])
    clear_session()
    flash("Your TrustGate account and workspace data have been deleted.", "info")
    return redirect(url_for("landing"))


@app.route("/account-security")
@login_required
def account_security() -> str:
    """Render Account Security (Change Password, 2FA, Backup Codes, Sessions, Login History)."""
    user_id = g.current_user["id"]
    pending_secret = session.get("pending_totp_secret")
    otpauth_uri = build_otpauth_uri(pending_secret, g.current_user["email"]) if pending_secret else None
    new_backup_codes = session.pop("newly_generated_backup_codes", None)
    return render_template(
        "account_security.html",
        active_nav="security",
        pending_totp_secret=pending_secret,
        otpauth_uri=otpauth_uri,
        new_backup_codes=new_backup_codes,
        backup_codes_remaining=get_remaining_backup_codes_count(user_id),
        sessions=list_user_sessions(user_id, current_token=session.get("session_token")),
        login_history=list_login_history(user_id, limit=12),
    )


@app.route("/account-security/password", methods=["POST"])
@login_required
def account_security_password():
    """Change the signed-in user's password cleanly in SQLite."""
    current_pw = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm_pw = request.form.get("confirm_password", "")

    auth_user = get_user_auth_by_id(g.current_user["id"])
    if not auth_user:
        return redirect(url_for("login"))

    current_ok = verify_password(auth_user["password_hash"], current_pw)
    same_as_old = current_ok and verify_password(auth_user["password_hash"], new_pw)
    errors = validate_password_change(current_ok, new_pw, confirm_pw, same_as_old=same_as_old)
    if errors:
        for err in errors:
            flash(err, "error")
        return redirect(url_for("account_security"))

    update_user_password(g.current_user["id"], hash_password(new_pw))
    strength = evaluate_password_strength(new_pw)
    flash(f"Password updated successfully (strength: {strength['label']}).", "success")
    return redirect(url_for("account_security"))


@app.route("/account-security/2fa/setup", methods=["POST"])
@login_required
def account_security_2fa_setup():
    """Start TOTP authenticator enrollment by generating a secret in session."""
    session["pending_totp_secret"] = generate_totp_secret()
    flash("Authenticator secret generated. Enter a 6-digit code from your app to activate 2FA.", "info")
    return redirect(url_for("account_security"))


@app.route("/account-security/2fa/enable", methods=["POST"])
@login_required
def account_security_2fa_enable():
    """Verify 6-digit TOTP code, enable 2FA, and generate single-use backup codes."""
    secret = session.get("pending_totp_secret")
    code = request.form.get("totp_code", "").strip()
    if not secret:
        flash("Start authenticator setup first.", "error")
        return redirect(url_for("account_security"))

    if not verify_totp_code(secret, code):
        flash("Verification code did not match. Check your authenticator clock and try again.", "error")
        return redirect(url_for("account_security"))

    backup_codes = generate_backup_codes(6)
    set_user_totp(g.current_user["id"], secret, enabled=True, backup_codes=backup_codes)
    session.pop("pending_totp_secret", None)
    session["newly_generated_backup_codes"] = backup_codes
    flash("Two-factor authentication is now enabled. Store your backup codes safely.", "success")
    return redirect(url_for("account_security"))


@app.route("/account-security/2fa/disable", methods=["POST"])
@login_required
def account_security_2fa_disable():
    """Disable 2FA after confirming the user's password."""
    password = request.form.get("password", "")
    auth_user = get_user_auth_by_id(g.current_user["id"])
    if not auth_user or not verify_password(auth_user["password_hash"], password):
        flash("Password incorrect. Two-factor authentication remains enabled.", "error")
        return redirect(url_for("account_security"))

    set_user_totp(g.current_user["id"], "", enabled=False, backup_codes=[])
    session.pop("pending_totp_secret", None)
    flash("Two-factor authentication has been disabled.", "info")
    return redirect(url_for("account_security"))


@app.route("/account-security/2fa/backup-codes", methods=["POST"])
@login_required
def account_security_regenerate_backup_codes():
    """Regenerate single-use backup recovery codes when 2FA is enabled."""
    auth_user = get_user_auth_by_id(g.current_user["id"])
    if not auth_user or not auth_user.get("totp_enabled"):
        flash("Enable two-factor authentication before generating backup codes.", "error")
        return redirect(url_for("account_security"))

    codes = generate_backup_codes(6)
    set_user_totp(g.current_user["id"], auth_user["totp_secret"], enabled=True, backup_codes=codes)
    session["newly_generated_backup_codes"] = codes
    flash("Generated 6 fresh backup recovery codes. Previous codes are now invalid.", "success")
    return redirect(url_for("account_security"))


@app.route("/account-security/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
def account_security_revoke_session(session_id: int):
    """Revoke a specific active device session."""
    revoke_user_session(g.current_user["id"], session_id=session_id)
    flash("Device session ended.", "success")
    return redirect(url_for("account_security"))


@app.route("/account-security/sessions/revoke-others", methods=["POST"])
@login_required
def account_security_revoke_others():
    """End all active sessions except the current browser session."""
    count = revoke_other_sessions(g.current_user["id"], session.get("session_token"))
    flash(f"Ended {count} other active session(s).", "success")
    return redirect(url_for("account_security"))


# --- Assessment & Intelligence API Routes ---

@app.route("/api/overview", methods=["GET"])
@login_required
def api_overview():
    """Return real overview statistics for the signed-in user."""
    user_id = g.current_user["id"]
    return jsonify({
        "stats": get_overview_stats(user_id),
        "recent_scans": list_recent_scans(limit=15, user_id=user_id),
    })


@app.route("/api/assess", methods=["POST"])
@login_required
def api_assess():
    """Run all domain assessment tools for the submitted domain."""
    payload = request.get_json(silent=True) or {}
    raw_domain = payload.get("domain") or request.form.get("domain", "")
    try:
        report = run_full_assessment(raw_domain)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Assessment failed unexpectedly: {exc}"}), 500

    scan_id = save_scan(report, user_id=g.current_user["id"])
    report["scan_id"] = scan_id
    return jsonify(report)


@app.route("/api/assess-web", methods=["POST"])
@login_required
def api_assess_web():
    """Run HTTP Security Headers, Cookie Security, SSL/TLS, Directory & Disclosure checks."""
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url") or request.form.get("url", "")
    try:
        report = run_web_assessment(raw_url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Website assessment failed unexpectedly: {exc}"}), 500

    scan_id = save_scan(report, user_id=g.current_user["id"])
    report["scan_id"] = scan_id
    return jsonify(report)


@app.route("/api/web-tools/<tool_name>", methods=["POST"])
@login_required
def api_single_web_tool(tool_name: str):
    """Run a single website security check independently via API."""
    payload = request.get_json(silent=True) or {}
    raw_url = payload.get("url", "")
    runners = {
        "security_headers": check_security_headers,
        "cookie_security": check_cookie_security,
    }
    runner = runners.get(tool_name)
    if runner is None:
        return jsonify({"error": f"Unknown web tool '{tool_name}'."}), 404
    try:
        return jsonify(runner(raw_url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/tools/<tool_name>", methods=["POST"])
@login_required
def api_single_tool(tool_name: str):
    """Run a single domain tool independently via API."""
    payload = request.get_json(silent=True) or {}
    raw_domain = payload.get("domain", "")
    runners = {
        "domain_info": check_domain_info,
        "dns_records": check_dns_records,
        "subdomains": discover_subdomains,
        "ip_resolution": resolve_ip_addresses,
        "port_scan": scan_open_ports,
        "ssl_tls": inspect_ssl_tls,
    }
    runner = runners.get(tool_name)
    if runner is None:
        return jsonify({"error": f"Unknown tool '{tool_name}'."}), 404
    try:
        return jsonify(runner(raw_domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/history", methods=["GET"])
@login_required
def api_history():
    """Return recent scan metadata from SQLite for the signed-in user."""
    return jsonify({"scans": list_recent_scans(limit=25, user_id=g.current_user["id"])})


@app.route("/api/history/<int:scan_id>", methods=["GET"])
@login_required
def api_history_detail(scan_id: int):
    """Return a saved scan report by ID owned by the signed-in user."""
    report = get_scan_by_id(scan_id, user_id=g.current_user["id"])
    if report is None:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify(report)


@app.route("/api/threat-intel/evaluate", methods=["POST"])
@login_required
def api_threat_intel_evaluate():
    """Validate, trust-score, and convert an IP or domain indicator into STIX 2.1."""
    payload = request.get_json(silent=True) or {}
    raw_indicator = payload.get("indicator", "")
    evidence_count = int(payload.get("evidence_count") or 1)
    severity_hint = str(payload.get("severity_hint") or "medium")
    allowlisted_set = {e["indicator"] for e in list_allowlist_entries(g.current_user["id"])}

    try:
        clean_ind, _ = classify_indicator(raw_indicator)
        scored = score_threat_indicator(
            clean_ind,
            allowlisted=(clean_ind in allowlisted_set),
            evidence_count=evidence_count,
            severity_hint=severity_hint,
        )
        stix_obj = build_stix_indicator(scored)
        bundle = build_taxii_bundle([stix_obj])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"evaluation": scored, "stix_indicator": stix_obj, "taxii_bundle": bundle})


@app.route("/api/threat-intel/allowlist", methods=["POST"])
@login_required
def api_allowlist_add():
    """Add an IP or domain to the user's SQLite trusted allowlist."""
    payload = request.get_json(silent=True) or request.form
    raw_indicator = payload.get("indicator", "")
    reason = payload.get("reason", "")
    try:
        clean_ind, ind_type = classify_indicator(raw_indicator)
    except ValueError as exc:
        if request.is_json:
            return jsonify({"error": str(exc)}), 400
        flash(str(exc), "error")
        return redirect(url_for("threat_intelligence"))

    entry = add_allowlist_entry(g.current_user["id"], clean_ind, ind_type, reason)
    if request.is_json:
        return jsonify({"entry": entry})
    flash(f"Added '{clean_ind}' to trusted allowlist.", "success")
    return redirect(url_for("threat_intelligence"))


@app.route("/api/threat-intel/allowlist/<int:entry_id>/delete", methods=["POST"])
@login_required
def api_allowlist_delete(entry_id: int):
    """Remove an indicator from the user's allowlist."""
    remove_allowlist_entry(g.current_user["id"], entry_id)
    if request.is_json:
        return jsonify({"deleted": True})
    flash("Allowlist entry removed.", "info")
    return redirect(url_for("threat_intelligence"))


@app.route("/api/taxii/", methods=["GET"])
@login_required
def api_taxii_discovery():
    """TAXII 2.1 Discovery endpoint."""
    return jsonify({
        "title": "TrustGate TAXII 2.1 Server",
        "description": "Trust-checked STIX 2.1 threat intelligence sharing service.",
        "default": "/api/taxii/collections/",
        "api_roots": ["/api/taxii/"],
    })


@app.route("/api/taxii/collections/", methods=["GET"])
@login_required
def api_taxii_collections():
    """TAXII 2.1 Collections listing."""
    return jsonify({
        "collections": [
            {
                "id": "trustgate-validated-indicators",
                "title": "TrustGate Validated Indicators",
                "description": "Allowlist-checked, confidence-scored STIX 2.1 indicators.",
                "can_read": True,
                "can_write": False,
                "media_types": ["application/stix+json;version=2.1"],
            }
        ]
    })


@app.route("/api/taxii/collections/trustgate/objects", methods=["GET"])
@login_required
def api_taxii_collection():
    """Serve shareable STIX 2.1 indicators from recent assessments excluding allowlisted targets."""
    user_id = g.current_user["id"]
    allowlisted = {e["indicator"] for e in list_allowlist_entries(user_id)}
    findings = list_all_user_findings(user_id, limit=25)
    stix_objects: list[dict[str, Any]] = []
    seen: set[str] = set()

    for item in findings:
        target = item["target"].split("://")[-1].split("/")[0].split(":")[0].lower()
        if target in seen or target == "localhost":
            continue
        try:
            clean, _ = classify_indicator(target)
        except ValueError:
            continue
        seen.add(clean)
        scored = score_threat_indicator(
            clean,
            allowlisted=(clean in allowlisted),
            evidence_count=2 if item["severity"] in ("critical", "high") else 1,
            severity_hint=item["severity"],
        )
        if scored["decision"] == "ACCEPTED_SHAREABLE":
            stix_objects.append(build_stix_indicator(scored))

    return jsonify(build_taxii_bundle(stix_objects))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
