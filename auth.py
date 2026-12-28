"""Authentication helpers, validation, TOTP 2FA, and route protection for TrustGate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from flask import g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_or_create_secret_key(key_file: Path) -> str:
    """Return TRUSTGATE_SECRET_KEY env var or a persisted local dev secret."""
    env_key = os.environ.get("TRUSTGATE_SECRET_KEY")
    if env_key:
        return env_key

    key_file.parent.mkdir(parents=True, exist_ok=True)
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


def hash_password(password: str) -> str:
    """Hash a plaintext password using Werkzeug PBKDF2/scrypt."""
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against a stored hash."""
    return check_password_hash(password_hash, password)


def evaluate_password_strength(password: str) -> dict[str, Any]:
    """Score password complexity (0-4) for validation and UI strength feedback."""
    checks = {
        "length_8": len(password) >= 8,
        "length_12": len(password) >= 12,
        "upper_lower": any(c.isupper() for c in password) and any(c.islower() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() for c in password),
    }
    score = sum([
        1 if checks["length_8"] else 0,
        1 if checks["upper_lower"] else 0,
        1 if checks["digit"] else 0,
        1 if (checks["symbol"] or checks["length_12"]) else 0,
    ])
    labels = {0: "Weak", 1: "Weak", 2: "Fair", 3: "Good", 4: "Strong"}
    return {"score": score, "label": labels.get(score, "Weak"), "checks": checks}


def validate_registration(
    username: str,
    email: str,
    password: str,
    confirm_password: str,
) -> list[str]:
    """Validate sign-up inputs and return human-readable errors."""
    errors: list[str] = []
    clean_user = username.strip()
    clean_email = email.strip()

    if not _USERNAME_RE.match(clean_user):
        errors.append("Username must be 3–32 characters using letters, numbers, '-' or '_'.")
    if not _EMAIL_RE.match(clean_email):
        errors.append("Please enter a valid email address.")
    if len(password) < 8 or not password.strip():
        errors.append("Password must be at least 8 non-whitespace characters long.")
    if password != confirm_password:
        errors.append("Password and confirmation do not match.")
    return errors


def validate_password_change(
    current_ok: bool,
    new_password: str,
    confirm_password: str,
    same_as_old: bool = False,
) -> list[str]:
    """Validate password change inputs."""
    errors: list[str] = []
    if not current_ok:
        errors.append("Current password is incorrect.")
    if len(new_password) < 8 or not new_password.strip():
        errors.append("New password must be at least 8 non-whitespace characters long.")
    if new_password != confirm_password:
        errors.append("New password and confirmation do not match.")
    if same_as_old:
        errors.append("New password must be different from your current password.")
    return errors


def generate_totp_secret() -> str:
    """Generate a random base32-encoded 160-bit TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, account_name: str, issuer: str = "TrustGate") -> str:
    """Construct a standard otpauth:// URI for authenticator apps."""
    label = quote(f"{issuer}:{account_name}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code_int % 1_000_000:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1, now: float | None = None) -> bool:
    """Verify a 6-digit TOTP code allowing +-1 time step skew."""
    clean = re.sub(r"\s+", "", code or "")
    if not re.fullmatch(r"\d{6}", clean) or not secret:
        return False
    step = int((now if now is not None else time.time()) // 30)
    for offset in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret, step + offset), clean):
            return True
    return False


def generate_backup_codes(count: int = 6) -> list[str]:
    """Generate single-use recovery codes in TG-XXXX-XXXX format."""
    codes: list[str] = []
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        codes.append(f"TG-{part1}-{part2}")
    return codes


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Protect HTML routes (redirect to login) and API routes (401 JSON)."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if g.get("current_user") is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def set_logged_in_user(user_id: int, session_token: str | None = None) -> None:
    """Store authenticated user ID (and optional tracked session token) in session cleanly."""
    session.clear()
    session["user_id"] = user_id
    if session_token:
        session["session_token"] = session_token


def clear_session() -> None:
    """Clear the current user session."""
    session.clear()
