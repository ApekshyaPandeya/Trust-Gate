"""SQLite storage for TrustGate users, sessions, assessments, findings, allowlists, and fixes."""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = Path(__file__).resolve().parent / "trustgate.db"


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    """Safely add a column to an existing SQLite table if missing."""
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db(db_path: Path | None = None) -> None:
    """Create and migrate TrustGate SQLite tables."""
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with _connect(target) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                job_title TEXT NOT NULL DEFAULT 'Security Analyst',
                avatar_path TEXT NOT NULL DEFAULT '',
                theme TEXT NOT NULL DEFAULT 'dark',
                notify_alerts INTEGER NOT NULL DEFAULT 1,
                notify_reports INTEGER NOT NULL DEFAULT 1,
                notify_threat_feed INTEGER NOT NULL DEFAULT 1,
                email_verified INTEGER NOT NULL DEFAULT 0,
                totp_secret TEXT NOT NULL DEFAULT '',
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                backup_codes_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            )
            """
        )
        _ensure_column(conn, "users", "full_name", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "users", "job_title", "TEXT NOT NULL DEFAULT 'Security Analyst'")
        _ensure_column(conn, "users", "avatar_path", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "users", "theme", "TEXT NOT NULL DEFAULT 'dark'")
        _ensure_column(conn, "users", "notify_alerts", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "users", "notify_reports", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "users", "notify_threat_feed", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "users", "totp_secret", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "users", "backup_codes_json", "TEXT NOT NULL DEFAULT '[]'")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS domain_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                assessment_type TEXT NOT NULL DEFAULT 'domain',
                domain TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                expiry_state TEXT,
                dns_records_count INTEGER NOT NULL DEFAULT 0,
                subdomains_count INTEGER NOT NULL DEFAULT 0,
                ip_addresses_count INTEGER NOT NULL DEFAULT 0,
                findings_high INTEGER NOT NULL DEFAULT 0,
                findings_medium INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL
            )
            """
        )
        _ensure_column(conn, "domain_scans", "user_id", "INTEGER")
        _ensure_column(conn, "domain_scans", "assessment_type", "TEXT NOT NULL DEFAULT 'domain'")
        _ensure_column(conn, "domain_scans", "findings_high", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "domain_scans", "findings_medium", "INTEGER NOT NULL DEFAULT 0")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                session_token TEXT NOT NULL UNIQUE,
                device_label TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                identifier TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS allowlist_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                indicator TEXT NOT NULL,
                indicator_type TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(user_id, indicator)
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS verified_fixes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                scan_id INTEGER,
                target TEXT NOT NULL,
                finding_title TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                verified_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _public_user_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data.pop("password_hash", None)
    data.pop("totp_secret", None)
    data.pop("backup_codes_json", None)
    data["display_name"] = data.get("full_name") or data["username"]
    data["notify_alerts"] = bool(data.get("notify_alerts", 1))
    data["notify_reports"] = bool(data.get("notify_reports", 1))
    data["notify_threat_feed"] = bool(data.get("notify_threat_feed", 1))
    data["email_verified"] = bool(data.get("email_verified", 0))
    data["totp_enabled"] = bool(data.get("totp_enabled", 0))
    return data


def create_user(
    username: str,
    email: str,
    password_hash: str,
    full_name: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Insert a new user record and return the public user dict."""
    init_db(db_path)
    created_at = _utc_now_str()
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_name = full_name.strip() or clean_username

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, full_name, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_username, clean_email, password_hash, clean_name, created_at),
        )
        conn.commit()
        user_id = int(cursor.lastrowid)

    return get_user_by_id(user_id, db_path=db_path) or {
        "id": user_id,
        "username": clean_username,
        "email": clean_email,
        "full_name": clean_name,
        "display_name": clean_name,
        "created_at": created_at,
    }


def get_user_by_identifier(identifier: str, db_path: Path | None = None) -> dict[str, Any] | None:
    """Look up a user (including auth fields) by username or email."""
    init_db(db_path)
    needle = identifier.strip()
    if not needle:
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM users
            WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)
            LIMIT 1
            """,
            (needle, needle),
        ).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch public user fields by primary key."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _public_user_dict(row) if row else None


def get_user_auth_by_id(user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch full user row (including password_hash and TOTP fields) by primary key."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


def update_user_profile(
    user_id: int,
    full_name: str,
    email: str,
    job_title: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Update editable user profile details."""
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET full_name = ?, email = ?, job_title = ?
            WHERE id = ?
            """,
            (full_name.strip(), email.strip().lower(), job_title.strip() or "Security Analyst", user_id),
        )
        conn.commit()
    return get_user_by_id(user_id, db_path=db_path)


def update_user_avatar(user_id: int, avatar_path: str, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("UPDATE users SET avatar_path = ? WHERE id = ?", (avatar_path, user_id))
        conn.commit()


def update_user_preferences(
    user_id: int,
    theme: str | None = None,
    notify_alerts: bool | None = None,
    notify_reports: bool | None = None,
    notify_threat_feed: bool | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    init_db(db_path)
    current = get_user_by_id(user_id, db_path=db_path)
    if current is None:
        return None
    new_theme = theme if theme in ("dark", "light") else current.get("theme", "dark")
    alerts_val = int(current["notify_alerts"]) if notify_alerts is None else int(bool(notify_alerts))
    reports_val = int(current["notify_reports"]) if notify_reports is None else int(bool(notify_reports))
    feed_val = int(current["notify_threat_feed"]) if notify_threat_feed is None else int(bool(notify_threat_feed))

    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET theme = ?, notify_alerts = ?, notify_reports = ?, notify_threat_feed = ?
            WHERE id = ?
            """,
            (new_theme, alerts_val, reports_val, feed_val, user_id),
        )
        conn.commit()
    return get_user_by_id(user_id, db_path=db_path)


def update_user_password(user_id: int, new_password_hash: str, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_password_hash, user_id))
        conn.commit()


def mark_email_verified(user_id: int, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (user_id,))
        conn.commit()


def set_user_totp(
    user_id: int,
    secret: str,
    enabled: bool,
    backup_codes: list[str] | None = None,
    db_path: Path | None = None,
) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        if backup_codes is not None:
            hashed_codes = [generate_password_hash(code) for code in backup_codes]
            conn.execute(
                """
                UPDATE users
                SET totp_secret = ?, totp_enabled = ?, backup_codes_json = ?
                WHERE id = ?
                """,
                (secret, int(enabled), json.dumps(hashed_codes), user_id),
            )
        else:
            conn.execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = ? WHERE id = ?",
                (secret, int(enabled), user_id),
            )
        conn.commit()


def consume_backup_code(user_id: int, code: str, db_path: Path | None = None) -> bool:
    """Verify and consume a single-use backup code for 2FA sign-in."""
    init_db(db_path)
    user = get_user_auth_by_id(user_id, db_path=db_path)
    if not user:
        return False
    stored: list[str] = json.loads(user.get("backup_codes_json") or "[]")
    clean = code.strip().upper()
    for idx, hashed in enumerate(stored):
        if check_password_hash(hashed, clean):
            remaining = stored[:idx] + stored[idx + 1:]
            with _connect(db_path) as conn:
                conn.execute(
                    "UPDATE users SET backup_codes_json = ? WHERE id = ?",
                    (json.dumps(remaining), user_id),
                )
                conn.commit()
            return True
    return False


def get_remaining_backup_codes_count(user_id: int, db_path: Path | None = None) -> int:
    user = get_user_auth_by_id(user_id, db_path=db_path)
    if not user:
        return 0
    return len(json.loads(user.get("backup_codes_json") or "[]"))


def delete_user_account(user_id: int, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()


# --- Session & Login History ---

def _summarize_user_agent(ua: str) -> str:
    low = (ua or "").lower()
    browser = "Browser"
    if "edg" in low:
        browser = "Microsoft Edge"
    elif "chrome" in low:
        browser = "Google Chrome"
    elif "firefox" in low:
        browser = "Firefox"
    elif "safari" in low:
        browser = "Safari"
    elif "werkzeug" in low or "python" in low:
        browser = "API / Test Client"

    os_name = "Unknown OS"
    if "windows" in low:
        os_name = "Windows"
    elif "mac os" in low or "macintosh" in low:
        os_name = "macOS"
    elif "linux" in low:
        os_name = "Linux"
    elif "android" in low or "iphone" in low:
        os_name = "Mobile"
    return f"{browser} on {os_name}"


def create_user_session(
    user_id: int,
    ip_address: str,
    user_agent: str,
    db_path: Path | None = None,
) -> str:
    init_db(db_path)
    token = secrets.token_urlsafe(24)
    now = _utc_now_str()
    label = _summarize_user_agent(user_agent)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO user_sessions (user_id, session_token, device_label, ip_address, user_agent, created_at, last_seen_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (user_id, token, label, ip_address or "127.0.0.1", (user_agent or "")[:240], now, now),
        )
        conn.commit()
    return token


def is_session_active(user_id: int, session_token: str | None, db_path: Path | None = None) -> bool:
    if not session_token:
        return True
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT is_active FROM user_sessions WHERE user_id = ? AND session_token = ?",
            (user_id, session_token),
        ).fetchone()
    if row is None:
        return True
    return bool(row["is_active"])


def touch_user_session(session_token: str | None, db_path: Path | None = None) -> None:
    if not session_token:
        return
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE user_sessions SET last_seen_at = ? WHERE session_token = ? AND is_active = 1",
            (_utc_now_str(), session_token),
        )
        conn.commit()


def list_user_sessions(user_id: int, current_token: str | None = None, db_path: Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, session_token, device_label, ip_address, created_at, last_seen_at, is_active
            FROM user_sessions
            WHERE user_id = ? AND is_active = 1
            ORDER BY id DESC
            LIMIT 15
            """,
            (user_id,),
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["is_current"] = bool(current_token and item["session_token"] == current_token)
        item.pop("session_token", None)
        result.append(item)
    return result


def revoke_user_session(user_id: int, session_id: int | None = None, session_token: str | None = None, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        if session_id is not None:
            conn.execute(
                "UPDATE user_sessions SET is_active = 0 WHERE id = ? AND user_id = ?",
                (session_id, user_id),
            )
        elif session_token is not None:
            conn.execute(
                "UPDATE user_sessions SET is_active = 0 WHERE session_token = ? AND user_id = ?",
                (session_token, user_id),
            )
        conn.commit()


def revoke_other_sessions(user_id: int, current_token: str | None, db_path: Path | None = None) -> int:
    init_db(db_path)
    with _connect(db_path) as conn:
        if current_token:
            cur = conn.execute(
                "UPDATE user_sessions SET is_active = 0 WHERE user_id = ? AND session_token != ? AND is_active = 1",
                (user_id, current_token),
            )
        else:
            cur = conn.execute(
                "UPDATE user_sessions SET is_active = 0 WHERE user_id = ? AND is_active = 1",
                (user_id,),
            )
        conn.commit()
        return cur.rowcount


def record_login_event(
    identifier: str,
    ip_address: str,
    user_agent: str,
    status: str,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO login_history (user_id, identifier, ip_address, user_agent, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, identifier[:120], ip_address or "127.0.0.1", _summarize_user_agent(user_agent), status, _utc_now_str()),
        )
        conn.commit()


def list_login_history(user_id: int, limit: int = 10, db_path: Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, identifier, ip_address, user_agent, status, created_at
            FROM login_history
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def create_password_reset_token(user_id: int, db_path: Path | None = None) -> str:
    init_db(db_path)
    token = secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO password_resets (user_id, token, expires_at, used, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (user_id, token, expires_at, now.strftime("%Y-%m-%d %H:%M:%S UTC")),
        )
        conn.commit()
    return token


def verify_password_reset_token(token: str, db_path: Path | None = None) -> dict[str, Any] | None:
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM password_resets WHERE token = ? AND used = 0 LIMIT 1",
            (token,),
        ).fetchone()
    if not row:
        return None
    expires_dt = datetime.strptime(row["expires_at"], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires_dt:
        return None
    return dict(row)


def consume_password_reset_token(token: str, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("UPDATE password_resets SET used = 1 WHERE token = ?", (token,))
        conn.commit()


# --- Scans, Findings, Allowlist, and Verified Fixes ---

def save_scan(
    report: dict[str, Any],
    user_id: int | None = None,
    db_path: Path | None = None,
) -> int:
    """Persist a completed domain or website assessment report and return its row ID."""
    init_db(db_path)
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    assessment_type = report.get("assessment_type", "domain")
    high_count = sum(1 for f in findings if f.get("severity") in ("critical", "high"))
    medium_count = sum(1 for f in findings if f.get("severity") == "medium")

    if assessment_type == "web":
        status_label = f"HTTP {summary.get('http_status', 'N/A')}"
        ip_count = len(report.get("resolved_ips", []))
    else:
        status_label = summary.get("expiry_state", "Unavailable")
        ip_count = int(summary.get("ip_addresses_count", 0))

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO domain_scans (
                user_id, assessment_type, domain, scanned_at, duration_ms, expiry_state,
                dns_records_count, subdomains_count, ip_addresses_count,
                findings_high, findings_medium, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                assessment_type,
                report["domain"],
                report["scanned_at"],
                int(report.get("duration_ms", 0)),
                status_label,
                int(summary.get("dns_records_count", 0)),
                int(summary.get("subdomains_count", 0)),
                ip_count,
                high_count,
                medium_count,
                json.dumps(report),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def list_recent_scans(
    limit: int = 12,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return metadata for the most recent domain and website assessments."""
    init_db(db_path)
    with _connect(db_path) as conn:
        if user_id is not None:
            rows = conn.execute(
                """
                SELECT id, assessment_type, domain, scanned_at, duration_ms, expiry_state,
                       dns_records_count, subdomains_count, ip_addresses_count,
                       findings_high, findings_medium
                FROM domain_scans
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, assessment_type, domain, scanned_at, duration_ms, expiry_state,
                       dns_records_count, subdomains_count, ip_addresses_count,
                       findings_high, findings_medium
                FROM domain_scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


def get_scan_by_id(
    scan_id: int,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Load a full saved assessment report by ID (scoped to user_id when provided)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        if user_id is not None:
            row = conn.execute(
                "SELECT id, report_json FROM domain_scans WHERE id = ? AND user_id = ?",
                (scan_id, user_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT id, report_json FROM domain_scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
    if not row:
        return None
    report = json.loads(row["report_json"])
    report["scan_id"] = row["id"]
    return report


def list_all_user_findings(user_id: int, limit: int = 100, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Extract and prioritize findings across all saved scans for a user."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, assessment_type, domain, scanned_at, report_json
            FROM domain_scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 50
            """,
            (user_id,),
        ).fetchall()
        verified_rows = conn.execute(
            "SELECT target, finding_title, status, verified_at FROM verified_fixes WHERE user_id = ?",
            (user_id,),
        ).fetchall()

    verified_map = {(r["target"], r["finding_title"]): dict(r) for r in verified_rows}
    sev_weight = {"critical": 95, "high": 80, "medium": 55, "low": 25, "info": 10, "ok": 0}
    items: list[dict[str, Any]] = []

    for row in rows:
        report = json.loads(row["report_json"])
        for f in report.get("findings", []):
            sev = (f.get("severity") or "info").lower()
            if sev == "ok":
                continue
            v_info = verified_map.get((row["domain"], f.get("title", "")))
            items.append({
                "scan_id": row["id"],
                "assessment_type": row["assessment_type"],
                "target": row["domain"],
                "scanned_at": row["scanned_at"],
                "severity": sev,
                "category": f.get("category", "General"),
                "title": f.get("title", "Finding"),
                "detail": f.get("detail", ""),
                "risk_score": sev_weight.get(sev, 15),
                "remediation_status": v_info["status"] if v_info else "open",
                "verified_at": v_info["verified_at"] if v_info else None,
            })

    items.sort(key=lambda x: (-x["risk_score"], -x["scan_id"]))
    return items[:limit]


def add_allowlist_entry(
    user_id: int,
    indicator: str,
    indicator_type: str,
    reason: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    init_db(db_path)
    clean = indicator.strip().lower()
    now = _utc_now_str()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO allowlist_entries (user_id, indicator, indicator_type, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id, indicator) DO UPDATE SET
                indicator_type = excluded.indicator_type,
                reason = excluded.reason
            """,
            (user_id, clean, indicator_type, reason.strip(), now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM allowlist_entries WHERE user_id = ? AND indicator = ?",
            (user_id, clean),
        ).fetchone()
    return dict(row)


def list_allowlist_entries(user_id: int, db_path: Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM allowlist_entries WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def remove_allowlist_entry(user_id: int, entry_id: int, db_path: Path | None = None) -> None:
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM allowlist_entries WHERE id = ? AND user_id = ?", (entry_id, user_id))
        conn.commit()


def record_verified_fix(
    user_id: int,
    target: str,
    finding_title: str,
    status: str = "verified",
    notes: str = "",
    scan_id: int | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    init_db(db_path)
    now = _utc_now_str()
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO verified_fixes (user_id, scan_id, target, finding_title, status, notes, verified_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, scan_id, target, finding_title, status, notes, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM verified_fixes WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def list_verified_fixes(user_id: int, limit: int = 20, db_path: Path | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM verified_fixes WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_overview_stats(user_id: int, db_path: Path | None = None) -> dict[str, Any]:
    """Compute real accumulated assessment statistics for the Overview dashboard."""
    init_db(db_path)
    with _connect(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN assessment_type = 'domain' THEN 1 ELSE 0 END) AS domain_scans_count,
                SUM(CASE WHEN assessment_type = 'web' THEN 1 ELSE 0 END) AS web_scans_count,
                COUNT(DISTINCT domain) AS unique_targets,
                COALESCE(SUM(dns_records_count), 0) AS total_dns_records,
                COALESCE(SUM(subdomains_count), 0) AS total_subdomains,
                COALESCE(SUM(ip_addresses_count), 0) AS total_ips,
                COALESCE(SUM(findings_high), 0) AS total_high_findings,
                COALESCE(SUM(findings_medium), 0) AS total_medium_findings,
                MAX(scanned_at) AS last_scan_at
            FROM domain_scans
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

        expiry_rows = conn.execute(
            """
            SELECT COALESCE(expiry_state, 'Unavailable') AS state, COUNT(*) AS cnt
            FROM domain_scans
            WHERE user_id = ? AND assessment_type = 'domain'
            GROUP BY COALESCE(expiry_state, 'Unavailable')
            """,
            (user_id,),
        ).fetchall()

        trend_rows = conn.execute(
            """
            SELECT SUBSTR(scanned_at, 1, 10) AS scan_date,
                   COUNT(*) AS scans,
                   COALESCE(SUM(findings_high + findings_medium), 0) AS findings
            FROM domain_scans
            WHERE user_id = ?
            GROUP BY SUBSTR(scanned_at, 1, 10)
            ORDER BY scan_date ASC
            LIMIT 12
            """,
            (user_id,),
        ).fetchall()

    all_findings = list_all_user_findings(user_id, limit=200, db_path=db_path)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in all_findings:
        sev = f["severity"]
        if sev in sev_counts:
            sev_counts[sev] += 1

    verified_fixes = list_verified_fixes(user_id, limit=10, db_path=db_path)
    open_findings_count = sum(sev_counts.values())
    total_tracked = open_findings_count + len(verified_fixes)
    verified_pct = round((len(verified_fixes) / total_tracked) * 100) if total_tracked else (100 if (agg and agg["total_scans"] > 0) else 0)

    # Risk score 0-100 based on weighted open findings
    raw_risk = sev_counts["critical"] * 25 + sev_counts["high"] * 15 + sev_counts["medium"] * 7 + sev_counts["low"] * 2
    risk_score = min(100, raw_risk) if open_findings_count else 0

    stats = dict(agg) if agg else {}
    stats["domain_scans_count"] = stats.get("domain_scans_count") or 0
    stats["web_scans_count"] = stats.get("web_scans_count") or 0
    stats["expiry_breakdown"] = {row["state"]: row["cnt"] for row in expiry_rows}
    stats["severity_breakdown"] = sev_counts
    stats["open_findings_count"] = open_findings_count
    stats["high_or_critical_count"] = sev_counts["critical"] + sev_counts["high"]
    stats["risk_score"] = risk_score
    stats["verified_fixes_count"] = len(verified_fixes)
    stats["verified_fixes_pct"] = verified_pct
    stats["recent_findings"] = all_findings[:5]
    stats["trend_series"] = [dict(r) for r in trend_rows]
    stats["verified_fixes"] = verified_fixes[:5]
    return stats
