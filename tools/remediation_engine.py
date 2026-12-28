"""Automatic security configuration fix generator (#17) and guided remediation engine (#18)."""

from __future__ import annotations

from typing import Any

RECOMMENDED_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def build_guided_recommendations(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Map open findings to concrete guided remediation steps (#18)."""
    guided: list[dict[str, str]] = []
    for f in findings:
        if (f.get("severity") or "").lower() == "ok":
            continue
        cat = f.get("category", "General")
        title = f.get("title", "")
        target = f.get("target", "")
        steps = f.get("detail", "")

        if "Cookie" in cat:
            action = "Set HttpOnly, Secure (HTTPS), and SameSite=Lax on session and auth cookies."
        elif "Header" in cat:
            action = "Add the missing HTTP security header in your Flask after_request hook or reverse proxy."
        elif "HTTPS" in cat:
            action = "Configure TLS termination and return a 301 redirect from http:// to https://."
        elif "SSL/TLS" in cat:
            action = "Renew or replace the X.509 certificate and restrict protocols to TLSv1.2 / TLSv1.3."
        elif "Directory" in cat:
            action = "Disable directory indexing (Apache: Options -Indexes, Nginx: autoindex off)."
        elif "DNS" in cat:
            action = "Publish an SPF TXT record (v=spf1 ...) and validate authoritative DNS records."
        elif "Ports" in cat:
            action = "Close unused TCP ports at the host firewall and restrict admin services to VPN/allowlists."
        else:
            action = "Review target configuration and apply principle of least privilege."

        guided.append({
            "severity": (f.get("severity") or "info").lower(),
            "category": cat,
            "target": target,
            "title": title,
            "guidance": action,
            "detail": steps,
        })
    return guided


def generate_auto_fix_configs(
    report: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Generate automatic Flask, Nginx, and Apache security configuration fixes (#17)."""
    missing_headers: list[str] = list(RECOMMENDED_HEADERS.keys())
    needs_https_redirect = True
    needs_cookie_hardening = True
    target_label = "your-target"

    if report:
        target_label = report.get("domain", "your-target")
        tools = report.get("tools", {})
        hdr_tool = tools.get("security_headers") or {}
        if hdr_tool.get("headers"):
            missing_headers = [
                h["header"] for h in hdr_tool["headers"] if h.get("status") in ("missing", "weak")
            ] or list(RECOMMENDED_HEADERS.keys())
        https_tool = tools.get("https_enforcement") or {}
        needs_https_redirect = not bool(https_tool.get("enforced"))
        cookie_tool = tools.get("cookie_security") or {}
        needs_cookie_hardening = cookie_tool.get("insecure_count", 1) > 0

    flask_lines = [
        f'"""TrustGate Auto-Generated Flask Security Configuration for {target_label}."""',
        "from flask import redirect, request",
        "",
        "def register_trustgate_hardening(app):",
    ]
    if needs_cookie_hardening:
        flask_lines.extend([
            '    app.config["SESSION_COOKIE_HTTPONLY"] = True',
            '    app.config["SESSION_COOKIE_SECURE"] = True',
            '    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"',
        ])
    if needs_https_redirect:
        flask_lines.extend([
            "",
            "    @app.before_request",
            "    def enforce_https():",
            '        if not request.is_secure and request.headers.get("X-Forwarded-Proto", "http") != "https":',
            '            return redirect(request.url.replace("http://", "https://", 1), code=301)',
        ])
    flask_lines.extend([
        "",
        "    @app.after_request",
        "    def set_security_headers(response):",
    ])
    for h_name in missing_headers:
        h_val = RECOMMENDED_HEADERS.get(h_name, "")
        if h_val:
            flask_lines.append(f'        response.headers.setdefault("{h_name}", "{h_val}")')
    flask_lines.append("        return response")

    nginx_lines = [
        f"# TrustGate Auto-Generated Nginx Hardening for {target_label}",
        "autoindex off;",
    ]
    if needs_https_redirect:
        nginx_lines.append("return 301 https://$host$request_uri;")
    for h_name in missing_headers:
        h_val = RECOMMENDED_HEADERS.get(h_name, "")
        if h_val:
            nginx_lines.append(f'add_header {h_name} "{h_val}" always;')

    apache_lines = [
        f"# TrustGate Auto-Generated Apache .htaccess Hardening for {target_label}",
        "Options -Indexes",
        "<IfModule mod_headers.c>",
    ]
    for h_name in missing_headers:
        h_val = RECOMMENDED_HEADERS.get(h_name, "")
        if h_val:
            apache_lines.append(f'    Header always set {h_name} "{h_val}"')
    apache_lines.append("</IfModule>")

    return {
        "flask": "\n".join(flask_lines) + "\n",
        "nginx": "\n".join(nginx_lines) + "\n",
        "apache": "\n".join(apache_lines) + "\n",
    }
