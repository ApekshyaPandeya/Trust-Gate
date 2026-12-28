"""Orchestrator for TrustGate Website Assessment workflow (Checks 7-13)."""

from __future__ import annotations

import socket
import time
from datetime import datetime, timezone
from typing import Any

import requests

from tools.ssl_tls_checker import inspect_ssl_tls
from tools.validators import normalize_web_target
from tools.web_checker import (
    analyze_cookie_security,
    analyze_security_headers,
    check_directory_listing,
    check_https_enforcement,
    fetch_http_target,
)


def _resolve_target_host_ips(hostname: str) -> list[str]:
    """Resolve the web target hostname to IP address(es) via socket."""
    ips: list[str] = []
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            ip = sockaddr[0]
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror:
        return []
    return ips


def _derive_web_findings(
    headers_res: dict[str, Any],
    cookies_res: dict[str, Any],
    ssl_res: dict[str, Any] | None = None,
    https_res: dict[str, Any] | None = None,
    dir_res: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Convert checks 7-13 (SSL/TLS, HTTPS, Headers, Cookies, Directory Listing) into findings."""
    findings: list[dict[str, str]] = []

    if not headers_res.get("https_active"):
        findings.append({
            "severity": "medium",
            "category": "HTTPS Enforcement",
            "title": "Target served over unencrypted HTTP",
            "detail": f"Final URL is {headers_res.get('final_url')}. Enable HTTPS and redirect all HTTP traffic.",
        })
    elif https_res and https_res.get("status") == "ok" and not https_res.get("enforced"):
        findings.append({
            "severity": "medium",
            "category": "HTTPS Enforcement",
            "title": "HTTP does not redirect to HTTPS",
            "detail": https_res.get("detail", "Configure a 301 redirect from HTTP to HTTPS."),
        })
    else:
        findings.append({
            "severity": "ok",
            "category": "HTTPS Enforcement",
            "title": "HTTPS active and enforced",
            "detail": f"Final response served over HTTPS ({headers_res.get('final_url')}).",
        })

    if ssl_res and ssl_res.get("status") != "unavailable":
        if not ssl_res.get("valid"):
            findings.append({
                "severity": "high",
                "category": "SSL/TLS",
                "title": f"SSL certificate issue: {ssl_res.get('expiry_state')}",
                "detail": ssl_res.get("error") or "Certificate validation failed.",
            })
        elif ssl_res.get("expiry_state") == "Expiring Soon":
            findings.append({
                "severity": "medium",
                "category": "SSL/TLS",
                "title": f"SSL certificate expires in {ssl_res.get('days_remaining')} day(s)",
                "detail": f"Issuer: {ssl_res.get('issuer')}. Renew TLS certificate promptly.",
            })
        else:
            findings.append({
                "severity": "ok",
                "category": "SSL/TLS",
                "title": f"TLS {ssl_res.get('tls_version')} active ({ssl_res.get('days_remaining')}d remaining)",
                "detail": f"Cipher: {ssl_res.get('cipher')} · Issuer: {ssl_res.get('issuer')}.",
            })

    for item in headers_res.get("headers", []):
        if item["status"] in ("missing", "weak") and item["severity"] in ("high", "medium", "low"):
            findings.append({
                "severity": item["severity"],
                "category": "Security Headers",
                "title": f"{item['header']} is {item['status']}",
                "detail": f"{item['explanation']} Remediation: {item['remediation']}",
            })

    if dir_res and dir_res.get("exposed_count", 0) > 0:
        paths = ", ".join(p["path"] for p in dir_res.get("exposed_paths", []))
        findings.append({
            "severity": "high",
            "category": "Directory Exposure",
            "title": f"Directory listing enabled ({paths})",
            "detail": "Disable autoindex / directory browsing on web server directories.",
        })

    for cookie in cookies_res.get("cookies", []):
        if cookie.get("issues"):
            findings.append({
                "severity": cookie["severity"],
                "category": "Cookies",
                "title": f"Cookie '{cookie['name']}' missing security attributes",
                "detail": "; ".join(cookie["issues"]) + f". Remediation: {cookie['remediation']}",
            })
        else:
            findings.append({
                "severity": "ok",
                "category": "Cookies",
                "title": f"Cookie '{cookie['name']}' has secure attributes",
                "detail": "HttpOnly, Secure, and SameSite are configured.",
            })

    return findings


def run_web_assessment(raw_url: str, timeout: float = 8.0) -> dict[str, Any]:
    """Execute Website Assessment checks 7-13: SSL/TLS, HTTPS enforcement, Headers, Cookies, Directory Listing."""
    target = normalize_web_target(raw_url)
    started = time.perf_counter()

    resolved_ips = _resolve_target_host_ips(str(target["hostname"]))

    try:
        normalized, response = fetch_http_target(str(target["url"]), timeout=timeout)
    except requests.RequestException as exc:
        raise ValueError(f"Could not connect to '{target['url']}': {exc}") from exc

    headers_res = analyze_security_headers(normalized, response)
    cookies_res = analyze_cookie_security(normalized, response)
    https_res = check_https_enforcement(normalized)
    ssl_res = (
        inspect_ssl_tls(str(normalized["hostname"]), int(normalized.get("port") or 443))
        if normalized["scheme"] == "https"
        else {
            "hostname": normalized["hostname"],
            "port": normalized.get("port", 80),
            "status": "unavailable",
            "valid": False,
            "error": "Target is using plain HTTP.",
            "expiry_state": "No HTTPS",
            "days_remaining": None,
            "tls_version": None,
            "supported_versions": [],
        }
    )
    dir_res = check_directory_listing(normalized)

    findings = _derive_web_findings(headers_res, cookies_res, ssl_res, https_res, dir_res)
    duration_ms = round((time.perf_counter() - started) * 1000)

    high_cnt = sum(1 for f in findings if f["severity"] in ("critical", "high"))
    med_cnt = sum(1 for f in findings if f["severity"] == "medium")
    low_cnt = sum(1 for f in findings if f["severity"] == "low")

    return {
        "assessment_type": "web",
        "domain": str(normalized["url"]),
        "target_url": str(normalized["url"]),
        "hostname": str(normalized["hostname"]),
        "resolved_ips": resolved_ips,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "duration_ms": duration_ms,
        "summary": {
            "tools_completed": 5,
            "tools_total": 5,
            "http_status": headers_res["http_status"],
            "https_active": headers_res["https_active"],
            "https_enforced": https_res.get("enforced", False),
            "tls_version": ssl_res.get("tls_version"),
            "ssl_expiry_state": ssl_res.get("expiry_state"),
            "headers_present": headers_res["present_count"],
            "headers_missing": headers_res["missing_count"],
            "cookies_count": cookies_res["total_cookies"],
            "insecure_cookies_count": cookies_res["insecure_count"],
            "directory_exposed_count": dir_res["exposed_count"],
            "findings_high": high_cnt,
            "findings_medium": med_cnt,
            "findings_low": low_cnt,
        },
        "findings": findings,
        "tools": {
            "security_headers": headers_res,
            "cookie_security": cookies_res,
            "https_enforcement": https_res,
            "ssl_tls": ssl_res,
            "directory_listing": dir_res,
        },
    }
