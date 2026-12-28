"""SSL certificate validity, expiry, and TLS version/configuration inspection."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any


def _flatten_name(name_tuple: tuple[Any, ...]) -> str:
    parts: list[str] = []
    for rdn in name_tuple or ():
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts) or "Unknown"


def _probe_tls_version(hostname: str, port: int, tls_ver: ssl.TLSVersion, timeout: float = 3.0) -> bool:
    """Check whether the server accepts a specific TLS protocol version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = tls_ver
        ctx.maximum_version = tls_ver
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def inspect_ssl_tls(hostname: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any]:
    """Inspect X.509 certificate validity, expiry, and TLS configuration."""
    context = ssl.create_default_context()
    now = datetime.now(timezone.utc)
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                protocol = tls_sock.version() or "Unknown"
                cipher_info = tls_sock.cipher() or ("Unknown", "", 0)
    except ssl.SSLCertVerificationError as exc:
        return {
            "hostname": hostname,
            "port": port,
            "status": "invalid",
            "valid": False,
            "error": str(exc),
            "expiry_state": "Invalid Certificate",
            "days_remaining": None,
            "tls_version": None,
            "supported_versions": [],
            "cipher": None,
            "issuer": None,
            "subject": None,
            "san_count": 0,
        }
    except (OSError, ssl.SSLError) as exc:
        return {
            "hostname": hostname,
            "port": port,
            "status": "unavailable",
            "valid": False,
            "error": str(exc),
            "expiry_state": "Unavailable",
            "days_remaining": None,
            "tls_version": None,
            "supported_versions": [],
            "cipher": None,
            "issuer": None,
            "subject": None,
            "san_count": 0,
        }

    not_after_raw = cert.get("notAfter")
    not_before_raw = cert.get("notBefore")
    days_remaining: int | None = None
    expiry_state = "Unknown"
    valid = True

    if not_after_raw:
        not_after_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (not_after_dt - now).days
        if days_remaining < 0:
            expiry_state = "Expired"
            valid = False
        elif days_remaining <= 30:
            expiry_state = "Expiring Soon"
        else:
            expiry_state = "Valid"

    supported_versions: list[str] = []
    for label, ver in (("TLSv1.3", ssl.TLSVersion.TLSv1_3), ("TLSv1.2", ssl.TLSVersion.TLSv1_2)):
        if _probe_tls_version(hostname, port, ver, timeout=2.5):
            supported_versions.append(label)

    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
    weak_tls = protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")

    return {
        "hostname": hostname,
        "port": port,
        "status": "ok" if valid and not weak_tls else "warning",
        "valid": valid,
        "error": None,
        "subject": _flatten_name(cert.get("subject", ())),
        "issuer": _flatten_name(cert.get("issuer", ())),
        "not_before": not_before_raw,
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "expiry_state": expiry_state,
        "tls_version": protocol,
        "supported_versions": supported_versions or ([protocol] if protocol != "Unknown" else []),
        "weak_tls": weak_tls,
        "cipher": cipher_info[0],
        "cipher_bits": cipher_info[2],
        "san_count": len(sans),
        "sans": sans[:12],
    }
