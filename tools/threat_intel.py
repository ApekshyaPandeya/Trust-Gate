"""Threat Intelligence validation, confidence scoring, STIX 2.1, and TAXII 2.1 formatting."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Any

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def classify_indicator(raw_indicator: str) -> tuple[str, str]:
    """Classify and normalize an indicator as ipv4, ipv6, or domain."""
    clean = (raw_indicator or "").strip().lower()
    if not clean:
        raise ValueError("Please enter an IP address or domain indicator.")
    try:
        ip_obj = ipaddress.ip_address(clean)
        return str(ip_obj), ("ipv6-addr" if ip_obj.version == 6 else "ipv4-addr")
    except ValueError:
        pass

    if _DOMAIN_RE.match(clean):
        return clean, "domain-name"
    raise ValueError(f"Unsupported indicator format '{raw_indicator}'. Enter a valid IP or domain.")


def score_threat_indicator(
    indicator: str,
    allowlisted: bool = False,
    evidence_count: int = 1,
    severity_hint: str = "medium",
    recent: bool = True,
) -> dict[str, Any]:
    """Compute a transparent TrustGate confidence score (0-100) and trust decision."""
    normalized, ind_type = classify_indicator(indicator)

    if allowlisted:
        return {
            "indicator": normalized,
            "indicator_type": ind_type,
            "allowlisted": True,
            "confidence_score": 0,
            "decision": "REJECTED_ALLOWLISTED",
            "reason": "Indicator matches trusted SQLite allowlist and must never be blocked.",
        }

    is_private = False
    if ind_type in ("ipv4-addr", "ipv6-addr"):
        ip_obj = ipaddress.ip_address(normalized)
        is_private = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved

    sev_base = {"critical": 45, "high": 38, "medium": 26, "low": 15, "info": 8}.get(severity_hint.lower(), 20)
    evidence_pts = min(35, max(0, int(evidence_count)) * 10)
    recency_pts = 20 if recent else 5
    private_penalty = -35 if is_private else 0

    score = max(0, min(100, sev_base + evidence_pts + recency_pts + private_penalty))
    if score >= 70:
        decision = "ACCEPTED_SHAREABLE"
    elif score >= 45:
        decision = "REVIEW_REQUIRED"
    else:
        decision = "LOW_CONFIDENCE"

    return {
        "indicator": normalized,
        "indicator_type": ind_type,
        "allowlisted": False,
        "is_private_or_loopback": is_private,
        "confidence_score": score,
        "decision": decision,
        "reason": (
            "Meets TrustGate confidence threshold (>=70) for STIX/TAXII sharing."
            if decision == "ACCEPTED_SHAREABLE"
            else "Below automatic block threshold; held for analyst review."
        ),
    }


def build_stix_indicator(scored: dict[str, Any]) -> dict[str, Any]:
    """Convert a validated indicator into a STIX 2.1 Indicator SDO."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ind = scored["indicator"]
    ind_type = scored["indicator_type"]
    if ind_type == "ipv4-addr":
        pattern = f"[ipv4-addr:value = '{ind}']"
    elif ind_type == "ipv6-addr":
        pattern = f"[ipv6-addr:value = '{ind}']"
    else:
        pattern = f"[domain-name:value = '{ind}']"

    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, ind)}",
        "created": now_iso,
        "modified": now_iso,
        "name": f"TrustGate Indicator: {ind}",
        "description": scored.get("reason", "TrustGate validated security indicator."),
        "indicator_types": ["malicious-activity" if scored["confidence_score"] >= 70 else "anomalous-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": now_iso,
        "confidence": scored["confidence_score"],
        "labels": [scored["decision"].lower()],
    }


def build_taxii_bundle(indicators: list[dict[str, Any]]) -> dict[str, Any]:
    """Wrap STIX 2.1 objects into a TAXII 2.1 / STIX Bundle envelope."""
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": indicators,
    }
