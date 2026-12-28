"""Threat intelligence reputation lookup (Offline-first with optional VirusTotal v3)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import requests

from config import OFFLINE_MODE, VT_API_KEY

_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


def detect_ioc_type(indicator: str) -> str:
    val = indicator.strip()
    if _HASH_RE.match(val):
        return "hash"
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        return "domain"


def lookup_reputation(
    indicator: str,
    local_watchlist: list[dict[str, Any]],
) -> dict[str, Any]:
    """Check an indicator against local watchlist and optionally VirusTotal API v3."""
    clean = indicator.strip().lower()
    ioc_type = detect_ioc_type(clean)

    # 1. Always check local watchlist first
    for item in local_watchlist:
        watched = item["indicator"].lower()
        if clean == watched or (ioc_type == "domain" and clean.endswith(f".{watched}")):
            return {
                "indicator": clean,
                "ioc_type": ioc_type,
                "provider": item.get("source", "Local Watchlist"),
                "verdict": "MATCHED_WATCHLIST",
                "severity": item.get("severity", "HIGH"),
                "score": f"Severity: {item.get('severity', 'HIGH')}",
                "details": {
                    "description": item.get("description", ""),
                    "mitre_id": item.get("mitre_id", ""),
                    "mode": "offline",
                },
            }

    # 2. If offline mode or no API key, return clean offline status
    if OFFLINE_MODE or not VT_API_KEY:
        return {
            "indicator": clean,
            "ioc_type": ioc_type,
            "provider": "PacketSleuth Offline Mode",
            "verdict": "NOT_IN_LOCAL_WATCHLIST",
            "severity": "INFO",
            "score": "Offline",
            "details": {
                "note": (
                    "No local watchlist hit. Set PACKETSLEUTH_OFFLINE_MODE=false and "
                    "VT_API_KEY to enable optional VirusTotal v3 lookups."
                ),
            },
        }

    # 3. Optional VirusTotal API v3 lookup
    endpoint_map = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{clean}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{clean}",
        "hash": f"https://www.virustotal.com/api/v3/files/{clean}",
    }
    try:
        resp = requests.get(
            endpoint_map[ioc_type],
            headers={"x-apikey": VT_API_KEY},
            timeout=10,
        )
        if resp.status_code == 404:
            return {
                "indicator": clean,
                "ioc_type": ioc_type,
                "provider": "VirusTotal API v3",
                "verdict": "UNKNOWN",
                "severity": "INFO",
                "score": "0/0",
                "details": {"status_code": 404},
            }
        resp.raise_for_status()
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
        verdict = "MALICIOUS" if malicious > 0 else ("SUSPICIOUS" if suspicious > 0 else "CLEAN")
        severity = "HIGH" if malicious >= 3 else ("MEDIUM" if malicious > 0 or suspicious > 0 else "INFO")
        return {
            "indicator": clean,
            "ioc_type": ioc_type,
            "provider": "VirusTotal API v3",
            "verdict": verdict,
            "severity": severity,
            "score": f"{malicious + suspicious}/{total}",
            "details": {"stats": stats},
        }
    except Exception as exc:
        return {
            "indicator": clean,
            "ioc_type": ioc_type,
            "provider": "VirusTotal API v3",
            "verdict": "LOOKUP_ERROR",
            "severity": "INFO",
            "score": "Error",
            "details": {"error": str(exc)},
        }
