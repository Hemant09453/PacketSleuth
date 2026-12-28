"""Offline IOC matching against PacketSleuth's local threat watchlist."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

# Built-in benign documentation/training IOC indicators for offline demonstration
DEFAULT_SEED_IOCS: list[dict[str, str]] = [
    {
        "indicator": "198.51.100.77",
        "ioc_type": "ip",
        "severity": "CRITICAL",
        "source": "PacketSleuth Offline Feed (TEST-NET-2)",
        "description": "Simulated external C2 staging server (RFC 5737 documentation IP).",
        "mitre_id": "T1071.001",
    },
    {
        "indicator": "203.0.113.45",
        "ioc_type": "ip",
        "severity": "HIGH",
        "source": "PacketSleuth Offline Feed (TEST-NET-3)",
        "description": "Simulated suspicious exfiltration endpoint (RFC 5737 documentation IP).",
        "mitre_id": "T1041",
    },
    {
        "indicator": "sync-telemetry-cdn.example",
        "ioc_type": "domain",
        "severity": "HIGH",
        "source": "PacketSleuth Offline Feed (RFC 2606)",
        "description": "Simulated C2 beacon domain used in forensic lab exercises.",
        "mitre_id": "T1071.004",
    },
    {
        "indicator": "update-check-node.invalid",
        "ioc_type": "domain",
        "severity": "HIGH",
        "source": "PacketSleuth Offline Feed (RFC 2606)",
        "description": "Simulated DNS tunneling / staging domain.",
        "mitre_id": "T1048.003",
    },
]


def match_iocs(
    packets: list[dict[str, Any]],
    watchlist: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Match packet IPs, DNS queries, HTTP hosts, and TLS SNIs against the local IOC watchlist."""
    ip_iocs = {i["indicator"].lower(): i for i in watchlist if i["ioc_type"] == "ip"}
    domain_iocs = {i["indicator"].lower(): i for i in watchlist if i["ioc_type"] == "domain"}

    hits: dict[tuple[str, str], dict[str, Any]] = {}
    evidence: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for p in packets:
        src = (p.get("src_ip") or "").lower()
        dst = (p.get("dst_ip") or "").lower()
        for ip_val in (src, dst):
            if ip_val in ip_iocs:
                key = ("ip", ip_val)
                hits[key] = ip_iocs[ip_val]
                evidence[key].append(p)

        details = p.get("details") or {}
        domains_in_pkt: set[str] = set()
        if "dns" in details and details["dns"].get("qname"):
            domains_in_pkt.add(details["dns"]["qname"].lower())
        if "http" in details and details["http"].get("host"):
            domains_in_pkt.add(details["http"]["host"].split(":")[0].lower())
        if "tls" in details and details["tls"].get("sni"):
            domains_in_pkt.add(details["tls"]["sni"].lower())

        for dom in domains_in_pkt:
            for watched_dom, meta in domain_iocs.items():
                if dom == watched_dom or dom.endswith(f".{watched_dom}"):
                    key = ("domain", watched_dom)
                    hits[key] = meta
                    evidence[key].append(p)

    alerts: list[dict[str, Any]] = []
    summary_matches: list[dict[str, Any]] = []

    for (ioc_type, indicator), meta in hits.items():
        pkts = evidence[(ioc_type, indicator)]
        first_p = pkts[0]
        last_p = pkts[-1]
        pkt_nos = [p["packet_no"] for p in pkts[:25]]
        summary_matches.append(
            {
                "indicator": indicator,
                "ioc_type": ioc_type,
                "severity": meta.get("severity", "HIGH"),
                "source": meta.get("source", "Local Watchlist"),
                "description": meta.get("description", ""),
                "hits": len(pkts),
                "first_seen": first_p["timestamp_iso"],
                "last_seen": last_p["timestamp_iso"],
                "evidence_packets": pkt_nos,
            }
        )
        alerts.append(
            {
                "rule_name": f"Threat Intelligence IOC Match ({ioc_type.upper()})",
                "category": "Threat Intelligence",
                "severity": meta.get("severity", "HIGH").upper(),
                "confidence": "High",
                "mitre_id": meta.get("mitre_id") or "T1071",
                "mitre_tactic": "Command and Control",
                "src_ip": first_p.get("src_ip", ""),
                "dst_ip": first_p.get("dst_ip", "") if ioc_type == "ip" else indicator,
                "protocol": first_p.get("app_protocol") or first_p.get("protocol") or "TCP",
                "first_seen": first_p["timestamp_iso"],
                "last_seen": last_p["timestamp_iso"],
                "evidence_packets": pkt_nos,
                "metrics": {
                    "indicator": indicator,
                    "ioc_type": ioc_type,
                    "hit_count": len(pkts),
                    "feed_source": meta.get("source", "Local Watchlist"),
                },
                "explanation": (
                    f"Observed {len(pkts)} packet(s) referencing watchlist {ioc_type.upper()} indicator "
                    f"'{indicator}'. Source note: {meta.get('description', 'Matched local feed')}. "
                    "Treat threat intelligence hits as supporting evidence requiring corroboration."
                ),
                "recommendation": (
                    "Isolate or monitor the communicating internal host, verify DNS/proxy logs, "
                    "and check if additional internal systems contacted the same indicator."
                ),
            }
        )

    return alerts, summary_matches
