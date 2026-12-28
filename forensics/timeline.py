"""Chronological forensic timeline reconstruction."""

from __future__ import annotations

from typing import Any


def build_timeline(
    packets: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    src_ip: str | None = None,
    dst_ip: str | None = None,
    protocol: str | None = None,
    severity: str | None = None,
    limit: int = 400,
) -> list[dict[str, Any]]:
    """Combine key packet events and security alerts into a filterable chronological timeline."""
    events: list[dict[str, Any]] = []

    # 1. Include all alerts as high-signal timeline markers
    for a in alerts:
        events.append(
            {
                "timestamp_iso": a.get("first_seen") or "",
                "kind": "ALERT",
                "severity": (a.get("severity") or "MEDIUM").upper(),
                "protocol": a.get("protocol") or "ALERT",
                "src_ip": a.get("src_ip") or "",
                "dst_ip": a.get("dst_ip") or "",
                "summary": f"[{a.get('alert_id')}] {a.get('rule_name')}",
                "detail": a.get("explanation", "")[:180],
                "packet_no": (a.get("evidence_packets") or [None])[0],
                "mitre_id": a.get("mitre_id") or "",
            }
        )

    # 2. Include notable packet-level events (DNS, HTTP, TLS ClientHello, TCP SYN/RST, ICMP)
    for p in packets:
        details = p.get("details") or {}
        proto = p.get("app_protocol") or p.get("protocol") or "OTHER"
        include = False
        event_summary = p.get("info") or ""
        event_sev = "INFO"

        if "dns" in details:
            include = True
            d = details["dns"]
            if d.get("rcode") == "NXDOMAIN":
                event_sev = "LOW"
            event_summary = f"DNS {'Resp' if d.get('is_response') else 'Query'}: {d.get('qname')} ({d.get('qtype')})"
            if d.get("is_response") and d.get("answers"):
                event_summary += f" -> {', '.join(d['answers'][:2])}"
        elif "http" in details:
            include = True
            h = details["http"]
            if h.get("kind") == "request":
                event_summary = f"HTTP {h.get('method')} {h.get('host', '')}{h.get('uri', '')}"
            else:
                event_summary = f"HTTP Response {h.get('status_code')} {h.get('reason', '')}"
        elif "tls" in details:
            include = True
            t = details["tls"]
            event_summary = f"{t.get('tls_version', 'TLS')} ClientHello SNI={t.get('sni') or 'unknown'}"
        elif p.get("protocol") == "ICMP":
            include = True
            event_summary = p.get("info") or "ICMP Event"
        elif p.get("protocol") == "TCP":
            flags = p.get("tcp_flags") or ""
            if ("S" in flags and "A" not in flags) or "R" in flags:
                include = True
                event_summary = f"TCP {p.get('src_port')} -> {p.get('dst_port')} [{flags}]"

        if include:
            events.append(
                {
                    "timestamp_iso": p.get("timestamp_iso") or "",
                    "kind": "PACKET",
                    "severity": event_sev,
                    "protocol": proto,
                    "src_ip": p.get("src_ip") or "",
                    "dst_ip": p.get("dst_ip") or "",
                    "summary": event_summary,
                    "detail": f"Pkt #{p['packet_no']} • {p.get('length', 0)} bytes",
                    "packet_no": p["packet_no"],
                    "mitre_id": "",
                }
            )

    # Apply filters
    filtered: list[dict[str, Any]] = []
    proto_filter = protocol.upper() if protocol and protocol.upper() != "ALL" else None
    sev_filter = severity.upper() if severity and severity.upper() != "ALL" else None

    for ev in events:
        if src_ip and src_ip not in ev["src_ip"]:
            continue
        if dst_ip and dst_ip not in ev["dst_ip"]:
            continue
        if proto_filter and ev["protocol"].upper() != proto_filter:
            continue
        if sev_filter and ev["severity"].upper() != sev_filter:
            continue
        filtered.append(ev)

    filtered.sort(key=lambda e: (e["timestamp_iso"], 0 if e["kind"] == "ALERT" else 1))
    return filtered[:limit]
