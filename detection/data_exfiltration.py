"""Large outbound data transfer / potential exfiltration detection (MITRE ATT&CK T1041)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from core.flow_analyzer import classify_ip


def detect_data_exfiltration(
    packets: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Flag unusually large outbound transfers from internal hosts to external destinations."""
    bytes_thresh = int(thresholds.get("exfil_bytes_threshold", 50 * 1024))
    ratio_thresh = float(thresholds.get("exfil_ratio_threshold", 3.0))

    pair_out: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pair_in: dict[tuple[str, str], int] = defaultdict(int)

    for p in packets:
        src = p.get("src_ip")
        dst = p.get("dst_ip")
        if not src or not dst:
            continue
        length = int(p.get("length", 0))
        src_scope = classify_ip(src)
        dst_scope = classify_ip(dst)
        if src_scope == "internal" and dst_scope == "external":
            pair_out[(src, dst)].append(p)
        elif src_scope == "external" and dst_scope == "internal":
            pair_in[(dst, src)] += length

    findings: list[dict[str, Any]] = []
    for (src, dst), pkts in pair_out.items():
        sent_bytes = sum(int(p.get("length", 0)) for p in pkts)
        recv_bytes = pair_in.get((src, dst), 0)
        ratio = round(sent_bytes / max(recv_bytes, 1), 2)
        if sent_bytes >= bytes_thresh and ratio >= ratio_thresh:
            kb = sent_bytes / 1024.0
            severity = "HIGH" if sent_bytes >= bytes_thresh * 2 else "MEDIUM"
            if sent_bytes >= bytes_thresh * 5:
                severity = "CRITICAL"
            proto = pkts[0].get("app_protocol") or pkts[0].get("protocol") or "TCP"
            findings.append(
                {
                    "rule_name": "Large Outbound Data Transfer",
                    "category": "Exfiltration",
                    "severity": severity,
                    "confidence": "Medium",
                    "mitre_id": "T1041",
                    "mitre_tactic": "Exfiltration",
                    "src_ip": src,
                    "dst_ip": dst,
                    "protocol": proto,
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                    "metrics": {
                        "bytes_sent": sent_bytes,
                        "bytes_received": recv_bytes,
                        "kb_sent": round(kb, 2),
                        "upload_download_ratio": ratio,
                        "packet_count": len(pkts),
                    },
                    "explanation": (
                        f"Internal host {src} transferred {kb:.1f} KB ({sent_bytes:,} bytes) outbound "
                        f"to external host {dst} with an upload/download ratio of {ratio}:1 "
                        f"(threshold: {bytes_thresh // 1024} KB and ratio >= {ratio_thresh}:1). "
                        "This is supporting evidence of potential staging or exfiltration; verify business authorization."
                    ),
                    "recommendation": (
                        "Confirm whether the destination IP is an approved cloud backup/SaaS endpoint. "
                        "Review HTTP/TLS SNI metadata and correlate with endpoint file-access logs."
                    ),
                }
            )
    return findings
