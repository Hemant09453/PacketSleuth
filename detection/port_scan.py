"""Port scanning and reconnaissance detection (MITRE ATT&CK T1046)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


def detect_port_scans(
    packets: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Identify hosts probing an unusually high number of destination ports in a short window."""
    min_ports = int(thresholds.get("port_scan_unique_ports", 12))
    window = float(thresholds.get("port_scan_window_seconds", 60.0))

    # Track (src_ip, dst_ip) -> list of (ts, dst_port, packet_no, flags)
    attempts: dict[tuple[str, str], list[tuple[float, int, int, str]]] = defaultdict(list)

    for p in packets:
        if p.get("protocol") != "TCP":
            continue
        src = p.get("src_ip")
        dst = p.get("dst_ip")
        dport = p.get("dst_port")
        flags = p.get("tcp_flags") or ""
        if not src or not dst or dport is None:
            continue
        # Prioritize SYN-only probes or initial attempts
        if "S" in flags and "A" not in flags:
            attempts[(src, dst)].append((float(p["timestamp"]), int(dport), int(p["packet_no"]), flags))

    findings: list[dict[str, Any]] = []
    for (src, dst), events in attempts.items():
        events.sort(key=lambda x: x[0])
        # Sliding window to find peak unique ports contacted
        best_ports: set[int] = set()
        best_slice: list[tuple[float, int, int, str]] = []
        left = 0
        for right in range(len(events)):
            while events[right][0] - events[left][0] > window:
                left += 1
            cur_slice = events[left : right + 1]
            unique_ports = {e[1] for e in cur_slice}
            if len(unique_ports) > len(best_ports):
                best_ports = unique_ports
                best_slice = cur_slice

        if len(best_ports) >= min_ports:
            sorted_ports = sorted(best_ports)
            pkt_nos = [e[2] for e in best_slice[:30]]
            span = max(0.0, best_slice[-1][0] - best_slice[0][0])
            severity = "HIGH" if len(best_ports) >= min_ports * 2 else "MEDIUM"
            if len(best_ports) >= 40:
                severity = "CRITICAL"
            first_ts = best_slice[0][0]
            last_ts = best_slice[-1][0]
            # Look up ISO timestamps
            iso_map = {p["packet_no"]: p["timestamp_iso"] for p in packets if p["packet_no"] in pkt_nos}
            findings.append(
                {
                    "rule_name": "Potential Port Scanning Activity",
                    "category": "Reconnaissance",
                    "severity": severity,
                    "confidence": "High" if len(best_ports) >= min_ports * 2 else "Medium",
                    "mitre_id": "T1046",
                    "mitre_tactic": "Discovery",
                    "src_ip": src,
                    "dst_ip": dst,
                    "protocol": "TCP",
                    "first_seen": iso_map.get(pkt_nos[0], str(first_ts)),
                    "last_seen": iso_map.get(pkt_nos[-1], str(last_ts)),
                    "evidence_packets": pkt_nos,
                    "metrics": {
                        "unique_ports": len(best_ports),
                        "syn_probes": len(best_slice),
                        "window_seconds": round(span, 2),
                        "sample_ports": sorted_ports[:20],
                    },
                    "explanation": (
                        f"Host {src} sent TCP SYN probes to {len(best_ports)} unique destination ports "
                        f"on {dst} within {span:.2f}s (threshold: {min_ports} ports / {window:.0f}s). "
                        f"Observed ports include {', '.join(str(x) for x in sorted_ports[:10])}."
                    ),
                    "recommendation": (
                        "Verify whether this host is an authorized vulnerability scanner. "
                        "Inspect TCP flags, source process history, and firewall deny logs."
                    ),
                }
            )
    return findings
