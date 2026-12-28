"""Repeated connection beaconing, ICMP anomalies, and unusual port detections."""

from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from core.flow_analyzer import classify_ip


def detect_suspicious_connections(
    packets: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect periodic beaconing, ICMP anomalies/sweeps, and unexpected service ports."""
    beacon_min = int(thresholds.get("beacon_min_events", 6))
    beacon_max_cv = float(thresholds.get("beacon_max_cv", 0.25))
    icmp_sweep_hosts = int(thresholds.get("icmp_sweep_hosts", 5))
    icmp_large_payload = int(thresholds.get("icmp_large_payload", 128))
    unusual_ports: set[int] = set(thresholds.get("unusual_ports", set()))

    findings: list[dict[str, Any]] = []

    # 1. Periodic beaconing detection (external peers with low inter-arrival jitter)
    conn_events: dict[tuple[str, str, int | None], list[dict[str, Any]]] = defaultdict(list)
    for p in packets:
        src, dst = p.get("src_ip"), p.get("dst_ip")
        if not src or not dst:
            continue
        if classify_ip(src) == "internal" and classify_ip(dst) == "external":
            if p.get("protocol") == "TCP":
                flags = p.get("tcp_flags") or ""
                if "S" in flags and "A" not in flags:
                    conn_events[(src, dst, p.get("dst_port"))].append(p)
            elif p.get("protocol") == "UDP" and p.get("app_protocol") != "DNS":
                conn_events[(src, dst, p.get("dst_port"))].append(p)

    for (src, dst, dport), pkts in conn_events.items():
        if len(pkts) < beacon_min:
            continue
        pkts.sort(key=lambda x: x["timestamp"])
        intervals = [
            pkts[i]["timestamp"] - pkts[i - 1]["timestamp"]
            for i in range(1, len(pkts))
            if pkts[i]["timestamp"] - pkts[i - 1]["timestamp"] > 0.05
        ]
        if len(intervals) < beacon_min - 1:
            continue
        mean_iv = statistics.mean(intervals)
        stdev_iv = statistics.pstdev(intervals)
        cv = stdev_iv / mean_iv if mean_iv > 0 else 99.0
        if cv <= beacon_max_cv:
            findings.append(
                {
                    "rule_name": "Periodic Beaconing / Repeated Connections",
                    "category": "Command & Control",
                    "severity": "HIGH" if cv <= 0.12 else "MEDIUM",
                    "confidence": "High" if cv <= 0.12 else "Medium",
                    "mitre_id": "T1071",
                    "mitre_tactic": "Command and Control",
                    "src_ip": src,
                    "dst_ip": dst,
                    "protocol": pkts[0].get("app_protocol") or pkts[0].get("protocol") or "TCP",
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                    "metrics": {
                        "connection_count": len(pkts),
                        "dst_port": dport,
                        "mean_interval_seconds": round(mean_iv, 2),
                        "jitter_cv": round(cv, 3),
                    },
                    "explanation": (
                        f"Internal host {src} initiated {len(pkts)} connections to external host {dst}:{dport} "
                        f"at highly regular intervals (avg {mean_iv:.2f}s, jitter CV={cv:.3f}). "
                        "Regular automated callbacks may indicate C2 beaconing or scheduled polling software."
                    ),
                    "recommendation": (
                        "Verify if the destination matches known update/telemetry services. "
                        "Investigate the initiating process and review TLS/HTTP metadata on the destination."
                    ),
                }
            )

    # 2. ICMP sweep & oversized payload anomalies
    icmp_targets: dict[str, set[str]] = defaultdict(set)
    icmp_sweep_pkts: dict[str, list[dict[str, Any]]] = defaultdict(list)
    icmp_large: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for p in packets:
        if p.get("protocol") != "ICMP":
            continue
        ic = (p.get("details") or {}).get("icmp") or {}
        src, dst = p.get("src_ip") or "", p.get("dst_ip") or ""
        if ic.get("type") == 8:  # Echo Request
            icmp_targets[src].add(dst)
            icmp_sweep_pkts[src].append(p)
        if int(ic.get("payload_len", 0)) >= icmp_large_payload:
            icmp_large[(src, dst)].append(p)

    for src, targets in icmp_targets.items():
        if len(targets) >= icmp_sweep_hosts:
            pkts = icmp_sweep_pkts[src]
            findings.append(
                {
                    "rule_name": "ICMP Host Discovery / Ping Sweep",
                    "category": "Reconnaissance",
                    "severity": "MEDIUM",
                    "confidence": "Medium",
                    "mitre_id": "T1018",
                    "mitre_tactic": "Discovery",
                    "src_ip": src,
                    "dst_ip": f"{len(targets)} hosts",
                    "protocol": "ICMP",
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                    "metrics": {
                        "unique_targets": len(targets),
                        "echo_requests": len(pkts),
                        "sample_targets": sorted(targets)[:10],
                    },
                    "explanation": (
                        f"Host {src} sent ICMP Echo Requests to {len(targets)} distinct hosts "
                        f"(threshold: {icmp_sweep_hosts}). Ping sweeps are commonly used to map live hosts."
                    ),
                    "recommendation": (
                        "Confirm whether network monitoring or an administrator performed discovery. "
                        "Correlate with subsequent TCP port scanning from the same host."
                    ),
                }
            )

    for (src, dst), pkts in icmp_large.items():
        max_len = max(int((p.get("details") or {}).get("icmp", {}).get("payload_len", 0)) for p in pkts)
        findings.append(
            {
                "rule_name": "Unusually Large ICMP Payload",
                "category": "ICMP Anomaly",
                "severity": "MEDIUM",
                "confidence": "Medium",
                "mitre_id": "T1095",
                "mitre_tactic": "Command and Control",
                "src_ip": src,
                "dst_ip": dst,
                "protocol": "ICMP",
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                "metrics": {"packet_count": len(pkts), "max_payload_bytes": max_len},
                "explanation": (
                    f"Observed {len(pkts)} ICMP packet(s) between {src} and {dst} carrying up to "
                    f"{max_len} bytes of payload (standard ping is 32-64 bytes). Large ICMP payloads "
                    "can indicate ICMP tunneling or covert data transfer."
                ),
                "recommendation": "Inspect the hex dump of the flagged ICMP packets for encoded or structured data.",
            }
        )

    # 3. Unexpected / high-risk service ports
    unusual_hits: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for p in packets:
        dport = p.get("dst_port")
        if dport is not None and int(dport) in unusual_ports:
            src, dst = p.get("src_ip") or "", p.get("dst_ip") or ""
            unusual_hits[(src, dst, int(dport))].append(p)

    for (src, dst, dport), pkts in unusual_hits.items():
        findings.append(
            {
                "rule_name": f"Traffic on Unusual Port ({dport})",
                "category": "Unusual Port",
                "severity": "HIGH" if dport in {4444, 1337, 31337, 5555, 6667} else "MEDIUM",
                "confidence": "Medium",
                "mitre_id": "T1571",
                "mitre_tactic": "Command and Control",
                "src_ip": src,
                "dst_ip": dst,
                "protocol": pkts[0].get("protocol", "TCP"),
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                "metrics": {"dst_port": dport, "packet_count": len(pkts)},
                "explanation": (
                    f"Observed {len(pkts)} packet(s) from {src} to {dst} targeting port {dport}, "
                    "which is commonly associated with non-standard services, reverse shells, IRC C2, or proxy tools."
                ),
                "recommendation": (
                    "Validate the application bound to this port on the destination host and inspect "
                    "payload hex data for plaintext commands or framing."
                ),
            }
        )

    return findings
