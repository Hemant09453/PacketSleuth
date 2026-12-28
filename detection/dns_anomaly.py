"""DNS anomaly detection: DGA-like entropy, long tunneling labels, NXDOMAIN spikes, repeats."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits/char) for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_dns_anomalies(
    packets: list[dict[str, Any]],
    thresholds: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect suspicious DNS patterns indicative of tunneling, DGA, or beaconing."""
    long_len = int(thresholds.get("dns_long_domain_len", 45))
    entropy_thresh = float(thresholds.get("dns_label_entropy", 3.45))
    repeat_thresh = int(thresholds.get("dns_repeat_threshold", 10))

    findings: list[dict[str, Any]] = []
    domain_queries: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    nxdomain_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    high_entropy_by_src: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for p in packets:
        dns = (p.get("details") or {}).get("dns")
        if not dns:
            continue
        src = p.get("src_ip") or ""
        dst = p.get("dst_ip") or ""
        qname = (dns.get("qname") or "").lower()
        if not qname:
            continue

        if not dns.get("is_response"):
            domain_queries[(src, qname)].append(p)
            labels = [lbl for lbl in qname.split(".") if lbl]
            longest_label = max(labels, key=len) if labels else ""
            # Base domain = last 2 labels; inspect subdomain prefix for tunneling
            subdomain = ".".join(labels[:-2]) if len(labels) > 2 else longest_label
            ent = shannon_entropy(longest_label)
            if len(qname) >= long_len or (len(longest_label) >= 16 and ent >= entropy_thresh):
                base_domain = ".".join(labels[-2:]) if len(labels) >= 2 else qname
                high_entropy_by_src[(src, base_domain)].append(
                    {"packet": p, "qname": qname, "entropy": round(ent, 2), "length": len(qname), "subdomain": subdomain}
                )
        else:
            if dns.get("rcode") == "NXDOMAIN":
                nxdomain_by_src[dst].append(p)

    # 1. Long / high-entropy DNS tunneling or DGA indicators
    for (src, base_domain), items in high_entropy_by_src.items():
        pkts = [it["packet"] for it in items]
        max_ent = max(it["entropy"] for it in items)
        max_len = max(it["length"] for it in items)
        severity = "HIGH" if (len(items) >= 3 or max_len >= 60 or max_ent >= 4.0) else "MEDIUM"
        sample_qnames = list(dict.fromkeys(it["qname"] for it in items))[:5]
        findings.append(
            {
                "rule_name": "Suspicious DNS Entropy / Possible Tunneling",
                "category": "Command & Control / Exfiltration",
                "severity": severity,
                "confidence": "High" if len(items) >= 3 else "Medium",
                "mitre_id": "T1071.004",
                "mitre_tactic": "Command and Control",
                "src_ip": src,
                "dst_ip": pkts[0].get("dst_ip", ""),
                "protocol": "DNS",
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                "metrics": {
                    "suspicious_queries": len(items),
                    "base_domain": base_domain,
                    "max_entropy": max_ent,
                    "max_domain_length": max_len,
                    "sample_domains": sample_qnames,
                },
                "explanation": (
                    f"Host {src} issued {len(items)} DNS query(ies) under '{base_domain}' with unusually "
                    f"high label length (max {max_len} chars) or Shannon entropy (max {max_ent} bits/char). "
                    f"Such patterns are commonly associated with DNS tunneling, encoded exfiltration, or DGA domains."
                ),
                "recommendation": (
                    "Inspect the full queried subdomains for Base32/Base64/hex encoding, verify domain "
                    "reputation and WHOIS registration age, and check endpoint DNS client process activity."
                ),
            }
        )

    # 2. Repeated identical DNS queries
    for (src, qname), pkts in domain_queries.items():
        if len(pkts) >= repeat_thresh:
            findings.append(
                {
                    "rule_name": "Repeated DNS Query Pattern",
                    "category": "DNS Anomaly",
                    "severity": "MEDIUM" if len(pkts) >= repeat_thresh * 2 else "LOW",
                    "confidence": "Medium",
                    "mitre_id": "T1071.004",
                    "mitre_tactic": "Command and Control",
                    "src_ip": src,
                    "dst_ip": pkts[0].get("dst_ip", ""),
                    "protocol": "DNS",
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                    "metrics": {
                        "query_count": len(pkts),
                        "domain": qname,
                    },
                    "explanation": (
                        f"Host {src} queried '{qname}' {len(pkts)} times (threshold: {repeat_thresh}). "
                        "High-frequency repeated DNS queries may indicate misconfiguration, polling malware, or C2 lookup loops."
                    ),
                    "recommendation": (
                        "Check TTL values in responses, compare query intervals for regularity, "
                        "and determine which local process initiated repeated lookups."
                    ),
                }
            )

    # 3. NXDOMAIN spikes
    for host_ip, pkts in nxdomain_by_src.items():
        if len(pkts) >= 5:
            findings.append(
                {
                    "rule_name": "DNS NXDOMAIN Spike",
                    "category": "DNS Anomaly",
                    "severity": "MEDIUM",
                    "confidence": "Medium",
                    "mitre_id": "T1568.002",
                    "mitre_tactic": "Command and Control",
                    "src_ip": host_ip,
                    "dst_ip": pkts[0].get("src_ip", ""),
                    "protocol": "DNS",
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:25]],
                    "metrics": {"nxdomain_count": len(pkts)},
                    "explanation": (
                        f"Host {host_ip} received {len(pkts)} NXDOMAIN (non-existent domain) responses. "
                        "Repeated NXDOMAINs can indicate DGA activity, expired C2 domains, or broken internal DNS config."
                    ),
                    "recommendation": (
                        "Review the failing domain names in the DNS protocol view and determine if they "
                        "follow automated naming patterns."
                    ),
                }
            )

    return findings
