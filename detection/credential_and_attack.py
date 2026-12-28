"""Additional SOC detection rules: cleartext creds, web probes, suspicious UAs, ARP spoofing."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

_SUSPICIOUS_UA_TOKENS = (
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "gobuster",
    "dirbuster",
    "hydra",
    "metasploit",
    "nuclei",
    "curl/",
    "python-requests",
    "wget/",
)

_WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("SQL Injection Probe", re.compile(r"(union\s+select|or\s+1\s*=\s*1|sleep\(|information_schema)", re.I), "HIGH"),
    ("Path Traversal Probe", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I), "HIGH"),
    ("XSS Probe", re.compile(r"(<script>|javascript:|onerror\s*=)", re.I), "MEDIUM"),
    ("Command Injection Probe", re.compile(r"(;\s*(cat|ls|whoami|id|cmd\.exe|powershell)|\$\(.*\))", re.I), "HIGH"),
]


def detect_credential_and_attack_patterns(packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect cleartext credentials, web exploit probes, scanner User-Agents, and ARP spoofing."""
    findings: list[dict[str, Any]] = []

    cred_hits: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    ua_hits: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    web_hits: dict[tuple[str, str, str], tuple[str, list[dict[str, Any]]]] = {}
    arp_ip_macs: dict[str, set[str]] = defaultdict(set)
    arp_pkts: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for p in packets:
        src = p.get("src_ip") or ""
        dst = p.get("dst_ip") or ""
        details = p.get("details") or {}

        # 1. HTTP inspections
        if "http" in details:
            h = details["http"]
            if h.get("kind") == "request":
                ua = (h.get("user_agent") or "").lower()
                uri = h.get("uri") or ""

                # Check suspicious automated User-Agent
                for tok in _SUSPICIOUS_UA_TOKENS:
                    if tok in ua:
                        ua_hits[(src, dst, h.get("user_agent", tok))].append(p)
                        break

                # Check web attack signatures in URI
                decoded_uri = uri.replace("%20", " ").replace("%27", "'").replace("%2e", ".").replace("%2f", "/")
                for label, pattern, sev in _WEB_ATTACK_PATTERNS:
                    if pattern.search(decoded_uri):
                        key = (src, dst, label)
                        if key not in web_hits:
                            web_hits[key] = (sev, [])
                        web_hits[key][1].append(p)

                # Cleartext HTTP Basic Authorization indicator (never store secret!)
                if h.get("has_basic_auth"):
                    cred_hits[(src, dst, "HTTP Basic Auth")].append(p)

        # 2. FTP / Telnet / SMTP plaintext credential keywords in raw hex preview
        raw_hex = p.get("raw_hex") or ""
        dport = p.get("dst_port")
        if raw_hex and dport in (21, 23, 25, 110, 143):
            try:
                text = bytes.fromhex(raw_hex).decode("latin1", errors="ignore")
            except ValueError:
                text = ""
            if re.search(r"(^|\r\n)(USER|PASS)\s+\S+", text) or re.search(r"AUTH\s+PLAIN\s+\S+", text, re.I):
                proto_label = {21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP"}.get(dport, "Cleartext")
                cred_hits[(src, dst, f"{proto_label} Plaintext Auth")].append(p)

        # 3. ARP spoofing detection (same IP claimed by multiple MACs)
        if "arp" in details:
            arp = details["arp"]
            psrc = arp.get("psrc") or ""
            mac = (p.get("src_mac") or "").lower()
            if psrc and mac and psrc != "0.0.0.0":
                arp_ip_macs[psrc].add(mac)
                arp_pkts[psrc].append(p)

    # Emit findings
    for (src, dst, auth_kind), pkts in cred_hits.items():
        findings.append(
            {
                "rule_name": f"Cleartext Credential Exposure ({auth_kind})",
                "category": "Credential Access",
                "severity": "HIGH",
                "confidence": "High",
                "mitre_id": "T1552.001",
                "mitre_tactic": "Credential Access",
                "src_ip": src,
                "dst_ip": dst,
                "protocol": pkts[0].get("app_protocol") or pkts[0].get("protocol") or "TCP",
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                "metrics": {"auth_protocol": auth_kind, "occurrences": len(pkts)},
                "explanation": (
                    f"Detected {len(pkts)} unencrypted {auth_kind} exchange(s) from {src} to {dst}. "
                    "Credentials transmitted in cleartext can be intercepted by any passive network observer. "
                    "(Secret values are intentionally redacted.)"
                ),
                "recommendation": (
                    "Rotate the affected credentials immediately and enforce encrypted transport "
                    "(HTTPS/TLS, SFTP, SSH, or IMAPS/SMTPS)."
                ),
            }
        )

    for (src, dst, ua_val), pkts in ua_hits.items():
        findings.append(
            {
                "rule_name": "Automated / Suspicious HTTP User-Agent",
                "category": "Web & Tooling",
                "severity": "LOW" if "curl" in ua_val.lower() or "python" in ua_val.lower() else "HIGH",
                "confidence": "Medium",
                "mitre_id": "T1071.001",
                "mitre_tactic": "Command and Control",
                "src_ip": src,
                "dst_ip": dst,
                "protocol": "HTTP",
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                "metrics": {"user_agent": ua_val[:120], "requests": len(pkts)},
                "explanation": (
                    f"Host {src} sent {len(pkts)} HTTP request(s) to {dst} using automated/security-tool "
                    f"User-Agent '{ua_val[:80]}'."
                ),
                "recommendation": (
                    "Confirm whether this originated from an authorized script, monitoring check, or "
                    "security scanner. Review requested URIs and response status codes."
                ),
            }
        )

    for (src, dst, label), (sev, pkts) in web_hits.items():
        sample_uri = (pkts[0].get("details", {}).get("http", {}).get("uri") or "")[:120]
        findings.append(
            {
                "rule_name": f"Web Application Attack Pattern: {label}",
                "category": "Initial Access / Web",
                "severity": sev,
                "confidence": "High",
                "mitre_id": "T1190",
                "mitre_tactic": "Initial Access",
                "src_ip": src,
                "dst_ip": dst,
                "protocol": "HTTP",
                "first_seen": pkts[0]["timestamp_iso"],
                "last_seen": pkts[-1]["timestamp_iso"],
                "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                "metrics": {"pattern": label, "matches": len(pkts), "sample_uri": sample_uri},
                "explanation": (
                    f"Host {src} sent {len(pkts)} HTTP request(s) to {dst} matching '{label}' "
                    f"(example URI: {sample_uri})."
                ),
                "recommendation": (
                    "Check web server/WAF logs for HTTP response codes (200 vs 403/404), inspect backend "
                    "database/application logs for compromise, and consider blocking the source IP."
                ),
            }
        )

    for ip_addr, macs in arp_ip_macs.items():
        if len(macs) > 1:
            pkts = arp_pkts[ip_addr]
            findings.append(
                {
                    "rule_name": "Potential ARP Spoofing / IP Conflict",
                    "category": "Credential Access / MitM",
                    "severity": "HIGH",
                    "confidence": "High",
                    "mitre_id": "T1557.002",
                    "mitre_tactic": "Credential Access",
                    "src_ip": ip_addr,
                    "dst_ip": "Broadcast/LAN",
                    "protocol": "ARP",
                    "first_seen": pkts[0]["timestamp_iso"],
                    "last_seen": pkts[-1]["timestamp_iso"],
                    "evidence_packets": [p["packet_no"] for p in pkts[:20]],
                    "metrics": {"ip_address": ip_addr, "mac_addresses": sorted(macs)},
                    "explanation": (
                        f"IP address {ip_addr} was claimed by {len(macs)} distinct MAC addresses "
                        f"({', '.join(sorted(macs))}). This indicates either an IP conflict or ARP poisoning."
                    ),
                    "recommendation": (
                        "Inspect switch CAM/MAC tables and enable Dynamic ARP Inspection (DAI) if unauthorized."
                    ),
                }
            )

    return findings
