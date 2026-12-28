"""Protocol-level deep analytics for DNS, HTTP, TLS, TCP, UDP, and ICMP."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any


def analyze_protocols(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate structured protocol statistics and forensic metadata summaries."""
    proto_counts: Counter[str] = Counter()
    proto_bytes: Counter[str] = Counter()

    tcp_flags: Counter[str] = Counter()
    tcp_retransmissions = 0
    seen_seq: set[tuple[str | None, str | None, int | None, int | None, int | None, int]] = set()

    dns_queries: list[dict[str, Any]] = []
    dns_domain_counts: Counter[str] = Counter()
    dns_rcodes: Counter[str] = Counter()
    dns_qtypes: Counter[str] = Counter()

    http_transactions: list[dict[str, Any]] = []
    http_methods: Counter[str] = Counter()
    http_status_codes: Counter[str] = Counter()

    tls_sessions: list[dict[str, Any]] = []
    tls_snis: Counter[str] = Counter()
    tls_versions: Counter[str] = Counter()

    icmp_events: Counter[str] = Counter()
    icmp_pairs: Counter[tuple[str, str]] = Counter()
    udp_ports: Counter[int] = Counter()

    for p in packets:
        label = p.get("app_protocol") or p.get("protocol") or "OTHER"
        proto_counts[label] += 1
        proto_bytes[label] += p.get("length", 0)
        details = p.get("details") or {}

        if p.get("protocol") == "TCP":
            flags = p.get("tcp_flags") or ""
            for ch in ("S", "A", "F", "R", "P", "U"):
                if ch in flags:
                    tcp_flags[ch] += 1
            plen = p.get("payload_len", 0)
            if plen > 0 and p.get("seq_num") is not None:
                key = (
                    p.get("src_ip"),
                    p.get("dst_ip"),
                    p.get("src_port"),
                    p.get("dst_port"),
                    p.get("seq_num"),
                    plen,
                )
                if key in seen_seq:
                    tcp_retransmissions += 1
                else:
                    seen_seq.add(key)

        elif p.get("protocol") == "UDP":
            if p.get("dst_port") is not None:
                udp_ports[int(p["dst_port"])] += 1

        if "dns" in details:
            dns = details["dns"]
            qname = dns.get("qname", "")
            qtype = dns.get("qtype", "")
            if qname and not dns.get("is_response"):
                dns_domain_counts[qname] += 1
                dns_qtypes[qtype] += 1
            if dns.get("is_response"):
                dns_rcodes[dns.get("rcode", "UNKNOWN")] += 1
            dns_queries.append(
                {
                    "packet_no": p["packet_no"],
                    "timestamp_iso": p["timestamp_iso"],
                    "src_ip": p.get("src_ip"),
                    "dst_ip": p.get("dst_ip"),
                    "is_response": bool(dns.get("is_response")),
                    "qname": qname,
                    "qtype": qtype,
                    "rcode": dns.get("rcode", ""),
                    "answers": dns.get("answers", []),
                }
            )

        if "http" in details:
            h = details["http"]
            if h.get("kind") == "request":
                http_methods[h.get("method", "UNKNOWN")] += 1
            else:
                http_status_codes[str(h.get("status_code", ""))] += 1
            http_transactions.append(
                {
                    "packet_no": p["packet_no"],
                    "timestamp_iso": p["timestamp_iso"],
                    "src_ip": p.get("src_ip"),
                    "dst_ip": p.get("dst_ip"),
                    "kind": h.get("kind"),
                    "method": h.get("method"),
                    "host": h.get("host"),
                    "uri": h.get("uri"),
                    "user_agent": h.get("user_agent"),
                    "status_code": h.get("status_code"),
                    "server": h.get("server"),
                }
            )

        if "tls" in details:
            t = details["tls"]
            sni = t.get("sni")
            if sni:
                tls_snis[sni] += 1
            tls_versions[t.get("client_version") or t.get("tls_version") or "TLS"] += 1
            tls_sessions.append(
                {
                    "packet_no": p["packet_no"],
                    "timestamp_iso": p["timestamp_iso"],
                    "src_ip": p.get("src_ip"),
                    "dst_ip": p.get("dst_ip"),
                    "dst_port": p.get("dst_port"),
                    "tls_version": t.get("client_version") or t.get("tls_version"),
                    "sni": sni or "",
                    "fingerprint": t.get("tls_fingerprint", ""),
                    "cipher_suites_count": t.get("cipher_suites_count", 0),
                }
            )

        if "icmp" in details:
            ic = details["icmp"]
            icmp_events[ic.get("type_name", "Other")] += 1
            if p.get("src_ip") and p.get("dst_ip"):
                icmp_pairs[(p["src_ip"], p["dst_ip"])] += 1

    # Aggregate top TCP/UDP dst ports
    port_counts: Counter[int] = Counter()
    for p in packets:
        if p.get("dst_port") is not None:
            port_counts[int(p["dst_port"])] += 1

    return {
        "distribution": [
            {"protocol": k, "packets": v, "bytes": proto_bytes[k]}
            for k, v in proto_counts.most_common()
        ],
        "top_ports": [
            {"port": port, "count": cnt}
            for port, cnt in port_counts.most_common(15)
        ],
        "tcp": {
            "flags": dict(tcp_flags),
            "retransmissions": tcp_retransmissions,
        },
        "udp": {
            "top_ports": [{"port": p, "count": c} for p, c in udp_ports.most_common(10)],
        },
        "dns": {
            "total_messages": len(dns_queries),
            "unique_domains": len(dns_domain_counts),
            "top_domains": [
                {"domain": d, "queries": c}
                for d, c in dns_domain_counts.most_common(25)
            ],
            "qtypes": dict(dns_qtypes),
            "rcodes": dict(dns_rcodes),
            "records": dns_queries[:200],
        },
        "http": {
            "total_messages": len(http_transactions),
            "methods": dict(http_methods),
            "status_codes": dict(http_status_codes),
            "transactions": http_transactions[:150],
        },
        "tls": {
            "client_hellos": len(tls_sessions),
            "versions": dict(tls_versions),
            "top_snis": [{"sni": s, "count": c} for s, c in tls_snis.most_common(20)],
            "sessions": tls_sessions[:150],
        },
        "icmp": {
            "types": dict(icmp_events),
            "top_pairs": [
                {"src_ip": a, "dst_ip": b, "count": c}
                for (a, b), c in icmp_pairs.most_common(15)
            ],
        },
    }
