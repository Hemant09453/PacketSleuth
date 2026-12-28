"""Packet extraction and protocol metadata parser built on Scapy."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, IPv6, Raw, TCP, UDP

# Regexes for safe HTTP metadata parsing (never executes payloads)
_HTTP_REQ_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+(\S+)\s+(HTTP/\d\.\d)",
)
_HTTP_RESP_RE = re.compile(rb"^(HTTP/\d\.\d)\s+(\d{3})\s*([^\r\n]*)")
_DNS_TYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}
_DNS_RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    5: "REFUSED",
}
_ICMP_TYPE_MAP = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}


def _extract_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Best-effort extraction of TLS version and SNI from a ClientHello record."""
    if len(payload) < 43:
        return None
    # ContentType = Handshake (0x16), Legacy version = 0x0300..0x0304
    if payload[0] != 0x16 or payload[1] != 0x03:
        return None
    if payload[5] != 0x01:  # HandshakeType = ClientHello
        return None
    record_ver = f"{payload[1]}.{payload[2]}"
    ver_map = {"3.0": "SSL 3.0", "3.1": "TLS 1.0", "3.2": "TLS 1.1", "3.3": "TLS 1.2", "3.4": "TLS 1.3"}
    info: dict[str, Any] = {
        "handshake_type": "ClientHello",
        "tls_version": ver_map.get(record_ver, f"TLS {record_ver}"),
        "sni": None,
        "cipher_suites_count": 0,
    }
    try:
        idx = 5 + 4  # record header (5) + handshake header (4)
        client_ver = f"{payload[idx]}.{payload[idx + 1]}"
        info["client_version"] = ver_map.get(client_ver, f"TLS {client_ver}")
        idx += 2 + 32  # client version + random
        sess_len = payload[idx]
        idx += 1 + sess_len
        cipher_len = int.from_bytes(payload[idx : idx + 2], "big")
        ciphers = [
            int.from_bytes(payload[idx + 2 + i : idx + 4 + i], "big")
            for i in range(0, cipher_len, 2)
            if idx + 4 + i <= len(payload)
        ]
        info["cipher_suites_count"] = len(ciphers)
        # Compact deterministic TLS fingerprint proxy (JA3-like metadata hash)
        fp_src = f"{client_ver}|{'-'.join(str(c) for c in ciphers[:12])}"
        info["tls_fingerprint"] = hashlib.md5(fp_src.encode("ascii")).hexdigest()
        idx += 2 + cipher_len
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return info
        ext_total = int.from_bytes(payload[idx : idx + 2], "big")
        idx += 2
        end = min(idx + ext_total, len(payload))
        while idx + 4 <= end:
            ext_type = int.from_bytes(payload[idx : idx + 2], "big")
            ext_len = int.from_bytes(payload[idx + 2 : idx + 4], "big")
            idx += 4
            if ext_type == 0x0000 and ext_len >= 5 and idx + ext_len <= end:
                # Server Name Indication
                name_len = int.from_bytes(payload[idx + 3 : idx + 5], "big")
                sni_bytes = payload[idx + 5 : idx + 5 + name_len]
                info["sni"] = sni_bytes.decode("ascii", errors="ignore").lower()
                break
            idx += ext_len
    except (IndexError, ValueError):
        pass
    return info


def _parse_http_payload(payload: bytes) -> dict[str, Any] | None:
    """Safely parse HTTP/1.x request or response headers."""
    if not payload:
        return None
    head = payload.split(b"\r\n\r\n", 1)[0][:2048]
    lines = head.split(b"\r\n")
    if not lines:
        return None
    first = lines[0]
    req = _HTTP_REQ_RE.match(first)
    if req:
        headers: dict[str, str] = {}
        for line in lines[1:25]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()[:256]
        has_basic_auth = headers.get("authorization", "").lower().startswith("basic ")
        return {
            "kind": "request",
            "method": req.group(1).decode("ascii"),
            "uri": req.group(2).decode("latin1", errors="replace")[:512],
            "version": req.group(3).decode("ascii"),
            "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "content_type": headers.get("content-type", ""),
            "content_length": headers.get("content-length", ""),
            "has_basic_auth": has_basic_auth,
        }
    resp = _HTTP_RESP_RE.match(first)
    if resp:
        headers = {}
        for line in lines[1:25]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()[:256]
        return {
            "kind": "response",
            "version": resp.group(1).decode("ascii"),
            "status_code": int(resp.group(2).decode("ascii")),
            "reason": resp.group(3).decode("latin1", errors="replace").strip()[:120],
            "server": headers.get("server", ""),
            "content_type": headers.get("content-type", ""),
            "content_length": headers.get("content-length", ""),
        }
    return None


def parse_packet(pkt: Any, packet_no: int) -> dict[str, Any]:
    """Convert a Scapy packet into a structured, JSON-serializable forensic record."""
    ts = float(getattr(pkt, "time", 0.0))
    ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    raw_bytes = bytes(pkt)
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    # Store up to 512 bytes as hex for fast evidence inspection without bloating SQLite
    raw_hex = raw_bytes[:512].hex()

    record: dict[str, Any] = {
        "packet_no": packet_no,
        "timestamp": ts,
        "timestamp_iso": ts_iso,
        "length": len(raw_bytes),
        "src_mac": None,
        "dst_mac": None,
        "src_ip": None,
        "dst_ip": None,
        "ip_version": None,
        "ttl": None,
        "protocol": "OTHER",
        "app_protocol": None,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "seq_num": None,
        "ack_num": None,
        "payload_len": 0,
        "info": "",
        "details": {},
        "raw_sha256": raw_sha256,
        "raw_hex": raw_hex,
    }

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        record["src_mac"] = str(eth.src)
        record["dst_mac"] = str(eth.dst)

    if pkt.haslayer(IP):
        ip = pkt[IP]
        record["src_ip"] = str(ip.src)
        record["dst_ip"] = str(ip.dst)
        record["ip_version"] = 4
        record["ttl"] = int(ip.ttl)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        record["src_ip"] = str(ip6.src)
        record["dst_ip"] = str(ip6.dst)
        record["ip_version"] = 6
        record["ttl"] = int(ip6.hlim)
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        record["protocol"] = "ARP"
        record["src_ip"] = str(arp.psrc)
        record["dst_ip"] = str(arp.pdst)
        op = "Who has" if arp.op == 1 else "Is at"
        record["info"] = f"ARP {op} {arp.pdst} (from {arp.psrc})"
        record["details"]["arp"] = {"op": int(arp.op), "psrc": str(arp.psrc), "pdst": str(arp.pdst)}
        return record

    payload_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    record["payload_len"] = len(payload_bytes)

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        record["protocol"] = "TCP"
        record["src_port"] = int(tcp.sport)
        record["dst_port"] = int(tcp.dport)
        record["tcp_flags"] = str(tcp.flags)
        record["seq_num"] = int(tcp.seq)
        record["ack_num"] = int(tcp.ack)
        record["info"] = f"TCP {tcp.sport} -> {tcp.dport} [{tcp.flags}] Len={len(payload_bytes)}"

        # Check HTTP
        if payload_bytes:
            http_info = _parse_http_payload(payload_bytes)
            if http_info:
                record["app_protocol"] = "HTTP"
                record["details"]["http"] = http_info
                if http_info["kind"] == "request":
                    host = http_info.get("host", "")
                    record["info"] = f"HTTP {http_info['method']} {host}{http_info['uri']}"
                else:
                    record["info"] = f"HTTP {http_info['status_code']} {http_info['reason']}"
            else:
                tls_info = _extract_tls_client_hello(payload_bytes)
                if tls_info:
                    record["app_protocol"] = "TLS"
                    record["details"]["tls"] = tls_info
                    sni = tls_info.get("sni") or "unknown"
                    record["info"] = f"{tls_info['tls_version']} ClientHello SNI={sni}"
                elif tcp.dport == 443 or tcp.sport == 443:
                    record["app_protocol"] = "TLS"
        elif tcp.dport == 443 or tcp.sport == 443:
            record["app_protocol"] = "TLS"
        elif tcp.dport == 80 or tcp.sport == 80:
            record["app_protocol"] = "HTTP"

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        record["protocol"] = "UDP"
        record["src_port"] = int(udp.sport)
        record["dst_port"] = int(udp.dport)
        record["info"] = f"UDP {udp.sport} -> {udp.dport} Len={len(payload_bytes)}"

        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            record["app_protocol"] = "DNS"
            is_response = bool(dns.qr)
            qname = ""
            qtype = ""
            if dns.qdcount and dns.haslayer(DNSQR):
                raw_q = dns[DNSQR].qname
                qname = raw_q.decode("utf-8", errors="ignore").rstrip(".").lower()
                qtype = _DNS_TYPE_MAP.get(int(dns[DNSQR].qtype), str(dns[DNSQR].qtype))
            answers: list[str] = []
            if is_response and dns.ancount and dns.haslayer(DNSRR):
                for i in range(int(dns.ancount)):
                    try:
                        rr = dns.an[i]
                        rdata = rr.rdata
                        if isinstance(rdata, bytes):
                            answers.append(rdata.decode("utf-8", errors="ignore").rstrip("."))
                        else:
                            answers.append(str(rdata).rstrip("."))
                    except Exception:
                        break
            rcode = _DNS_RCODE_MAP.get(int(dns.rcode), str(dns.rcode))
            record["details"]["dns"] = {
                "tx_id": int(dns.id),
                "is_response": is_response,
                "qname": qname,
                "qtype": qtype,
                "rcode": rcode,
                "answers": answers,
            }
            if is_response:
                ans_str = ", ".join(answers[:3]) if answers else rcode
                record["info"] = f"DNS Response {qname} ({qtype}) -> {ans_str}"
            else:
                record["info"] = f"DNS Query {qname} ({qtype})"

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        record["protocol"] = "ICMP"
        icmp_type = int(icmp.type)
        icmp_code = int(icmp.code)
        type_name = _ICMP_TYPE_MAP.get(icmp_type, f"Type {icmp_type}")
        record["details"]["icmp"] = {
            "type": icmp_type,
            "code": icmp_code,
            "type_name": type_name,
            "payload_len": len(payload_bytes),
        }
        record["info"] = f"ICMP {type_name} (code={icmp_code}, len={len(payload_bytes)})"

    return record
