"""Generate benign synthetic PCAP samples for PacketSleuth demonstrations and testing.

All external IPs use RFC 5737 documentation ranges (198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24)
and RFC 2606 reserved domains (.example / .invalid). Zero malicious payloads are included.
"""

from __future__ import annotations

import time
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, Ether, ICMP, IP, Raw, TCP, UDP, wrpcap


def _set_time(pkt, ts: float):
    pkt.time = ts
    return pkt


def generate_soc_incident_pcap(output_path: Path) -> Path:
    packets = []
    t = 1735200000.0  # Fixed deterministic baseline UTC timestamp
    workstation = "192.168.10.25"
    scanner = "192.168.10.42"
    internal_srv = "192.168.10.10"
    dns_srv = "192.168.10.2"
    c2_ip = "198.51.100.77"        # RFC 5737 TEST-NET-2 (in local watchlist)
    exfil_ip = "203.0.113.45"      # RFC 5737 TEST-NET-3 (in local watchlist)
    benign_ip = "192.0.2.80"       # RFC 5737 TEST-NET-1

    # 1. Normal DNS + HTTP browsing
    packets.append(
        _set_time(
            Ether() / IP(src=workstation, dst=dns_srv) / UDP(sport=51001, dport=53)
            / DNS(id=0x1001, qr=0, rd=1, qd=DNSQR(qname="portal.company.example", qtype="A")),
            t,
        )
    )
    t += 0.05
    packets.append(
        _set_time(
            Ether() / IP(src=dns_srv, dst=workstation) / UDP(sport=53, dport=51001)
            / DNS(id=0x1001, qr=1, aa=1, qd=DNSQR(qname="portal.company.example", qtype="A"),
                  an=DNSRR(rrname="portal.company.example", type="A", rdata=benign_ip)),
            t,
        )
    )
    t += 0.2
    http_req = (
        b"GET /dashboard HTTP/1.1\r\n"
        b"Host: portal.company.example\r\n"
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n"
    )
    packets.append(
        _set_time(
            Ether() / IP(src=workstation, dst=benign_ip) / TCP(sport=52010, dport=80, flags="PA", seq=100, ack=1) / Raw(load=http_req),
            t,
        )
    )
    t += 0.1
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 142\r\n\r\n<html>OK</html>"
    )
    packets.append(
        _set_time(
            Ether() / IP(src=benign_ip, dst=workstation) / TCP(sport=80, dport=52010, flags="PA", seq=1, ack=100 + len(http_req)) / Raw(load=http_resp),
            t,
        )
    )

    # 2. Suspicious high-entropy / long DNS tunneling queries + NXDOMAINs
    tun_labels = [
        "a7f9k2m8x4q1z6p3r5t8w2n9b4c7v1d6h3j5.update-check-node.invalid",
        "m3p9x2k7q4z8c1v6b5n9d3f7h2j4l6w8r1t5.update-check-node.invalid",
        "z8q2w4e6r8t1y3u5i7o9p2a4s6d8f1g3h5j7.update-check-node.invalid",
        "x9c8v7b6n5m4a3s2d1f9g8h7j6k5l4q3w2e1.update-check-node.invalid",
        "k1j2h3g4f5d6s7a8p9o8i7u6y5t4r3e2w1q9.update-check-node.invalid",
    ]
    for idx, dom in enumerate(tun_labels):
        t += 0.8
        packets.append(
            _set_time(
                Ether() / IP(src=workstation, dst=dns_srv) / UDP(sport=51100 + idx, dport=53)
                / DNS(id=0x2000 + idx, qr=0, rd=1, qd=DNSQR(qname=dom, qtype="TXT")),
                t,
            )
        )
        t += 0.04
        packets.append(
            _set_time(
                Ether() / IP(src=dns_srv, dst=workstation) / UDP(sport=53, dport=51100 + idx)
                / DNS(id=0x2000 + idx, qr=1, rcode=3, qd=DNSQR(qname=dom, qtype="TXT")),
                t,
            )
        )

    # 3. Repeated DNS query to simulated watchlist domain
    for idx in range(12):
        t += 0.5
        packets.append(
            _set_time(
                Ether() / IP(src=workstation, dst=dns_srv) / UDP(sport=51200 + idx, dport=53)
                / DNS(id=0x3000 + idx, qr=0, rd=1, qd=DNSQR(qname="sync-telemetry-cdn.example", qtype="A")),
                t,
            )
        )

    # 4. Internal TCP SYN Port Scan (26 unique destination ports)
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 514, 993, 995, 1433, 1521, 3306, 3389, 4444, 5432, 5900, 6379, 8080, 8443]
    for port in scan_ports:
        t += 0.15
        packets.append(
            _set_time(
                Ether() / IP(src=scanner, dst=internal_srv) / TCP(sport=44000 + port % 1000, dport=port, flags="S"),
                t,
            )
        )

    # 5. ICMP Ping Sweep across 6 internal hosts + oversized ICMP payload
    for host_octet in range(11, 17):
        t += 0.25
        packets.append(
            _set_time(
                Ether() / IP(src=scanner, dst=f"192.168.10.{host_octet}") / ICMP(type=8, code=0) / Raw(load=b"PING" * 8),
                t,
            )
        )
    t += 0.3
    packets.append(
        _set_time(
            Ether() / IP(src=workstation, dst=c2_ip) / ICMP(type=8, code=0) / Raw(load=b"X" * 240),
            t,
        )
    )

    # 6. Periodic C2-style Beaconing to watchlist IP on port 4444 (regular 10s interval)
    beacon_t = t + 1.0
    for i in range(8):
        packets.append(
            _set_time(
                Ether() / IP(src=workstation, dst=c2_ip) / TCP(sport=53000 + i, dport=4444, flags="S", seq=5000 + i),
                beacon_t,
            )
        )
        beacon_t += 10.0  # Exact periodic interval triggers beaconing detector

    # 7. Large outbound data transfer (approx. 75 KB) to watchlist exfiltration IP
    exfil_t = t + 2.0
    chunk = b"DEMO_FORENSIC_DATA_BLOCK_" * 48  # ~1200 bytes payload
    for i in range(62):
        packets.append(
            _set_time(
                Ether() / IP(src=workstation, dst=exfil_ip) / TCP(sport=55000, dport=443, flags="PA", seq=1 + i * len(chunk), ack=1) / Raw(load=chunk),
                exfil_t + i * 0.08,
            )
        )

    # 8. Web attack probe, cleartext HTTP Basic Auth (dummy), suspicious UA & dummy embedded PDF
    web_probe_req = (
        b"GET /search?q=1'union%20select%201,2 HTTP/1.1\r\n"
        b"Host: portal.company.example\r\n"
        b"User-Agent: curl/8.4.0\r\n"
        b"Authorization: Basic ZHVtbXk6ZHVtbXk=\r\n\r\n"
    )
    packets.append(
        _set_time(
            Ether() / IP(src=scanner, dst=benign_ip) / TCP(sport=54001, dport=80, flags="PA", seq=200, ack=1) / Raw(load=web_probe_req),
            t + 1.2,
        )
    )
    pdf_stub = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n"
        b"%PDF-1.4\n% demo report contact: soc@company.example http://portal.company.example/doc\n"
        b"%%EOF\n"
    )
    packets.append(
        _set_time(
            Ether() / IP(src=benign_ip, dst=scanner) / TCP(sport=80, dport=54001, flags="PA", seq=1, ack=200 + len(web_probe_req)) / Raw(load=pdf_stub),
            t + 1.35,
        )
    )

    # 9. Small background noise packets so ML IsolationForest has plenty of flows
    for i in range(14):
        noise_ip = f"192.0.2.{10 + i}"
        packets.append(
            _set_time(
                Ether() / IP(src=f"192.168.10.{50 + i}", dst=noise_ip) / TCP(sport=49000 + i, dport=443, flags="S"),
                t + 0.3 * i,
            )
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), packets)
    return output_path


if __name__ == "__main__":
    dest = Path(__file__).resolve().parent / "soc_incident_demo.pcap"
    out = generate_soc_incident_pcap(dest)
    print(f"Generated synthetic PCAP: {out} ({out.stat().st_size:,} bytes)")
