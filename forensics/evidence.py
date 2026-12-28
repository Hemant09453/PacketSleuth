"""Packet evidence formatting, hex dump generation, and filtered export."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from scapy.all import PcapReader, wrpcap

from forensics.hashing import hash_bytes, hash_file


def format_hex_dump(raw_hex: str, width: int = 16) -> list[dict[str, str]]:
    """Convert raw hex string into Wireshark-style offset / hex / ASCII lines."""
    if not raw_hex:
        return []
    try:
        data = bytes.fromhex(raw_hex)
    except ValueError:
        return []
    lines: list[dict[str, str]] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(
            {
                "offset": f"{offset:04x}",
                "hex": hex_part.ljust(width * 3 - 1),
                "ascii": ascii_part,
            }
        )
    return lines


def enrich_packet_evidence(packet: dict[str, Any]) -> dict[str, Any]:
    """Return a packet record augmented with formatted hex dump rows."""
    enriched = dict(packet)
    enriched["hex_dump"] = format_hex_dump(packet.get("raw_hex", ""))
    return enriched


def export_evidence_json(
    case: dict[str, Any],
    packets: list[dict[str, Any]],
    output_path: Path,
    alert_id: str | None = None,
) -> dict[str, Any]:
    """Export selected evidence packets to JSON and return integrity metadata."""
    payload = {
        "case_id": case["case_id"],
        "original_filename": case["filename"],
        "original_sha256": case["sha256"],
        "alert_id": alert_id,
        "exported_packet_count": len(packets),
        "packets": [
            {
                "packet_no": p["packet_no"],
                "timestamp_iso": p["timestamp_iso"],
                "length": p["length"],
                "src_ip": p.get("src_ip"),
                "dst_ip": p.get("dst_ip"),
                "protocol": p.get("protocol"),
                "app_protocol": p.get("app_protocol"),
                "src_port": p.get("src_port"),
                "dst_port": p.get("dst_port"),
                "tcp_flags": p.get("tcp_flags"),
                "info": p.get("info"),
                "details": p.get("details", {}),
                "raw_sha256": p.get("raw_sha256"),
                "raw_hex": p.get("raw_hex"),
            }
            for p in packets
        ],
    }
    raw_bytes = json.dumps(payload, indent=2).encode("utf-8")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw_bytes)
    export_sha256 = hash_bytes(raw_bytes)
    return {
        "path": str(output_path),
        "filename": output_path.name,
        "sha256": export_sha256,
        "size": len(raw_bytes),
        "packet_count": len(packets),
    }


def export_evidence_pcap(
    original_pcap_path: Path,
    packet_nos: list[int],
    output_path: Path,
) -> dict[str, Any]:
    """Carve selected packet numbers out of the original capture into a new valid .pcap file."""
    target = set(packet_nos)
    selected = []
    if original_pcap_path.exists():
        with PcapReader(str(original_pcap_path)) as reader:
            for idx, pkt in enumerate(reader, start=1):
                if not target or idx in target:
                    selected.append(pkt)
                if target and len(selected) >= len(target):
                    break
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), selected)
    hashes = hash_file(output_path)
    return {
        "path": str(output_path),
        "filename": output_path.name,
        "sha256": hashes["sha256"],
        "size": output_path.stat().st_size,
        "packet_count": len(selected),
    }


def alerts_to_csv(alerts: list[dict[str, Any]]) -> str:
    """Serialize SOC alerts to SIEM-ready CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "alert_id", "severity", "status", "mitre_id", "mitre_tactic",
        "rule_name", "category", "src_ip", "dst_ip", "protocol",
        "first_seen", "last_seen", "evidence_packets", "explanation",
    ])
    for a in alerts:
        writer.writerow([
            a.get("alert_id", ""),
            a.get("severity", ""),
            a.get("status", "open"),
            a.get("mitre_id", ""),
            a.get("mitre_tactic", ""),
            a.get("rule_name", ""),
            a.get("category", ""),
            a.get("src_ip", ""),
            a.get("dst_ip", ""),
            a.get("protocol", ""),
            a.get("first_seen", ""),
            a.get("last_seen", ""),
            ",".join(str(x) for x in (a.get("evidence_packets") or [])),
            a.get("explanation", ""),
        ])
    return buf.getvalue()


def timeline_to_csv(events: list[dict[str, Any]]) -> str:
    """Serialize reconstructed forensic timeline events to CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp_iso", "kind", "severity", "protocol", "src_ip", "dst_ip", "packet_no", "mitre_id", "summary"])
    for e in events:
        writer.writerow([
            e.get("timestamp_iso", ""),
            e.get("kind", ""),
            e.get("severity", ""),
            e.get("protocol", ""),
            e.get("src_ip", ""),
            e.get("dst_ip", ""),
            e.get("packet_no", ""),
            e.get("mitre_id", ""),
            e.get("summary", ""),
        ])
    return buf.getvalue()
