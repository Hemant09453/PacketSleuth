"""End-to-end forensic PCAP analysis pipeline."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from core.flow_analyzer import analyze_flows_and_hosts
from core.packet_parser import parse_packet
from core.pcap_loader import load_packets
from core.protocol_analyzer import analyze_protocols
from database.db import Database, utc_now_iso
from detection.detection_engine import run_detection_engine
from forensics.carver import extract_artifacts_and_files
from forensics.hashing import hash_file
from intelligence.ioc_matcher import match_iocs


def analyze_and_store_case(
    db: Database,
    file_path: Path,
    original_filename: str,
    title: str | None = None,
    analyst: str = "SOC Analyst",
    description: str = "",
    case_id: str | None = None,
) -> dict[str, Any]:
    """Load, hash, parse, analyze, detect threats, and persist a forensic PCAP case."""
    cid = case_id or f"CASE-{uuid.uuid4().hex[:8].upper()}"
    hashes = hash_file(file_path)
    file_size = file_path.stat().st_size

    # Parse packets
    scapy_packets = load_packets(file_path)
    parsed_packets = [parse_packet(pkt, idx) for idx, pkt in enumerate(scapy_packets, start=1)]

    total_packets = len(parsed_packets)
    total_bytes = sum(int(p["length"]) for p in parsed_packets)
    start_ts = parsed_packets[0]["timestamp"] if parsed_packets else 0.0
    end_ts = parsed_packets[-1]["timestamp"] if parsed_packets else 0.0
    duration = max(0.0, end_ts - start_ts)
    start_iso = parsed_packets[0]["timestamp_iso"] if parsed_packets else None
    end_iso = parsed_packets[-1]["timestamp_iso"] if parsed_packets else None

    # Core analytics
    protocols = analyze_protocols(parsed_packets)
    network = analyze_flows_and_hosts(parsed_packets)
    raw_flows = network.pop("_raw_flows", [])

    # Threat intelligence IOC matching
    watchlist = db.get_iocs()
    ioc_alerts, ioc_matches = match_iocs(parsed_packets, watchlist)

    # Suspicious activity detection engine + ML flow outliers
    alerts, sev_counts, risk_score = run_detection_engine(
        packets=parsed_packets,
        raw_flows=raw_flows,
        ioc_alerts=ioc_alerts,
    )

    # Forensic artifact carving (file magic headers, URLs, emails, shell strings)
    artifacts = extract_artifacts_and_files(parsed_packets)

    # MITRE ATT&CK coverage rollup
    mitre_map: dict[str, dict[str, Any]] = {}
    for a in alerts:
        mid = a.get("mitre_id") or ""
        if not mid:
            continue
        if mid not in mitre_map:
            mitre_map[mid] = {
                "technique_id": mid,
                "tactic": a.get("mitre_tactic") or "Unknown",
                "count": 0,
                "max_severity": a.get("severity", "LOW"),
                "alert_ids": [],
            }
        entry = mitre_map[mid]
        entry["count"] += 1
        entry["alert_ids"].append(a["alert_id"])
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        if order.get(a.get("severity", "INFO"), 5) < order.get(entry["max_severity"], 5):
            entry["max_severity"] = a.get("severity", "INFO")

    summary = {
        "protocols": protocols,
        "network": network,
        "ioc_matches": ioc_matches,
        "artifacts": artifacts,
        "mitre_matrix": sorted(mitre_map.values(), key=lambda x: (-x["count"], x["technique_id"])),
        "unique_ips": network["total_hosts"],
        "internal_ips": network["internal_ips"],
        "external_ips": network["external_ips"],
        "unique_domains": protocols["dns"]["unique_domains"],
    }

    case_record = {
        "case_id": cid,
        "title": (title or f"Investigation: {original_filename}").strip(),
        "analyst": (analyst or "SOC Analyst").strip(),
        "description": description.strip(),
        "filename": original_filename,
        "stored_path": str(file_path),
        "file_size": file_size,
        "sha256": hashes["sha256"],
        "md5": hashes["md5"],
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "duration_seconds": round(duration, 3),
        "start_time": start_iso,
        "end_time": end_iso,
        "alert_count": len(alerts),
        "critical_count": sev_counts.get("CRITICAL", 0),
        "high_count": sev_counts.get("HIGH", 0),
        "medium_count": sev_counts.get("MEDIUM", 0),
        "low_count": sev_counts.get("LOW", 0),
        "risk_score": risk_score,
        "status": "open",
        "analyst_notes": "",
        "conclusion": "",
        "summary_json": json.dumps(summary),
        "created_at": utc_now_iso(),
    }

    db.create_case(case_record)
    db.bulk_insert_packets(cid, parsed_packets)
    db.bulk_insert_alerts(cid, alerts)
    db.log_custody(
        case_id=cid,
        action="EVIDENCE_INGESTED",
        actor=case_record["analyst"],
        details=f"Uploaded '{original_filename}' ({file_size:,} bytes, {total_packets:,} packets analyzed).",
        evidence_sha256=hashes["sha256"],
    )
    return db.get_case(cid) or case_record
