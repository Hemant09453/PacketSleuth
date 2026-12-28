"""Automated verification tests for PacketSleuth."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app import app
from core.analyzer import analyze_and_store_case
from database.db import Database
from forensics.evidence import format_hex_dump
from forensics.timeline import build_timeline
from intelligence.ioc_matcher import DEFAULT_SEED_IOCS
from reports.pdf_generator import generate_pdf_report
from sample_pcaps.generate_samples import generate_soc_incident_pcap


def test_full_pipeline_and_pdf(tmp_path: Path) -> None:
    pcap_path = tmp_path / "incident.pcap"
    generate_soc_incident_pcap(pcap_path)
    assert pcap_path.exists()

    test_db = Database(tmp_path / "test.db")
    test_db.seed_default_iocs(DEFAULT_SEED_IOCS)

    case = analyze_and_store_case(
        db=test_db,
        file_path=pcap_path,
        original_filename="incident.pcap",
        title="Unit Test Incident",
        analyst="Test Analyst",
    )

    assert case["total_packets"] > 100
    assert len(case["sha256"]) == 64
    assert case["alert_count"] >= 5
    assert case["risk_score"] > 0

    alerts = test_db.get_alerts(case["case_id"])
    rule_names = " | ".join(a["rule_name"] for a in alerts)
    assert "Port Scanning" in rule_names
    assert "DNS Entropy" in rule_names
    assert "Repeated DNS" in rule_names
    assert "Large Outbound Data Transfer" in rule_names
    assert "Beaconing" in rule_names
    assert "Threat Intelligence IOC Match" in rule_names
    assert "ICMP" in rule_names
    assert "Cleartext Credential Exposure" in rule_names
    assert "SQL Injection Probe" in rule_names
    assert "Automated / Suspicious HTTP User-Agent" in rule_names

    # Carved artifacts & MITRE ATT&CK matrix
    summary = case["summary"]
    assert len(summary.get("mitre_matrix", [])) >= 5
    carved = summary.get("artifacts", {}).get("carved_files", [])
    assert any(f["ext"] == "pdf" for f in carved)
    assert len(summary.get("artifacts", {}).get("urls", [])) >= 1
    assert len(summary.get("artifacts", {}).get("emails", [])) >= 1

    # Hex dump check
    pkt1 = test_db.get_packet(case["case_id"], 1)
    assert pkt1 is not None
    hex_rows = format_hex_dump(pkt1["raw_hex"])
    assert len(hex_rows) > 0

    # Timeline reconstruction
    all_pkts = test_db.get_all_packets_for_analysis(case["case_id"])
    tl = build_timeline(all_pkts, alerts, limit=100)
    assert len(tl) > 10
    assert any(e["kind"] == "ALERT" for e in tl)

    # PDF report generation
    custody = test_db.get_chain_of_custody(case["case_id"])
    pdf_path = tmp_path / "report.pdf"
    generate_pdf_report(case, alerts, tl, custody, pdf_path)
    assert pdf_path.exists()
    assert pdf_path.read_bytes().startswith(b"%PDF-1.4")


def test_api_endpoints() -> None:
    client = TestClient(app)

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_page = client.get("/")
    assert r_page.status_code == 200
    assert "PacketSleuth" in r_page.text

    r_sample = client.post("/api/samples/load", json={"filename": "soc_incident_demo.pcap"})
    assert r_sample.status_code == 200
    case_id = r_sample.json()["case"]["case_id"]

    r_alerts = client.get(f"/api/cases/{case_id}/alerts")
    assert r_alerts.status_code == 200
    assert len(r_alerts.json()["alerts"]) >= 5

    r_pkts = client.get(f"/api/cases/{case_id}/packets?limit=10")
    assert r_pkts.status_code == 200
    assert len(r_pkts.json()["packets"]) == 10

    r_tl = client.get(f"/api/cases/{case_id}/timeline")
    assert r_tl.status_code == 200
    assert r_tl.json()["count"] > 0

    r_pdf = client.get(f"/api/cases/{case_id}/report/pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-1.4")

    # Follow stream + artifacts + CSV + .pcap evidence export
    r_streams = client.get(f"/api/cases/{case_id}/streams")
    assert r_streams.status_code == 200
    streams = r_streams.json()["streams"]
    assert len(streams) > 0
    r_follow = client.get(f"/api/cases/{case_id}/streams/follow", params={"stream_id": streams[0]["stream_id"]})
    assert r_follow.status_code == 200

    r_art = client.get(f"/api/cases/{case_id}/artifacts")
    assert r_art.status_code == 200

    r_csv = client.get(f"/api/cases/{case_id}/export/alerts.csv")
    assert r_csv.status_code == 200
    assert "alert_id" in r_csv.text

    r_tl_csv = client.get(f"/api/cases/{case_id}/export/timeline.csv")
    assert r_tl_csv.status_code == 200
    assert "timestamp_iso" in r_tl_csv.text

    r_pcap_exp = client.post(f"/api/cases/{case_id}/evidence/export-pcap?packet_nos=1,2,3")
    assert r_pcap_exp.status_code == 200
    assert r_pcap_exp.json()["export"]["packet_count"] == 3

    # Reject non-PCAP upload safely
    r_bad = client.post(
        "/api/cases/upload",
        files={"file": ("malware.exe", b"MZ\x90\x00" * 20, "application/octet-stream")},
    )
    assert r_bad.status_code == 400

    # Clean up test case from DB
    client.delete(f"/api/cases/{case_id}")
