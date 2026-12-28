"""Centralized configuration for PacketSleuth Network Forensics Platform."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("PACKETSLEUTH_DATA_DIR", str(BASE_DIR / "data")))
UPLOAD_DIR = DATA_DIR / "uploads"
EXPORT_DIR = DATA_DIR / "exports"
REPORT_DIR = DATA_DIR / "reports"
SAMPLE_DIR = BASE_DIR / "sample_pcaps"
DB_PATH = Path(os.getenv("PACKETSLEUTH_DB_PATH", str(DATA_DIR / "packetsleuth.db")))

# Ensure runtime directories exist
for _directory in (DATA_DIR, UPLOAD_DIR, EXPORT_DIR, REPORT_DIR, SAMPLE_DIR):
    _directory.mkdir(parents=True, exist_ok=True)

# Security & ingestion limits
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
MAX_UPLOAD_SIZE_MB = int(os.getenv("PACKETSLEUTH_MAX_UPLOAD_MB", "100"))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024
MAX_PACKETS_PER_CAPTURE = int(os.getenv("PACKETSLEUTH_MAX_PACKETS", "250000"))

# Offline-first threat intelligence settings
OFFLINE_MODE = os.getenv("PACKETSLEUTH_OFFLINE_MODE", "true").lower() in ("1", "true", "yes")
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()

# Detection engine thresholds (configurable via env or runtime dict)
DEFAULT_THRESHOLDS = {
    "port_scan_unique_ports": int(os.getenv("PS_PORT_SCAN_PORTS", "12")),
    "port_scan_window_seconds": float(os.getenv("PS_PORT_SCAN_WINDOW", "60.0")),
    "dns_long_domain_len": int(os.getenv("PS_DNS_LONG_DOMAIN", "45")),
    "dns_label_entropy": float(os.getenv("PS_DNS_ENTROPY", "3.45")),
    "dns_repeat_threshold": int(os.getenv("PS_DNS_REPEAT", "10")),
    "exfil_bytes_threshold": int(os.getenv("PS_EXFIL_BYTES", str(50 * 1024))),
    "exfil_ratio_threshold": float(os.getenv("PS_EXFIL_RATIO", "3.0")),
    "beacon_min_events": int(os.getenv("PS_BEACON_MIN", "6")),
    "beacon_max_cv": float(os.getenv("PS_BEACON_CV", "0.25")),
    "icmp_sweep_hosts": int(os.getenv("PS_ICMP_SWEEP_HOSTS", "5")),
    "icmp_large_payload": int(os.getenv("PS_ICMP_LARGE_PAYLOAD", "128")),
    "unusual_ports": {
        4444, 5555, 6666, 6667, 1337, 31337, 8081, 8444, 9001, 9050, 9999, 12345, 54321
    },
    "expected_service_ports": {
        20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 143, 161, 162, 389,
        443, 445, 465, 514, 587, 636, 993, 995, 1433, 1521, 3306, 3389,
        5432, 5900, 8000, 8080, 8443
    },
}

APP_NAME = "PacketSleuth"
APP_VERSION = "2.0.0"
APP_TAGLINE = "Industry-Grade Network Forensics & SOC Investigation Platform"
