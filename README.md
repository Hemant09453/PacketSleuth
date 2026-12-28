# PacketSleuth — Industry-Grade Network Forensics & SOC Investigation Platform

**PacketSleuth** is a modular, offline-first Python network forensics and threat detection platform designed for SOC analysts and digital forensic investigators. Upload any `.pcap` / `.pcapng` capture to automatically parse packets, map IP communications, detect suspicious behaviors with **MITRE ATT&CK** alignment, reconstruct a chronological forensic timeline, verify evidence integrity via SHA-256 chain of custody, and generate downloadable PDF investigation reports.

## Key Modules Implemented

| # | Module | Location | Capabilities |
|---|--------|----------|--------------|
| 1 | PCAP/PCAPNG Analyzer | `core/pcap_loader.py`, `core/packet_parser.py` | Magic-byte validation, Scapy parsing, IPv4/IPv6, TCP/UDP/ICMP/DNS/HTTP/TLS (SNI + JA3-like fingerprint) |
| 2 | IP & Network Investigation | `core/flow_analyzer.py` | RFC 1918 vs external classification, host profiling, 5-tuple flow reconstruction, NetworkX topology graph |
| 3 | Protocol Analysis | `core/protocol_analyzer.py` | DNS queries/rcodes, HTTP methods/URIs/UAs, TLS SNI/versions, TCP flags & retransmissions, ICMP types |
| 4 | Detection Engine | `detection/` | Port scans (T1046), DNS tunneling/entropy/NXDOMAIN/repeats (T1071.004), exfiltration (T1041), beaconing, ICMP sweeps/oversized payloads, unusual ports, + **IsolationForest ML outlier scoring** |
| 5 | Threat Intelligence | `intelligence/` | Built-in offline IOC watchlist, IOC history, optional VirusTotal v3 API integration |
| 6 | Forensic Timeline | `forensics/timeline.py` | Unified chronological view of alerts and key packet events with IP/protocol/severity filters |
| 7 | Evidence & Chain of Custody | `forensics/evidence.py`, `forensics/hashing.py` | Hex/ASCII packet inspector, filtered JSON evidence export, SHA-256/MD5 integrity, immutable SQLite audit log |
| 8 | Automated PDF Reports | `reports/pdf_generator.py` | Zero-dependency native PDF 1.4 forensic report generator + JSON export |

## Quick Start

```powershell
# 1. Generate the benign synthetic SOC incident demo PCAP (already pre-generated in sample_pcaps/)
python sample_pcaps/generate_samples.py

# 2. Launch the PacketSleuth web console
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser and click **Load Demo Incident** (or upload your own `.pcap` / `.pcapng` file).

## Optional VirusTotal API Integration

PacketSleuth runs in **Offline Investigation Mode** by default. To enable optional VirusTotal v3 lookups:

```powershell
$env:PACKETSLEUTH_OFFLINE_MODE = "false"
$env:VT_API_KEY = "your-virustotal-api-key"
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

## Running Tests

```powershell
python -m pytest -v
```


## Portfolio & GitHub Notes

- Use only systems, packet captures, emails, and files that you own or are explicitly authorized to investigate.
- Do not upload confidential organizational evidence to a public repository.
- Local databases, generated reports, logs, virtual environments, and secrets are excluded from Git. Run the application to create fresh local state.
- Keep API credentials in environment variables; never commit credentials.
- Use synthetic/demo data in screenshots. Do not expose personal, client, or employer information.
