"""Safe offline payload carving (magic signatures + SHA-256) and forensic artifact extraction."""

from __future__ import annotations

import hashlib
import re
from typing import Any

# File magic signatures for non-executing metadata carving
_MAGIC_SIGNATURES: list[tuple[str, str, bytes]] = [
    ("PE/EXE Executable", "exe", b"MZ"),
    ("PDF Document", "pdf", b"%PDF-"),
    ("ZIP / Office Archive", "zip", b"PK\x03\x04"),
    ("ELF Binary", "elf", b"\x7fELF"),
    ("PNG Image", "png", b"\x89PNG\r\n\x1a\n"),
    ("JPEG Image", "jpg", b"\xff\xd8\xff"),
    ("GIF Image", "gif", b"GIF89a"),
]

_URL_RE = re.compile(rb"https?://[A-Za-z0-9.\-_:]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]*)?")
_EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}")
_CMD_RE = re.compile(rb"(powershell(?:\.exe)?|cmd\.exe|certutil|curl\s+|wget\s+|bash\s+-i|chmod\s+\+x)", re.I)


def extract_artifacts_and_files(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Scan packet raw bytes safely for file headers, URLs, emails, and command strings."""
    carved_files: list[dict[str, Any]] = []
    urls: dict[str, int] = {}
    emails: dict[str, int] = {}
    suspicious_cmds: list[dict[str, Any]] = []

    for p in packets:
        raw_hex = p.get("raw_hex") or ""
        if not raw_hex:
            continue
        try:
            data = bytes.fromhex(raw_hex)
        except ValueError:
            continue

        # 1. File signature carving (metadata only — never writes executable bytes to disk)
        for label, ext, magic in _MAGIC_SIGNATURES:
            idx = data.find(magic)
            if idx != -1 and (idx >= 34 or ext in ("pdf", "elf", "zip", "png")):
                # Avoid false positives for short 'MZ' inside random Ethernet/IP headers
                if ext == "exe" and (idx < 40 or idx + 64 > len(data)):
                    continue
                if ext == "jpg" and idx < 42:
                    continue
                slice_bytes = data[idx:]
                carved_files.append(
                    {
                        "packet_no": p["packet_no"],
                        "timestamp_iso": p["timestamp_iso"],
                        "src_ip": p.get("src_ip") or "",
                        "dst_ip": p.get("dst_ip") or "",
                        "protocol": p.get("app_protocol") or p.get("protocol") or "",
                        "file_type": label,
                        "ext": ext,
                        "offset": idx,
                        "observed_bytes": len(slice_bytes),
                        "sha256": hashlib.sha256(slice_bytes).hexdigest(),
                    }
                )
                break

        # 2. Extract URLs
        for m in _URL_RE.findall(data):
            u = m.decode("ascii", errors="ignore")[:180]
            urls[u] = urls.get(u, p["packet_no"])

        # 3. Extract email addresses
        for m in _EMAIL_RE.findall(data):
            em = m.decode("ascii", errors="ignore").lower()[:120]
            emails[em] = emails.get(em, p["packet_no"])

        # 4. Extract suspicious shell/tooling strings
        for m in _CMD_RE.findall(data):
            cmd = m.decode("ascii", errors="ignore")
            suspicious_cmds.append(
                {
                    "packet_no": p["packet_no"],
                    "timestamp_iso": p["timestamp_iso"],
                    "src_ip": p.get("src_ip") or "",
                    "dst_ip": p.get("dst_ip") or "",
                    "indicator": cmd,
                }
            )

    return {
        "carved_files": carved_files[:100],
        "urls": [{"url": u, "first_packet": pkt_no} for u, pkt_no in list(urls.items())[:100]],
        "emails": [{"email": e, "first_packet": pkt_no} for e, pkt_no in list(emails.items())[:50]],
        "command_strings": suspicious_cmds[:50],
    }
