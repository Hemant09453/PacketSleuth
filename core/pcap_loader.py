"""Secure PCAP/PCAPNG file validation and loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import PcapReader

from config import ALLOWED_EXTENSIONS, MAX_PACKETS_PER_CAPTURE, MAX_UPLOAD_SIZE_BYTES

# Known PCAP / PCAPNG magic byte prefixes
PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian (microseconds)
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian (microseconds)
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian (nanoseconds)
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian (nanoseconds)
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
)


class PcapValidationError(ValueError):
    """Raised when an uploaded file fails forensic integrity or format checks."""


def validate_pcap_file(path: Path, original_filename: str | None = None) -> None:
    """Validate extension, size limit, and magic bytes before parsing."""
    if not path.exists() or not path.is_file():
        raise PcapValidationError("Capture file does not exist.")

    name = original_filename or path.name
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise PcapValidationError(
            f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )

    size = path.stat().st_size
    if size < 24:
        raise PcapValidationError("File is too small to be a valid PCAP/PCAPNG capture.")
    if size > MAX_UPLOAD_SIZE_BYTES:
        raise PcapValidationError(
            f"File exceeds maximum allowed size ({MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB)."
        )

    with path.open("rb") as fh:
        header = fh.read(4)
    if header not in PCAP_MAGICS:
        raise PcapValidationError(
            "Invalid PCAP/PCAPNG magic header. Refusing to parse unrecognized binary file."
        )


def load_packets(path: Path, max_packets: int = MAX_PACKETS_PER_CAPTURE) -> list[Any]:
    """Stream-read packets from a PCAP or PCAPNG file using Scapy."""
    validate_pcap_file(path)
    packets: list[Any] = []
    try:
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                packets.append(pkt)
                if len(packets) >= max_packets:
                    break
    except Exception as exc:
        raise PcapValidationError(f"Failed to parse capture file: {exc}") from exc
    return packets
