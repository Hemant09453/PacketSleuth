"""Cryptographic hashing helpers for forensic evidence integrity."""

from __future__ import annotations

import hashlib
from pathlib import Path


def hash_file(path: Path, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    """Compute SHA-256 and MD5 hashes of a file using streaming reads."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "md5": md5.hexdigest()}


def hash_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()
