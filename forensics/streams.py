"""Bidirectional TCP/UDP conversation stream reassembly (Follow Stream)."""

from __future__ import annotations

from typing import Any


def list_conversations(packets: list[dict[str, Any]], limit: int = 80) -> list[dict[str, Any]]:
    """Group packets into bidirectional TCP/UDP streams for Follow Stream inspection."""
    streams: dict[str, dict[str, Any]] = {}

    for p in packets:
        proto = (p.get("protocol") or "").upper()
        if proto not in ("TCP", "UDP"):
            continue
        src, dst = p.get("src_ip"), p.get("dst_ip")
        sport, dport = p.get("src_port"), p.get("dst_port")
        if not src or not dst or sport is None or dport is None:
            continue

        ep_a = (src, int(sport))
        ep_b = (dst, int(dport))
        ordered = sorted([ep_a, ep_b])
        stream_id = f"{proto}|{ordered[0][0]}:{ordered[0][1]}|{ordered[1][0]}:{ordered[1][1]}"

        if stream_id not in streams:
            streams[stream_id] = {
                "stream_id": stream_id,
                "protocol": proto,
                "app_protocol": p.get("app_protocol") or proto,
                "client": f"{src}:{sport}",
                "server": f"{dst}:{dport}",
                "packets": 0,
                "bytes": 0,
                "payload_bytes": 0,
                "first_seen": p["timestamp_iso"],
                "last_seen": p["timestamp_iso"],
            }
        st = streams[stream_id]
        st["packets"] += 1
        st["bytes"] += int(p.get("length", 0))
        st["payload_bytes"] += int(p.get("payload_len", 0))
        st["last_seen"] = p["timestamp_iso"]
        if p.get("app_protocol"):
            st["app_protocol"] = p["app_protocol"]

    result = list(streams.values())
    result.sort(key=lambda s: (s["payload_bytes"], s["bytes"]), reverse=True)
    return result[:limit]


def reassemble_stream(packets: list[dict[str, Any]], stream_id: str) -> dict[str, Any]:
    """Reconstruct readable bidirectional stream chunks for a specific stream_id."""
    try:
        proto, ep1, ep2 = stream_id.split("|")
        ip1, port1 = ep1.rsplit(":", 1)
        ip2, port2 = ep2.rsplit(":", 1)
        port1_i, port2_i = int(port1), int(port2)
    except ValueError:
        return {"stream_id": stream_id, "chunks": [], "total_bytes": 0}

    endpoints = {(ip1, port1_i), (ip2, port2_i)}
    initiator: tuple[str, int] | None = None
    chunks: list[dict[str, Any]] = []
    total_bytes = 0

    for p in packets:
        if (p.get("protocol") or "").upper() != proto.upper():
            continue
        src, dst = p.get("src_ip") or "", p.get("dst_ip") or ""
        sport, dport = p.get("src_port"), p.get("dst_port")
        if sport is None or dport is None:
            continue
        if {(src, int(sport)), (dst, int(dport))} != endpoints:
            continue

        if initiator is None:
            initiator = (src, int(sport))
        direction = "client" if (src, int(sport)) == initiator else "server"

        raw_hex = p.get("raw_hex") or ""
        payload_len = int(p.get("payload_len", 0))
        if not raw_hex:
            continue
        try:
            frame = bytes.fromhex(raw_hex)
        except ValueError:
            continue

        # Approximate L4 payload offset when full frame is stored
        if payload_len > 0 and len(frame) >= payload_len:
            payload = frame[-payload_len:] if len(frame) < 512 else frame[54:]
        else:
            payload = frame[54:] if len(frame) > 54 else b""

        if not payload:
            continue
        total_bytes += len(payload)
        printable = "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "." for b in payload)
        chunks.append(
            {
                "packet_no": p["packet_no"],
                "timestamp_iso": p["timestamp_iso"],
                "direction": direction,
                "src": f"{src}:{sport}",
                "dst": f"{dst}:{dport}",
                "bytes": len(payload),
                "text": printable,
            }
        )

    return {
        "stream_id": stream_id,
        "protocol": proto,
        "initiator": f"{initiator[0]}:{initiator[1]}" if initiator else ep1,
        "total_bytes": total_bytes,
        "chunk_count": len(chunks),
        "chunks": chunks[:150],
    }
