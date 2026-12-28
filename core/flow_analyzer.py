"""IP classification, host profiling, flow reconstruction, and NetworkX graph builder."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from typing import Any

import networkx as nx


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def classify_ip(ip_str: str | None) -> str:
    """Classify an IP address as internal (RFC 1918/ULA), external, multicast, loopback, or unknown.

    Note: Checks RFC 1918 / ULA explicitly rather than ip_obj.is_private so that
    RFC 5737 documentation/lab ranges (e.g. 198.51.100.0/24, 203.0.113.0/24) are
    accurately treated as external destinations in forensic training captures.
    """
    if not ip_str:
        return "unknown"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "unknown"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_link_local:
        return "internal"
    for net in _RFC1918_NETS:
        if ip_obj.version == net.version and ip_obj in net:
            return "internal"
    return "external"


def analyze_flows_and_hosts(packets: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconstruct flows, profile communicating hosts, and compute NetworkX graph data."""
    hosts: dict[str, dict[str, Any]] = {}
    flows: dict[tuple[Any, ...], dict[str, Any]] = {}
    graph = nx.DiGraph()

    def _ensure_host(ip: str) -> dict[str, Any]:
        if ip not in hosts:
            hosts[ip] = {
                "ip": ip,
                "scope": classify_ip(ip),
                "packets_sent": 0,
                "packets_recv": 0,
                "bytes_sent": 0,
                "bytes_recv": 0,
                "peers": set(),
                "dst_ports": set(),
                "protocols": Counter(),
            }
        return hosts[ip]

    for p in packets:
        src = p.get("src_ip")
        dst = p.get("dst_ip")
        length = int(p.get("length", 0))
        ts = float(p.get("timestamp", 0.0))
        proto = p.get("app_protocol") or p.get("protocol") or "OTHER"
        base_proto = p.get("protocol") or "OTHER"
        sport = p.get("src_port")
        dport = p.get("dst_port")

        if not src or not dst:
            continue

        hs = _ensure_host(src)
        hd = _ensure_host(dst)
        hs["packets_sent"] += 1
        hs["bytes_sent"] += length
        hs["peers"].add(dst)
        hs["protocols"][proto] += 1
        if dport is not None:
            hs["dst_ports"].add(int(dport))

        hd["packets_recv"] += 1
        hd["bytes_recv"] += length
        hd["peers"].add(src)
        hd["protocols"][proto] += 1

        # Network graph edge
        if graph.has_edge(src, dst):
            edge = graph[src][dst]
            edge["packets"] += 1
            edge["bytes"] += length
            edge["protocols"].add(proto)
        else:
            graph.add_edge(src, dst, packets=1, bytes=length, protocols={proto})

        # Unidirectional 5-tuple flow key
        fkey = (src, dst, base_proto, sport, dport)
        if fkey not in flows:
            flows[fkey] = {
                "src_ip": src,
                "dst_ip": dst,
                "protocol": base_proto,
                "app_protocol": proto,
                "src_port": sport,
                "dst_port": dport,
                "packets": 0,
                "bytes": 0,
                "payload_bytes": 0,
                "first_ts": ts,
                "last_ts": ts,
                "first_seen": p.get("timestamp_iso", ""),
                "last_seen": p.get("timestamp_iso", ""),
                "packet_nos": [],
                "timestamps": [],
            }
        fl = flows[fkey]
        fl["packets"] += 1
        fl["bytes"] += length
        fl["payload_bytes"] += int(p.get("payload_len", 0))
        if ts < fl["first_ts"]:
            fl["first_ts"] = ts
            fl["first_seen"] = p.get("timestamp_iso", "")
        if ts > fl["last_ts"]:
            fl["last_ts"] = ts
            fl["last_seen"] = p.get("timestamp_iso", "")
        if len(fl["packet_nos"]) < 200:
            fl["packet_nos"].append(p["packet_no"])
        fl["timestamps"].append(ts)

    # Calculate host summary list
    host_list = []
    internal_ips = 0
    external_ips = 0
    for ip, h in hosts.items():
        if h["scope"] == "internal":
            internal_ips += 1
        elif h["scope"] == "external":
            external_ips += 1
        total_pkts = h["packets_sent"] + h["packets_recv"]
        total_bytes = h["bytes_sent"] + h["bytes_recv"]
        host_list.append(
            {
                "ip": ip,
                "scope": h["scope"],
                "packets_sent": h["packets_sent"],
                "packets_recv": h["packets_recv"],
                "total_packets": total_pkts,
                "bytes_sent": h["bytes_sent"],
                "bytes_recv": h["bytes_recv"],
                "total_bytes": total_bytes,
                "unique_peers": len(h["peers"]),
                "unique_dst_ports": len(h["dst_ports"]),
                "top_protocols": [k for k, _ in h["protocols"].most_common(4)],
                "degree": graph.degree(ip) if graph.has_node(ip) else 0,
            }
        )
    host_list.sort(key=lambda x: x["total_bytes"], reverse=True)

    # Build flow table
    flow_list = []
    for fl in flows.values():
        duration = max(0.0, fl["last_ts"] - fl["first_ts"])
        flow_list.append(
            {
                "src_ip": fl["src_ip"],
                "dst_ip": fl["dst_ip"],
                "protocol": fl["protocol"],
                "app_protocol": fl["app_protocol"],
                "src_port": fl["src_port"],
                "dst_port": fl["dst_port"],
                "packets": fl["packets"],
                "bytes": fl["bytes"],
                "payload_bytes": fl["payload_bytes"],
                "duration_seconds": round(duration, 3),
                "first_seen": fl["first_seen"],
                "last_seen": fl["last_seen"],
                "sample_packets": fl["packet_nos"][:20],
            }
        )
    flow_list.sort(key=lambda x: x["bytes"], reverse=True)

    # Build graph JSON for interactive visualization
    centrality = nx.degree_centrality(graph) if graph.number_of_nodes() > 1 else {}
    nodes = [
        {
            "id": h["ip"],
            "scope": h["scope"],
            "total_packets": h["total_packets"],
            "total_bytes": h["total_bytes"],
            "degree": h["degree"],
            "centrality": round(float(centrality.get(h["ip"], 0.0)), 3),
        }
        for h in host_list[:60]
    ]
    node_ids = {n["id"] for n in nodes}
    edges = [
        {
            "source": u,
            "target": v,
            "packets": data["packets"],
            "bytes": data["bytes"],
            "protocols": sorted(data["protocols"]),
        }
        for u, v, data in graph.edges(data=True)
        if u in node_ids and v in node_ids
    ]

    return {
        "total_hosts": len(host_list),
        "internal_ips": internal_ips,
        "external_ips": external_ips,
        "hosts": host_list,
        "flows": flow_list[:300],
        "graph": {
            "nodes": nodes,
            "edges": edges,
        },
        "_raw_flows": list(flows.values()),
    }
