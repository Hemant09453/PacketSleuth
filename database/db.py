"""SQLite database repository helpers for PacketSleuth."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from config import DB_PATH
from database.models import SCHEMA_SQL


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Database:
    """Thread-safe lightweight SQLite wrapper."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def seed_default_iocs(self, iocs: list[dict[str, str]]) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            for item in iocs:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO ioc_watchlist
                        (indicator, ioc_type, severity, source, description, mitre_id, added_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["indicator"].lower(),
                        item["ioc_type"],
                        item.get("severity", "HIGH"),
                        item.get("source", "PacketSleuth Built-in Feed"),
                        item.get("description", ""),
                        item.get("mitre_id", ""),
                        now,
                    ),
                )

    def log_custody(
        self,
        case_id: str,
        action: str,
        actor: str,
        details: str,
        evidence_sha256: str | None = None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO chain_of_custody
                    (case_id, action, actor, details, evidence_sha256, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (case_id, action, actor, details, evidence_sha256, utc_now_iso()),
            )

    def create_case(self, case_data: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, title, analyst, description, filename, stored_path,
                    file_size, sha256, md5, total_packets, total_bytes,
                    duration_seconds, start_time, end_time, alert_count,
                    critical_count, high_count, medium_count, low_count,
                    risk_score, status, analyst_notes, conclusion,
                    summary_json, created_at
                ) VALUES (
                    :case_id, :title, :analyst, :description, :filename, :stored_path,
                    :file_size, :sha256, :md5, :total_packets, :total_bytes,
                    :duration_seconds, :start_time, :end_time, :alert_count,
                    :critical_count, :high_count, :medium_count, :low_count,
                    :risk_score, :status, :analyst_notes, :conclusion,
                    :summary_json, :created_at
                )
                """,
                case_data,
            )

    def bulk_insert_packets(self, case_id: str, packets: list[dict[str, Any]]) -> None:
        if not packets:
            return
        rows = [
            (
                case_id,
                p["packet_no"],
                p["timestamp"],
                p["timestamp_iso"],
                p["length"],
                p.get("src_mac"),
                p.get("dst_mac"),
                p.get("src_ip"),
                p.get("dst_ip"),
                p.get("ip_version"),
                p.get("ttl"),
                p["protocol"],
                p.get("app_protocol"),
                p.get("src_port"),
                p.get("dst_port"),
                p.get("tcp_flags"),
                p.get("seq_num"),
                p.get("ack_num"),
                p.get("payload_len", 0),
                p.get("info", ""),
                json.dumps(p.get("details", {})),
                p["raw_sha256"],
                p["raw_hex"],
            )
            for p in packets
        ]
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO packets (
                    case_id, packet_no, timestamp, timestamp_iso, length,
                    src_mac, dst_mac, src_ip, dst_ip, ip_version, ttl,
                    protocol, app_protocol, src_port, dst_port, tcp_flags,
                    seq_num, ack_num, payload_len, info, details_json,
                    raw_sha256, raw_hex
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    def bulk_insert_alerts(self, case_id: str, alerts: list[dict[str, Any]]) -> None:
        if not alerts:
            return
        now = utc_now_iso()
        rows = [
            (
                case_id,
                a["alert_id"],
                a["rule_name"],
                a["category"],
                a["severity"],
                a.get("confidence", "Medium"),
                a.get("mitre_id", ""),
                a.get("mitre_tactic", ""),
                a.get("src_ip", ""),
                a.get("dst_ip", ""),
                a.get("protocol", ""),
                a.get("first_seen", ""),
                a.get("last_seen", ""),
                json.dumps(a.get("evidence_packets", [])),
                json.dumps(a.get("metrics", {})),
                a["explanation"],
                a["recommendation"],
                a.get("status", "open"),
                a.get("analyst_comment", ""),
                now,
            )
            for a in alerts
        ]
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO alerts (
                    case_id, alert_id, rule_name, category, severity, confidence,
                    mitre_id, mitre_tactic, src_ip, dst_ip, protocol,
                    first_seen, last_seen, evidence_packets_json, metrics_json,
                    explanation, recommendation, status, analyst_comment, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    def list_cases(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM cases ORDER BY created_at DESC"
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d.pop("summary_json", None)
            result.append(d)
        return result

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["summary"] = json.loads(d.pop("summary_json", "{}") or "{}")
        return d

    def update_case_notes(
        self,
        case_id: str,
        analyst_notes: str | None = None,
        conclusion: str | None = None,
        status: str | None = None,
    ) -> bool:
        updates = []
        params: list[Any] = []
        if analyst_notes is not None:
            updates.append("analyst_notes = ?")
            params.append(analyst_notes)
        if conclusion is not None:
            updates.append("conclusion = ?")
            params.append(conclusion)
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if not updates:
            return False
        params.append(case_id)
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE cases SET {', '.join(updates)} WHERE case_id = ?", params
            )
            return cur.rowcount > 0

    def delete_case(self, case_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
            return cur.rowcount > 0

    def get_alerts(
        self,
        case_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM alerts WHERE case_id = ?"
        params: list[Any] = [case_id]
        if severity and severity.upper() != "ALL":
            query += " AND UPPER(severity) = ?"
            params.append(severity.upper())
        if status and status.lower() != "all":
            query += " AND LOWER(status) = ?"
            params.append(status.lower())
        query += """
            ORDER BY CASE UPPER(severity)
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END, id ASC
        """
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["evidence_packets"] = json.loads(d.pop("evidence_packets_json", "[]") or "[]")
            d["metrics"] = json.loads(d.pop("metrics_json", "{}") or "{}")
            result.append(d)
        return result

    def update_alert(
        self,
        case_id: str,
        alert_id: str,
        status: str | None = None,
        analyst_comment: str | None = None,
    ) -> bool:
        updates = []
        params: list[Any] = []
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if analyst_comment is not None:
            updates.append("analyst_comment = ?")
            params.append(analyst_comment)
        if not updates:
            return False
        params.extend([case_id, alert_id])
        with self.connect() as conn:
            cur = conn.execute(
                f"UPDATE alerts SET {', '.join(updates)} WHERE case_id = ? AND alert_id = ?",
                params,
            )
            return cur.rowcount > 0

    def get_packets(
        self,
        case_id: str,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        search: str | None = None,
        packet_nos: list[int] | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["case_id = ?"]
        params: list[Any] = [case_id]
        if src_ip:
            where.append("src_ip = ?")
            params.append(src_ip)
        if dst_ip:
            where.append("dst_ip = ?")
            params.append(dst_ip)
        if protocol and protocol.upper() != "ALL":
            where.append("(UPPER(protocol) = ? OR UPPER(app_protocol) = ?)")
            params.extend([protocol.upper(), protocol.upper()])
        if search:
            where.append("(info LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)")
            term = f"%{search}%"
            params.extend([term, term, term])
        if packet_nos:
            placeholders = ",".join("?" for _ in packet_nos)
            where.append(f"packet_no IN ({placeholders})")
            params.extend(packet_nos)

        where_sql = " AND ".join(where)
        with self.connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM packets WHERE {where_sql}", params
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT packet_no, timestamp, timestamp_iso, length, src_mac, dst_mac,
                       src_ip, dst_ip, ip_version, ttl, protocol, app_protocol,
                       src_port, dst_port, tcp_flags, seq_num, ack_num,
                       payload_len, info, details_json, raw_sha256, raw_hex
                FROM packets
                WHERE {where_sql}
                ORDER BY packet_no ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        packets = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
            packets.append(d)
        return packets, total

    def get_all_packets_for_analysis(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT packet_no, timestamp, timestamp_iso, length, src_ip, dst_ip,
                       protocol, app_protocol, src_port, dst_port, tcp_flags,
                       payload_len, info, details_json, raw_sha256
                FROM packets
                WHERE case_id = ?
                ORDER BY packet_no ASC
                """,
                (case_id,),
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
            result.append(d)
        return result

    def get_packet(self, case_id: str, packet_no: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM packets WHERE case_id = ? AND packet_no = ?",
                (case_id, packet_no),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
        return d

    def get_chain_of_custody(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_iocs(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ioc_watchlist ORDER BY added_at DESC, indicator ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def add_ioc(
        self,
        indicator: str,
        ioc_type: str,
        severity: str = "HIGH",
        source: str = "Analyst Added",
        description: str = "",
        mitre_id: str = "",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ioc_watchlist
                    (indicator, ioc_type, severity, source, description, mitre_id, added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (indicator.strip().lower(), ioc_type.strip().lower(), severity.upper(), source, description, mitre_id, utc_now_iso()),
            )

    def delete_ioc(self, indicator: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                "DELETE FROM ioc_watchlist WHERE indicator = ?", (indicator.strip().lower(),)
            )
            return cur.rowcount > 0

    def log_ioc_lookup(
        self,
        case_id: str | None,
        indicator: str,
        ioc_type: str,
        provider: str,
        verdict: str,
        score: str,
        details: dict[str, Any],
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO ioc_history
                    (case_id, indicator, ioc_type, provider, verdict, score, details_json, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (case_id, indicator, ioc_type, provider, verdict, score, json.dumps(details), utc_now_iso()),
            )

    def get_ioc_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM ioc_history ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
            result.append(d)
        return result
