"""Zero-dependency pure-Python PDF 1.4 generator for forensic investigation reports.

Produces clean, multi-page SOC/forensics PDFs with headers, footers, page numbers,
structured sections, severity labels, and chain-of-custody records — works 100% offline.
"""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _pdf_escape(text: str) -> str:
    """Escape text for PDF literal strings using Latin-1 safe characters."""
    safe = str(text or "").replace("\r", " ").replace("\n", " ")
    safe = safe.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _SimplePDFWriter:
    """Minimal reliable PDF 1.4 layout engine using built-in Helvetica fonts."""

    PAGE_W = 612  # US Letter pt
    PAGE_H = 792
    MARGIN = 44
    BOTTOM_Y = 48

    def __init__(self, title: str, case_id: str) -> None:
        self.title = title
        self.case_id = case_id
        self.pages: list[list[str]] = []
        self.y = self.PAGE_H - self.MARGIN
        self._new_page()

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = self.PAGE_H - self.MARGIN - 20
        # Top running banner bar
        self._rect(0, self.PAGE_H - 36, self.PAGE_W, 36, fill=(0.06, 0.09, 0.16))
        self._text(self.MARGIN, self.PAGE_H - 23, "PACKETSLEUTH  |  NETWORK FORENSICS REPORT", size=9, bold=True, color=(0.38, 0.82, 0.99))
        self._text(self.PAGE_W - 180, self.PAGE_H - 23, f"CASE: {self.case_id}", size=8, bold=True, color=(0.85, 0.90, 0.96))

    def _ensure_space(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM_Y:
            self._new_page()

    def _cmd(self, s: str) -> None:
        self.pages[-1].append(s)

    def _rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill: tuple[float, float, float] | None = None,
        stroke: tuple[float, float, float] | None = None,
    ) -> None:
        if fill:
            self._cmd(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke:
            self._cmd(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG 0.6 w")
        op = "B" if (fill and stroke) else ("f" if fill else "S")
        self._cmd(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re {op}")

    def _text(
        self,
        x: float,
        y: float,
        text: str,
        size: int = 9,
        bold: bool = False,
        mono: bool = False,
        color: tuple[float, float, float] = (0.12, 0.16, 0.23),
    ) -> None:
        font = "/F3" if mono else ("/F2" if bold else "/F1")
        self._cmd(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg")
        self._cmd(f"BT {font} {size} Tf {x:.1f} {y:.1f} Td ({_pdf_escape(text)}) Tj ET")

    def section(self, number: str, heading: str) -> None:
        self._ensure_space(34)
        self.y -= 10
        self._rect(self.MARGIN, self.y - 6, self.PAGE_W - 2 * self.MARGIN, 20, fill=(0.93, 0.96, 0.99))
        self._rect(self.MARGIN, self.y - 6, 4, 20, fill=(0.06, 0.50, 0.85))
        self._text(self.MARGIN + 11, self.y + 1, f"{number}. {heading.upper()}", size=10, bold=True, color=(0.06, 0.15, 0.30))
        self.y -= 18

    def kv_row(self, key: str, value: str, mono_val: bool = False) -> None:
        wrapped = textwrap.wrap(str(value or "-"), width=74) or ["-"]
        self._ensure_space(13 * len(wrapped) + 2)
        self._text(self.MARGIN + 4, self.y, f"{key}:", size=8, bold=True, color=(0.28, 0.35, 0.45))
        for i, line in enumerate(wrapped):
            self._text(self.MARGIN + 150, self.y, line, size=8, mono=mono_val, color=(0.10, 0.14, 0.20))
            if i < len(wrapped) - 1:
                self.y -= 11
        self.y -= 13

    def paragraph(self, text: str, width: int = 98, size: int = 8, color: tuple[float, float, float] = (0.18, 0.23, 0.32)) -> None:
        lines = textwrap.wrap(str(text or ""), width=width) or [""]
        for line in lines:
            self._ensure_space(12)
            self._text(self.MARGIN + 4, self.y, line, size=size, color=color)
            self.y -= 11
        self.y -= 3

    def table(self, headers: list[str], col_widths: list[int], rows: list[list[str]]) -> None:
        total_w = sum(col_widths)
        self._ensure_space(28)
        # Header
        self._rect(self.MARGIN, self.y - 4, total_w, 16, fill=(0.12, 0.18, 0.29))
        cx = self.MARGIN + 4
        for h, cw in zip(headers, col_widths):
            self._text(cx, self.y + 1, h, size=7, bold=True, color=(0.95, 0.97, 1.0))
            cx += cw
        self.y -= 16
        for idx, row in enumerate(rows):
            self._ensure_space(14)
            if idx % 2 == 1:
                self._rect(self.MARGIN, self.y - 3, total_w, 13, fill=(0.96, 0.98, 1.0))
            cx = self.MARGIN + 4
            for cell, cw in zip(row, col_widths):
                max_chars = max(6, int((cw - 6) / 4.2))
                txt = str(cell or "")
                if len(txt) > max_chars:
                    txt = txt[: max_chars - 2] + ".."
                self._text(cx, self.y, txt, size=7, color=(0.14, 0.19, 0.27))
                cx += cw
            self.y -= 13
        self.y -= 6

    def alert_card(self, alert: dict[str, Any]) -> None:
        sev = (alert.get("severity") or "MEDIUM").upper()
        sev_colors = {
            "CRITICAL": (0.80, 0.12, 0.18),
            "HIGH": (0.85, 0.35, 0.08),
            "MEDIUM": (0.78, 0.56, 0.05),
            "LOW": (0.12, 0.48, 0.72),
            "INFO": (0.35, 0.42, 0.52),
        }
        accent = sev_colors.get(sev, (0.3, 0.3, 0.3))
        exp_lines = textwrap.wrap(alert.get("explanation", ""), width=90)
        rec_lines = textwrap.wrap("Recommendation: " + alert.get("recommendation", ""), width=90)
        box_h = 34 + (len(exp_lines) + len(rec_lines)) * 10
        self._ensure_space(box_h + 8)
        top_y = self.y
        self._rect(self.MARGIN, top_y - box_h + 8, self.PAGE_W - 2 * self.MARGIN, box_h, fill=(0.98, 0.99, 1.0), stroke=(0.82, 0.86, 0.91))
        self._rect(self.MARGIN, top_y - box_h + 8, 4, box_h, fill=accent)
        title_line = f"{alert.get('alert_id')}  |  {alert.get('rule_name')}  [{sev}]"
        if alert.get("mitre_id"):
            title_line += f"  ({alert.get('mitre_id')})"
        self._text(self.MARGIN + 10, top_y - 4, title_line, size=8, bold=True, color=accent)
        meta = (
            f"Src: {alert.get('src_ip') or '-'}   Dst: {alert.get('dst_ip') or '-'}   "
            f"Proto: {alert.get('protocol') or '-'}   Status: {alert.get('status', 'open').upper()}   "
            f"Evidence Pkts: {', '.join(str(x) for x in (alert.get('evidence_packets') or [])[:8])}"
        )
        self._text(self.MARGIN + 10, top_y - 16, meta[:105], size=7, mono=False, color=(0.30, 0.36, 0.46))
        cy = top_y - 28
        for line in exp_lines:
            self._text(self.MARGIN + 10, cy, line, size=7, color=(0.14, 0.19, 0.27))
            cy -= 10
        for line in rec_lines:
            self._text(self.MARGIN + 10, cy, line, size=7, bold=False, color=(0.08, 0.36, 0.58))
            cy -= 10
        self.y = top_y - box_h - 4

    def build_bytes(self) -> bytes:
        # Stamp footers with total page count
        total = len(self.pages)
        for idx, page in enumerate(self.pages, start=1):
            footer = f"PacketSleuth Automated Forensic Report  |  Confidential  |  Page {idx} of {total}"
            page.append("0.45 0.50 0.58 rg")
            page.append(f"BT /F1 7 Tf {self.MARGIN:.1f} 24.0 Td ({_pdf_escape(footer)}) Tj ET")

        # Assemble PDF objects
        objects: list[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        catalog_id = add_obj(b"")  # placeholder
        pages_id = add_obj(b"")    # placeholder
        f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        f3_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        page_ids: list[int] = []
        for commands in self.pages:
            stream_data = "\n".join(commands).encode("latin-1", errors="replace")
            content_id = add_obj(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream"
            )
            page_id = add_obj(
                f"<< /Type /Page /Parent {pages_id} 0 R "
                f"/MediaBox [0 0 {self.PAGE_W} {self.PAGE_H}] "
                f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R /F3 {f3_id} 0 R >> >> "
                f"/Contents {content_id} 0 R >>".encode("ascii")
            )
            page_ids.append(page_id)

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
        objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_offset = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)


def generate_pdf_report(
    case: dict[str, Any],
    alerts: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
    custody: list[dict[str, Any]],
    output_path: Path,
) -> Path:
    """Generate a comprehensive PDF investigation report for a case."""
    summary = case.get("summary") or {}
    protocols = (summary.get("protocols") or {}).get("distribution") or []
    hosts = (summary.get("network") or {}).get("hosts") or []
    gen_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    pdf = _SimplePDFWriter(title=case.get("title", "Network Forensics Report"), case_id=case["case_id"])

    # Cover header block
    pdf._rect(pdf.MARGIN, pdf.y - 54, pdf.PAGE_W - 2 * pdf.MARGIN, 62, fill=(0.95, 0.97, 1.0), stroke=(0.80, 0.86, 0.93))
    pdf._text(pdf.MARGIN + 14, pdf.y - 10, case.get("title") or "Network Forensics Investigation", size=14, bold=True, color=(0.06, 0.14, 0.28))
    pdf._text(pdf.MARGIN + 14, pdf.y - 26, f"Generated: {gen_date}   |   Analyst: {case.get('analyst', 'SOC Analyst')}   |   Status: {case.get('status', 'open').upper()}", size=8, color=(0.30, 0.38, 0.48))
    pdf._text(pdf.MARGIN + 14, pdf.y - 41, f"Risk Score: {case.get('risk_score', 0)}/100   |   Total Alerts: {case.get('alert_count', 0)} (C:{case.get('critical_count',0)} H:{case.get('high_count',0)} M:{case.get('medium_count',0)} L:{case.get('low_count',0)})", size=8, bold=True, color=(0.75, 0.18, 0.14) if case.get("risk_score", 0) >= 60 else (0.10, 0.42, 0.65))
    pdf.y -= 68

    # 1. Case & Evidence Metadata
    pdf.section("1", "Case Metadata & Evidence Integrity")
    pdf.kv_row("Case ID", case["case_id"])
    pdf.kv_row("PCAP Filename", case["filename"])
    pdf.kv_row("File Size", f"{case.get('file_size', 0):,} bytes")
    pdf.kv_row("Original SHA-256", case.get("sha256", ""), mono_val=True)
    pdf.kv_row("Original MD5", case.get("md5", ""), mono_val=True)
    pdf.kv_row("Capture Window", f"{case.get('start_time', '-')}  to  {case.get('end_time', '-')}")
    pdf.kv_row("Total Packets / Bytes", f"{case.get('total_packets', 0):,} packets  /  {case.get('total_bytes', 0):,} bytes")
    pdf.kv_row("Capture Duration", f"{case.get('duration_seconds', 0.0):.2f} seconds")

    # 2. Protocol Distribution
    pdf.section("2", "Protocol Distribution")
    proto_rows = [
        [
            p["protocol"],
            str(p["packets"]),
            f"{p['bytes']:,}",
            f"{(p['packets'] / max(case.get('total_packets', 1), 1)) * 100:.1f}%",
        ]
        for p in protocols[:12]
    ]
    pdf.table(["Protocol", "Packets", "Bytes", "Share"], [150, 110, 150, 114], proto_rows or [["None", "0", "0", "0%"]])

    # 3. IP Communication Summary
    pdf.section("3", "Top Communicating Hosts")
    host_rows = [
        [
            h["ip"],
            h["scope"].upper(),
            str(h["packets_sent"]),
            str(h["packets_recv"]),
            f"{h['total_bytes']:,}",
            str(h["unique_peers"]),
        ]
        for h in hosts[:15]
    ]
    pdf.table(["IP Address", "Scope", "Pkts Sent", "Pkts Recv", "Total Bytes", "Peers"], [135, 75, 75, 75, 94, 70], host_rows or [["None", "-", "0", "0", "0", "0"]])

    # 4. Suspicious Activity Findings
    pdf.section("4", f"Suspicious Activity Findings ({len(alerts)})")
    if not alerts:
        pdf.paragraph("No rule-based or IOC alerts were triggered for this capture.")
    else:
        for alert in alerts[:25]:
            pdf.alert_card(alert)

    # 5. Forensic Timeline
    pdf.section("5", "Chronological Network Timeline (Key Events)")
    tl_rows = [
        [
            (e.get("timestamp_iso") or "")[:23],
            e.get("kind", ""),
            e.get("protocol", ""),
            e.get("src_ip", ""),
            e.get("summary", ""),
        ]
        for e in timeline[:30]
    ]
    pdf.table(["Timestamp (UTC)", "Type", "Proto", "Source", "Event Summary"], [105, 45, 50, 88, 236], tl_rows or [["-", "-", "-", "-", "No events"]])

    # 6. Chain of Custody
    pdf.section("6", "Evidence Chain of Custody Log")
    coc_rows = [
        [c.get("timestamp", ""), c.get("action", ""), c.get("actor", ""), c.get("details", "")]
        for c in custody[:25]
    ]
    pdf.table(["Timestamp (UTC)", "Action", "Actor", "Details"], [105, 90, 80, 249], coc_rows or [["-", "-", "-", "No entries"]])

    # 7. Analyst Notes & Conclusion
    pdf.section("7", "Analyst Observations & Conclusion")
    notes = case.get("analyst_notes") or "No analyst notes recorded yet."
    conclusion = (
        case.get("conclusion")
        or "Automated findings provide investigative leads and supporting evidence. Validate all alerts against endpoint logs, firewall rules, and authorized change records prior to incident closure."
    )
    pdf.kv_row("Analyst Notes", notes)
    pdf.kv_row("Conclusion", conclusion)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(pdf.build_bytes())
    return output_path
