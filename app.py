"""PacketSleuth FastAPI Backend & SOC Investigation Console."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from scapy.all import get_if_list, sniff, wrpcap

from config import (
    ALLOWED_EXTENSIONS,
    APP_NAME,
    APP_TAGLINE,
    APP_VERSION,
    BASE_DIR,
    EXPORT_DIR,
    MAX_UPLOAD_SIZE_BYTES,
    OFFLINE_MODE,
    REPORT_DIR,
    SAMPLE_DIR,
    UPLOAD_DIR,
    VT_API_KEY,
)
from core.analyzer import analyze_and_store_case
from core.pcap_loader import PcapValidationError, validate_pcap_file
from database.db import Database
from forensics.carver import extract_artifacts_and_files
from forensics.evidence import (
    alerts_to_csv,
    enrich_packet_evidence,
    export_evidence_json,
    export_evidence_pcap,
    timeline_to_csv,
)
from forensics.streams import list_conversations, reassemble_stream
from forensics.timeline import build_timeline
from intelligence.ioc_matcher import DEFAULT_SEED_IOCS
from intelligence.reputation_checker import detect_ioc_type, lookup_reputation
from reports.pdf_generator import generate_pdf_report

app = FastAPI(
    title=APP_NAME,
    description=APP_TAGLINE,
    version=APP_VERSION,
)

# Mount static files and templates
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Initialize database and seed offline watchlist
db = Database()
db.seed_default_iocs(DEFAULT_SEED_IOCS)

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]")


def _sanitize_filename(name: str) -> str:
    base = Path(name or "capture.pcap").name
    clean = _SAFE_NAME_RE.sub("_", base)
    return clean[:120] or "capture.pcap"


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class CaseUpdateBody(BaseModel):
    analyst_notes: str | None = None
    conclusion: str | None = None
    status: str | None = None
    actor: str = "SOC Analyst"


class AlertUpdateBody(BaseModel):
    status: str | None = None
    analyst_comment: str | None = None
    actor: str = "SOC Analyst"


class IocCreateBody(BaseModel):
    indicator: str
    ioc_type: str | None = None
    severity: str = "HIGH"
    source: str = "Analyst Added"
    description: str = ""
    mitre_id: str = ""


class IocLookupBody(BaseModel):
    indicator: str
    case_id: str | None = None


class SampleLoadBody(BaseModel):
    filename: str = "soc_incident_demo.pcap"
    analyst: str = "SOC Analyst"


class LiveCaptureBody(BaseModel):
    interface: str = ""
    packet_count: int = 50
    timeout_seconds: int = 10
    bpf_filter: str = ""
    analyst: str = "SOC Analyst"


# ---------------------------------------------------------------------------
# UI Route
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "app_tagline": APP_TAGLINE,
            "offline_mode": OFFLINE_MODE or not VT_API_KEY,
        },
    )


# ---------------------------------------------------------------------------
# Health & System Status
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "app": APP_NAME,
        "version": APP_VERSION,
        "offline_mode": OFFLINE_MODE or not VT_API_KEY,
        "vt_configured": bool(VT_API_KEY),
    }


@app.get("/api/samples")
async def list_samples() -> dict[str, Any]:
    files = sorted(
        f.name for f in SAMPLE_DIR.iterdir()
        if f.is_file() and f.suffix.lower() in ALLOWED_EXTENSIONS
    )
    return {"samples": files}


@app.post("/api/samples/load")
async def load_sample_case(body: SampleLoadBody) -> dict[str, Any]:
    safe_name = _sanitize_filename(body.filename)
    sample_path = (SAMPLE_DIR / safe_name).resolve()
    if sample_path.parent != SAMPLE_DIR.resolve() or not sample_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample capture '{safe_name}' not found.")
    try:
        case = analyze_and_store_case(
            db=db,
            file_path=sample_path,
            original_filename=safe_name,
            title=f"Demo Incident Investigation ({safe_name})",
            analyst=body.analyst,
            description="Pre-built benign synthetic PCAP simulating DNS tunneling, port scanning, beaconing, ICMP sweep, IOC hit, and large outbound transfer.",
        )
    except PcapValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"case": case}


# ---------------------------------------------------------------------------
# Cases & Ingestion
# ---------------------------------------------------------------------------
@app.get("/api/cases")
async def list_cases() -> dict[str, Any]:
    return {"cases": db.list_cases()}


@app.post("/api/cases/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    title: str = Form(""),
    analyst: str = Form("SOC Analyst"),
    description: str = Form(""),
) -> dict[str, Any]:
    original = _sanitize_filename(file.filename or "capture.pcap")
    ext = Path(original).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    stored_name = f"{uuid.uuid4().hex[:12]}_{original}"
    dest = UPLOAD_DIR / stored_name

    # Stream write with size enforcement
    written = 0
    try:
        with dest.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UPLOAD_SIZE_BYTES:
                    out.close()
                    dest.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=413,
                        detail=f"Upload exceeds maximum limit ({MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB).",
                    )
                out.write(chunk)

        validate_pcap_file(dest, original_filename=original)
        case = analyze_and_store_case(
            db=db,
            file_path=dest,
            original_filename=original,
            title=title or f"Investigation: {original}",
            analyst=analyst or "SOC Analyst",
            description=description,
        )
        return {"case": case}
    except PcapValidationError as exc:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc


@app.get("/api/cases/{case_id}")
async def get_case(case_id: str) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    return {"case": case}


@app.patch("/api/cases/{case_id}")
async def update_case(case_id: str, body: CaseUpdateBody) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    updated = db.update_case_notes(
        case_id=case_id,
        analyst_notes=body.analyst_notes,
        conclusion=body.conclusion,
        status=body.status,
    )
    if updated:
        db.log_custody(
            case_id=case_id,
            action="CASE_UPDATED",
            actor=body.actor,
            details=f"Updated case notes/status (status={body.status or case['status']}).",
            evidence_sha256=case["sha256"],
        )
    return {"case": db.get_case(case_id)}


@app.delete("/api/cases/{case_id}")
async def delete_case(case_id: str) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    db.delete_case(case_id)
    return {"deleted": True, "case_id": case_id}


# ---------------------------------------------------------------------------
# Alerts, Network, Timeline & Evidence
# ---------------------------------------------------------------------------
@app.get("/api/cases/{case_id}/alerts")
async def get_case_alerts(
    case_id: str,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    return {"alerts": db.get_alerts(case_id, severity=severity, status=status)}


@app.patch("/api/cases/{case_id}/alerts/{alert_id}")
async def update_case_alert(case_id: str, alert_id: str, body: AlertUpdateBody) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    ok = db.update_alert(case_id, alert_id, status=body.status, analyst_comment=body.analyst_comment)
    if not ok:
        raise HTTPException(status_code=404, detail="Alert not found.")
    db.log_custody(
        case_id=case_id,
        action="ALERT_TRIAGED",
        actor=body.actor,
        details=f"Triaged {alert_id} -> status='{body.status or 'unchanged'}'.",
        evidence_sha256=case["sha256"],
    )
    return {"updated": True, "alert_id": alert_id}


@app.get("/api/cases/{case_id}/packets")
async def get_case_packets(
    case_id: str,
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    search: str | None = Query(default=None),
    packet_nos: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    nos = None
    if packet_nos:
        nos = [int(x.strip()) for x in packet_nos.split(",") if x.strip().isdigit()]
    pkts, total = db.get_packets(
        case_id=case_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        search=search,
        packet_nos=nos,
        limit=limit,
        offset=offset,
    )
    return {"packets": pkts, "total": total, "limit": limit, "offset": offset}


@app.get("/api/cases/{case_id}/packets/{packet_no}")
async def get_single_packet(case_id: str, packet_no: int) -> dict[str, Any]:
    pkt = db.get_packet(case_id, packet_no)
    if not pkt:
        raise HTTPException(status_code=404, detail="Packet not found.")
    return {"packet": enrich_packet_evidence(pkt)}


@app.get("/api/cases/{case_id}/timeline")
async def get_case_timeline(
    case_id: str,
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=300, ge=1, le=1000),
) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    packets = db.get_all_packets_for_analysis(case_id)
    alerts = db.get_alerts(case_id)
    events = build_timeline(
        packets=packets,
        alerts=alerts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        severity=severity,
        limit=limit,
    )
    return {"events": events, "count": len(events)}


@app.get("/api/cases/{case_id}/custody")
async def get_case_custody(case_id: str) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    return {"entries": db.get_chain_of_custody(case_id)}


@app.post("/api/cases/{case_id}/evidence/export")
async def export_case_evidence(
    case_id: str,
    packet_nos: str = Query(default=""),
    alert_id: str | None = Query(default=None),
) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    nos = [int(x.strip()) for x in packet_nos.split(",") if x.strip().isdigit()]
    if alert_id and not nos:
        alerts = db.get_alerts(case_id)
        for a in alerts:
            if a["alert_id"] == alert_id:
                nos = a.get("evidence_packets", [])
                break
    pkts, _ = db.get_packets(case_id, packet_nos=nos or None, limit=500)
    out_name = f"{case_id}_evidence_{alert_id or 'selection'}.json"
    out_path = EXPORT_DIR / out_name
    meta = export_evidence_json(case, pkts, out_path, alert_id=alert_id)
    db.log_custody(
        case_id=case_id,
        action="EVIDENCE_EXPORTED",
        actor="SOC Analyst",
        details=f"Exported {meta['packet_count']} evidence packet(s) to {meta['filename']}.",
        evidence_sha256=meta["sha256"],
    )
    return {"export": meta, "download_url": f"/api/exports/{meta['filename']}"}


@app.get("/api/exports/{filename}")
async def download_export(filename: str) -> FileResponse:
    safe = _sanitize_filename(filename)
    path = (EXPORT_DIR / safe).resolve()
    if path.parent != EXPORT_DIR.resolve() or not path.exists():
        raise HTTPException(status_code=404, detail="Export file not found.")
    media = "application/vnd.tcpdump.pcap" if path.suffix.lower() == ".pcap" else "application/json"
    return FileResponse(str(path), filename=safe, media_type=media)


@app.post("/api/cases/{case_id}/evidence/export-pcap")
async def export_case_evidence_pcap(
    case_id: str,
    packet_nos: str = Query(default=""),
    alert_id: str | None = Query(default=None),
) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    nos = [int(x.strip()) for x in packet_nos.split(",") if x.strip().isdigit()]
    if alert_id and not nos:
        for a in db.get_alerts(case_id):
            if a["alert_id"] == alert_id:
                nos = a.get("evidence_packets", [])
                break
    out_name = f"{case_id}_evidence_{alert_id or 'selection'}.pcap"
    out_path = EXPORT_DIR / out_name
    meta = export_evidence_pcap(Path(case["stored_path"]), nos, out_path)
    db.log_custody(
        case_id=case_id,
        action="PCAP_EVIDENCE_EXPORTED",
        actor="SOC Analyst",
        details=f"Carved {meta['packet_count']} packet(s) into {meta['filename']}.",
        evidence_sha256=meta["sha256"],
    )
    return {"export": meta, "download_url": f"/api/exports/{meta['filename']}"}


@app.get("/api/cases/{case_id}/streams")
async def get_case_streams(case_id: str) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    packets = db.get_all_packets_for_analysis(case_id)
    return {"streams": list_conversations(packets)}


@app.get("/api/cases/{case_id}/streams/follow")
async def follow_case_stream(case_id: str, stream_id: str = Query(...)) -> dict[str, Any]:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    packets, _ = db.get_packets(case_id, limit=1000, offset=0)
    return {"stream": reassemble_stream(packets, stream_id)}


@app.get("/api/cases/{case_id}/artifacts")
async def get_case_artifacts(case_id: str) -> dict[str, Any]:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    artifacts = (case.get("summary") or {}).get("artifacts")
    if artifacts is None:
        packets, _ = db.get_packets(case_id, limit=1000, offset=0)
        artifacts = extract_artifacts_and_files(packets)
    return {"artifacts": artifacts}


@app.get("/api/cases/{case_id}/export/alerts.csv")
async def export_alerts_csv_endpoint(case_id: str) -> Response:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    csv_data = alerts_to_csv(db.get_alerts(case_id))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_alerts.csv"'},
    )


@app.get("/api/cases/{case_id}/export/timeline.csv")
async def export_timeline_csv_endpoint(case_id: str) -> Response:
    if not db.get_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found.")
    packets = db.get_all_packets_for_analysis(case_id)
    alerts = db.get_alerts(case_id)
    csv_data = timeline_to_csv(build_timeline(packets, alerts, limit=1000))
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_timeline.csv"'},
    )


@app.get("/api/capture/interfaces")
async def list_capture_interfaces() -> dict[str, Any]:
    try:
        ifaces = get_if_list()
        return {"interfaces": ifaces}
    except Exception as exc:
        return {"interfaces": [], "warning": str(exc)}


@app.post("/api/capture/live")
async def run_live_capture(body: LiveCaptureBody) -> dict[str, Any]:
    count = max(1, min(body.packet_count, 500))
    timeout = max(2, min(body.timeout_seconds, 60))
    try:
        kwargs: dict[str, Any] = {"count": count, "timeout": timeout}
        if body.interface.strip():
            kwargs["iface"] = body.interface.strip()
        if body.bpf_filter.strip():
            kwargs["filter"] = body.bpf_filter.strip()
        captured = sniff(**kwargs)
        if not captured:
            raise HTTPException(status_code=400, detail="No packets captured during the timeout window.")
        fname = f"live_{uuid.uuid4().hex[:8]}.pcap"
        dest = UPLOAD_DIR / fname
        wrpcap(str(dest), captured)
        case = analyze_and_store_case(
            db=db,
            file_path=dest,
            original_filename=fname,
            title=f"Live Capture ({body.interface or 'default'})",
            analyst=body.analyst,
            description=f"Live capture: {len(captured)} packets, timeout={timeout}s, filter='{body.bpf_filter}'.",
        )
        return {"case": case}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Live capture unavailable (requires Npcap/libpcap and elevated permissions): {exc}",
        ) from exc


# ---------------------------------------------------------------------------
# Reports (PDF & JSON)
# ---------------------------------------------------------------------------
@app.get("/api/cases/{case_id}/report/pdf")
async def download_pdf_report(case_id: str) -> FileResponse:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    alerts = db.get_alerts(case_id)
    packets = db.get_all_packets_for_analysis(case_id)
    timeline = build_timeline(packets, alerts, limit=60)
    custody = db.get_chain_of_custody(case_id)

    pdf_name = f"PacketSleuth_Report_{case_id}.pdf"
    pdf_path = REPORT_DIR / pdf_name
    generate_pdf_report(case, alerts, timeline, custody, pdf_path)

    db.log_custody(
        case_id=case_id,
        action="REPORT_GENERATED",
        actor="SOC Analyst",
        details=f"Generated PDF investigation report ({pdf_name}).",
        evidence_sha256=case["sha256"],
    )
    return FileResponse(str(pdf_path), filename=pdf_name, media_type="application/pdf")


@app.get("/api/cases/{case_id}/report/json")
async def download_json_report(case_id: str) -> JSONResponse:
    case = db.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    alerts = db.get_alerts(case_id)
    custody = db.get_chain_of_custody(case_id)
    return JSONResponse(content={"case": case, "alerts": alerts, "chain_of_custody": custody})


# ---------------------------------------------------------------------------
# Threat Intelligence Watchlist & Lookups
# ---------------------------------------------------------------------------
@app.get("/api/iocs")
async def list_iocs() -> dict[str, Any]:
    return {"iocs": db.get_iocs(), "history": db.get_ioc_history(50)}


@app.post("/api/iocs")
async def add_ioc(body: IocCreateBody) -> dict[str, Any]:
    ind = body.indicator.strip().lower()
    if not ind:
        raise HTTPException(status_code=400, detail="Indicator cannot be empty.")
    ioc_type = (body.ioc_type or detect_ioc_type(ind)).lower()
    db.add_ioc(
        indicator=ind,
        ioc_type=ioc_type,
        severity=body.severity,
        source=body.source,
        description=body.description,
        mitre_id=body.mitre_id,
    )
    return {"added": True, "indicator": ind, "ioc_type": ioc_type}


@app.delete("/api/iocs/{indicator}")
async def remove_ioc(indicator: str) -> dict[str, Any]:
    removed = db.delete_ioc(indicator)
    if not removed:
        raise HTTPException(status_code=404, detail="Indicator not found.")
    return {"deleted": True, "indicator": indicator}


@app.post("/api/iocs/lookup")
async def lookup_ioc(body: IocLookupBody) -> dict[str, Any]:
    if not body.indicator.strip():
        raise HTTPException(status_code=400, detail="Indicator cannot be empty.")
    watchlist = db.get_iocs()
    result = lookup_reputation(body.indicator, watchlist)
    db.log_ioc_lookup(
        case_id=body.case_id,
        indicator=result["indicator"],
        ioc_type=result["ioc_type"],
        provider=result["provider"],
        verdict=result["verdict"],
        score=result["score"],
        details=result.get("details", {}),
    )
    return {"result": result}


# ---------------------------------------------------------------------------
# Case Comparison (PCAP Diff)
# ---------------------------------------------------------------------------
@app.get("/api/compare")
async def compare_cases(case_a: str = Query(...), case_b: str = Query(...)) -> dict[str, Any]:
    ca = db.get_case(case_a)
    cb = db.get_case(case_b)
    if not ca or not cb:
        raise HTTPException(status_code=404, detail="One or both cases not found.")

    hosts_a = {h["ip"] for h in ((ca.get("summary") or {}).get("network") or {}).get("hosts", [])}
    hosts_b = {h["ip"] for h in ((cb.get("summary") or {}).get("network") or {}).get("hosts", [])}
    doms_a = {d["domain"] for d in ((ca.get("summary") or {}).get("protocols") or {}).get("dns", {}).get("top_domains", [])}
    doms_b = {d["domain"] for d in ((cb.get("summary") or {}).get("protocols") or {}).get("dns", {}).get("top_domains", [])}

    return {
        "case_a": {"case_id": ca["case_id"], "filename": ca["filename"], "packets": ca["total_packets"], "bytes": ca["total_bytes"], "alerts": ca["alert_count"], "risk_score": ca["risk_score"]},
        "case_b": {"case_id": cb["case_id"], "filename": cb["filename"], "packets": cb["total_packets"], "bytes": cb["total_bytes"], "alerts": cb["alert_count"], "risk_score": cb["risk_score"]},
        "delta": {
            "packets": cb["total_packets"] - ca["total_packets"],
            "bytes": cb["total_bytes"] - ca["total_bytes"],
            "alerts": cb["alert_count"] - ca["alert_count"],
            "risk_score": cb["risk_score"] - ca["risk_score"],
            "new_ips_in_b": sorted(hosts_b - hosts_a),
            "removed_ips_from_a": sorted(hosts_a - hosts_b),
            "common_ips": len(hosts_a & hosts_b),
            "new_domains_in_b": sorted(doms_b - doms_a),
        },
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
