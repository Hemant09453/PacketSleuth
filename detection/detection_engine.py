"""Orchestrator combining rule-based detections, IOC matches, and ML outliers."""

from __future__ import annotations

from typing import Any

from config import DEFAULT_THRESHOLDS
from detection.credential_and_attack import detect_credential_and_attack_patterns
from detection.data_exfiltration import detect_data_exfiltration
from detection.dns_anomaly import detect_dns_anomalies
from detection.ml_anomaly import detect_ml_flow_anomalies
from detection.port_scan import detect_port_scans
from detection.suspicious_connections import detect_suspicious_connections

_SEVERITY_WEIGHT = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def run_detection_engine(
    packets: list[dict[str, Any]],
    raw_flows: list[dict[str, Any]],
    ioc_alerts: list[dict[str, Any]] | None = None,
    thresholds: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int], int]:
    """Run all detectors, assign sequential alert IDs, and calculate case risk score."""
    cfg = dict(DEFAULT_THRESHOLDS)
    if thresholds:
        cfg.update(thresholds)

    raw_alerts: list[dict[str, Any]] = []
    raw_alerts.extend(detect_port_scans(packets, cfg))
    raw_alerts.extend(detect_dns_anomalies(packets, cfg))
    raw_alerts.extend(detect_data_exfiltration(packets, cfg))
    raw_alerts.extend(detect_suspicious_connections(packets, cfg))
    raw_alerts.extend(detect_credential_and_attack_patterns(packets))
    if ioc_alerts:
        raw_alerts.extend(ioc_alerts)
    raw_alerts.extend(detect_ml_flow_anomalies(raw_flows))

    # Sort deterministically by severity then first_seen
    raw_alerts.sort(
        key=lambda a: (
            _SEVERITY_ORDER.get(a.get("severity", "INFO").upper(), 5),
            a.get("first_seen", ""),
            a.get("rule_name", ""),
        )
    )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    risk_raw = 0
    for idx, alert in enumerate(raw_alerts, start=1):
        alert["alert_id"] = f"PS-{idx:03d}"
        sev = alert.get("severity", "MEDIUM").upper()
        alert["severity"] = sev
        counts[sev] = counts.get(sev, 0) + 1
        risk_raw += _SEVERITY_WEIGHT.get(sev, 2)

    risk_score = min(100, risk_raw)
    return raw_alerts, counts, risk_score
