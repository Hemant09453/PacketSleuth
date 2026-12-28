"""Lightweight IsolationForest flow anomaly detector (supporting evidence only)."""

from __future__ import annotations

from typing import Any

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
except ImportError:  # pragma: no cover
    IsolationForest = None  # type: ignore[assignment]


def detect_ml_flow_anomalies(raw_flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Score network flows with IsolationForest to surface statistical outliers."""
    if IsolationForest is None or len(raw_flows) < 12:
        return []

    features = []
    for fl in raw_flows:
        dur = max(0.001, float(fl["last_ts"]) - float(fl["first_ts"]))
        pkts = float(fl["packets"])
        b = float(fl["bytes"])
        pb = float(fl["payload_bytes"])
        features.append([pkts, b, pb, dur, b / pkts, pkts / dur])

    X = np.array(features, dtype=float)
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    preds = model.fit_predict(X)
    scores = model.decision_function(X)

    findings: list[dict[str, Any]] = []
    outlier_indices = [i for i, pred in enumerate(preds) if pred == -1]
    outlier_indices.sort(key=lambda i: scores[i])

    for idx in outlier_indices[:3]:
        fl = raw_flows[idx]
        score = round(float(scores[idx]), 4)
        dur = max(0.0, float(fl["last_ts"]) - float(fl["first_ts"]))
        findings.append(
            {
                "rule_name": "ML Statistical Flow Outlier",
                "category": "Behavioral Anomaly (ML)",
                "severity": "LOW",
                "confidence": "Low (Supporting Evidence)",
                "mitre_id": "T1071",
                "mitre_tactic": "Discovery / C2",
                "src_ip": fl["src_ip"],
                "dst_ip": fl["dst_ip"],
                "protocol": fl.get("app_protocol") or fl.get("protocol") or "TCP",
                "first_seen": fl["first_seen"],
                "last_seen": fl["last_seen"],
                "evidence_packets": fl["packet_nos"][:20],
                "metrics": {
                    "anomaly_score": score,
                    "packets": fl["packets"],
                    "bytes": fl["bytes"],
                    "duration_seconds": round(dur, 2),
                    "model": "IsolationForest",
                },
                "explanation": (
                    f"Flow {fl['src_ip']} -> {fl['dst_ip']} ({fl['packets']} packets, {fl['bytes']:,} bytes "
                    f"over {dur:.2f}s) deviated statistically from other flows in this capture "
                    f"(IsolationForest score={score}). This is an unsupervised outlier hint, not proof of malice."
                ),
                "recommendation": (
                    "Correlate this outlier flow with rule-based alerts, DNS queries, and host telemetry "
                    "to determine whether it represents legitimate bulk traffic or anomalous activity."
                ),
            }
        )
    return findings
