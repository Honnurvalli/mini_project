"""Transparent, deterministic risk scoring and severity assessment module for XAI-NIDS.

This module implements:
- Continuous, bounded risk scoring between 0.0 and 100.0.
- Five distinct operational severity levels: Critical, High, Medium, Low, Informational.
- Transparent mathematical formulation integrating:
  1. Supervised Decision Tree predicted class (inherent attack threat weight).
  2. Prediction confidence probability.
  3. Unsupervised Isolation Forest decision score and anomaly flag.
- Clear separation between supervised attacks and anomaly-only detections.
  (Anomalies without supervised attack signatures are bounded in Medium risk).
"""

from __future__ import annotations

import math
from typing import Any, Sequence

# -----------------------------------------------------------------------------
# Severity Levels & Operational Boundaries
# -----------------------------------------------------------------------------
SEVERITY_LEVELS: tuple[str, ...] = (
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
)

# Score boundaries: [min_inclusive, max_inclusive]
SEVERITY_THRESHOLDS: dict[str, tuple[float, float]] = {
    "Critical": (85.0, 100.0),
    "High": (70.0, 84.9),
    "Medium": (40.0, 69.9),
    "Low": (15.0, 39.9),
    "Informational": (0.0, 14.9),
}

# Base threat weights reflecting physical network security impact
CLASS_BASE_RISK: dict[str, float] = {
    "Botnet": 80.0,        # Active host compromise, C2 beaconing, lateral movement threat
    "DDoS": 80.0,          # High-volume service outage, resource exhaustion
    "Brute Force": 60.0,   # Unauthorized access attempt, authentication credential stuffing
    "Port Scan": 35.0,     # Reconnaissance, network probing, pre-attack discovery
    "Normal": 5.0,         # Baseline benign traffic
}

# Scale constant for outlier distance beyond isolation threshold
ANOMALY_NORMALIZATION_SCALE: float = 0.12


def compute_flow_risk(
    dt_pred: str,
    confidence: float,
    iso_score: float,
    anomaly_flag: str,
    threshold: float = -0.134832,
) -> tuple[float, str]:
    """Compute a transparent, deterministic risk score (0-100) and severity level for a flow.

    Scoring Logic:
    1. Supervised Attack (dt_pred != 'Normal'):
       - Base score: CLASS_BASE_RISK[dt_pred] * confidence
       - If anomaly_flag == 'Anomaly' (Dual-Engine confirmed):
           outlier_dist = max(0.0, threshold - iso_score)
           outlier_ratio = min(1.0, outlier_dist / 0.12)
           boost = 15.0 + 5.0 * outlier_ratio
           score = base + boost  (e.g., Botnet/DDoS -> Critical, Brute Force -> High)
       - If anomaly_flag == 'Normal' (Attack signature with normal flow volume):
           score = base          (e.g., Botnet/DDoS -> High, Brute Force -> Medium, Port Scan -> Low)

    2. Anomaly-Only Detection (dt_pred == 'Normal' and anomaly_flag == 'Anomaly'):
       - The flow is not recognized as a known attack, but deviates from normal baseline.
       - Strictly bounded in Medium risk ($45.0 - $65.0) to prompt investigation without
         prematurely labeling as confirmed critical attack:
           outlier_dist = max(0.0, threshold - iso_score)
           outlier_ratio = min(1.0, outlier_dist / 0.12)
           score = 45.0 + 20.0 * outlier_ratio  (Medium)

    3. Benign Normal Flow (dt_pred == 'Normal' and anomaly_flag == 'Normal'):
       - score = 5.0 * (1.0 - 0.5 * confidence)  (Informational: $2.5 - $5.0$)

    Parameters
    ----------
    dt_pred : str
        Predicted class name ('Normal', 'DDoS', 'Port Scan', 'Brute Force', 'Botnet').
    confidence : float
        Supervised model predicted probability in [0.0, 1.0].
    iso_score : float
        Isolation Forest decision_function score.
    anomaly_flag : str
        'Anomaly' if iso_score <= threshold, else 'Normal'.
    threshold : float, default=-0.134832
        Calibrated Isolation Forest decision threshold.

    Returns
    -------
    tuple[float, str]
        (risk_score, severity_level)
    """
    # Sanitize and clamp confidence
    if confidence is None or (isinstance(confidence, float) and math.isnan(confidence)):
        conf = 0.5
    else:
        conf = max(0.0, min(1.0, float(confidence)))

    # Sanitize anomaly score
    if iso_score is None or (isinstance(iso_score, float) and math.isnan(iso_score)):
        score_val = 0.0
    else:
        score_val = float(iso_score)

    is_anomaly = (str(anomaly_flag).strip() == "Anomaly") or (score_val <= threshold)

    pred_clean = str(dt_pred).strip() if dt_pred is not None else "Normal"

    # 1. Normal classification branch
    if pred_clean == "Normal":
        if not is_anomaly:
            # Benign baseline: high confidence reduces benign risk
            raw_score = CLASS_BASE_RISK["Normal"] * (1.0 - 0.5 * conf)
        else:
            # Anomaly-only detection: bounded in Medium risk
            outlier_dist = max(0.0, threshold - score_val)
            outlier_ratio = min(1.0, outlier_dist / ANOMALY_NORMALIZATION_SCALE)
            raw_score = 45.0 + 20.0 * outlier_ratio

    # 2. Supervised Attack classification branch
    else:
        base_threat = CLASS_BASE_RISK.get(pred_clean, 50.0)
        supervised_component = base_threat * conf

        if is_anomaly:
            # Dual-engine confirmation: both signature match and distribution outlier
            outlier_dist = max(0.0, threshold - score_val)
            outlier_ratio = min(1.0, outlier_dist / ANOMALY_NORMALIZATION_SCALE)
            anomaly_boost = 15.0 + 5.0 * outlier_ratio
            raw_score = supervised_component + anomaly_boost
        else:
            # Attack signature only, volume within normal bounds
            raw_score = supervised_component

    # Clamp to [0.0, 100.0] and round to 1 decimal place
    risk_score = round(max(0.0, min(100.0, raw_score)), 1)

    # Resolve severity tier
    if risk_score >= SEVERITY_THRESHOLDS["Critical"][0]:
        severity = "Critical"
    elif risk_score >= SEVERITY_THRESHOLDS["High"][0]:
        severity = "High"
    elif risk_score >= SEVERITY_THRESHOLDS["Medium"][0]:
        severity = "Medium"
    elif risk_score >= SEVERITY_THRESHOLDS["Low"][0]:
        severity = "Low"
    else:
        severity = "Informational"

    return risk_score, severity


def batch_compute_risk(
    pred_classes: Sequence[str],
    confidences: Sequence[float],
    iso_scores: Sequence[float],
    anomaly_flags: Sequence[str],
    threshold: float = -0.134832,
) -> tuple[list[float], list[str]]:
    """Compute risk scores and severity levels for a sequence of flows.

    Parameters
    ----------
    pred_classes : Sequence[str]
        Supervised class predictions.
    confidences : Sequence[float]
        Prediction confidence probabilities.
    iso_scores : Sequence[float]
        Isolation Forest decision scores.
    anomaly_flags : Sequence[str]
        'Anomaly' or 'Normal' flags.
    threshold : float, default=-0.134832
        Calibrated decision threshold.

    Returns
    -------
    tuple[list[float], list[str]]
        (risk_scores_list, severity_levels_list)
    """
    scores: list[float] = []
    severities: list[str] = []

    for pred, conf, iso_s, anom in zip(pred_classes, confidences, iso_scores, anomaly_flags):
        score, sev = compute_flow_risk(
            dt_pred=pred,
            confidence=conf,
            iso_score=iso_s,
            anomaly_flag=anom,
            threshold=threshold,
        )
        scores.append(score)
        severities.append(sev)

    return scores, severities


def get_severity_counts(severities: Sequence[str]) -> dict[str, int]:
    """Return counts for each of the five severity levels."""
    counts = {level: 0 for level in SEVERITY_LEVELS}
    for s in severities:
        clean_s = str(s).strip()
        if clean_s in counts:
            counts[clean_s] += 1
        else:
            # Fallback for unrecognized values
            counts["Informational"] += 1
    return counts
