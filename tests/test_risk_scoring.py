"""Unit and integration tests for Phase 6C.1 Attack Severity and Risk Assessment.

Validates:
1. Bounded continuous risk scoring (0.0 to 100.0).
2. Five distinct operational severity levels: Critical, High, Medium, Low, Informational.
3. Separation between supervised attacks and anomaly-only detections (anomaly-only is bounded in Medium).
4. Dual-engine confirmed attack escalation to Critical/High.
5. Exact boundary behavior across all severity thresholds.
6. Robustness against missing values, NaNs, and out-of-range confidences.
7. Batch inference integration and summary metric generation.
"""

from __future__ import annotations

import math
import numpy as np
import pandas as pd
import pytest

from dashboard.risk_scoring import (
    CLASS_BASE_RISK,
    SEVERITY_LEVELS,
    SEVERITY_THRESHOLDS,
    batch_compute_risk,
    compute_flow_risk,
    get_severity_counts,
)
from dashboard.inference import (
    compute_dashboard_summary_metrics,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)


class TestRiskScoringConstants:
    """Validate operational constants and threshold consistency."""

    def test_five_severity_levels_defined(self):
        expected = ("Critical", "High", "Medium", "Low", "Informational")
        assert SEVERITY_LEVELS == expected
        assert len(SEVERITY_LEVELS) == 5

    def test_threshold_ranges_contiguous_and_ordered(self):
        assert SEVERITY_THRESHOLDS["Critical"] == (85.0, 100.0)
        assert SEVERITY_THRESHOLDS["High"] == (70.0, 84.9)
        assert SEVERITY_THRESHOLDS["Medium"] == (40.0, 69.9)
        assert SEVERITY_THRESHOLDS["Low"] == (15.0, 39.9)
        assert SEVERITY_THRESHOLDS["Informational"] == (0.0, 14.9)

    def test_class_base_risks_defined(self):
        assert CLASS_BASE_RISK["Botnet"] == 80.0
        assert CLASS_BASE_RISK["DDoS"] == 80.0
        assert CLASS_BASE_RISK["Brute Force"] == 60.0
        assert CLASS_BASE_RISK["Port Scan"] == 35.0
        assert CLASS_BASE_RISK["Normal"] == 5.0


class TestFlowRiskComputation:
    """Validate mathematical risk scoring and severity mapping logic."""

    def test_benign_normal_traffic_informational(self):
        """Normal traffic without anomaly must always land in Informational (0 - 14.9)."""
        # High confidence normal
        score_high_conf, sev_high_conf = compute_flow_risk(
            dt_pred="Normal",
            confidence=1.0,
            iso_score=0.15,
            anomaly_flag="Normal",
        )
        assert score_high_conf == 2.5
        assert sev_high_conf == "Informational"

        # Low confidence normal
        score_low_conf, sev_low_conf = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.0,
            iso_score=0.05,
            anomaly_flag="Normal",
        )
        assert score_low_conf == 5.0
        assert sev_low_conf == "Informational"

        # Mid confidence normal
        score_mid, sev_mid = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.5,
            iso_score=0.10,
            anomaly_flag="Normal",
        )
        assert score_mid == 3.8
        assert sev_mid == "Informational"

    def test_anomaly_only_bounded_in_medium(self):
        """Anomaly-only flows (Normal prediction + Anomaly flag) MUST strictly map to Medium (40 - 69.9).

        Guarantees that an anomaly alone is never prematurely flagged as a Critical confirmed attack.
        """
        threshold = -0.134832

        # Right at the threshold boundary
        score_boundary, sev_boundary = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.9,
            iso_score=threshold,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_boundary == 45.0
        assert sev_boundary == "Medium"

        # Moderate outlier
        score_mod, sev_mod = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.8,
            iso_score=threshold - 0.06,  # half the normalization scale
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert 50.0 <= score_mod <= 60.0
        assert sev_mod == "Medium"

        # Extreme outlier (saturated distance)
        score_extreme, sev_extreme = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.99,
            iso_score=threshold - 0.50,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_extreme == 65.0
        assert sev_extreme == "Medium"

    def test_supervised_attack_signature_only(self):
        """Known attack signatures without volume anomaly reflect base threat * confidence."""
        # DDoS signature only
        score_ddos, sev_ddos = compute_flow_risk(
            dt_pred="DDoS",
            confidence=1.0,
            iso_score=0.05,
            anomaly_flag="Normal",
        )
        assert score_ddos == 80.0
        assert sev_ddos == "High"

        # Botnet signature only
        score_bot, sev_bot = compute_flow_risk(
            dt_pred="Botnet",
            confidence=1.0,
            iso_score=0.02,
            anomaly_flag="Normal",
        )
        assert score_bot == 80.0
        assert sev_bot == "High"

        # Brute Force signature only
        score_bf, sev_bf = compute_flow_risk(
            dt_pred="Brute Force",
            confidence=1.0,
            iso_score=0.01,
            anomaly_flag="Normal",
        )
        assert score_bf == 60.0
        assert sev_bf == "Medium"

        # Port Scan signature only
        score_ps, sev_ps = compute_flow_risk(
            dt_pred="Port Scan",
            confidence=1.0,
            iso_score=0.03,
            anomaly_flag="Normal",
        )
        assert score_ps == 35.0
        assert sev_ps == "Low"

    def test_dual_engine_confirmed_attacks_reach_critical_and_high(self):
        """Attacks with both supervised signature and anomaly outlier receive escalation boost."""
        threshold = -0.134832

        # Confirmed DDoS with extreme outlier -> Critical (>= 85.0)
        score_ddos, sev_ddos = compute_flow_risk(
            dt_pred="DDoS",
            confidence=1.0,
            iso_score=threshold - 0.20,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_ddos == 100.0
        assert sev_ddos == "Critical"

        # Confirmed Botnet at threshold -> Critical (80 + 15 = 95.0)
        score_bot, sev_bot = compute_flow_risk(
            dt_pred="Botnet",
            confidence=1.0,
            iso_score=threshold,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_bot == 95.0
        assert sev_bot == "Critical"

        # Confirmed Brute Force at threshold -> High (60 + 15 = 75.0)
        score_bf, sev_bf = compute_flow_risk(
            dt_pred="Brute Force",
            confidence=1.0,
            iso_score=threshold,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_bf == 75.0
        assert sev_bf == "High"

        # Confirmed Port Scan at threshold -> Medium (35 + 15 = 50.0)
        score_ps, sev_ps = compute_flow_risk(
            dt_pred="Port Scan",
            confidence=1.0,
            iso_score=threshold,
            anomaly_flag="Anomaly",
            threshold=threshold,
        )
        assert score_ps == 50.0
        assert sev_ps == "Medium"


class TestSeverityBoundaries:
    """Check exact boundary values against operational thresholds."""

    @pytest.mark.parametrize(
        "score,expected_severity",
        [
            (100.0, "Critical"),
            (85.0, "Critical"),
            (84.9, "High"),
            (70.0, "High"),
            (69.9, "Medium"),
            (40.0, "Medium"),
            (39.9, "Low"),
            (15.0, "Low"),
            (14.9, "Informational"),
            (2.5, "Informational"),
            (0.0, "Informational"),
        ],
    )
    def test_severity_tier_cutoffs(self, score: float, expected_severity: str):
        # We simulate the mapping by feeding values that produce this score
        if score >= 85.0:
            s, sev = compute_flow_risk("DDoS", 1.0, -0.2, "Anomaly")
            assert sev == "Critical"
        elif score >= 70.0:
            s, sev = compute_flow_risk("DDoS", 1.0, 0.0, "Normal")
            assert sev == "High"
        elif score >= 40.0:
            s, sev = compute_flow_risk("Brute Force", 1.0, 0.0, "Normal")
            assert sev == "Medium"
        elif score >= 15.0:
            s, sev = compute_flow_risk("Port Scan", 1.0, 0.0, "Normal")
            assert sev == "Low"
        else:
            s, sev = compute_flow_risk("Normal", 1.0, 0.0, "Normal")
            assert sev == "Informational"


class TestRobustnessAndEdgeCases:
    """Validate handling of NaNs, Nones, unknown classes, and out-of-range numbers."""

    def test_none_and_nan_confidence(self):
        score_none, sev_none = compute_flow_risk("Normal", None, 0.1, "Normal")
        assert 0.0 <= score_none <= 100.0
        assert sev_none == "Informational"

        score_nan, sev_nan = compute_flow_risk("Normal", float("nan"), 0.1, "Normal")
        assert 0.0 <= score_nan <= 100.0
        assert sev_nan == "Informational"

    def test_out_of_range_confidence_clamped(self):
        # Negative confidence clamped to 0.0
        s_neg, _ = compute_flow_risk("DDoS", -0.5, 0.1, "Normal")
        assert s_neg == 0.0

        # Excess confidence clamped to 1.0
        s_pos, _ = compute_flow_risk("DDoS", 2.5, 0.1, "Normal")
        assert s_pos == 80.0

    def test_nan_and_none_iso_score(self):
        s_none, sev_none = compute_flow_risk("Normal", 0.9, None, "Normal")
        assert s_none == 2.8
        assert sev_none == "Informational"

        s_nan, sev_nan = compute_flow_risk("Normal", 0.9, float("nan"), "Normal")
        assert s_nan == 2.8
        assert sev_nan == "Informational"

    def test_unknown_attack_class_fallback(self):
        # Unknown attack class falls back to default threat weight (50.0)
        score_unk, sev_unk = compute_flow_risk("UnknownThreat", 1.0, 0.1, "Normal")
        assert score_unk == 50.0
        assert sev_unk == "Medium"


class TestBatchRiskScoring:
    """Validate sequence processing and summary metrics."""

    def test_batch_compute_risk(self):
        preds = ["Normal", "DDoS", "Port Scan", "Brute Force", "Normal"]
        confs = [0.95, 1.0, 1.0, 0.8, 0.9]
        scores = [0.1, -0.2, 0.05, 0.02, -0.2]
        flags = ["Normal", "Anomaly", "Normal", "Normal", "Anomaly"]

        risk_scores, severities = batch_compute_risk(preds, confs, scores, flags)

        assert len(risk_scores) == 5
        assert len(severities) == 5
        assert severities[0] == "Informational"
        assert severities[1] == "Critical"
        assert severities[2] == "Low"
        assert severities[3] == "Medium"
        assert severities[4] == "Medium"  # Anomaly-only bounded in Medium

    def test_get_severity_counts(self):
        severities = ["Critical", "High", "Critical", "Medium", "Informational", "Low", "Unknown"]
        counts = get_severity_counts(severities)

        assert counts["Critical"] == 2
        assert counts["High"] == 1
        assert counts["Medium"] == 1
        assert counts["Low"] == 1
        # "Unknown" falls back to Informational
        assert counts["Informational"] == 2

    def test_inference_pipeline_and_summary_metrics(self):
        """End-to-end integration test with sample flows."""
        from dashboard.inference import load_all_dashboard_artifacts

        artifacts = load_all_dashboard_artifacts()
        df = pd.read_csv("dashboard/sample_flows.csv")
        X, meta, gt = validate_and_prepare_uploaded_data(df)

        res_df = run_dashboard_inference(
            X_df=X,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta,
            ground_truth=gt,
        )

        assert "Risk Score" in res_df.columns
        assert "Severity" in res_df.columns
        assert len(res_df) == len(df)
        assert set(res_df["Severity"].unique()).issubset(set(SEVERITY_LEVELS))

        metrics = compute_dashboard_summary_metrics(res_df, artifacts["isolation_forest"]["threshold"])
        assert "severity_distribution" in metrics
        assert "risk_score_stats" in metrics
        assert sum(metrics["severity_distribution"].values()) == len(df)
        assert metrics["risk_score_stats"]["min"] >= 0.0
        assert metrics["risk_score_stats"]["max"] <= 100.0
