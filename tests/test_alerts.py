"""Unit and integration tests for Phase 6C.2 Security Alerts and Alert History.

Validates:
1. Extraction of structured security alerts from inference results.
2. In-memory cumulative alert storage across multiple batch uploads.
3. Prevention of duplicate alerts across Streamlit reruns.
4. Analyst triage lifecycle updates (New, Investigating, Confirmed Threat, False Positive).
5. Safe handling of missing IP addresses, timestamps, and metadata.
6. Filtering by severity, attack category, status, and IP queries.
7. Alert timeline rendering with both parseable timestamps and missing timestamps.
8. End-to-end integration with sample flows.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pytest

from dashboard.alerts import (
    ACTIONABLE_SEVERITIES,
    ALERT_TABLE_COLUMNS,
    ANALYST_STATUSES,
    DEFAULT_ANALYST_STATUS,
    AlertStore,
    SecurityAlert,
    generate_alerts_from_dataframe,
    map_attack_category,
    render_alert_timeline_figure,
    sanitize_ip,
    sanitize_timestamp,
)
from dashboard.inference import (
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)


class TestSecurityAlertCreation:
    """Validate sanitization, category mapping, and alert dictionary formatting."""

    def test_sanitize_ip_valid(self):
        assert sanitize_ip("192.168.1.100") == "192.168.1.100"
        assert sanitize_ip(" 10.0.0.1 ") == "10.0.0.1"

    def test_sanitize_ip_missing_or_invalid(self):
        assert sanitize_ip(None) == "N/A"
        assert sanitize_ip(np.nan) == "N/A"
        assert sanitize_ip("") == "N/A"
        assert sanitize_ip("   ") == "N/A"
        assert sanitize_ip("nan") == "N/A"
        assert sanitize_ip("None") == "N/A"

    def test_sanitize_timestamp_valid(self):
        assert sanitize_timestamp("2017-07-07 04:00:00") == "2017-07-07 04:00:00"
        assert sanitize_timestamp("7/7/2017 3:59") == "7/7/2017 3:59"

    def test_sanitize_timestamp_missing(self):
        ts_none = sanitize_timestamp(None)
        assert len(ts_none) >= 10
        assert ":" in ts_none

        ts_nan = sanitize_timestamp(np.nan)
        assert len(ts_nan) >= 10

        ts_empty = sanitize_timestamp("")
        assert len(ts_empty) >= 10

    def test_map_attack_category(self):
        assert map_attack_category("DDoS", "Normal") == "DDoS"
        assert map_attack_category("Port Scan", "Anomaly") == "Port Scan"
        assert map_attack_category("Normal", "Anomaly") == "Suspicious Anomaly"
        assert map_attack_category("Normal", "Normal") == "Normal"

    def test_security_alert_to_dict_matches_columns(self):
        alert = SecurityAlert(
            alert_id="ALT-00001",
            timestamp="2017-07-07 04:00:00",
            source_ip="172.16.0.1",
            destination_ip="192.168.10.50",
            attack_category="DDoS",
            risk_score=80.0,
            severity="High",
            anomaly_status="Normal",
            analyst_status="New",
        )
        d = alert.to_dict()
        for col in ALERT_TABLE_COLUMNS:
            assert col in d
        assert d["Alert ID"] == "ALT-00001"
        assert d["Analyst Status"] == "New"


class TestGenerateAlertsFromDataFrame:
    """Validate extraction of alerts from inference DataFrames."""

    def test_filters_out_informational_severity(self):
        df = pd.DataFrame({
            "Supervised Prediction": ["Normal", "DDoS", "Port Scan"],
            "Anomaly Flag": ["Normal", "Normal", "Anomaly"],
            "Severity": ["Informational", "High", "Medium"],
            "Risk Score": [2.5, 80.0, 50.0],
            "Source IP": ["192.168.1.1", "10.0.0.1", "10.0.0.2"],
            "Destination IP": ["192.168.1.2", "10.0.0.50", "10.0.0.50"],
            "Timestamp": ["2017-07-07 04:00", "2017-07-07 04:01", "2017-07-07 04:02"],
        })

        alerts = generate_alerts_from_dataframe(df, start_id=1, min_severity="Low")
        assert len(alerts) == 2
        assert alerts[0].alert_id == "ALT-00001"
        assert alerts[0].attack_category == "DDoS"
        assert alerts[0].severity == "High"
        assert alerts[1].alert_id == "ALT-00002"
        assert alerts[1].attack_category == "Port Scan"
        assert alerts[1].severity == "Medium"

    def test_handles_missing_metadata_columns(self):
        """Pure 76-feature CSV without Source IP, Destination IP, or Timestamp."""
        df_no_meta = pd.DataFrame({
            "Supervised Prediction": ["Botnet"],
            "Anomaly Flag": ["Anomaly"],
            "Severity": ["Critical"],
            "Risk Score": [95.0],
        })

        alerts = generate_alerts_from_dataframe(df_no_meta, start_id=10)
        assert len(alerts) == 1
        assert alerts[0].alert_id == "ALT-00010"
        assert alerts[0].source_ip == "N/A"
        assert alerts[0].destination_ip == "N/A"
        assert len(alerts[0].timestamp) >= 10
        assert alerts[0].severity == "Critical"

    def test_empty_dataframe(self):
        empty_df = pd.DataFrame()
        assert generate_alerts_from_dataframe(empty_df) == []


class TestAlertStoreOperations:
    """Validate cumulative storage, duplicate prevention, and lifecycle status updates."""

    def test_multi_batch_cumulative_storage(self):
        store = AlertStore()

        # Batch 1: DDoS
        df1 = pd.DataFrame({
            "Supervised Prediction": ["DDoS"],
            "Anomaly Flag": ["Normal"],
            "Severity": ["High"],
            "Risk Score": [80.0],
            "Source IP": ["172.16.0.1"],
            "Destination IP": ["192.168.10.50"],
            "Timestamp": ["2017-07-07 04:00:00"],
        })
        added1 = store.add_alerts_from_inference(df1, source_name="batch_1.csv")
        assert added1 == 1
        assert store.total_alerts == 1

        # Batch 2: Botnet
        df2 = pd.DataFrame({
            "Supervised Prediction": ["Botnet"],
            "Anomaly Flag": ["Anomaly"],
            "Severity": ["Critical"],
            "Risk Score": [100.0],
            "Source IP": ["172.16.0.2"],
            "Destination IP": ["192.168.10.50"],
            "Timestamp": ["2017-07-07 04:05:00"],
        })
        added2 = store.add_alerts_from_inference(df2, source_name="batch_2.csv")
        assert added2 == 1
        assert store.total_alerts == 2

        # Check preserved alerts
        alerts_df = store.get_alerts_df()
        assert list(alerts_df["Alert ID"]) == ["ALT-00001", "ALT-00002"]
        assert list(alerts_df["Attack Category"]) == ["DDoS", "Botnet"]
        assert list(alerts_df["Severity"]) == ["High", "Critical"]

    def test_duplicate_prevention_on_rerun(self):
        store = AlertStore()
        df = pd.DataFrame({
            "Supervised Prediction": ["DDoS", "Port Scan"],
            "Anomaly Flag": ["Normal", "Normal"],
            "Severity": ["High", "Low"],
            "Risk Score": [80.0, 35.0],
            "Source IP": ["1.1.1.1", "2.2.2.2"],
            "Destination IP": ["3.3.3.3", "4.4.4.4"],
            "Timestamp": ["2017-07-07 04:00", "2017-07-07 04:01"],
        })

        # Ingestion 1
        added1 = store.add_alerts_from_inference(df, source_name="test.csv")
        assert added1 == 2
        assert store.total_alerts == 2

        # Ingestion 2 (identical batch simulating Streamlit rerun)
        added2 = store.add_alerts_from_inference(df, source_name="test.csv")
        assert added2 == 0
        assert store.total_alerts == 2  # Total must not double!

    def test_update_status_lifecycle(self):
        store = AlertStore()
        df = pd.DataFrame({
            "Supervised Prediction": ["Brute Force"],
            "Anomaly Flag": ["Normal"],
            "Severity": ["Medium"],
            "Risk Score": [60.0],
        })
        store.add_alerts_from_inference(df)

        assert store.alerts[0].analyst_status == "New"

        # Update to Investigating
        ok = store.update_status("ALT-00001", "Investigating", notes="Assigned to SOC Tier 2")
        assert ok is True
        assert store.alerts[0].analyst_status == "Investigating"
        assert store.alerts[0].notes == "Assigned to SOC Tier 2"

        # Update to Confirmed Threat
        ok = store.update_status("ALT-00001", "Confirmed Threat")
        assert ok is True
        assert store.alerts[0].analyst_status == "Confirmed Threat"

        # Update to False Positive
        ok = store.update_status("ALT-00001", "False Positive")
        assert ok is True
        assert store.alerts[0].analyst_status == "False Positive"

        # Non-existent ID
        assert store.update_status("ALT-99999", "Investigating") is False

        # Invalid status raises ValueError
        with pytest.raises(ValueError):
            store.update_status("ALT-00001", "InvalidStatusName")

    def test_bulk_update_status(self):
        store = AlertStore()
        df = pd.DataFrame({
            "Supervised Prediction": ["DDoS", "DDoS", "DDoS"],
            "Anomaly Flag": ["Normal", "Normal", "Normal"],
            "Severity": ["High", "High", "High"],
            "Risk Score": [80.0, 80.0, 80.0],
        })
        store.add_alerts_from_inference(df)

        updated = store.bulk_update_status(["ALT-00001", "ALT-00003"], "Investigating")
        assert updated == 2
        df_res = store.get_alerts_df()
        assert df_res.loc[df_res["Alert ID"] == "ALT-00001", "Analyst Status"].values[0] == "Investigating"
        assert df_res.loc[df_res["Alert ID"] == "ALT-00002", "Analyst Status"].values[0] == "New"
        assert df_res.loc[df_res["Alert ID"] == "ALT-00003", "Analyst Status"].values[0] == "Investigating"

    def test_clear_resets_store(self):
        store = AlertStore()
        df = pd.DataFrame({
            "Supervised Prediction": ["DDoS"],
            "Severity": ["High"],
            "Risk Score": [80.0],
        })
        store.add_alerts_from_inference(df)
        assert store.total_alerts == 1

        store.clear()
        assert store.total_alerts == 0
        assert store.get_alerts_df().empty
        assert len(store.processed_batch_hashes) == 0


class TestAlertFilteringAndMetrics:
    """Validate multi-criteria filtering and summary telemetry."""

    @pytest.fixture
    def populated_store(self) -> AlertStore:
        store = AlertStore()
        df = pd.DataFrame({
            "Supervised Prediction": ["DDoS", "Botnet", "Brute Force", "Port Scan", "Normal"],
            "Anomaly Flag": ["Anomaly", "Normal", "Normal", "Normal", "Anomaly"],
            "Severity": ["Critical", "High", "Medium", "Low", "Medium"],
            "Risk Score": [100.0, 80.0, 60.0, 35.0, 50.0],
            "Source IP": ["172.16.0.1", "172.16.0.2", "10.0.0.5", "10.0.0.6", "192.168.1.50"],
            "Destination IP": ["192.168.10.50", "192.168.10.50", "192.168.10.20", "192.168.10.30", "10.0.0.1"],
            "Timestamp": [
                "2017-07-07 04:00:00",
                "2017-07-07 04:05:00",
                "2017-07-07 04:10:00",
                "2017-07-07 04:15:00",
                "2017-07-07 04:20:00",
            ],
        })
        store.add_alerts_from_inference(df)
        # Update one status
        store.update_status("ALT-00001", "Investigating")
        store.update_status("ALT-00002", "Confirmed Threat")
        return store

    def test_filter_by_severity(self, populated_store: AlertStore):
        crit_df = populated_store.filter_alerts(severity="Critical")
        assert len(crit_df) == 1
        assert crit_df["Alert ID"].iloc[0] == "ALT-00001"

        med_df = populated_store.filter_alerts(severity="Medium")
        assert len(med_df) == 2

    def test_filter_by_attack_category(self, populated_store: AlertStore):
        ddos_df = populated_store.filter_alerts(attack_category="DDoS")
        assert len(ddos_df) == 1
        assert ddos_df["Alert ID"].iloc[0] == "ALT-00001"

        anom_df = populated_store.filter_alerts(attack_category="Suspicious Anomaly")
        assert len(anom_df) == 1
        assert anom_df["Alert ID"].iloc[0] == "ALT-00005"

    def test_filter_by_analyst_status(self, populated_store: AlertStore):
        inv_df = populated_store.filter_alerts(analyst_status="Investigating")
        assert len(inv_df) == 1
        assert inv_df["Alert ID"].iloc[0] == "ALT-00001"

        new_df = populated_store.filter_alerts(analyst_status="New")
        assert len(new_df) == 3

    def test_filter_by_search_ip(self, populated_store: AlertStore):
        # Match Source IP
        match_src = populated_store.filter_alerts(search_ip="172.16.0.1")
        assert len(match_src) == 1

        # Match Destination IP
        match_dst = populated_store.filter_alerts(search_ip="192.168.10.50")
        assert len(match_dst) == 2

    def test_get_summary_metrics(self, populated_store: AlertStore):
        metrics = populated_store.get_summary_metrics()
        assert metrics["total"] == 5
        assert metrics["severity_counts"]["Critical"] == 1
        assert metrics["severity_counts"]["High"] == 1
        assert metrics["severity_counts"]["Medium"] == 2
        assert metrics["severity_counts"]["Low"] == 1
        assert metrics["status_counts"]["Investigating"] == 1
        assert metrics["status_counts"]["Confirmed Threat"] == 1
        assert metrics["status_counts"]["New"] == 3
        assert metrics["open_alerts"] == 4  # 3 New + 1 Investigating
        assert metrics["avg_risk_score"] == 65.0  # (100+80+60+35+50)/5 = 65.0


class TestAlertTimelineRendering:
    """Validate timeline visualization under different metadata conditions."""

    def test_render_timeline_with_valid_datetimes(self):
        df = pd.DataFrame({
            "Alert ID": ["ALT-00001", "ALT-00002", "ALT-00003"],
            "Timestamp": ["2017-07-07 04:00:00", "2017-07-07 04:10:00", "2017-07-07 04:20:00"],
            "Severity": ["High", "Critical", "Medium"],
            "Risk Score": [80.0, 95.0, 60.0],
            "Attack Category": ["DDoS", "Botnet", "Brute Force"],
        })
        fig = render_alert_timeline_figure(df)
        assert fig is not None
        plt.close(fig)

    def test_render_timeline_with_missing_timestamps(self):
        """Should fall back gracefully to sequential index without crashing."""
        df = pd.DataFrame({
            "Alert ID": ["ALT-00001", "ALT-00002"],
            "Timestamp": ["N/A", "N/A"],
            "Severity": ["High", "Low"],
            "Risk Score": [80.0, 35.0],
            "Attack Category": ["DDoS", "Port Scan"],
        })
        fig = render_alert_timeline_figure(df)
        assert fig is not None
        plt.close(fig)

    def test_render_timeline_empty(self):
        empty_df = pd.DataFrame(columns=ALERT_TABLE_COLUMNS)
        assert render_alert_timeline_figure(empty_df) is None


class TestEndToEndSampleFlowsAlertIntegration:
    """Validate end-to-end alert pipeline with real sample dataset."""

    def test_sample_flows_alert_generation(self):
        artifacts = load_all_dashboard_artifacts()
        sample_path = Path("dashboard/sample_flows.csv")
        df_sample = pd.read_csv(sample_path)
        X_s, meta_s, gt_s = validate_and_prepare_uploaded_data(df_sample)

        res = run_dashboard_inference(
            X_df=X_s,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_s,
            ground_truth=gt_s,
        )

        store = AlertStore()
        added = store.add_alerts_from_inference(res, source_name="dashboard/sample_flows.csv")

        # 50 total flows: 9 Informational (6 Normal + 3 unmodeled Web Attack flows with IF=Normal, skipped)
        # + 41 actionable alerts (Low/Med/High/Critical)
        assert added == 41
        assert store.total_alerts == 41

        df_alerts = store.get_alerts_df()
        assert len(df_alerts) == 41
        for col in ALERT_TABLE_COLUMNS:
            assert col in df_alerts.columns

        # Verify severity breakdown
        metrics = store.get_summary_metrics()
        assert metrics["severity_counts"]["Critical"] == 4
        assert metrics["severity_counts"]["High"] == 12
        assert metrics["severity_counts"]["Medium"] == 19
        assert metrics["severity_counts"]["Low"] == 6

        # Verify duplicate prevention on rerun
        added_rerun = store.add_alerts_from_inference(res, source_name="dashboard/sample_flows.csv")
        assert added_rerun == 0
        assert store.total_alerts == 41
