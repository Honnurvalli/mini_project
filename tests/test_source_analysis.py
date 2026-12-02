"""Unit and integration tests for Phase 6C.3 Repeated Malicious Attack-Source Detection.

Validates:
1. Safe classification of IPv4, IPv6, loopback, private, and external addresses without geolocation claims.
2. Handling of missing, null, and syntactically invalid IP addresses.
3. Separation of anomaly-only sources from confirmed malicious sources (never falsely label anomaly as malicious).
4. Configurable threshold boundaries for Repeated Malicious Offenders.
5. Flow aggregation by Source IP, target profiling, and port concentration.
6. Multi-class attack distributions from a single source.
7. Granular source IP flow drill-down.
8. Multi-batch cumulative source tracking with duplicate prevention.
9. End-to-end integration with sample dataset.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from dashboard.source_analysis import (
    DEFAULT_MIN_ATTACK_FLOWS,
    DEFAULT_MIN_RISK_SCORE,
    SOURCE_TABLE_COLUMNS,
    SourceProfile,
    SourceTracker,
    aggregate_sources_from_dataframe,
    classify_ip_address,
    determine_threat_status,
    get_source_flow_drilldown,
    is_valid_ip_format,
)
from dashboard.inference import (
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)


class TestIPClassification:
    """Validate safe classification of network address scopes and syntax."""

    def test_private_lan_rfc1918(self):
        c1 = classify_ip_address("10.0.0.1")
        assert c1["is_valid"] is True
        assert c1["is_private"] is True
        assert "Private LAN" in c1["scope"]

        c2 = classify_ip_address("172.16.0.1")
        assert c2["is_valid"] is True
        assert c2["is_private"] is True
        assert "Private LAN" in c2["scope"]

        c3 = classify_ip_address("192.168.1.100")
        assert c3["is_valid"] is True
        assert c3["is_private"] is True
        assert "Private LAN" in c3["scope"]

    def test_public_wan_external(self):
        c = classify_ip_address("205.174.165.73")
        assert c["is_valid"] is True
        assert c["is_private"] is False
        assert "Public WAN" in c["scope"]
        assert "geographic" in c["disclaimer"].lower()

    def test_loopback(self):
        c = classify_ip_address("127.0.0.1")
        assert c["is_valid"] is True
        assert c["is_private"] is True
        assert "Loopback" in c["scope"]

    def test_invalid_syntax(self):
        assert classify_ip_address("invalid_ip")["is_valid"] is False
        assert classify_ip_address("256.300.1.1")["is_valid"] is False
        assert classify_ip_address("")["is_valid"] is False
        assert classify_ip_address("   ")["is_valid"] is False

    def test_is_valid_ip_format(self):
        assert is_valid_ip_format("192.168.1.1") is True
        assert is_valid_ip_format("8.8.8.8") is True
        assert is_valid_ip_format("2001:db8::1") is True
        assert is_valid_ip_format(None) is False
        assert is_valid_ip_format(np.nan) is False
        assert is_valid_ip_format("N/A") is False
        assert is_valid_ip_format("Unknown") is False
        assert is_valid_ip_format("not_an_ip") is False


class TestDetermineThreatStatus:
    """Validate status assignment and strict anomaly separation."""

    def test_anomaly_only_not_labeled_malicious(self):
        """Anomaly flows without supervised attacks must NEVER be labeled malicious."""
        status, is_mal, is_rep = determine_threat_status(
            attack_flows=0,
            anomaly_flows=5,
            max_risk_score=65.0,
        )
        assert status == "🔍 Suspicious Anomaly Source"
        assert is_mal is False
        assert is_rep is False

    def test_single_event_attacker(self):
        status, is_mal, is_rep = determine_threat_status(
            attack_flows=1,
            anomaly_flows=0,
            max_risk_score=80.0,
            min_attack_flows=2,
        )
        assert status == "⚠️ Single-Event Attacker"
        assert is_mal is True
        assert is_rep is False

    def test_repeated_offender_thresholds(self):
        status, is_mal, is_rep = determine_threat_status(
            attack_flows=2,
            anomaly_flows=0,
            max_risk_score=40.0,
            min_attack_flows=2,
            min_risk_score=40.0,
        )
        assert status == "🚨 Repeated Malicious Offender"
        assert is_mal is True
        assert is_rep is True

    def test_repeated_offender_boundary_cases(self):
        # Attack flows below cutoff
        st1, _, is_rep1 = determine_threat_status(
            attack_flows=1,
            anomaly_flows=0,
            max_risk_score=95.0,
            min_attack_flows=2,
        )
        assert is_rep1 is False
        assert st1 == "⚠️ Single-Event Attacker"

        # Risk score below cutoff
        st2, _, is_rep2 = determine_threat_status(
            attack_flows=3,
            anomaly_flows=0,
            max_risk_score=35.0,
            min_attack_flows=2,
            min_risk_score=40.0,
        )
        assert is_rep2 is False
        assert st2 == "⚠️ Single-Event Attacker"

    def test_benign_source(self):
        status, is_mal, is_rep = determine_threat_status(
            attack_flows=0,
            anomaly_flows=0,
            max_risk_score=5.0,
        )
        assert status == "🟢 Benign Source"
        assert is_mal is False
        assert is_rep is False


class TestAggregateSourcesFromDataFrame:
    """Validate flow aggregation, metric calculation, and metadata exclusion."""

    def test_empty_dataframe(self):
        empty_df = pd.DataFrame()
        res = aggregate_sources_from_dataframe(empty_df)
        assert res["unique_sources"] == 0
        assert res["excluded_missing_count"] == 0
        assert res["profiles_df"].empty

    def test_missing_source_ip_column(self):
        """CSV without Source IP metadata excluded entirely from attribution."""
        df_no_src = pd.DataFrame({
            "Supervised Prediction": ["DDoS", "Port Scan"],
            "Anomaly Flag": ["Normal", "Normal"],
            "Risk Score": [80.0, 35.0],
        })
        res = aggregate_sources_from_dataframe(df_no_src)
        assert res["unique_sources"] == 0
        assert res["excluded_missing_count"] == 2
        assert res["total_valid_flows"] == 0

    def test_partially_missing_and_invalid_ips(self):
        df_mixed = pd.DataFrame({
            "Source IP": ["172.16.0.1", None, "invalid_str", "172.16.0.1", np.nan],
            "Supervised Prediction": ["DDoS", "DDoS", "DDoS", "DDoS", "Normal"],
            "Anomaly Flag": ["Normal", "Normal", "Normal", "Normal", "Normal"],
            "Risk Score": [80.0, 80.0, 80.0, 80.0, 2.5],
        })
        res = aggregate_sources_from_dataframe(df_mixed)
        assert res["excluded_missing_count"] == 3  # None, invalid_str, np.nan
        assert res["total_valid_flows"] == 2
        assert res["unique_sources"] == 1
        assert res["profiles"][0].source_ip == "172.16.0.1"
        assert res["profiles"][0].total_flows == 2

    def test_multi_attack_categories_from_single_source(self):
        df_source = pd.DataFrame({
            "Source IP": ["172.16.0.1", "172.16.0.1", "172.16.0.1"],
            "Supervised Prediction": ["DDoS", "Port Scan", "Brute Force"],
            "Anomaly Flag": ["Normal", "Normal", "Normal"],
            "Risk Score": [80.0, 35.0, 60.0],
            "Destination IP": ["192.168.10.50", "192.168.10.50", "192.168.10.20"],
            "Destination Port": [80, 80, 22],
        })
        res = aggregate_sources_from_dataframe(df_source)
        p = res["profiles"][0]

        assert p.source_ip == "172.16.0.1"
        assert p.total_flows == 3
        assert p.attack_flows == 3
        assert p.malicious_flow_pct == 100.0
        assert p.is_repeated_offender is True
        assert p.attack_categories == {"DDoS": 1, "Port Scan": 1, "Brute Force": 1}
        assert p.unique_dst_ips == 2
        assert len(p.top_dst_ports) == 2
        assert p.top_dst_ports[0] == (80, 2)  # Port 80 targeted twice

    def test_multiple_sources_ranking_and_benign(self):
        df_multi = pd.DataFrame({
            "Source IP": ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "Supervised Prediction": ["DDoS", "DDoS", "Botnet", "Normal"],
            "Anomaly Flag": ["Normal", "Normal", "Normal", "Normal"],
            "Risk Score": [80.0, 80.0, 80.0, 2.5],
        })
        res = aggregate_sources_from_dataframe(df_multi)
        assert res["unique_sources"] == 3
        assert res["malicious_sources"] == 2
        assert res["repeated_offenders"] == 1
        assert res["most_active_source"] == "10.0.0.1"
        assert res["most_active_attack_count"] == 2

        # 10.0.0.3 is benign
        benign_prof = next(p for p in res["profiles"] if p.source_ip == "10.0.0.3")
        assert benign_prof.threat_status == "🟢 Benign Source"
        assert benign_prof.is_malicious is False


class TestSourceIPDrillDown:
    """Validate granular flow inspection for individual sources."""

    def test_get_source_flow_drilldown_matching(self):
        df = pd.DataFrame({
            "Source IP": ["172.16.0.1", "10.0.0.1", "172.16.0.1"],
            "Timestamp": ["2017-07-07 04:00", "2017-07-07 04:01", "2017-07-07 04:02"],
            "Supervised Prediction": ["DDoS", "Normal", "Port Scan"],
            "Risk Score": [80.0, 2.5, 35.0],
            "Destination IP": ["192.168.10.50", "192.168.10.1", "192.168.10.50"],
            "Destination Port": [80, 53, 443],
        })
        drill = get_source_flow_drilldown(df, "172.16.0.1")
        assert len(drill) == 2
        assert list(drill["Supervised Prediction"]) == ["DDoS", "Port Scan"]
        assert list(drill["Destination Port"]) == [80, 443]

    def test_get_source_flow_drilldown_not_found(self):
        df = pd.DataFrame({
            "Source IP": ["10.0.0.1"],
            "Supervised Prediction": ["Normal"],
        })
        assert get_source_flow_drilldown(df, "192.168.1.1").empty

    def test_get_source_flow_drilldown_empty(self):
        assert get_source_flow_drilldown(pd.DataFrame(), "10.0.0.1").empty


class TestSourceTrackerMultiBatch:
    """Validate cumulative tracking and duplicate prevention across batch uploads."""

    def test_multi_batch_cumulative_aggregation(self):
        tracker = SourceTracker()

        # Batch 1: Source A (1 attack)
        df1 = pd.DataFrame({
            "Source IP": ["10.0.0.1"],
            "Supervised Prediction": ["DDoS"],
            "Anomaly Flag": ["Normal"],
            "Risk Score": [80.0],
        })
        added1 = tracker.add_batch(df1, source_name="batch1.csv")
        assert added1 is True
        assert tracker.total_flows_ingested == 1

        rep1 = tracker.analyze()
        assert rep1["unique_sources"] == 1
        assert rep1["repeated_offenders"] == 0  # Only 1 attack flow

        # Batch 2: Source A (2nd attack -> becomes repeated offender!)
        df2 = pd.DataFrame({
            "Source IP": ["10.0.0.1", "10.0.0.2"],
            "Supervised Prediction": ["DDoS", "Normal"],
            "Anomaly Flag": ["Normal", "Normal"],
            "Risk Score": [80.0, 2.5],
        })
        added2 = tracker.add_batch(df2, source_name="batch2.csv")
        assert added2 is True
        assert tracker.total_flows_ingested == 3

        rep2 = tracker.analyze()
        assert rep2["unique_sources"] == 2
        assert rep2["repeated_offenders"] == 1  # 10.0.0.1 now has 2 attacks!
        assert rep2["most_active_source"] == "10.0.0.1"

    def test_duplicate_batch_rejection(self):
        tracker = SourceTracker()
        df = pd.DataFrame({
            "Source IP": ["10.0.0.1"],
            "Supervised Prediction": ["DDoS"],
            "Anomaly Flag": ["Normal"],
            "Risk Score": [80.0],
        })
        assert tracker.add_batch(df, source_name="test.csv") is True
        # Re-adding exact batch returns False
        assert tracker.add_batch(df, source_name="test.csv") is False
        assert tracker.total_flows_ingested == 1

    def test_clear_resets_tracker(self):
        tracker = SourceTracker()
        df = pd.DataFrame({
            "Source IP": ["10.0.0.1"],
            "Supervised Prediction": ["DDoS"],
            "Anomaly Flag": ["Normal"],
            "Risk Score": [80.0],
        })
        tracker.add_batch(df)
        assert tracker.total_flows_ingested == 1
        tracker.clear()
        assert tracker.total_flows_ingested == 0
        assert tracker.get_combined_dataframe().empty


class TestEndToEndSampleFlowsSourceAnalysis:
    """Validate full source attribution on actual 50-flow sample dataset."""

    def test_sample_flows_source_detection(self):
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

        tracker = SourceTracker()
        tracker.add_batch(res, source_name="dashboard/sample_flows.csv")
        report = tracker.analyze(min_attack_flows=2, min_risk_score=40.0)

        assert report["excluded_missing_count"] == 0
        assert report["total_valid_flows"] == 50
        assert report["unique_sources"] == 12
        assert report["malicious_sources"] == 3
        assert report["repeated_offenders"] == 3

        # Verify most active source is 172.16.0.1 with 24 confirmed attacks
        assert report["most_active_source"] == "172.16.0.1"
        assert report["most_active_attack_count"] == 24

        top_profile = report["profiles"][0]
        assert top_profile.source_ip == "172.16.0.1"
        assert top_profile.threat_status == "🚨 Repeated Malicious Offender"
        assert top_profile.total_flows == 32
        assert top_profile.attack_flows == 24
        assert top_profile.malicious_flow_pct == 75.0
        # Multi-attack categories present
        assert set(top_profile.attack_categories.keys()) == {"DDoS", "Port Scan", "Brute Force"}

        # Verify drilldown returns all 32 flows
        drill = get_source_flow_drilldown(res, "172.16.0.1")
        assert len(drill) == 32
        assert "Destination Port" in drill.columns
