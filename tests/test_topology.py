"""Unit and integration tests for Phase 6C.4 Logical Network Topology & Attack Source Map.

Validates:
1. Port label formatting and non-hallucination of unknown services.
2. Network boundary summary KPIs (private, public, targets, excluded missing flows).
3. 3-stage Sankey topology modeling (Source Scope -> Destination Host -> Port).
4. Node aggregation rules to prevent browser overload on large uploads.
5. Link coloring distinguishing confirmed attack paths from benign paths.
6. Target port concentration metrics and stacked visualization.
7. Source-destination connection details table and multi-criteria filtering.
8. Safe handling of empty datasets, missing IP columns, and IPv6/private addresses.
9. End-to-end integration with sample dataset.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import pytest

from dashboard.topology import (
    DEFAULT_MAX_SANKEY_DESTINATIONS,
    DEFAULT_MAX_SANKEY_PORTS,
    DEFAULT_MAX_SANKEY_SOURCES,
    TOPOLOGY_TABLE_COLUMNS,
    WELL_KNOWN_PORTS,
    build_port_concentration_data,
    build_sankey_topology_data,
    build_source_destination_details_table,
    compute_network_summary_kpis,
    format_port_label,
    render_port_concentration_figure,
    render_sankey_topology_figure,
)
from dashboard.inference import (
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)


class TestPortLabeling:
    """Validate port formatting and zero-hallucination of unknown services."""

    def test_well_known_iana_ports(self):
        lbl_80, srv_80 = format_port_label(80)
        assert lbl_80 == "Port 80 (HTTP)"
        assert srv_80 == "HTTP"

        lbl_443, srv_443 = format_port_label("443")
        assert lbl_443 == "Port 443 (HTTPS)"
        assert srv_443 == "HTTPS"

        lbl_22, srv_22 = format_port_label(22.0)
        assert lbl_22 == "Port 22 (SSH)"
        assert srv_22 == "SSH"

        lbl_53, srv_53 = format_port_label(53)
        assert lbl_53 == "Port 53 (DNS)"
        assert srv_53 == "DNS"

    def test_unassigned_and_dynamic_ports(self):
        lbl_dyn, srv_dyn = format_port_label(54590)
        assert lbl_dyn == "Port 54590"
        assert srv_dyn == "Dynamic/Unassigned"

        lbl_arb, srv_arb = format_port_label(32770)
        assert lbl_arb == "Port 32770"
        assert srv_arb == "Dynamic/Unassigned"

    def test_invalid_ports(self):
        lbl_none, srv_none = format_port_label(None)
        assert lbl_none == "Port Unknown"
        assert srv_none == "Unknown"

        lbl_nan, srv_nan = format_port_label(np.nan)
        assert lbl_nan == "Port Unknown"

        lbl_str, srv_str = format_port_label("invalid_port")
        assert lbl_str == "Port Unknown"


class TestComputeNetworkSummaryKPIs:
    """Validate boundary metrics, scope categorization, and excluded metadata."""

    def test_empty_dataframe(self):
        kpis = compute_network_summary_kpis(pd.DataFrame())
        assert kpis["total_flows"] == 0
        assert kpis["total_unique_sources"] == 0
        assert kpis["private_sources"] == 0
        assert kpis["public_sources"] == 0
        assert kpis["excluded_missing_flows"] == 0

    def test_missing_source_ip_column(self):
        """Pure 76-feature CSV without Source IP metadata."""
        df_no_src = pd.DataFrame({
            "Destination IP": ["192.168.1.1", "192.168.1.2"],
            "Destination Port": [80, 443],
        })
        kpis = compute_network_summary_kpis(df_no_src)
        assert kpis["total_flows"] == 2
        assert kpis["total_unique_sources"] == 0
        assert kpis["excluded_missing_flows"] == 2
        assert kpis["unique_destinations"] == 2

    def test_partition_private_and_public_sources(self):
        df_mixed = pd.DataFrame({
            "Source IP": ["172.16.0.1", "192.168.1.5", "205.174.165.73", "8.8.8.8", "127.0.0.1", None, "invalid_str"],
            "Destination IP": ["10.0.0.1"] * 7,
            "Destination Port": [80] * 7,
        })
        kpis = compute_network_summary_kpis(df_mixed)
        assert kpis["total_flows"] == 7
        assert kpis["valid_flows"] == 5
        assert kpis["excluded_missing_flows"] == 2  # None, invalid_str
        assert kpis["total_unique_sources"] == 5
        # 172.16.0.1, 192.168.1.5, 127.0.0.1 are private/loopback
        assert kpis["private_sources"] == 3
        # 205.174.165.73, 8.8.8.8 are public
        assert kpis["public_sources"] == 2


class TestBuildSankeyTopologyData:
    """Validate multi-stage node and link construction with node aggregation."""

    def test_sankey_empty(self):
        s_data = build_sankey_topology_data(pd.DataFrame())
        assert s_data["labels"] == []
        assert s_data["sources"] == []

    def test_sankey_basic_flow_paths(self):
        df = pd.DataFrame({
            "Source IP": ["172.16.0.1", "172.16.0.1", "205.174.165.73"],
            "Destination IP": ["192.168.10.50", "192.168.10.50", "192.168.10.20"],
            "Destination Port": [80, 22, 443],
            "Supervised Prediction": ["DDoS", "Brute Force", "Normal"],
        })
        s_data = build_sankey_topology_data(df)
        assert len(s_data["labels"]) > 0
        assert len(s_data["sources"]) == len(s_data["targets"]) == len(s_data["values"])
        # Check that nodes cover sources, destinations, and ports
        labels_str = " ".join(s_data["labels"])
        assert "172.16.0.1" in labels_str
        assert "192.168.10.50" in labels_str
        assert "Port 80 (HTTP)" in labels_str
        # Check attack vs benign link colors exist
        assert any("rgba(239, 68, 68" in c for c in s_data["link_colors"])  # red
        assert any("rgba(59, 130, 246" in c or "rgba(13, 148, 136" in c for c in s_data["link_colors"])

    def test_sankey_node_aggregation_limits(self):
        """Excessive nodes must be aggregated to prevent browser overload."""
        # Create 15 distinct sources, but set max_sources=3
        sources = [f"10.0.0.{i}" for i in range(1, 16)]
        df = pd.DataFrame({
            "Source IP": sources,
            "Destination IP": ["192.168.1.1"] * 15,
            "Destination Port": [80] * 15,
        })
        s_data = build_sankey_topology_data(df, max_sources=3, max_destinations=5, max_ports=5)
        # Should have top 3 sources + 1 "Other Sources" node
        other_nodes = [l for l in s_data["labels"] if "Other Sources" in l]
        assert len(other_nodes) == 1
        assert "12 IPs" in other_nodes[0]  # 15 - 3 = 12

    def test_render_sankey_topology_figure(self):
        df = pd.DataFrame({
            "Source IP": ["172.16.0.1"],
            "Destination IP": ["192.168.10.50"],
            "Destination Port": [80],
            "Supervised Prediction": ["DDoS"],
        })
        s_data = build_sankey_topology_data(df)
        fig = render_sankey_topology_figure(s_data)
        assert isinstance(fig, go.Figure)

        # Empty data returns None
        assert render_sankey_topology_figure({}) is None


class TestBuildPortConcentrationData:
    """Validate port concentration aggregation and visualization."""

    def test_port_concentration_empty(self):
        res = build_port_concentration_data(pd.DataFrame())
        assert res.empty

    def test_port_concentration_aggregation(self):
        df = pd.DataFrame({
            "Destination Port": [80, 80, 80, 22, 443],
            "Supervised Prediction": ["DDoS", "DDoS", "Normal", "Brute Force", "Normal"],
            "Anomaly Flag": ["Normal", "Normal", "Normal", "Normal", "Normal"],
            "Risk Score": [80.0, 80.0, 2.5, 60.0, 2.5],
            "Destination IP": ["192.168.10.50", "192.168.10.50", "192.168.10.50", "192.168.10.20", "192.168.10.30"],
        })
        p_df = build_port_concentration_data(df, top_n=5)
        assert len(p_df) == 3

        # Port 80 should be top
        top_row = p_df.iloc[0]
        assert top_row["Destination Port"] == 80
        assert top_row["Total Flows"] == 3
        assert top_row["Attack Flows"] == 2
        assert top_row["Benign Flows"] == 1
        assert top_row["Primary Threat"] == "DDoS"

    def test_render_port_concentration_figure(self):
        df = pd.DataFrame({
            "Destination Port": [80, 22],
            "Supervised Prediction": ["DDoS", "Brute Force"],
        })
        p_df = build_port_concentration_data(df)
        fig = render_port_concentration_figure(p_df)
        assert isinstance(fig, go.Figure)
        assert render_port_concentration_figure(pd.DataFrame()) is None


class TestBuildSourceDestinationDetailsTable:
    """Validate connection details table and multi-criteria filtering."""

    @pytest.fixture
    def sample_table_df(self) -> pd.DataFrame:
        return pd.DataFrame({
            "Source IP": ["172.16.0.1", "172.16.0.1", "205.174.165.73", "192.168.1.10"],
            "Destination IP": ["192.168.10.50", "192.168.10.50", "192.168.10.20", "192.168.10.30"],
            "Destination Port": [80, 22, 8080, 53],
            "Supervised Prediction": ["DDoS", "Brute Force", "Botnet", "Normal"],
            "Risk Score": [80.0, 60.0, 80.0, 2.5],
            "Severity": ["High", "Medium", "High", "Informational"],
        })

    def test_table_columns_and_counts(self, sample_table_df: pd.DataFrame):
        res = build_source_destination_details_table(sample_table_df)
        assert len(res) == 4
        for col in TOPOLOGY_TABLE_COLUMNS:
            assert col in res.columns
        assert res.iloc[0]["Attack Flows"] >= 1

    def test_filter_by_scope(self, sample_table_df: pd.DataFrame):
        res_pub = build_source_destination_details_table(sample_table_df, filter_scope="Public WAN")
        assert len(res_pub) == 1
        assert res_pub.iloc[0]["Source IP"] == "205.174.165.73"

        res_priv = build_source_destination_details_table(sample_table_df, filter_scope="Private LAN")
        assert len(res_priv) == 3

    def test_filter_by_attack_category(self, sample_table_df: pd.DataFrame):
        res_ddos = build_source_destination_details_table(sample_table_df, filter_category="DDoS")
        assert len(res_ddos) == 1
        assert res_ddos.iloc[0]["Source IP"] == "172.16.0.1"
        assert res_ddos.iloc[0]["Destination Port"] == "80"

    def test_filter_by_severity(self, sample_table_df: pd.DataFrame):
        res_high = build_source_destination_details_table(sample_table_df, filter_severity="High")
        assert len(res_high) == 2


class TestEndToEndSampleFlowsTopology:
    """Full integration test using actual 50-flow sample dataset."""

    def test_sample_flows_topology_pipeline(self):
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

        kpis = compute_network_summary_kpis(res)
        assert kpis["total_flows"] == 50
        assert kpis["total_unique_sources"] == 12
        assert kpis["private_sources"] == 5
        assert kpis["public_sources"] == 7
        assert kpis["excluded_missing_flows"] == 0

        # Sankey data
        s_data = build_sankey_topology_data(res)
        assert len(s_data["labels"]) > 0
        s_fig = render_sankey_topology_figure(s_data)
        assert isinstance(s_fig, go.Figure)

        # Port concentration
        p_df = build_port_concentration_data(res, top_n=10)
        assert len(p_df) >= 3
        top_ports = list(p_df["Destination Port"])
        assert 80 in top_ports
        assert 8080 in top_ports
        assert 22 in top_ports

        # Details table
        dt_df = build_source_destination_details_table(res)
        assert len(dt_df) > 0
        assert "172.16.0.1" in dt_df["Source IP"].values
