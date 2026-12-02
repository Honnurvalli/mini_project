"""Phase 9B Prompt 02 tests: P0 correctness, P1 explainability/navigation/clarity, and P2 UI polish."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.alerts import parse_alert_timestamps, render_alert_timeline_figure
from dashboard.explainability import render_local_attribution_figure
from dashboard.inference import load_all_dashboard_artifacts, validate_and_prepare_uploaded_data
from dashboard.model_comparison import (
    DEFAULT_REPORTS_DIR,
    get_class_wise_comparison_table,
    get_overall_model_comparison_table,
    load_model_evaluation_reports,
)
from dashboard.topology import build_sankey_topology_data, render_sankey_topology_figure
from dashboard.views.common import (
    PAGE_AI_EXPLAINABILITY,
    PAGE_MODEL_PERFORMANCE,
    PAGE_NETWORK_INTELLIGENCE,
    PAGE_SECURITY_ALERTS,
    PAGE_SECURITY_OVERVIEW,
    PAGE_TRAFFIC_ANALYSIS,
    SAMPLE_FLOWS_PATH,
)
from dashboard.views.security_alerts import _build_flow_lookup_index, _match_flow_context


# ---------------------------------------------------------------------------
# 1. P0-A: Alert timeline timestamp parsing (CICIDS2017 day-first vs ISO/dt)
# ---------------------------------------------------------------------------


def test_parse_alert_timestamps_cicids_dayfirst_vs_iso_and_datetime() -> None:
    """CICIDS2017 D/M/YYYY must parse day-first without corrupting ISO strings or datetimes."""
    dt_obj = datetime(2017, 7, 6, 14, 30)
    ts_series = pd.Series([
        "4/7/2017 10:20",      # CICIDS2017 Tuesday -> 4 July 2017
        "5/7/2017 3:12",       # CICIDS2017 Wednesday -> 5 July 2017
        "7/7/2017 3:30",       # CICIDS2017 Friday -> 7 July 2017
        "2017-07-04 09:15:00", # Unambiguous ISO string -> must remain 4 July 2017
        dt_obj,                # Existing datetime object -> must remain 6 July 2017
        "invalid_timestamp",   # Invalid string -> NaT
    ])
    parsed = parse_alert_timestamps(ts_series)
    assert parsed.iloc[0].month == 7 and parsed.iloc[0].day == 4
    assert parsed.iloc[1].month == 7 and parsed.iloc[1].day == 5
    assert parsed.iloc[2].month == 7 and parsed.iloc[2].day == 7
    assert parsed.iloc[3].month == 7 and parsed.iloc[3].day == 4
    assert parsed.iloc[4].month == 7 and parsed.iloc[4].day == 6
    assert pd.isna(parsed.iloc[5])


def test_render_alert_timeline_sample_flows_chronology_and_fallback() -> None:
    """Alert timeline must keep sample_flows dates within July 4-7, 2017 and handle invalid dates."""
    sf = pd.read_csv(SAMPLE_FLOWS_PATH)
    df_alerts = pd.DataFrame({
        "Timestamp": sf["Timestamp"].iloc[:15].tolist() + ["4/7/2017 10:20", "5/7/2017 3:12"],
        "Risk Score": [85.0] * 17,
        "Severity": ["Critical"] * 17,
    })
    parsed = parse_alert_timestamps(df_alerts["Timestamp"])
    assert parsed.min() >= pd.Timestamp("2017-07-04")
    assert parsed.max() <= pd.Timestamp("2017-07-08")

    fig = render_alert_timeline_figure(df_alerts)
    assert fig is not None
    plt.close(fig)

    bad_df = pd.DataFrame({
        "Timestamp": ["bad_1", "bad_2", "bad_3"],
        "Risk Score": [50.0, 75.0, 90.0],
        "Severity": ["Medium", "High", "Critical"],
    })
    fig_fallback = render_alert_timeline_figure(bad_df)
    assert fig_fallback is not None
    plt.close(fig_fallback)


# ---------------------------------------------------------------------------
# 2. P0-B: Validation vs. Test metric consistency (Page 6)
# ---------------------------------------------------------------------------


def test_model_comparison_tables_validation_vs_test_consistency() -> None:
    """Validation split must display validation labels, latency, F1 delta, and support."""
    reports = load_model_evaluation_reports(DEFAULT_REPORTS_DIR)

    val_tbl = get_overall_model_comparison_table(reports, split="validation")
    val_cw = get_class_wise_comparison_table(reports, split="validation")
    test_tbl = get_overall_model_comparison_table(reports, split="test")
    test_cw = get_class_wise_comparison_table(reports, split="test")

    assert "Validation Support" in val_cw.columns
    assert "Test Support" not in val_cw.columns
    assert "Test Support" in test_cw.columns

    val_metrics_col = list(val_tbl["Performance Metric"])
    assert any("Validation Inference Latency (386,378 flows)" == m for m in val_metrics_col)
    assert not any("Test Inference Latency" in m for m in val_metrics_col)

    val_bot = val_tbl[val_tbl["Performance Metric"] == "Botnet Class F1-Score"].iloc[0]
    assert "76.9%" in val_bot["Decision Tree (Champion)"]
    assert "15.0%" in val_bot["Random Forest (Benchmark)"]
    assert "+62.0% F1" in val_bot["Advantage / Delta"]

    val_fpr = val_tbl[val_tbl["Performance Metric"] == "Normal False Positive Rate (FPR)"].iloc[0]
    assert "440" in val_fpr["Advantage / Delta"]
    assert "4,033" in val_fpr["Advantage / Delta"]

    test_fpr = test_tbl[test_tbl["Performance Metric"] == "Normal False Positive Rate (FPR)"].iloc[0]
    assert "483" in test_fpr["Advantage / Delta"]
    assert "4,207" in test_fpr["Advantage / Delta"]


def test_ui_page6_validation_vs_test_switch() -> None:
    """Switching Page 6 radio to Validation Partition must render validation stats without errors."""
    app_path = str(Path("dashboard/app.py").resolve())
    at = AppTest.from_file(app_path, default_timeout=60)
    at.run()
    at.radio("nav_page").set_value(PAGE_MODEL_PERFORMANCE).run()
    assert not at.exception

    # Switch to Validation Partition
    at.radio("mp_split_radio").set_value("Validation Partition (386,378 records)").run()
    assert not at.exception
    md_text = "\n".join(m.value for m in at.markdown)
    assert "440 / 340,965" in md_text
    assert "4,033 / 340,965" in md_text


# ---------------------------------------------------------------------------
# 3. P1: Explainability padding, indexed alert lookup & Sankey hover (P2)
# ---------------------------------------------------------------------------


def test_local_shap_figure_handles_extreme_attribution_padding() -> None:
    """Large SHAP bars must expand x-limits cleanly so labels never exceed axis borders."""
    expl_dict = {
        "predicted_class": "DDoS",
        "predicted_probability": 0.9999,
        "base_probability": 0.0500,
        "all_ranked": [
            {"feature": "min_seg_size_forward", "observed_value": 20.0, "shap_attribution": 0.88},
            {"feature": "Flow Duration", "observed_value": 100.0, "shap_attribution": -0.45},
        ],
    }
    fig = render_local_attribution_figure(expl_dict, max_features=2)
    ax = fig.axes[0]
    xmin, xmax = ax.get_xlim()
    assert xmin < -0.45
    assert xmax > 0.88
    plt.close(fig)


def test_indexed_alert_flow_lookup_matches_results() -> None:
    """Indexed O(1) alert lookup must resolve matching active_analysis rows reliably."""
    df_res = pd.DataFrame([
        {
            "Flow ID": "F-100",
            "Source IP": "172.16.0.1",
            "Destination IP": "192.168.10.50",
            "Supervised Prediction": "DDoS",
            "Risk Score": 95.0,
        },
        {
            "Flow ID": "F-101",
            "Source IP": "192.168.10.8",
            "Destination IP": "205.174.165.73",
            "Supervised Prediction": "Normal",
            "Risk Score": 55.2,
        },
    ])
    active = {"results_df": df_res}
    idx_map = _build_flow_lookup_index(active)
    assert idx_map is not None

    alert_series = pd.Series({
        "Source IP": "192.168.10.8",
        "Destination IP": "205.174.165.73",
        "Attack Category": "Suspicious Anomaly",
        "Risk Score": 55.2,
    })
    matched_idx, matched_row = _match_flow_context(alert_series, active, lookup_index=idx_map)
    assert matched_idx == 1
    assert matched_row is not None and matched_row["Flow ID"] == "F-101"


def test_sankey_figure_has_custom_hovertemplates() -> None:
    """Sankey node and link traces must include explicit hovertemplate formatting."""
    sf = pd.read_csv(SAMPLE_FLOWS_PATH)
    arts = load_all_dashboard_artifacts()
    X_s, meta_s, gt_s = validate_and_prepare_uploaded_data(sf)
    from dashboard.inference import run_dashboard_inference

    res = run_dashboard_inference(
        X_s,
        arts["preprocessor"]["artifact"],
        arts["decision_tree"]["artifact"],
        arts["isolation_forest"]["artifact"],
        meta_s,
        gt_s,
    )
    sankey_data = build_sankey_topology_data(res)
    fig = render_sankey_topology_figure(sankey_data)
    assert fig is not None
    trace = fig.data[0]
    assert "Flows:" in trace.node.hovertemplate
    assert "Observed Flows:" in trace.link.hovertemplate


# ---------------------------------------------------------------------------
# 4. P1/P2 End-to-End Navigation, Auto-Explain, HTML Escaping & All 6 Pages
# ---------------------------------------------------------------------------


def test_ui_cross_page_navigation_auto_explains_and_escapes_html() -> None:
    """Cross-page jumps from Network Intelligence & Security Alerts must render XAI immediately."""
    app_path = str(Path("dashboard/app.py").resolve())
    at = AppTest.from_file(app_path, default_timeout=60)
    at.run()

    # Load and run 50-flow sample from Traffic Analysis
    at.radio("nav_page").set_value(PAGE_TRAFFIC_ANALYSIS).run()
    [b for b in at.button if b.key == "btn_load_sample"][0].click().run()
    [b for b in at.button if b.key == "btn_run_analysis"][0].click().run()
    assert not at.exception

    # Jump to Network Intelligence via Traffic Analysis button
    [b for b in at.button if b.key == "ta_btn_goto_ni"][0].click().run()
    assert not at.exception
    assert at.radio("nav_page").value == PAGE_NETWORK_INTELLIGENCE

    # Jump from Network Intelligence Source Drill-Down into AI Explainability
    ni_btn = [b for b in at.button if b.key == "ni_btn_inspect_flow"]
    assert len(ni_btn) == 1
    ni_btn[0].click().run()
    assert not at.exception
    assert at.radio("nav_page").value == PAGE_AI_EXPLAINABILITY
    # Explanation should have computed automatically without requiring a second click
    assert at.session_state["active_flow_explanation"] is not None

    # Check Security Alerts: al_open_xai remains available even if matched_idx == last_explained_idx
    at.radio("nav_page").set_value(PAGE_SECURITY_ALERTS).run()
    assert not at.exception
    al_btn = [b for b in at.button if b.key == "al_open_xai"]
    assert len(al_btn) == 1
    al_btn[0].click().run()
    assert not at.exception
    assert at.radio("nav_page").value == PAGE_AI_EXPLAINABILITY
    assert at.session_state["active_flow_explanation"] is not None

    # Verify HTML escaping in Security Overview for special characters in source_name
    at.session_state["active_analysis"]["source_name"] = "<script>bad&name</script>.csv"
    at.radio("nav_page").set_value(PAGE_SECURITY_OVERVIEW).run()
    assert not at.exception
    all_md = "\n".join(m.value for m in at.markdown)
    assert "&lt;script&gt;bad&amp;name&lt;/script&gt;.csv" in all_md
    assert "<script>bad&name</script>.csv" not in all_md
