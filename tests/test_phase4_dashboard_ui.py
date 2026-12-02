"""Phase 4 Frontend Redesign Automated UI, Navigation, and Regression Tests."""

from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"

from dashboard.model_comparison import (
    get_candidate_h9_benchmark_summary,
    get_h9_executive_comparison_table,
    get_h9_multi_budget_summary,
    render_h9_aggregate_detection_figure,
    render_h9_comparison_figure,
    render_h9_fpr_comparison_figure,
    render_h9_latency_comparison_figure,
)
from dashboard.views.common import (
    NAV_PAGES,
    PAGE_AI_EXPLAINABILITY,
    PAGE_MODEL_PERFORMANCE,
    PAGE_NETWORK_INTELLIGENCE,
    PAGE_SECURITY_ALERTS,
    PAGE_SECURITY_OVERVIEW,
    PAGE_TRAFFIC_ANALYSIS,
)
from dashboard.views.traffic_analysis import _stage_csv_dataframe
from src.data_loader import PRIMARY_FEATURE_COLUMNS


def _get_button(at: AppTest, key: str):
    for b in at.button:
        if b.key == key:
            return b
    raise AssertionError(f"Button with key '{key}' not found. Available: {[b.key for b in at.button]}")


def _get_radio(at: AppTest, key: str):
    for r in at.radio:
        if r.key == key:
            return r
    raise AssertionError(f"Radio with key '{key}' not found. Available: {[r.key for r in at.radio]}")


def _get_selectbox(at: AppTest, key: str):
    for s in at.selectbox:
        if s.key == key:
            return s
    raise AssertionError(f"Selectbox with key '{key}' not found. Available: {[s.key for s in at.selectbox]}")


class TestCandidateH9BenchmarkHelpers:
    """Verify exact Candidate H9 numbers and dark SOC comparative figures."""

    def test_executive_comparison_table_values(self):
        df = get_h9_executive_comparison_table()
        assert len(df) == 3
        text = df.to_string()
        assert "22.88% legacy calibration" in text
        assert "55.49%" in text
        assert "0.9497%" in text
        assert "0.9678%" in text
        assert "149,116 flows/s" in text
        assert "61,118 flows/s" in text

    def test_h9_multi_budget_and_figures(self):
        mb_df = get_h9_multi_budget_summary()
        assert len(mb_df) == 4
        assert mb_df.iloc[0]["Candidate H9 Detection (%)"] == pytest.approx(55.49, abs=0.02)

        fig1 = render_h9_aggregate_detection_figure(mb_df)
        assert isinstance(fig1, plt.Figure)
        plt.close(fig1)

        fig2 = render_h9_fpr_comparison_figure()
        assert isinstance(fig2, plt.Figure)
        plt.close(fig2)

        h9_sum = get_candidate_h9_benchmark_summary()
        assert h9_sum["status"] == "loaded"
        fig3 = render_h9_comparison_figure(h9_sum["family_df"])
        assert isinstance(fig3, plt.Figure)
        plt.close(fig3)

        fig4 = render_h9_latency_comparison_figure()
        assert isinstance(fig4, plt.Figure)
        plt.close(fig4)


class TestTrafficValidationEdgeCases:
    """Verify user-friendly CSV validation without tracebacks."""

    def test_rejects_empty_dataframe(self):
        ok, err = _stage_csv_dataframe(pd.DataFrame(), "empty.csv", "empty_0")
        assert ok is False
        assert err is not None and "no data rows" in err.lower()

    def test_rejects_missing_features(self):
        df_bad = pd.DataFrame({"Flow Duration": [10.0], "Total Fwd Packets": [1.0]})
        ok, err = _stage_csv_dataframe(df_bad, "missing.csv", "missing_1")
        assert ok is False
        assert err is not None and "Missing 74 required feature" in err

    def test_rejects_all_invalid_non_numeric_feature_column(self):
        data = {col: [1.0, 2.0] for col in PRIMARY_FEATURE_COLUMNS}
        data["Flow Duration"] = ["bad_str", "invalid_val"]
        df_corrupt = pd.DataFrame(data)
        ok, err = _stage_csv_dataframe(df_corrupt, "corrupt.csv", "corrupt_1")
        assert ok is False
        assert err is not None and "Invalid feature values" in err


class TestDashboardEndToEndAppTest:
    """Full Streamlit AppTest verification across all six pages and workflows."""

    def test_startup_and_all_six_pages_empty_state(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        assert not at.exception

        nav = _get_radio(at, "nav_page")
        assert tuple(nav.options) == NAV_PAGES
        assert len(NAV_PAGES) == 6

        for page in NAV_PAGES:
            nav = _get_radio(at, "nav_page")
            nav.set_value(page)
            at.run(timeout=30)
            assert not at.exception, f"Exception on page {page}: {at.exception}"

    def test_full_six_page_workflow_with_sample_data_and_persistence(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        assert not at.exception

        # 1. Navigate to Traffic Analysis and load 50-flow sample
        _get_radio(at, "nav_page").set_value(PAGE_TRAFFIC_ANALYSIS)
        at.run(timeout=30)
        assert not at.exception

        _get_button(at, "btn_load_sample").click()
        at.run(timeout=30)
        assert not at.exception
        assert at.session_state["staged_dataset"] is not None
        assert at.session_state["staged_dataset"]["dataset_info"]["record_count"] == 50

        # 2. Run Dual-Engine Analysis
        _get_button(at, "btn_run_analysis").click()
        at.run(timeout=30)
        assert not at.exception
        assert at.session_state["active_analysis"] is not None
        assert len(at.session_state["active_analysis"]["results_df"]) == 50
        assert at.session_state["alert_store"].total_alerts > 0
        assert at.session_state["source_tracker"].total_flows_ingested == 50

        # Verify download button exists for CSV export on Traffic Analysis
        assert len(at.get("download_button")) >= 1

        # 3. Verify Security Overview populates from active analysis
        _get_radio(at, "nav_page").set_value(PAGE_SECURITY_OVERVIEW)
        at.run(timeout=30)
        assert not at.exception
        assert at.session_state["active_analysis"] is not None

        # 4. Verify AI Detection & Explainability (DT rules + SHAP + IF + disagreement)
        _get_radio(at, "nav_page").set_value(PAGE_AI_EXPLAINABILITY)
        at.run(timeout=30)
        assert not at.exception
        _get_button(at, "btn_explain_flow").click()
        at.run(timeout=30)
        assert not at.exception
        expl = at.session_state["active_flow_explanation"]
        assert expl is not None
        assert "decision_tree_rule_extraction" in expl
        assert "decision_tree_plain_language_shap" in expl
        assert "isolation_forest_path_deviation_profile" in expl

        # 5. Navigate away and back to confirm explanation & analysis persist in session state
        _get_radio(at, "nav_page").set_value(PAGE_NETWORK_INTELLIGENCE)
        at.run(timeout=30)
        assert not at.exception
        assert at.session_state["active_analysis"] is not None
        assert at.session_state["active_flow_explanation"] is not None
        assert len(at.get("download_button")) >= 1  # Source attribution CSV export

        # 6. Verify Security Alerts lifecycle transition & export
        _get_radio(at, "nav_page").set_value(PAGE_SECURITY_ALERTS)
        at.run(timeout=30)
        assert not at.exception
        target_id = _get_selectbox(at, "al_selected_id").value
        _get_selectbox(at, "al_new_status").set_value("Investigating")
        _get_button(at, "al_btn_update").click()
        at.run(timeout=30)
        assert not at.exception
        alerts_df = at.session_state["alert_store"].get_alerts_df()
        updated_row = alerts_df[alerts_df["Alert ID"] == target_id].iloc[0]
        assert updated_row["Analyst Status"] == "Investigating"
        assert len(at.session_state["alert_history"]) >= 1
        assert len(at.get("download_button")) >= 1  # Alert ledger CSV export

        # 7. Verify Model Performance & Candidate H9 display + Technical Docs toggle
        _get_radio(at, "nav_page").set_value(PAGE_MODEL_PERFORMANCE)
        at.run(timeout=30)
        assert not at.exception

        # Toggle Technical Settings & Docs
        for t in at.toggle:
            if t.key == "show_tech_docs":
                t.set_value(True)
        at.run(timeout=30)
        assert not at.exception
        assert at.session_state["show_tech_docs"] is True
        # Ensure active analysis still persisted through all navigation & toggles
        assert len(at.session_state["active_analysis"]["results_df"]) == 50
