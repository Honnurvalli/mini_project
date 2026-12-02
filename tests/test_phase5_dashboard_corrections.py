"""Phase 5 Prompt 02 Regression Tests for Controlled Dashboard Corrections."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
from streamlit.testing.v1 import AppTest

from dashboard.views.common import (
    PAGE_SECURITY_ALERTS,
    PAGE_TRAFFIC_ANALYSIS,
)

APP_PATH = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
SAMPLE_CSV = Path(__file__).resolve().parent.parent / "dashboard" / "sample_flows.csv"


def _goto_page(at: AppTest, page_name: str) -> None:
    for r in at.radio:
        if r.key == "nav_page":
            r.set_value(page_name)
    at.run(timeout=30)


def _upload_csv(at: AppTest, filename: str, raw_bytes: bytes) -> None:
    fu = [f for f in at.file_uploader if f.key == "traffic_csv_uploader"][0]
    fu.set_value((filename, raw_bytes, "text/csv"))
    at.run(timeout=30)


def _button_keys(at: AppTest) -> set[str]:
    return {b.key for b in at.button if b.key}


class TestM1StaleStagedDatasetResolution:
    """Verify staged_dataset is cleared when a subsequent CSV upload fails validation."""

    def test_valid_csv_then_invalid_missing_columns_csv(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        valid_bytes = SAMPLE_CSV.read_bytes()
        _upload_csv(at, "valid.csv", valid_bytes)
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"] is not None
        assert "btn_run_analysis" in _button_keys(at)

        df_bad = pd.read_csv(SAMPLE_CSV).drop(columns=["Flow Duration", "Total Fwd Packets"])
        _upload_csv(at, "invalid_missing.csv", df_bad.to_csv(index=False).encode("utf-8"))
        assert not at.exception
        assert len(at.error) == 1
        assert "Missing 2 required feature" in at.error[0].value
        assert at.session_state["staged_dataset"] is None
        assert "btn_run_analysis" not in _button_keys(at)

    def test_valid_csv_then_empty_csv(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        _upload_csv(at, "valid.csv", SAMPLE_CSV.read_bytes())
        assert at.session_state["staged_dataset"] is not None

        # 0-byte empty CSV
        _upload_csv(at, "empty_0.csv", b"")
        assert not at.exception
        assert len(at.error) == 1
        assert "Empty file" in at.error[0].value
        assert at.session_state["staged_dataset"] is None
        assert "btn_run_analysis" not in _button_keys(at)

        # Header-only empty CSV after re-staging valid CSV
        _upload_csv(at, "valid2.csv", SAMPLE_CSV.read_bytes())
        assert at.session_state["staged_dataset"] is not None
        header_only = (",".join(pd.read_csv(SAMPLE_CSV).columns) + "\n").encode("utf-8")
        _upload_csv(at, "header_only.csv", header_only)
        assert not at.exception
        assert len(at.error) == 1
        assert "no data rows" in at.error[0].value
        assert at.session_state["staged_dataset"] is None
        assert "btn_run_analysis" not in _button_keys(at)

    def test_valid_csv_then_malformed_csv(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        _upload_csv(at, "valid.csv", SAMPLE_CSV.read_bytes())
        assert at.session_state["staged_dataset"] is not None

        _upload_csv(at, "malformed.csv", b"col1,col2,col3\n1,2\n3,4,5,6\n")
        assert not at.exception
        assert len(at.error) == 1
        assert "Malformed CSV file" in at.error[0].value
        assert at.session_state["staged_dataset"] is None
        assert "btn_run_analysis" not in _button_keys(at)

    def test_invalid_upload_followed_by_valid_csv_recovers_cleanly(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        _upload_csv(at, "empty.csv", b"")
        assert len(at.error) == 1
        assert at.session_state["staged_dataset"] is None

        _upload_csv(at, "recovered_valid.csv", SAMPLE_CSV.read_bytes())
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"] is not None
        assert at.session_state["staged_dataset"]["source_name"] == "recovered_valid.csv"
        assert "btn_run_analysis" in _button_keys(at)

        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=30)
        assert not at.exception
        assert len(at.session_state["active_analysis"]["results_df"]) == 50


class TestM2NoDeprecatedUseContainerWidth:
    """Ensure deprecated use_container_width parameter is removed from dashboard modules."""

    def test_no_use_container_width_in_dashboard_source(self):
        dash_dir = Path(__file__).resolve().parent.parent / "dashboard"
        matches = []
        for py_file in dash_dir.rglob("*.py"):
            txt = py_file.read_text(encoding="utf-8")
            if "use_container_width" in txt:
                matches.append(str(py_file))
        assert matches == [], f"Found deprecated use_container_width in: {matches}"


class TestL3BulkAlertHistoryPriorStatus:
    """Verify bulk triage updates log each alert's actual prior status."""

    def test_bulk_update_logs_actual_from_status(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        [b for b in at.button if b.key == "btn_load_sample"][0].click()
        at.run(timeout=30)
        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=30)

        _goto_page(at, PAGE_SECURITY_ALERTS)

        # Transition first alert to Investigating
        first_id = [s for s in at.selectbox if s.key == "al_selected_id"][0].value
        [s for s in at.selectbox if s.key == "al_new_status"][0].set_value("Investigating")
        [b for b in at.button if b.key == "al_btn_update"][0].click()
        at.run(timeout=30)

        # Bulk update all alerts to Confirmed Threat
        [s for s in at.selectbox if s.key == "al_bulk_status"][0].set_value("Confirmed Threat")
        [b for b in at.button if b.key == "al_btn_bulk"][0].click()
        at.run(timeout=30)

        history = at.session_state["alert_history"]
        bulk_entries = [h for h in history if h["notes"] == "Bulk triage update"]
        assert len(bulk_entries) == at.session_state["alert_store"].total_alerts
        assert all(h["from_status"] != "Filtered" for h in bulk_entries)

        first_bulk = [h for h in bulk_entries if h["alert_id"] == first_id][0]
        assert first_bulk["from_status"] == "Investigating"
        assert first_bulk["to_status"] == "Confirmed Threat"
        other_bulk = [h for h in bulk_entries if h["alert_id"] != first_id][0]
        assert other_bulk["from_status"] == "New"
        assert other_bulk["to_status"] == "Confirmed Threat"


class TestF1UploaderVsSampleInteraction:
    """Verify F-1 fix: unchanged uploader state does not override 50-flow sample staging/analysis."""

    def test_invalid_csv_then_load_sample_then_run_analysis(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        # Step 1: Upload invalid CSV
        _upload_csv(at, "bad.csv", b"")
        assert not at.exception
        assert len(at.error) == 1
        assert "Empty file" in at.error[0].value
        assert at.session_state["staged_dataset"] is None

        # Step 2: Click Load 50-Flow Sample while bad.csv remains in uploader
        [b for b in at.button if b.key == "btn_load_sample"][0].click()
        at.run(timeout=30)
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"] is not None
        assert at.session_state["staged_dataset"]["file_id"] == "preloaded_sample_50"
        assert "btn_run_analysis" in _button_keys(at)

        # Step 3: Click Run Dual-Engine Analysis
        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=60)
        assert not at.exception
        assert not at.error
        active = at.session_state["active_analysis"]
        assert active is not None
        assert at.session_state["active_file_id"] == "preloaded_sample_50"
        assert len(active["results_df"]) == 50

    def test_valid_csv_then_load_sample_then_run_analysis(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        # Upload a 10-row valid CSV slice first
        df_10 = pd.read_csv(SAMPLE_CSV).head(10)
        _upload_csv(at, "valid_10.csv", df_10.to_csv(index=False).encode("utf-8"))
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"]["X_df"].shape[0] == 10

        # Override with 50-flow sample
        [b for b in at.button if b.key == "btn_load_sample"][0].click()
        at.run(timeout=30)
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"]["file_id"] == "preloaded_sample_50"
        assert at.session_state["staged_dataset"]["X_df"].shape[0] == 50

        # Run analysis and verify sample (50 rows) runs rather than reverting to valid_10.csv
        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=60)
        assert not at.exception
        assert not at.error
        active = at.session_state["active_analysis"]
        assert active is not None
        assert at.session_state["active_file_id"] == "preloaded_sample_50"
        assert len(active["results_df"]) == 50

    def test_invalid_csv_then_new_invalid_csv(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        _upload_csv(at, "bad_empty.csv", b"")
        assert not at.exception
        assert len(at.error) == 1
        assert "Empty file" in at.error[0].value
        assert at.session_state["staged_dataset"] is None

        df_bad = pd.read_csv(SAMPLE_CSV).drop(columns=["Flow Duration", "Total Fwd Packets"])
        _upload_csv(at, "bad_missing.csv", df_bad.to_csv(index=False).encode("utf-8"))
        assert not at.exception
        assert len(at.error) == 1
        assert "Missing 2 required feature" in at.error[0].value
        assert at.session_state["staged_dataset"] is None

    def test_invalid_csv_then_new_valid_csv(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        df_bad = pd.read_csv(SAMPLE_CSV).drop(columns=["Flow Duration"])
        _upload_csv(at, "bad_missing_one.csv", df_bad.to_csv(index=False).encode("utf-8"))
        assert not at.exception
        assert len(at.error) == 1
        assert at.session_state["staged_dataset"] is None

        _upload_csv(at, "valid_recovery.csv", SAMPLE_CSV.read_bytes())
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"] is not None
        assert "btn_run_analysis" in _button_keys(at)

        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=60)
        assert not at.exception
        assert not at.error
        assert len(at.session_state["active_analysis"]["results_df"]) == 50

    def test_normal_sample_loading_without_upload(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        _goto_page(at, PAGE_TRAFFIC_ANALYSIS)

        [b for b in at.button if b.key == "btn_load_sample"][0].click()
        at.run(timeout=30)
        assert not at.exception
        assert not at.error
        assert at.session_state["staged_dataset"]["file_id"] == "preloaded_sample_50"

        [b for b in at.button if b.key == "btn_run_analysis"][0].click()
        at.run(timeout=60)
        assert not at.exception
        assert not at.error
        assert at.session_state["active_file_id"] == "preloaded_sample_50"
        assert len(at.session_state["active_analysis"]["results_df"]) == 50

