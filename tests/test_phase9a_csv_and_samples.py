"""Phase 9A Prompt 01 tests: UTF-8/cp1252 CSV ingestion, partial coercion diagnostics, and sample data."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.inference import (
    analyze_numeric_coercion,
    load_all_dashboard_artifacts,
    read_csv_with_encoding_fallback,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)
from dashboard.views.common import (
    PAGE_TRAFFIC_ANALYSIS,
    SAMPLE_76_PATH,
    SAMPLE_FLOWS_PATH,
    load_and_run_sample_76_batch,
)
from dashboard.views.traffic_analysis import _stage_csv_dataframe
from src.data_loader import PRIMARY_FEATURE_COLUMNS


# ---------------------------------------------------------------------------
# 1. Encoding compatibility (UTF-8 strict + cp1252 fallback)
# ---------------------------------------------------------------------------


def test_read_csv_with_encoding_fallback_utf8() -> None:
    """Valid UTF-8 CSV bytes should decode cleanly with encoding_used == 'utf-8'."""
    df_base = pd.read_csv(SAMPLE_76_PATH).head(3).copy()
    df_base["Label"] = ["Normal", "Web Attack \u2013 Brute Force", "Web Attack \u2013 XSS"]
    raw_bytes = df_base.to_csv(index=False).encode("utf-8")

    df_out, enc = read_csv_with_encoding_fallback(raw_bytes)
    assert enc == "utf-8"
    assert len(df_out) == 3
    assert df_out["Label"].iloc[1] == "Web Attack \u2013 Brute Force"


def test_read_csv_with_encoding_fallback_cp1252_preserves_bytes() -> None:
    """Windows-1252 bytes (including 0x96 en-dash) must retry cp1252 without replacement loss."""
    df_base = pd.read_csv(SAMPLE_76_PATH).head(3).copy()
    df_base["Label"] = ["Normal", "Web Attack \x96 Brute Force", "Web Attack \x96 XSS"]
    # Encode strictly as Windows-1252 bytes: 0x96 in cp1252 is en-dash (U+2013), invalid in UTF-8
    csv_text = df_base.to_csv(index=False).replace("\x96", "\u2013")
    cp1252_bytes = csv_text.encode("cp1252")

    with pytest.raises(UnicodeDecodeError):
        cp1252_bytes.decode("utf-8")

    df_out, enc = read_csv_with_encoding_fallback(cp1252_bytes)
    assert enc == "cp1252"
    assert len(df_out) == 3
    assert df_out["Label"].iloc[1] == "Web Attack \u2013 Brute Force"
    assert "\ufffd" not in df_out["Label"].iloc[1]


def test_read_csv_with_encoding_fallback_rejects_invalid_bytes() -> None:
    """Arbitrary byte sequences invalid under both UTF-8 and cp1252 must raise UnicodeDecodeError."""
    # Byte 0x81 is undefined in cp1252 and invalid as a standalone byte in UTF-8
    bad_bytes = b"col1,col2\n\x81bad,123\n"
    with pytest.raises(UnicodeDecodeError):
        read_csv_with_encoding_fallback(bad_bytes)


# ---------------------------------------------------------------------------
# 2. Partial numeric-conversion diagnostics
# ---------------------------------------------------------------------------


def test_analyze_numeric_coercion_distinguishes_partial_from_nans_and_metadata() -> None:
    """Partial string corruption must be separated from original NaNs and non-feature text."""
    df_raw = pd.read_csv(SAMPLE_FLOWS_PATH).head(6).copy()
    col_a = PRIMARY_FEATURE_COLUMNS[0]
    col_b = PRIMARY_FEATURE_COLUMNS[1]
    col_c = PRIMARY_FEATURE_COLUMNS[2]

    df_raw[col_a] = df_raw[col_a].astype(object)
    df_raw.loc[0, col_a] = "corrupt_text"
    df_raw.loc[1, col_a] = "not_a_number"

    df_raw[col_b] = df_raw[col_b].astype(float)
    df_raw.loc[0, col_b] = np.nan

    df_raw[col_c] = df_raw[col_c].astype(object)
    df_raw.loc[0, col_c] = "123.5"  # Valid numeric string should NOT count as coerced invalid

    # Metadata/Label text strings must never trigger feature numeric coercion warnings
    df_raw["Label"] = "Custom Text Label"

    X_df, _, _ = validate_and_prepare_uploaded_data(df_raw)
    report = analyze_numeric_coercion(df_raw, X_df=X_df)

    assert report["partially_invalid_columns"] == [col_a]
    assert report["all_invalid_columns"] == []
    assert report["coerced_invalid_count"] == 2
    assert report["original_missing_count"] == 1
    assert report["partial_coercion_details"][col_a] == {
        "invalid_count": 2,
        "original_missing_count": 0,
        "valid_count": 4,
    }


def test_partial_coercion_does_not_alter_predictions_relative_to_nan() -> None:
    """Coerced strings must behave identically to NaN imputation during dual-engine inference."""
    artifacts = load_all_dashboard_artifacts()
    df_str = pd.read_csv(SAMPLE_76_PATH).head(5).copy()
    df_nan = df_str.copy()

    col = PRIMARY_FEATURE_COLUMNS[5]
    df_str[col] = df_str[col].astype(object)
    df_str.loc[2, col] = "INVALID"
    df_nan.loc[2, col] = np.nan

    X_str, m_str, gt_str = validate_and_prepare_uploaded_data(df_str)
    X_nan, m_nan, gt_nan = validate_and_prepare_uploaded_data(df_nan)

    res_str = run_dashboard_inference(
        X_str,
        artifacts["preprocessor"]["artifact"],
        artifacts["decision_tree"]["artifact"],
        artifacts["isolation_forest"]["artifact"],
        m_str,
        gt_str,
    )
    res_nan = run_dashboard_inference(
        X_nan,
        artifacts["preprocessor"]["artifact"],
        artifacts["decision_tree"]["artifact"],
        artifacts["isolation_forest"]["artifact"],
        m_nan,
        gt_nan,
    )
    pd.testing.assert_frame_equal(res_str, res_nan)


def test_staging_still_rejects_all_invalid_feature_column(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 100%-invalid feature column must still be rejected during upload staging."""
    import streamlit as st

    fake_state: dict = {}
    monkeypatch.setattr(st, "session_state", fake_state)

    df_bad = pd.read_csv(SAMPLE_76_PATH).head(4).copy()
    df_bad[PRIMARY_FEATURE_COLUMNS[0]] = "bad_value"
    ok, err = _stage_csv_dataframe(df_bad, "all_invalid.csv", "test_id_1")
    assert ok is False
    assert err is not None
    assert "no valid numeric values" in err
    assert fake_state["staged_dataset"] is None


def test_staging_accepts_partial_coercion_and_records_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Partial numeric coercion should stage cleanly and populate diagnostic counters."""
    import streamlit as st

    fake_state: dict = {}
    monkeypatch.setattr(st, "session_state", fake_state)

    df_partial = pd.read_csv(SAMPLE_76_PATH).head(4).copy()
    target_col = PRIMARY_FEATURE_COLUMNS[3]
    df_partial[target_col] = df_partial[target_col].astype(object)
    df_partial.loc[1, target_col] = "bad_value"

    ok, err = _stage_csv_dataframe(df_partial, "partial.csv", "test_id_2", encoding_used="cp1252")
    assert ok is True
    assert err is None
    info = fake_state["staged_dataset"]["dataset_info"]
    assert info["encoding_used"] == "cp1252"
    assert info["coerced_invalid_count"] == 1
    assert info["partially_invalid_columns"] == [target_col]


# ---------------------------------------------------------------------------
# 3. Enriched sample_flows.csv & 76-feature sample helper coverage
# ---------------------------------------------------------------------------


def test_sample_flows_covers_all_known_and_heldout_attack_families() -> None:
    """dashboard/sample_flows.csv must cover all 5 Dataset A classes and all 9 Dataset C families."""
    df_sample = pd.read_csv(SAMPLE_FLOWS_PATH)
    assert df_sample.shape == (50, 84)

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_sample)
    assert len(X_df) == 50
    assert list(X_df.columns) == list(PRIMARY_FEATURE_COLUMNS)
    assert gt is not None

    expected_labels = {
        "Normal",
        "DDoS",
        "Port Scan",
        "Botnet",
        "Brute Force",
        "DoS Hulk",
        "Heartbleed",
        "DoS slowloris",
        "Infiltration",
        "DoS GoldenEye",
        "DoS Slowhttptest",
        "Web Attack - Brute Force",
        "Web Attack - XSS",
        "Web Attack - Sql Injection",
    }
    present_labels = set(gt.unique().tolist())
    assert expected_labels.issubset(present_labels)


def test_load_and_run_sample_76_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    """One-click helper for dashboard/sample_76features_only.csv must run clean inference."""
    import streamlit as st
    from dashboard.views.common import init_session_state

    fake_state: dict = {}
    monkeypatch.setattr(st, "session_state", fake_state)
    init_session_state()

    artifacts = load_all_dashboard_artifacts()
    payload = load_and_run_sample_76_batch(artifacts)
    assert payload is not None
    assert len(payload["results_df"]) == 20
    assert payload["dataset_info"]["feature_count"] == 76
    assert payload["dataset_info"]["metadata_columns_count"] == 0
    assert payload["dataset_info"]["ground_truth_present"] is False
    assert payload["dataset_info"]["detected_schema"] == "76-Feature Baseline Schema"


# ---------------------------------------------------------------------------
# 4. End-to-End Streamlit AppTest UI verification
# ---------------------------------------------------------------------------


def _open_traffic_analysis() -> AppTest:
    app_path = str(Path("dashboard/app.py").resolve())
    at = AppTest.from_file(app_path, default_timeout=60)
    at.run()
    at.radio("nav_page").set_value(PAGE_TRAFFIC_ANALYSIS).run()
    return at


def test_ui_one_click_76_feature_sample_button_stages_and_analyzes() -> None:
    """Clicking 'Load 20-Flow (76-Feature) Sample' must stage and analyze 20 flows cleanly."""
    at = _open_traffic_analysis()
    btn_76 = [b for b in at.button if b.key == "btn_load_sample_76"]
    assert len(btn_76) == 1

    btn_76[0].click().run()
    assert not at.exception
    staged = at.session_state["staged_dataset"]
    assert staged is not None
    assert staged["source_name"] == "dashboard/sample_76features_only.csv"
    assert staged["dataset_info"]["record_count"] == 20
    assert staged["dataset_info"]["metadata_columns_count"] == 0

    run_btn = [b for b in at.button if b.key == "btn_run_analysis"]
    assert len(run_btn) == 1
    run_btn[0].click().run()
    assert not at.exception
    active = at.session_state["active_analysis"]
    assert active is not None
    assert len(active["results_df"]) == 20


def test_ui_one_click_sample_50_and_76_respect_f1_active_preservation() -> None:
    """Loading sample_76 after active 50-flow analysis must stage 76-sample without overwriting active_analysis."""
    at = _open_traffic_analysis()
    [b for b in at.button if b.key == "btn_load_sample"][0].click().run()
    [b for b in at.button if b.key == "btn_run_analysis"][0].click().run()
    assert len(at.session_state["active_analysis"]["results_df"]) == 50

    [b for b in at.button if b.key == "btn_load_sample_76"][0].click().run()
    assert not at.exception
    assert at.session_state["staged_dataset"]["source_name"] == "dashboard/sample_76features_only.csv"
    # Active 50-flow analysis remains intact until Run Analysis is clicked
    assert len(at.session_state["active_analysis"]["results_df"]) == 50


def test_ui_renders_cp1252_and_partial_coercion_notices() -> None:
    """Page 2 must display clear info/warning banners when cp1252 fallback or partial coercion occurs."""
    at = _open_traffic_analysis()
    df_partial = pd.read_csv(SAMPLE_76_PATH).head(4).copy()
    col = PRIMARY_FEATURE_COLUMNS[4]
    df_partial[col] = df_partial[col].astype(object)
    df_partial.loc[1, col] = "corrupt_entry"

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_partial)
    from dashboard.views.common import inspect_prepared_dataset

    info = inspect_prepared_dataset(
        df_raw=df_partial,
        X_df=X_df,
        meta_df=meta_df,
        ground_truth=gt,
        source_name="cp1252_partial.csv",
        file_id="ui_notice_test",
        encoding_used="cp1252",
    )
    at.session_state["staged_dataset"] = {
        "X_df": X_df,
        "meta_df": meta_df,
        "ground_truth": gt,
        "source_name": "cp1252_partial.csv",
        "file_id": "ui_notice_test",
        "dataset_info": info,
    }
    at.run()
    assert not at.exception
    info_msgs = [elem.value for elem in at.info]
    warn_msgs = [elem.value for elem in at.warning]
    assert any("cp1252" in m for m in info_msgs)
    assert any("Partial numeric-conversion warning" in m and col in m for m in warn_msgs)

