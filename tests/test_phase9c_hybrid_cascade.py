"""Phase 9C Prompt 02 tests: Controlled opt-in Hybrid Cascade (DT -> HGBC g0.5) & dual-stage XAI."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.alerts import AlertStore
from dashboard.explainability import (
    explain_flow_multiperspective,
    render_local_attribution_figure,
)
from dashboard.inference import (
    CASCADE_ROUTING_THRESHOLD,
    ENGINE_MODE_CASCADE,
    ENGINE_MODE_DT,
    EXPECTED_DT_SHA256,
    EXPECTED_HGBC_G05_SHA256,
    compute_dashboard_summary_metrics,
    compute_file_sha256,
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
    validate_hgbc_cascade_artifact,
)
from dashboard.risk_scoring import SEVERITY_LEVELS, compute_flow_risk
from dashboard.source_analysis import SourceTracker, get_source_flow_drilldown
from dashboard.topology import build_sankey_topology_data, render_sankey_topology_figure
from dashboard.views.common import (
    MODE_LABEL_CASCADE,
    MODE_LABEL_STANDARD,
    PAGE_AI_EXPLAINABILITY,
    PAGE_SECURITY_OVERVIEW,
    PAGE_TRAFFIC_ANALYSIS,
    SAMPLE_76_PATH,
    SAMPLE_FLOWS_PATH,
)
from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.explainability_services import explain_cascade_flow_comprehensive
from src.model_training import TARGET_CLASSES
from src.preprocessing import sanitize_infinities
from src.shap_explainability import (
    create_hgbc_raw_tree_explainer,
    generate_hgbc_raw_shap_explanation,
)


APP_PATH = Path("dashboard/app.py").resolve()


@pytest.fixture(scope="module")
def all_artifacts():
    """Load real dashboard artifacts including verified Stage-2 HGBC model."""
    arts = load_all_dashboard_artifacts(models_dir=Path("models"), shap_dir=Path("results/shap"))
    assert arts["decision_tree"]["status"] == "loaded"
    assert arts["isolation_forest"]["status"] == "loaded"
    assert arts["preprocessor"]["status"] == "loaded"
    assert arts["shap_explainer"]["status"] == "loaded"
    assert arts["hgbc_cascade"]["status"] == "loaded"
    return arts


@pytest.fixture(scope="module")
def sample_batch():
    """Prepare the 50-flow preloaded sample dataset."""
    df_raw = pd.read_csv(SAMPLE_FLOWS_PATH)
    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_raw)
    return df_raw, X_df, meta_df, gt


def _imputed_row(all_artifacts, X_df: pd.DataFrame, row_idx: int) -> np.ndarray:
    imp = all_artifacts["preprocessor"]["artifact"]["imputer"]
    clean = sanitize_infinities(X_df.iloc[[row_idx]])
    out = imp.transform(clean)
    arr = out.to_numpy() if hasattr(out, "to_numpy") else out
    return np.ascontiguousarray(arr, dtype=np.float32)


# ---------------------------------------------------------------------------
# 1–7. Default Mode, HGBC Class Mapping, Routing Threshold & Alignment
# ---------------------------------------------------------------------------


def test_standard_mode_remains_default_and_unchanged(all_artifacts, sample_batch):
    """Tests 1 & 2: Standard DT mode is default and produces exact DT predictions."""
    _, X_df, meta_df, gt = sample_batch
    prep = all_artifacts["preprocessor"]["artifact"]
    dt = all_artifacts["decision_tree"]["artifact"]
    iso = all_artifacts["isolation_forest"]["artifact"]

    res_default = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep,
        dt_artifact=dt,
        iso_artifact=iso,
        metadata_df=meta_df,
        ground_truth=gt,
    )
    res_explicit_std = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep,
        dt_artifact=dt,
        iso_artifact=iso,
        metadata_df=meta_df,
        ground_truth=gt,
        use_cascade=False,
    )
    pd.testing.assert_frame_equal(res_default, res_explicit_std)
    assert "Stage 2 Routed" not in res_default.columns
    assert "Classification Mode" not in res_default.columns

    # Direct DT verification
    imp_arr = np.vstack([_imputed_row(all_artifacts, X_df, i) for i in range(len(X_df))])
    direct_preds = [str(p) for p in dt["model"].predict(imp_arr)]
    assert list(res_default["Supervised Prediction"]) == direct_preds


def test_hgbc_integer_index_to_label_decoding_and_validation(all_artifacts):
    """Test 3: HGBC integer classes [0..4] decode strictly via artifact['target_classes']."""
    hg_art = all_artifacts["hgbc_cascade"]["artifact"]
    model, t_classes = validate_hgbc_cascade_artifact(hg_art)
    assert list(model.classes_) == [0, 1, 2, 3, 4]
    assert t_classes == ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"]
    assert t_classes != list(all_artifacts["decision_tree"]["artifact"]["model"].classes_)

    # Confirm artifact SHA-256 matches locked Phase 8B evidence
    assert compute_file_sha256(Path("models/decision_tree.joblib")) == EXPECTED_DT_SHA256
    assert compute_file_sha256(Path("models/experiments/hgbc_regdeep_g0.5.joblib")) == EXPECTED_HGBC_G05_SHA256


def test_routing_threshold_boundary_and_non_routed_vs_routed_behavior(all_artifacts, sample_batch):
    """Tests 4, 5 & 6: Exact max_prob < 1.0 - 1e-12 routing boundary and label decoding."""
    _, X_df, meta_df, gt = sample_batch
    prep = all_artifacts["preprocessor"]["artifact"]
    dt = all_artifacts["decision_tree"]["artifact"]
    iso = all_artifacts["isolation_forest"]["artifact"]
    hg = all_artifacts["hgbc_cascade"]["artifact"]

    # Boundary test with mock DT probabilities around 1.0 - 1e-12
    X_small = X_df.iloc[:3].copy()

    class _MockDT:
        classes_ = np.array(["Botnet", "Brute Force", "DDoS", "Normal", "Port Scan"])

        def predict(self, X):
            return np.array(["Normal", "Normal", "Normal"])

        def predict_proba(self, X):
            # Row 0: 1.0 (not routed)
            # Row 1: 1.0 - 1e-13 (>= 1.0 - 1e-12 -> not routed)
            # Row 2: 1.0 - 1e-11 (< 1.0 - 1e-12 -> routed!)
            return np.array([
                [0.0, 0.0, 0.0, 1.0, 0.0],
                [1e-13, 0.0, 0.0, 1.0 - 1e-13, 0.0],
                [1e-11, 0.0, 0.0, 1.0 - 1e-11, 0.0],
            ])

    class _MockHGBC:
        classes_ = np.array([0, 1, 2, 3, 4])

        def predict(self, X):
            # Integer 4 maps to 'Botnet' via target_classes (NOT 'Port Scan')
            return np.array([4] * len(X))

        def predict_proba(self, X):
            probs = np.zeros((len(X), 5))
            probs[:, 4] = 0.91
            probs[:, 0] = 0.09
            return probs

        def decision_function(self, X):
            return np.zeros((len(X), 5))

    mock_hg_art = {
        "model": _MockHGBC(),
        "target_classes": ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"],
        "feature_names": list(PRIMARY_FEATURE_COLUMNS),
    }

    res_boundary = run_dashboard_inference(
        X_df=X_small,
        preprocessor_artifact=prep,
        dt_artifact={"model": _MockDT()},
        iso_artifact=iso,
        hgbc_artifact=mock_hg_art,
        use_cascade=True,
        routing_threshold=CASCADE_ROUTING_THRESHOLD,
    )
    assert list(res_boundary["Stage 2 Routed"]) == [False, False, True]
    assert list(res_boundary["Supervised Decision Stage"]) == [
        "Stage 1: Decision Tree",
        "Stage 1: Decision Tree",
        "Stage 2: HGBC (g0.5)",
    ]
    assert list(res_boundary["Supervised Prediction"]) == ["Normal", "Normal", "Botnet"]
    assert res_boundary.loc[2, "Confidence_Value"] == pytest.approx(0.91)
    assert res_boundary.loc[2, "Decision Tree Prediction"] == "Normal"

    # Real 50-flow sample routing check
    res_std = run_dashboard_inference(X_df, prep, dt, iso, meta_df, gt, use_cascade=False)
    res_cas = run_dashboard_inference(
        X_df, prep, dt, iso, meta_df, gt, hgbc_artifact=hg, use_cascade=True
    )
    expected_routed = [18, 21, 27, 31, 32, 34, 35, 36, 37, 38, 39]
    routed_indices = res_cas.index[res_cas["Stage 2 Routed"]].tolist()
    assert routed_indices == expected_routed

    non_routed_mask = ~res_cas["Stage 2 Routed"]
    assert (res_cas.loc[non_routed_mask, "Supervised Prediction"] == res_std.loc[non_routed_mask, "Supervised Prediction"]).all()
    assert np.allclose(res_cas.loc[non_routed_mask, "Confidence_Value"], res_std.loc[non_routed_mask, "Confidence_Value"])


def test_mixed_batch_row_order_and_batch_size_invariance(all_artifacts, sample_batch):
    """Test 7: Mixed routed/non-routed batches preserve exact row order and batch-size invariance."""
    _, X_df, meta_df, gt = sample_batch
    prep = all_artifacts["preprocessor"]["artifact"]
    dt = all_artifacts["decision_tree"]["artifact"]
    iso = all_artifacts["isolation_forest"]["artifact"]
    hg = all_artifacts["hgbc_cascade"]["artifact"]

    res_b7 = run_dashboard_inference(
        X_df, prep, dt, iso, meta_df, gt, batch_size=7, hgbc_artifact=hg, use_cascade=True
    )
    res_b50 = run_dashboard_inference(
        X_df, prep, dt, iso, meta_df, gt, batch_size=50, hgbc_artifact=hg, use_cascade=True
    )
    pd.testing.assert_frame_equal(res_b7, res_b50)
    assert list(res_b7.index) == list(X_df.index)


# ---------------------------------------------------------------------------
# 8–10. Dual-Stage SHAP Compatibility, Scale Separation & Additivity
# ---------------------------------------------------------------------------


def test_stage2_hgbc_shap_class_selection_scales_and_additivity(all_artifacts, sample_batch):
    """Tests 8, 9 & 10: Stage 1 prob SHAP vs Stage 2 raw log-odds SHAP alignment and additivity."""
    _, X_df, _, _ = sample_batch
    dt_art = all_artifacts["decision_tree"]["artifact"]
    dt_exp = all_artifacts["shap_explainer"]["artifact"]["explainer"]
    hg_art = all_artifacts["hgbc_cascade"]["artifact"]
    iso_art = all_artifacts["isolation_forest"]["artifact"]
    hg_exp = create_hgbc_raw_tree_explainer(hg_art["model"])

    # Flow #0 is high-confidence non-routed; Flow #18 & #27 are routed (Port Scan & Botnet)
    x0 = _imputed_row(all_artifacts, X_df, 0)
    x18 = _imputed_row(all_artifacts, X_df, 18)
    x27 = _imputed_row(all_artifacts, X_df, 27)

    comp_non_routed = explain_cascade_flow_comprehensive(
        x_input=x0,
        dt_model=dt_art,
        dt_explainer=dt_exp,
        hgbc_artifact=hg_art,
        hgbc_explainer=hg_exp,
        if_model=iso_art,
        if_threshold=float(iso_art["threshold"]),
    )
    assert comp_non_routed["cascade_context"]["routed_to_stage2"] is False
    assert comp_non_routed["decision_tree_rule_extraction"]["rule_role"] == "final_decision"
    assert comp_non_routed["hgbc_raw_margin_shap"] is None
    s1_shap = comp_non_routed["decision_tree_plain_language_shap"]
    assert s1_shap["attribution_scale"] == "probability"
    assert s1_shap["additivity_holds"] is True
    assert s1_shap["additivity_error"] < 1e-4

    for idx, x_routed, expected_cls in [(18, x18, "Port Scan"), (27, x27, "Botnet")]:
        comp_routed = explain_cascade_flow_comprehensive(
            x_input=x_routed,
            dt_model=dt_art,
            dt_explainer=dt_exp,
            hgbc_artifact=hg_art,
            hgbc_explainer=hg_exp,
            if_model=iso_art,
            if_threshold=float(iso_art["threshold"]),
        )
        assert comp_routed["cascade_context"]["routed_to_stage2"] is True
        assert comp_routed["decision_tree_rule_extraction"]["rule_role"] == "routing_trigger"
        assert comp_routed["decision_tree_plain_language_shap"] is None

        s2_shap = comp_routed["hgbc_raw_margin_shap"]
        assert s2_shap is not None and "error" not in s2_shap
        assert s2_shap["attribution_scale"] == "raw_log_odds"
        assert "Δz" in s2_shap["attribution_unit"]
        assert s2_shap["predicted_class"] == expected_cls
        assert s2_shap["predicted_class_index"] == hg_art["target_classes"].index(expected_cls)
        assert s2_shap["additivity_holds"] is True
        assert s2_shap["additivity_error"] < 1e-4
        assert s2_shap["softmax_consistent"] is True
        assert s2_shap["softmax_error"] < 1e-4
        assert "not probability ΔP" in s2_shap["plain_language_narrative"]

        # Verify distinct figure labels for Stage 2 raw log-odds vs Stage 1 probability
        chart_dict = {
            "attribution_scale": "raw_log_odds",
            "predicted_class": s2_shap["predicted_class"],
            "predicted_margin": s2_shap["predicted_margin"],
            "base_margin": s2_shap["base_margin"],
            "predicted_probability": s2_shap["predicted_probability"],
            "all_ranked": [
                {
                    "feature": item["feature_name"],
                    "observed_value": item["observed_value"],
                    "shap_attribution": item["shap_value"],
                }
                for item in s2_shap["top_contributing_features"][:10]
            ],
        }
        fig = render_local_attribution_figure(chart_dict, max_features=8)
        ax = fig.axes[0]
        assert "Raw Log-Odds" in ax.get_xlabel()
        assert "Δz" in ax.get_xlabel()
        assert "Not ΔP" in ax.get_title()
        plt.close(fig)


# ---------------------------------------------------------------------------
# 11–16. Downstream Compatibility: IF, Columns, Risk, Alerts, Source, Topology, CSV
# ---------------------------------------------------------------------------


def test_isolation_forest_schema_risk_alerts_source_topology_and_csv(all_artifacts, sample_batch):
    """Tests 11–16: IF unchanged; schema, risk, alerts, source, topology & CSV export work."""
    _, X_df, meta_df, gt = sample_batch
    prep = all_artifacts["preprocessor"]["artifact"]
    dt = all_artifacts["decision_tree"]["artifact"]
    iso = all_artifacts["isolation_forest"]["artifact"]
    hg = all_artifacts["hgbc_cascade"]["artifact"]
    thresh = float(iso["threshold"])

    res_std = run_dashboard_inference(X_df, prep, dt, iso, meta_df, gt, use_cascade=False)
    res_cas = run_dashboard_inference(X_df, prep, dt, iso, meta_df, gt, hgbc_artifact=hg, use_cascade=True)

    # 11. Isolation Forest bitwise unchanged
    assert np.array_equal(res_std["Isolation Forest Score"].to_numpy(), res_cas["Isolation Forest Score"].to_numpy())
    assert np.array_equal(res_std["Anomaly Score Raw"].to_numpy(), res_cas["Anomaly Score Raw"].to_numpy())
    assert np.array_equal(res_std["Anomaly Flag"].to_numpy(), res_cas["Anomaly Flag"].to_numpy())

    # 12. All standard columns present in cascade output
    for col in res_std.columns:
        assert col in res_cas.columns

    metrics_cas = compute_dashboard_summary_metrics(res_cas, thresh)
    assert metrics_cas["cascade_routed_count"] == 11
    assert metrics_cas["total_flows"] == 50

    # 13. Risk scoring & severity match formula
    for _, row in res_cas.iterrows():
        expected_r, expected_s = compute_flow_risk(
            dt_pred=row["Supervised Prediction"],
            confidence=row["Confidence_Value"],
            iso_score=row["Anomaly Score Raw"],
            anomaly_flag=row["Anomaly Flag"],
            threshold=thresh,
        )
        assert row["Risk Score"] == expected_r
        assert row["Severity"] == expected_s
        assert row["Severity"] in SEVERITY_LEVELS

    # 14. AlertStore lifecycle & deduplication (same mode dedup vs cross-mode distinctness)
    store = AlertStore()
    added_std = store.add_alerts_from_inference(
        res_std, batch_signature=f"s1::dt::{store.compute_batch_signature(res_std, 'sample')}"
    )
    assert added_std > 0
    # Re-running same mode deduplicates
    assert store.add_alerts_from_inference(
        res_std, batch_signature=f"s1::dt::{store.compute_batch_signature(res_std, 'sample')}"
    ) == 0
    # Switching mode does not falsely collide
    added_cas = store.add_alerts_from_inference(
        res_cas, batch_signature=f"s1::cas::{store.compute_batch_signature(res_cas, 'sample')}"
    )
    assert added_cas > 0
    alerts_df = store.get_alerts_df()
    assert any("Experimental Hybrid Cascade" in str(n) for n in alerts_df["Notes"])
    assert store.update_status(alerts_df.iloc[0]["Alert ID"], "Investigating", notes="Checked")

    # 15. SourceTracker & Topology
    tracker = SourceTracker()
    assert tracker.add_batch(res_cas, source_name="sample_cascade") is True
    assert tracker.add_batch(res_cas, source_name="sample_cascade") is False
    src_report = tracker.analyze()
    assert src_report["unique_sources"] > 0
    first_ip = src_report["profiles"][0].source_ip
    assert not get_source_flow_drilldown(res_cas, first_ip).empty

    sankey_data = build_sankey_topology_data(res_cas)
    sankey_fig = render_sankey_topology_figure(sankey_data)
    assert sankey_fig is not None

    # 16. CSV exports
    csv_res = res_cas.to_csv(index=False)
    assert "Supervised Decision Stage" in csv_res
    assert "Stage 2 Routed" in csv_res
    assert "Alert ID" in alerts_df.to_csv(index=False)
    assert "Source IP" in src_report["profiles_df"].to_csv(index=False)


# ---------------------------------------------------------------------------
# 17–18. Dashboard UI Mode Switching, Cache Isolation & Round-Trip via AppTest
# ---------------------------------------------------------------------------


def test_dashboard_mode_switching_cache_isolation_and_roundtrip():
    """Tests 17 & 18: Default Standard mode, opt-in Cascade switch, dual-stage XAI & switch back."""
    at = AppTest.from_file(str(APP_PATH), default_timeout=60)
    at.run()
    assert not at.exception

    # Default mode must be Standard Production (Decision Tree)
    assert at.session_state["supervised_engine_mode"] == ENGINE_MODE_DT
    mode_radio = [r for r in at.radio if r.key == "supervised_engine_mode_ui"][0]
    assert mode_radio.value == MODE_LABEL_STANDARD
    assert MODE_LABEL_CASCADE in mode_radio.options

    # Run 50-flow sample in Standard mode
    at.radio("nav_page").set_value(PAGE_TRAFFIC_ANALYSIS).run()
    [b for b in at.button if b.key == "btn_load_sample"][0].click().run()
    [b for b in at.button if b.key == "btn_run_analysis"][0].click().run()
    assert not at.exception
    assert at.session_state["active_analysis"]["engine_mode"] == ENGINE_MODE_DT
    assert "Stage 2 Routed" not in at.session_state["active_analysis"]["results_df"].columns

    # Switch to Experimental Cascade mode in sidebar
    at.radio("supervised_engine_mode_ui").set_value(MODE_LABEL_CASCADE).run()
    assert not at.exception
    assert at.session_state["supervised_engine_mode"] == ENGINE_MODE_CASCADE
    # Stale standard batch must NOT satisfy Cascade already_analysed check
    btn_run = [b for b in at.button if b.key == "btn_run_analysis"][0]
    assert btn_run.label == "Run Dual-Engine Analysis"

    # Re-run under Experimental Cascade
    btn_run.click().run()
    assert not at.exception
    cas_analysis = at.session_state["active_analysis"]
    assert cas_analysis["engine_mode"] == ENGINE_MODE_CASCADE
    assert "Stage 2 Routed" in cas_analysis["results_df"].columns
    assert int(cas_analysis["results_df"]["Stage 2 Routed"].sum()) == 11

    # Inspect routed Flow #18 in AI Explainability -> must render Stage 2 HGBC raw log-odds
    at.session_state["selected_explain_flow_idx"] = 18
    at.radio("nav_page").set_value(PAGE_AI_EXPLAINABILITY).run()
    assert not at.exception
    expl_18 = at.session_state["active_flow_explanation"]
    assert expl_18["cascade_context"]["routed_to_stage2"] is True
    assert expl_18["hgbc_raw_margin_shap"]["attribution_scale"] == "raw_log_odds"
    assert expl_18["decision_tree_plain_language_shap"] is None

    # Inspect non-routed Flow #0 in AI Explainability -> must render Stage 1 DT probability SHAP
    at.session_state["selected_explain_flow_idx"] = 0
    at.radio("nav_page").set_value(PAGE_AI_EXPLAINABILITY).run()
    assert not at.exception
    expl_0 = at.session_state["active_flow_explanation"]
    assert expl_0["cascade_context"]["routed_to_stage2"] is False
    assert expl_0["decision_tree_plain_language_shap"]["attribution_scale"] == "probability"
    assert expl_0["hgbc_raw_margin_shap"] is None

    # Verify Security Overview renders cleanly under Cascade mode
    at.radio("nav_page").set_value(PAGE_SECURITY_OVERVIEW).run()
    assert not at.exception

    # Switch back to Standard Production Mode and re-run without restart
    at.radio("supervised_engine_mode_ui").set_value(MODE_LABEL_STANDARD).run()
    at.radio("nav_page").set_value(PAGE_TRAFFIC_ANALYSIS).run()
    [b for b in at.button if b.key == "btn_run_analysis"][0].click().run()
    assert not at.exception
    restored = at.session_state["active_analysis"]
    assert restored["engine_mode"] == ENGINE_MODE_DT
    assert "Stage 2 Routed" not in restored["results_df"].columns


# ---------------------------------------------------------------------------
# 19–20. Error Handling, Safe Fallback & Sample / CSV Workflows
# ---------------------------------------------------------------------------


def test_missing_or_corrupt_cascade_artifact_does_not_break_standard_mode(tmp_path: Path, all_artifacts, sample_batch):
    """Test 19: Missing, hash-mismatched, or invalid HGBC artifact keeps standard DT mode working."""
    # Copy core production artifacts into tmp_path WITHOUT hgbc_regdeep_g0.5.joblib
    import shutil

    for fname in ("preprocessor.joblib", "decision_tree.joblib", "isolation_forest.joblib", "shap_explainer.joblib"):
        shutil.copy2(Path("models") / fname, tmp_path / fname)

    reg_missing = load_all_dashboard_artifacts(models_dir=tmp_path, shap_dir=Path("results/shap"))
    assert reg_missing["decision_tree"]["status"] == "loaded"
    assert reg_missing["isolation_forest"]["status"] == "loaded"
    assert reg_missing["hgbc_cascade"]["status"] == "unavailable"
    assert "File not found" in reg_missing["hgbc_cascade"]["error"]

    # Write a tampered/corrupt file at experiments/hgbc_regdeep_g0.5.joblib -> SHA-256 mismatch blocked
    exp_dir = tmp_path / "experiments"
    exp_dir.mkdir(parents=True, exist_ok=True)
    bad_path = exp_dir / "hgbc_regdeep_g0.5.joblib"
    joblib.dump({"bad": "payload"}, bad_path)

    reg_bad_hash = load_all_dashboard_artifacts(models_dir=tmp_path, shap_dir=Path("results/shap"))
    assert reg_bad_hash["decision_tree"]["status"] == "loaded"
    assert reg_bad_hash["hgbc_cascade"]["status"] == "unavailable"
    assert "SHA-256 verification failed" in reg_bad_hash["hgbc_cascade"]["error"]

    # Validate structural error catches
    with pytest.raises(ValueError, match="missing 'target_classes'"):
        validate_hgbc_cascade_artifact({"model": all_artifacts["hgbc_cascade"]["artifact"]["model"]})

    bad_idx_model = SimpleNamespace(
        predict_proba=lambda x: np.zeros((len(x), 5)),
        decision_function=lambda x: np.zeros((len(x), 5)),
        classes_=np.array([0, 1, 2, 3, 99]),
    )
    with pytest.raises(ValueError, match="Invalid HGBC class index"):
        validate_hgbc_cascade_artifact({
            "model": bad_idx_model,
            "target_classes": list(TARGET_CLASSES),
            "feature_names": list(PRIMARY_FEATURE_COLUMNS),
        })

    # Empty / wrong-order DataFrame errors and missing HGBC artifact during use_cascade=True
    _, X_df, meta_df, gt = sample_batch
    prep = reg_missing["preprocessor"]["artifact"]
    dt = reg_missing["decision_tree"]["artifact"]
    iso = reg_missing["isolation_forest"]["artifact"]

    with pytest.raises(ValueError, match="empty"):
        run_dashboard_inference(X_df.iloc[:0], prep, dt, iso)

    with pytest.raises(ValueError, match="PRIMARY_FEATURE_COLUMNS"):
        run_dashboard_inference(X_df[list(reversed(X_df.columns))], prep, dt, iso)

    with pytest.raises(ValueError, match="Invalid HGBC cascade artifact"):
        run_dashboard_inference(X_df, prep, dt, iso, hgbc_artifact=None, use_cascade=True)

    # Standard DT mode still runs cleanly with missing/corrupt cascade artifact
    res_std = run_dashboard_inference(X_df, prep, dt, iso, meta_df, gt, use_cascade=False)
    assert len(res_std) == len(X_df)

    # Explainability fails safely on missing Stage-2 artifact without crashing Stage-1/IF
    x18 = _imputed_row(all_artifacts, X_df, 18)
    expl_safe = explain_cascade_flow_comprehensive(
        x_input=x18,
        dt_model=dt,
        dt_explainer=all_artifacts["shap_explainer"]["artifact"]["explainer"],
        hgbc_artifact=None,
        if_model=iso,
        if_threshold=float(iso["threshold"]),
    )
    assert expl_safe["hgbc_raw_margin_shap"]["status"] == "unavailable"
    assert expl_safe["isolation_forest_path_deviation_profile"] is not None


def test_preloaded_76_feature_sample_works_in_cascade_mode(all_artifacts):
    """Test 20: Headless 76-feature sample CSV executes cleanly in both Standard and Cascade modes."""
    df_76 = pd.read_csv(SAMPLE_76_PATH)
    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_76)
    assert meta_df.empty and gt is None

    res_cas = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=all_artifacts["preprocessor"]["artifact"],
        dt_artifact=all_artifacts["decision_tree"]["artifact"],
        iso_artifact=all_artifacts["isolation_forest"]["artifact"],
        metadata_df=meta_df,
        ground_truth=gt,
        hgbc_artifact=all_artifacts["hgbc_cascade"]["artifact"],
        use_cascade=True,
    )
    assert len(res_cas) == len(df_76)
    assert "Supervised Decision Stage" in res_cas.columns
