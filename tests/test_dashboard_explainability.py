"""Unit tests for Phase 6B Dashboard Explainability module.

Tests cover:
- Completeness of 76-feature description dictionary.
- Resilient loading of precomputed global and class-wise SHAP reports.
- Single-flow SHAP explanation output dimensions and tensor shapes.
- Correct predicted-class index mapping against model.classes_.
- Additivity consistency between base value, feature contributions, and predicted probability.
- Positive and negative contribution sorting and directionality.
- Metadata and ground-truth label exclusion from single-flow SHAP inputs.
- Missing SHAP artifact handling.
- Local waterfall/attribution figure rendering.
- Regression check on dashboard inference with explainability integration.
"""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pytest

from dashboard.explainability import (
    FEATURE_DESCRIPTIONS,
    explain_single_flow,
    get_feature_description,
    load_global_shap_reports,
    render_local_attribution_figure,
)
from dashboard.inference import (
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)
from src.data_loader import METADATA_COLUMNS, PRIMARY_FEATURE_COLUMNS
from src.model_training import TARGET_CLASSES
from src.preprocessing import sanitize_infinities


@pytest.fixture
def loaded_system_artifacts():
    """Load core system artifacts for explainability testing."""
    artifacts = load_all_dashboard_artifacts()
    return artifacts


@pytest.fixture
def sample_flow_input():
    """Load and preprocess a single valid 76-feature flow."""
    df = pd.read_csv("dashboard/sample_flows.csv")
    X_df, _, _ = validate_and_prepare_uploaded_data(df)

    artifacts = load_all_dashboard_artifacts()
    imputer = artifacts["preprocessor"]["artifact"]["imputer"]

    row_clean = sanitize_infinities(X_df.iloc[[0]])
    imputed_row = np.ascontiguousarray(imputer.transform(row_clean).to_numpy(), dtype=np.float32)
    return imputed_row


def test_feature_descriptions_completeness():
    """Verify that all 76 approved statistical features have technical descriptions."""
    assert len(FEATURE_DESCRIPTIONS) == len(PRIMARY_FEATURE_COLUMNS) == 76

    for feat in PRIMARY_FEATURE_COLUMNS:
        assert feat in FEATURE_DESCRIPTIONS
        desc = get_feature_description(feat)
        assert isinstance(desc, str)
        assert len(desc) > 10
        # Verify non-causal language
        assert "causes" not in desc.lower()


def test_load_global_shap_reports_success():
    """Verify loading of precomputed global and class-wise SHAP CSVs and plots."""
    reports = load_global_shap_reports(shap_dir="results/shap")

    assert reports["status"] == "loaded"
    assert reports["error"] is None

    g_df = reports["global_importance_df"]
    assert isinstance(g_df, pd.DataFrame)
    assert len(g_df) == 76
    assert list(g_df.columns) == ["rank", "feature", "mean_abs_shap", "relative_importance_pct"]

    c_df = reports["per_class_importance_df"]
    assert isinstance(c_df, pd.DataFrame)
    assert len(c_df) == 76
    for cls in TARGET_CLASSES:
        assert cls in c_df.columns

    # Verify at least global bar and summary plots are found
    assert "global_bar" in reports["plots"]
    assert "global_summary" in reports["plots"]


def test_missing_shap_reports_handling(tmp_path: Path):
    """Verify graceful handling when SHAP reports directory is empty or missing."""
    empty_dir = tmp_path / "empty_shap"
    empty_dir.mkdir(parents=True, exist_ok=True)

    reports = load_global_shap_reports(shap_dir=empty_dir)
    assert reports["status"] == "unavailable"
    assert "Missing SHAP summary CSVs" in reports["error"]


def test_explain_single_flow_shapes_and_dimensions(loaded_system_artifacts, sample_flow_input):
    """Verify single-flow explanation output dimensions, class ordering, and probability ranges."""
    dt_model = loaded_system_artifacts["decision_tree"]["artifact"]["model"]
    explainer = loaded_system_artifacts["shap_explainer"]["artifact"]["explainer"]

    explanation = explain_single_flow(
        x_input=sample_flow_input,
        dt_model=dt_model,
        explainer=explainer,
        feature_names=PRIMARY_FEATURE_COLUMNS,
        top_k=5,
    )

    # 1. Output keys
    required_keys = [
        "predicted_class",
        "predicted_class_index",
        "predicted_probability",
        "base_probability",
        "probability_delta",
        "additivity_error",
        "additivity_holds",
        "top_positive",
        "top_negative",
        "all_ranked",
        "class_probabilities",
        "narrative",
        "feature_values",
        "phi_vector",
    ]
    for key in required_keys:
        assert key in explanation, f"Missing key: {key}"

    # 2. Dimensions
    assert explanation["phi_vector"].shape == (76,)
    assert len(explanation["all_ranked"]) == 76
    assert len(explanation["top_positive"]) <= 5
    assert len(explanation["top_negative"]) <= 5

    # 3. Class ordering mapping
    classes_list = list(dt_model.classes_)
    assert explanation["predicted_class"] in classes_list
    assert explanation["predicted_class_index"] == classes_list.index(explanation["predicted_class"])

    # 4. Probabilities
    assert 0.0 <= explanation["predicted_probability"] <= 1.0
    assert 0.0 <= explanation["base_probability"] <= 1.0


def test_base_value_and_additivity_consistency(loaded_system_artifacts, sample_flow_input):
    """Verify the SHAP efficiency / additivity axiom holds within 1e-4 tolerance."""
    dt_model = loaded_system_artifacts["decision_tree"]["artifact"]["model"]
    explainer = loaded_system_artifacts["shap_explainer"]["artifact"]["explainer"]

    explanation = explain_single_flow(
        x_input=sample_flow_input,
        dt_model=dt_model,
        explainer=explainer,
    )

    base_p = explanation["base_probability"]
    sum_phi = float(np.sum(explanation["phi_vector"]))
    pred_p = explanation["predicted_probability"]

    # base_p + sum_phi must equal pred_p
    assert abs((base_p + sum_phi) - pred_p) < 1e-4
    assert explanation["additivity_holds"] is True
    assert explanation["additivity_error"] < 1e-4


def test_positive_and_negative_contribution_sorting(loaded_system_artifacts, sample_flow_input):
    """Verify sorting order of positive and negative feature attributions."""
    dt_model = loaded_system_artifacts["decision_tree"]["artifact"]["model"]
    explainer = loaded_system_artifacts["shap_explainer"]["artifact"]["explainer"]

    explanation = explain_single_flow(
        x_input=sample_flow_input,
        dt_model=dt_model,
        explainer=explainer,
        top_k=5,
    )

    top_pos = explanation["top_positive"]
    top_neg = explanation["top_negative"]

    # Positive contributions must be strictly positive and sorted descending
    if len(top_pos) > 1:
        for i in range(len(top_pos) - 1):
            assert top_pos[i]["shap_attribution"] > 0
            assert top_pos[i]["shap_attribution"] >= top_pos[i + 1]["shap_attribution"]

    # Negative contributions must be strictly negative and sorted ascending (most negative first)
    if len(top_neg) > 1:
        for i in range(len(top_neg) - 1):
            assert top_neg[i]["shap_attribution"] < 0
            assert top_neg[i]["shap_attribution"] <= top_neg[i + 1]["shap_attribution"]


def test_metadata_and_labels_exclusion_single_flow(loaded_system_artifacts):
    """Verify that inputs with incorrect column counts (e.g. metadata inclusion) are rejected."""
    dt_model = loaded_system_artifacts["decision_tree"]["artifact"]["model"]
    explainer = loaded_system_artifacts["shap_explainer"]["artifact"]["explainer"]

    # 1. 77 features (e.g. 76 features + 1 metadata or label)
    invalid_77 = np.zeros((1, 77), dtype=np.float32)
    with pytest.raises(ValueError, match="Expected 76 features"):
        explain_single_flow(invalid_77, dt_model, explainer)

    # 2. Multiple rows passed to single flow function
    invalid_multi = np.zeros((3, 76), dtype=np.float32)
    with pytest.raises(ValueError, match="expects exactly 1 flow"):
        explain_single_flow(invalid_multi, dt_model, explainer)


def test_render_local_attribution_figure(loaded_system_artifacts, sample_flow_input):
    """Verify that render_local_attribution_figure produces a valid Matplotlib Figure."""
    dt_model = loaded_system_artifacts["decision_tree"]["artifact"]["model"]
    explainer = loaded_system_artifacts["shap_explainer"]["artifact"]["explainer"]

    explanation = explain_single_flow(
        x_input=sample_flow_input,
        dt_model=dt_model,
        explainer=explainer,
    )

    fig = render_local_attribution_figure(explanation, max_features=8)
    assert isinstance(fig, plt.Figure)
    assert len(fig.axes) > 0
    plt.close(fig)


def test_dashboard_inference_regression_check(loaded_system_artifacts):
    """Regression test ensuring dual-engine inference remains 100% stable with explainability."""
    df_sample = pd.read_csv("dashboard/sample_flows.csv")
    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_sample)

    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=loaded_system_artifacts["preprocessor"]["artifact"],
        dt_artifact=loaded_system_artifacts["decision_tree"]["artifact"],
        iso_artifact=loaded_system_artifacts["isolation_forest"]["artifact"],
        metadata_df=meta_df,
        ground_truth=gt,
    )

    # Verify 50 flows evaluated
    assert len(results_df) == 50
    assert "Supervised Prediction" in results_df.columns
    assert "Anomaly Flag" in results_df.columns

    # Verify exact class distribution on sample_flows.csv (all 5 classes represented)
    val_counts = dict(results_df["Supervised Prediction"].value_counts())
    assert set(val_counts.keys()) == set(TARGET_CLASSES)
    assert val_counts["Normal"] == 18
    assert val_counts["DDoS"] == 8
    assert val_counts["Port Scan"] == 8
    assert val_counts["Botnet"] == 8
    assert val_counts["Brute Force"] == 8
