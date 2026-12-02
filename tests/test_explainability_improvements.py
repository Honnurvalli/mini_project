"""Unit tests for Phase 2 Explainability Improvements (Prompt 01).

Tests cover:
1. Decision Tree Native Rule Extraction:
   - Traversal path matches model prediction.
   - Exact thresholds and conditions verified.
   - Leaf class matches model prediction.
   - Leaf class distribution and sample counts.
   - Invalid input error handling (dimensions, NaNs, Infs).
   - Deterministic reproducibility.

2. Plain-Language SHAP Explanations:
   - Proper class index and predicted probability tracking.
   - Exact numerical additivity preservation.
   - Positive and negative contribution directionality.
   - Plain-language sentences generation without causal claims.
   - Error handling for invalid inputs.

3. Isolation Forest Path-Deviation Profile:
   - Respects estimators_features_ mapping tree-local to canonical feature indices.
   - Preserves exact anomaly scores and calibrated threshold decisions.
   - Deterministic path feature frequencies and depth statistics.
   - Methodological non-causal disclaimer verified.
   - Error handling for invalid inputs.

4. Unified Explainability Services:
   - Validation across DataFrame, Series, and array inputs.
   - Comprehensive multi-perspective explanation integration.
"""

from __future__ import annotations

from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.tree import DecisionTreeClassifier

from src.anomaly_detection import (
    compute_c_factor,
    compute_isolation_forest_path_profile,
    predict_anomaly,
)
from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.explainability_services import (
    explain_decision_tree_rule,
    explain_decision_tree_shap,
    explain_flow_comprehensive,
    explain_isolation_forest_deviation,
)
from src.rule_extraction import extract_decision_tree_rules, validate_single_flow_input
from src.shap_explainability import generate_plain_language_shap_explanation


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEST_PARQUET_PATH = PROJECT_ROOT / "dataset" / "processed" / "test_features.parquet"
FIXTURE_PARQUET_PATH = PROJECT_ROOT / "tests" / "fixtures" / "test_explainability_reference_rows.parquet"


class _ILocRowProxy:
    """Support df.iloc[idx:idx+1] lookups against sparse index-keyed reference rows."""

    def __init__(self, df: pd.DataFrame) -> None:
        self._df = df

    def __getitem__(self, key):
        if isinstance(key, slice) and key.start is not None and key.stop == key.start + 1:
            return self._df.loc[[key.start]]
        return self._df.iloc[key]


class _IndexedRowFrame:
    """Minimal DataFrame wrapper preserving .iloc[idx:idx+1] on sparse reference fixtures."""

    def __init__(self, df: pd.DataFrame) -> None:
        self._df = df
        self.iloc = _ILocRowProxy(df)


def _load_test_features_frame() -> pd.DataFrame | _IndexedRowFrame:
    """Load full test features when available locally, else exact verified reference rows."""
    if TEST_PARQUET_PATH.is_file():
        return pd.read_parquet(TEST_PARQUET_PATH)
    if FIXTURE_PARQUET_PATH.is_file():
        return _IndexedRowFrame(pd.read_parquet(FIXTURE_PARQUET_PATH))
    raise FileNotFoundError(
        f"Neither {TEST_PARQUET_PATH} nor fallback fixture {FIXTURE_PARQUET_PATH} was found."
    )


@pytest.fixture(scope="module")
def dt_artifact():
    """Load champion Decision Tree artifact."""
    return joblib.load(PROJECT_ROOT / "models" / "decision_tree.joblib")


@pytest.fixture(scope="module")
def if_artifact():
    """Load frozen Isolation Forest artifact."""
    return joblib.load(PROJECT_ROOT / "models" / "isolation_forest.joblib")


@pytest.fixture(scope="module")
def shap_explainer_artifact():
    """Load cached SHAP TreeExplainer artifact."""
    return joblib.load(PROJECT_ROOT / "models" / "shap_explainer.joblib")


@pytest.fixture(scope="module")
def sample_test_flow():
    """Load first test flow row."""
    df = _load_test_features_frame()
    return df.iloc[0:1]


# ==============================================================================
# 1. Native Decision Tree Rule Extraction Tests
# ==============================================================================
class TestDecisionTreeRuleExtraction:
    """Tests for native Decision Tree rule path extraction."""

    def test_extracted_path_matches_prediction(self, dt_artifact, sample_test_flow):
        """Verify that extracted leaf class matches model predict()."""
        model = dt_artifact["model"]
        expected_pred = model.predict(sample_test_flow.values)[0]

        result = extract_decision_tree_rules(sample_test_flow, dt_artifact)

        assert result["predicted_class"] == expected_pred
        assert result["path_length"] > 0
        assert len(result["decision_path"]) == result["path_length"]
        assert len(result["rule_sequence"]) == result["path_length"]
        assert "IF " in result["if_then_rule"]
        assert f"Class = '{expected_pred}'" in result["if_then_rule"]
        assert result["leaf_samples"] > 0

    def test_threshold_conditions_are_exact(self, dt_artifact, sample_test_flow):
        """Verify each step's operator and threshold against tree values."""
        result = extract_decision_tree_rules(sample_test_flow, dt_artifact)
        path = result["decision_path"]

        arr = sample_test_flow.to_numpy()[0]
        for step in path:
            f_idx = step["feature_index"]
            observed = arr[f_idx]
            threshold = step["threshold"]
            operator = step["operator"]

            assert step["observed_value"] == float(observed)
            if operator == "<=":
                assert observed <= threshold
            else:
                assert observed > threshold

    def test_leaf_class_distribution(self, dt_artifact, sample_test_flow):
        """Verify leaf node class distribution structure."""
        result = extract_decision_tree_rules(sample_test_flow, dt_artifact)
        dist = result["leaf_class_distribution"]
        probs = result["leaf_class_probabilities"]

        assert isinstance(dist, dict)
        assert isinstance(probs, dict)
        assert len(dist) == 5
        assert len(probs) == 5
        assert abs(sum(probs.values()) - 1.0) < 1e-5
        # The predicted class should have the highest probability in the leaf
        pred = result["predicted_class"]
        assert probs[pred] == max(probs.values())

    def test_leaf_semantics_distinction(self, dt_artifact, sample_test_flow):
        """Verify distinct semantics: leaf_sample_count vs leaf_weighted_sample_count vs proportions."""
        result = extract_decision_tree_rules(sample_test_flow, dt_artifact)

        assert "leaf_sample_count" in result
        assert "leaf_weighted_sample_count" in result
        assert "leaf_class_proportions" in result
        assert "leaf_weighted_probabilities" in result
        assert result["leaf_unweighted_counts_available"] is False

        assert isinstance(result["leaf_sample_count"], int)
        assert isinstance(result["leaf_weighted_sample_count"], float)
        assert result["leaf_sample_count"] > 0
        assert result["leaf_weighted_sample_count"] > 0

        # Proportions sum to 1.0
        props = result["leaf_class_proportions"]
        assert abs(sum(props.values()) - 1.0) < 1e-5
        # leaf_samples matches leaf_sample_count for backward compatibility
        assert result["leaf_samples"] == result["leaf_sample_count"]

    def test_reproducible_port_scan_test_flow(self, dt_artifact):
        """Verify rule extraction on a real reproducible Port Scan flow from test set."""
        df_test = _load_test_features_frame()
        # Position 34110 is a confirmed Port Scan flow
        port_scan_flow = df_test.iloc[34110:34111]
        result = extract_decision_tree_rules(port_scan_flow, dt_artifact)

        assert result["predicted_class"] == "Port Scan"
        assert result["leaf_node_id"] == 576
        assert result["path_length"] == 9
        assert result["leaf_sample_count"] == 6
        assert result["leaf_weighted_sample_count"] == pytest.approx(10.40, abs=0.05)
        assert result["leaf_weighted_probabilities"]["Port Scan"] > 0.90

        # Verify absolutely no metadata columns in decision path
        for step in result["decision_path"]:
            assert step["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert "Destination Port" not in step["feature_name"]
            assert "IP" not in step["feature_name"]

    def test_deterministic_output(self, dt_artifact, sample_test_flow):
        """Verify that rule extraction is strictly deterministic."""
        res1 = extract_decision_tree_rules(sample_test_flow, dt_artifact)
        res2 = extract_decision_tree_rules(sample_test_flow, dt_artifact)

        assert res1["leaf_node_id"] == res2["leaf_node_id"]
        assert res1["decision_path"] == res2["decision_path"]
        assert res1["if_then_rule"] == res2["if_then_rule"]

    def test_invalid_input_handling(self, dt_artifact):
        """Verify error handling for invalid input shapes and contents."""
        # 1. Wrong feature count
        with pytest.raises(ValueError, match="Expected 76 features"):
            extract_decision_tree_rules(np.zeros((1, 50)), dt_artifact)

        # 2. Multi-row input
        with pytest.raises(ValueError, match="Expected exactly 1 flow record"):
            extract_decision_tree_rules(pd.DataFrame(np.zeros((3, 76))), dt_artifact)

        # 3. NaN in input
        nan_arr = np.zeros(76)
        nan_arr[5] = np.nan
        with pytest.raises(ValueError, match="NaN values"):
            extract_decision_tree_rules(nan_arr, dt_artifact)

        # 4. Inf in input
        inf_arr = np.zeros(76)
        inf_arr[10] = np.inf
        with pytest.raises(ValueError, match="infinite values"):
            extract_decision_tree_rules(inf_arr, dt_artifact)


# ==============================================================================
# 2. Plain-Language SHAP Tests
# ==============================================================================
class TestPlainLanguageSHAPExplanation:
    """Tests for plain-language SHAP explanations."""

    def test_plain_language_shap_output_structure(
        self, dt_artifact, shap_explainer_artifact, sample_test_flow
    ):
        """Verify output dictionary keys and content."""
        explainer = shap_explainer_artifact["explainer"]
        result = generate_plain_language_shap_explanation(
            x_input=sample_test_flow,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=5,
        )

        required_keys = [
            "predicted_class",
            "predicted_class_index",
            "predicted_probability",
            "base_value",
            "probability_delta",
            "additivity_holds",
            "additivity_error",
            "top_contributing_features",
            "top_positive_features",
            "top_negative_features",
            "plain_language_sentences",
            "plain_language_narrative",
            "non_causal_disclaimer",
        ]
        for k in required_keys:
            assert k in result, f"Missing key: {k}"

        assert result["additivity_holds"] is True
        assert result["additivity_error"] < 1e-4
        assert len(result["top_contributing_features"]) <= 5
        assert len(result["plain_language_sentences"]) <= 5

    def test_positive_and_negative_directions(
        self, dt_artifact, shap_explainer_artifact, sample_test_flow
    ):
        """Verify positive features push towards and negative push away."""
        explainer = shap_explainer_artifact["explainer"]
        result = generate_plain_language_shap_explanation(
            x_input=sample_test_flow,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=5,
        )

        for feat in result["top_positive_features"]:
            assert feat["shap_value"] > 0
            assert feat["direction"] == "towards_predicted_class"
            assert "positively" in feat["sentence"]

        for feat in result["top_negative_features"]:
            assert feat["shap_value"] < 0
            assert feat["direction"] == "away_from_predicted_class"
            assert "against" in feat["sentence"]

    def test_non_causal_disclaimer_present(
        self, dt_artifact, shap_explainer_artifact, sample_test_flow
    ):
        """Verify non-causal language and disclaimer in output."""
        explainer = shap_explainer_artifact["explainer"]
        result = generate_plain_language_shap_explanation(
            x_input=sample_test_flow,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=5,
        )

        disclaimer = result["non_causal_disclaimer"].lower()
        assert "do not establish independent causal relationships" in disclaimer
        # Ensure narrative doesn't claim direct causation
        assert "caused the attack" not in result["plain_language_narrative"].lower()

    def test_reproducible_shap_explanation_port_scan(
        self, dt_artifact, shap_explainer_artifact
    ):
        """Verify SHAP explanation on real Port Scan test flow without metadata."""
        df_test = _load_test_features_frame()
        port_scan_flow = df_test.iloc[34110:34111]
        explainer = shap_explainer_artifact["explainer"]

        result = generate_plain_language_shap_explanation(
            x_input=port_scan_flow,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=5,
        )

        assert result["predicted_class"] == "Port Scan"
        assert result["additivity_holds"] is True
        assert result["additivity_error"] < 1e-4

        # Verify all features belong to PRIMARY_FEATURE_COLUMNS and no Destination Port exists
        for feat in result["top_contributing_features"]:
            assert feat["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert "Destination Port" not in feat["feature_name"]


# ==============================================================================
# 3. Isolation Forest Path-Deviation Profile Tests
# ==============================================================================
class TestIsolationForestPathProfile:
    """Tests for Isolation Forest Path-Deviation Profile."""

    def test_profile_output_structure(self, if_artifact, sample_test_flow):
        """Verify profile keys, anomaly score preservation, and threshold."""
        model = if_artifact["model"]
        expected_score = float(-model.decision_function(sample_test_flow.values)[0])

        result = compute_isolation_forest_path_profile(
            x_input=sample_test_flow,
            model=if_artifact,
            top_k=10,
        )

        required_keys = [
            "anomaly_score",
            "threshold",
            "anomaly_threshold",
            "raw_decision_function",
            "raw_threshold",
            "is_anomaly",
            "verdict",
            "mean_path_length",
            "mean_raw_depth",
            "expected_path_length",
            "normalized_path_ratio",
            "isolation_depth_ratio",
            "standard_anomaly_score",
            "total_estimators",
            "ranked_path_features",
            "path_characteristics_summary",
            "methodological_notice",
        ]
        for k in required_keys:
            assert k in result, f"Missing key: {k}"

        assert abs(result["anomaly_score"] - expected_score) < 1e-6
        assert result["total_estimators"] == len(model.estimators_)
        assert len(result["ranked_path_features"]) <= 10
        # Corrected path length must be >= raw split depth
        assert result["mean_path_length"] >= result["mean_raw_depth"]
        # Expected path length for max_samples=256 should be approx 10.24869
        assert result["expected_path_length"] == pytest.approx(10.24869, abs=1e-4)

        # Harmonized score and threshold sign relationships
        assert result["threshold"] == result["anomaly_threshold"]
        assert result["anomaly_threshold"] == pytest.approx(-result["raw_threshold"], rel=1e-6)
        assert result["anomaly_score"] == pytest.approx(-result["raw_decision_function"], rel=1e-6)
        assert result["is_anomaly"] == (result["anomaly_score"] >= result["anomaly_threshold"])
        assert result["is_anomaly"] == (result["raw_decision_function"] <= result["raw_threshold"])

    def test_compute_c_factor_exact_harmonic(self):
        """Verify exact harmonic calculation of c(n) across known values and edge cases."""
        assert compute_c_factor(0) == 0.0
        assert compute_c_factor(1) == 0.0
        assert compute_c_factor(2) == 1.0
        assert compute_c_factor(3) == pytest.approx(5.0 / 3.0, abs=1e-6)
        # For n=256, c(256) = 2*H(255) - 2*(255)/256 approx 10.24869
        c_256 = compute_c_factor(256)
        assert c_256 == pytest.approx(10.24869, abs=1e-4)
        assert abs(c_256 - 10.2486899256) < 1e-8

    def test_leaf_size_correction_calculation(self, if_artifact, sample_test_flow):
        """Verify that leaf-size correction h = e + c(n_leaf) is applied across all 100 trees."""
        result = compute_isolation_forest_path_profile(sample_test_flow, if_artifact)

        # On the sample test flow, multi-sample leaves must make corrected mean path length strictly > raw depth
        assert result["mean_path_length"] > result["mean_raw_depth"]
        assert result["total_estimators"] == 100

        # R(x) = mean_h / c(max_samples)
        expected_ratio = result["mean_path_length"] / result["expected_path_length"]
        assert result["normalized_path_ratio"] == pytest.approx(expected_ratio, rel=1e-6)
        assert result["isolation_depth_ratio"] == pytest.approx(expected_ratio, rel=1e-6)

        # Numerical consistency: s(x) = 2 ** (-R(x)) => -log2(s(x)) == R(x)
        s_x = result["standard_anomaly_score"]
        assert s_x == pytest.approx(2.0 ** (-result["normalized_path_ratio"]), rel=1e-6)
        assert -np.log2(s_x) == pytest.approx(result["normalized_path_ratio"], rel=1e-6)

    def test_isolation_decision_invariance_with_predict_anomaly(
        self, if_artifact, sample_test_flow
    ):
        """Verify that is_anomaly from profile matches predict_anomaly decision."""
        model = if_artifact["model"]
        threshold = if_artifact["threshold"]

        # Predict anomaly using baseline function
        expected_pred, expected_scores = predict_anomaly(
            model, sample_test_flow.values, threshold
        )

        profile = compute_isolation_forest_path_profile(sample_test_flow, if_artifact)
        assert profile["is_anomaly"] == bool(expected_pred[0] == 1)
        assert (profile["verdict"] == "ANOMALOUS") == bool(expected_pred[0] == 1)

    def test_mapping_tree_local_features_via_estimators_features(
        self, if_artifact, sample_test_flow
    ):
        """Verify that features mapped from trees exist in canonical 76 features."""
        result = compute_isolation_forest_path_profile(
            x_input=sample_test_flow,
            model=if_artifact,
            top_k=10,
        )

        for feat in result["ranked_path_features"]:
            assert feat["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert 0 <= feat["feature_index"] < 76
            assert 0 < feat["tree_encounter_count"] <= result["total_estimators"]
            assert 0.0 < feat["tree_encounter_frequency"] <= 1.0
            assert feat["mean_split_depth"] >= 0.0

    def test_deterministic_if_profile(self, if_artifact, sample_test_flow):
        """Verify profile is completely deterministic."""
        res1 = compute_isolation_forest_path_profile(sample_test_flow, if_artifact)
        res2 = compute_isolation_forest_path_profile(sample_test_flow, if_artifact)

        assert res1["anomaly_score"] == res2["anomaly_score"]
        assert res1["mean_path_length"] == res2["mean_path_length"]
        assert res1["ranked_path_features"] == res2["ranked_path_features"]

    def test_methodological_notice_discloses_non_attribution(
        self, if_artifact, sample_test_flow
    ):
        """Verify explicit disclosure that profile is not exact attribution."""
        result = compute_isolation_forest_path_profile(sample_test_flow, if_artifact)
        notice = result["methodological_notice"].lower()
        assert "not a mathematically exact feature attribution" in notice
        assert "not imply that frequently encountered features independently caused" in notice

    def test_score_threshold_sign_harmonization(self, if_artifact):
        """Verify sign harmonization across reproducible test flows and boundaries."""
        df_test = _load_test_features_frame()
        model = if_artifact["model"]
        raw_th = float(if_artifact["threshold"])
        anom_th = -raw_th

        # 1. Outlier flow: Row 266
        row_266 = df_test.iloc[266:267]
        prof_266 = compute_isolation_forest_path_profile(row_266, if_artifact)
        pred_266, _ = predict_anomaly(model, row_266.values, raw_th)

        assert prof_266["raw_threshold"] == raw_th
        assert prof_266["anomaly_threshold"] == pytest.approx(anom_th, rel=1e-6)
        assert prof_266["threshold"] == prof_266["anomaly_threshold"]
        assert prof_266["raw_decision_function"] < 0
        assert prof_266["anomaly_score"] > 0
        assert prof_266["anomaly_score"] == pytest.approx(-prof_266["raw_decision_function"], rel=1e-6)
        assert prof_266["anomaly_score"] >= prof_266["anomaly_threshold"]
        assert prof_266["raw_decision_function"] <= prof_266["raw_threshold"]
        assert prof_266["is_anomaly"] is True
        assert prof_266["verdict"] == "ANOMALOUS"
        assert prof_266["is_anomaly"] == bool(pred_266[0] == 1)

        # 2. Benign baseline flow: Row 0
        row_0 = df_test.iloc[0:1]
        prof_0 = compute_isolation_forest_path_profile(row_0, if_artifact)
        pred_0, _ = predict_anomaly(model, row_0.values, raw_th)

        assert prof_0["raw_decision_function"] > 0
        assert prof_0["anomaly_score"] < 0
        assert prof_0["anomaly_score"] < prof_0["anomaly_threshold"]
        assert prof_0["raw_decision_function"] > prof_0["raw_threshold"]
        assert prof_0["is_anomaly"] is False
        assert prof_0["verdict"] == "NORMAL"
        assert prof_0["is_anomaly"] == bool(pred_0[0] == 1)

        # 3. Near-threshold flows from test set
        # Row 230305: Normal flow right above raw threshold (dfunc = -0.134830 > -0.134832)
        row_normal_near = df_test.iloc[230305:230306]
        prof_normal_near = compute_isolation_forest_path_profile(row_normal_near, if_artifact)
        pred_normal_near, _ = predict_anomaly(model, row_normal_near.values, raw_th)
        assert prof_normal_near["is_anomaly"] is False
        assert prof_normal_near["verdict"] == "NORMAL"
        assert prof_normal_near["anomaly_score"] < prof_normal_near["anomaly_threshold"]
        assert prof_normal_near["is_anomaly"] == bool(pred_normal_near[0] == 1)

        # Row 19857: Anomalous flow right below raw threshold (dfunc = -0.134838 <= -0.134832)
        row_anom_near = df_test.iloc[19857:19858]
        prof_anom_near = compute_isolation_forest_path_profile(row_anom_near, if_artifact)
        pred_anom_near, _ = predict_anomaly(model, row_anom_near.values, raw_th)
        assert prof_anom_near["is_anomaly"] is True
        assert prof_anom_near["verdict"] == "ANOMALOUS"
        assert prof_anom_near["anomaly_score"] >= prof_anom_near["anomaly_threshold"]
        assert prof_anom_near["is_anomaly"] == bool(pred_anom_near[0] == 1)

        # 4. Boundary equality behavior
        # When decision_func == raw_threshold, both rules trigger is_anomaly == True
        exact_row266_dfunc = float(model.decision_function(row_266.values)[0])
        prof_eq = compute_isolation_forest_path_profile(
            row_266, if_artifact, threshold=exact_row266_dfunc
        )
        assert prof_eq["is_anomaly"] is True
        assert prof_eq["verdict"] == "ANOMALOUS"
        assert prof_eq["anomaly_score"] == prof_eq["anomaly_threshold"]
        assert prof_eq["raw_decision_function"] == prof_eq["raw_threshold"]


# ==============================================================================
# 4. Unified Explainability Services Tests
# ==============================================================================
class TestExplainabilityServicesIntegration:
    """Tests for unified explainability services wrapper."""

    def test_explain_flow_comprehensive(
        self, dt_artifact, if_artifact, shap_explainer_artifact, sample_test_flow
    ):
        """Verify comprehensive 3-in-1 explanation service."""
        explainer = shap_explainer_artifact["explainer"]

        comp = explain_flow_comprehensive(
            x_input=sample_test_flow,
            dt_model=dt_artifact,
            explainer=explainer,
            if_model=if_artifact,
            top_k_shap=5,
            top_k_if=5,
        )

        assert "decision_tree_rule_extraction" in comp
        assert "decision_tree_plain_language_shap" in comp
        assert "isolation_forest_path_deviation_profile" in comp

        dt_rules = comp["decision_tree_rule_extraction"]
        dt_shap = comp["decision_tree_plain_language_shap"]
        if_prof = comp["isolation_forest_path_deviation_profile"]

        assert dt_rules["predicted_class"] == dt_shap["predicted_class"]
        assert if_prof["total_estimators"] == 100

    def test_convenience_wrappers(
        self, dt_artifact, if_artifact, shap_explainer_artifact, sample_test_flow
    ):
        """Verify individual convenience functions."""
        explainer = shap_explainer_artifact["explainer"]

        res_rule = explain_decision_tree_rule(sample_test_flow, dt_artifact)
        res_shap = explain_decision_tree_shap(sample_test_flow, dt_artifact, explainer)
        res_if = explain_isolation_forest_deviation(sample_test_flow, if_artifact)

        assert "decision_path" in res_rule
        assert "plain_language_narrative" in res_shap
        assert "ranked_path_features" in res_if
