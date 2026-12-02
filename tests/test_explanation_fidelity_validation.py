"""Fidelity and Reliability Validation Tests for Phase 2 Explainability Services (Prompt 02).

This test suite rigorously validates:
1. Decision Tree Native Rule Extraction fidelity to model predictions, tree traversal paths,
   leaf node semantics, and feature conditions across multiclass flows.
2. SHAP explanation numerical additivity (efficiency identity), alignment with canonical
   76-feature schema, and non-causal disclosures across multiple classes.
3. Isolation Forest path-deviation profile fidelity, corrected path lengths, sign harmonisation,
   and boundary case consistency.
4. Cross-service consistency, 76-feature schema compliance, error handling, and deterministic
   reproducibility.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import pytest

from src.anomaly_detection import compute_isolation_forest_path_profile, predict_anomaly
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


# ==============================================================================
# Fixtures
# ==============================================================================
@pytest.fixture(scope="module")
def dt_artifact() -> dict[str, Any]:
    p = PROJECT_ROOT / "models" / "decision_tree.joblib"
    if not p.exists():
        pytest.skip("models/decision_tree.joblib not found.")
    return joblib.load(p)


@pytest.fixture(scope="module")
def shap_artifact() -> dict[str, Any]:
    p = PROJECT_ROOT / "models" / "shap_explainer.joblib"
    if not p.exists():
        pytest.skip("models/shap_explainer.joblib not found.")
    return joblib.load(p)


@pytest.fixture(scope="module")
def if_artifact() -> dict[str, Any]:
    p = PROJECT_ROOT / "models" / "isolation_forest.joblib"
    if not p.exists():
        pytest.skip("models/isolation_forest.joblib not found.")
    return joblib.load(p)


@pytest.fixture(scope="module")
def test_dataset() -> tuple[pd.DataFrame | _IndexedRowFrame, pd.DataFrame]:
    feat_p = PROJECT_ROOT / "dataset" / "processed" / "test_features.parquet"
    lbl_p = PROJECT_ROOT / "dataset" / "processed" / "test_labels.parquet"
    if feat_p.exists() and lbl_p.exists():
        return pd.read_parquet(feat_p), pd.read_parquet(lbl_p)

    fix_feat_p = PROJECT_ROOT / "tests" / "fixtures" / "test_explainability_reference_rows.parquet"
    fix_lbl_p = PROJECT_ROOT / "tests" / "fixtures" / "test_explainability_reference_labels.parquet"
    if fix_feat_p.exists() and fix_lbl_p.exists():
        return _IndexedRowFrame(pd.read_parquet(fix_feat_p)), pd.read_parquet(fix_lbl_p)

    pytest.skip("Neither full test parquet files nor reference row fixtures were found.")


# ==============================================================================
# 1. Decision Tree Fidelity & Reliability Validation
# ==============================================================================
class TestDecisionTreeFidelityValidation:
    """Rigorous fidelity validation for Decision Tree native rule extraction."""

    @pytest.mark.parametrize(
        "class_name,row_idx",
        [
            ("Normal", 0),
            ("DDoS", 2810),
            ("Port Scan", 34110),
            ("Botnet", 80277),
            ("Brute Force", 255207),
            ("Outlier", 266),
        ],
    )
    def test_decision_tree_multiclass_path_fidelity(
        self, dt_artifact, test_dataset, class_name, row_idx
    ):
        """Verify extracted rule conditions and leaf node match tree traversal exactly."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[row_idx : row_idx + 1]
        model = dt_artifact["model"]

        # Expected model outputs
        expected_pred = model.predict(row.values)[0]
        expected_leaf = model.apply(row.values)[0]

        rule = extract_decision_tree_rules(row, dt_artifact)

        # 1. Class and leaf fidelity
        assert rule["predicted_class"] == str(expected_pred)
        assert rule["leaf_node_id"] == int(expected_leaf)

        # 2. Step-by-step traversal verification
        tree = model.tree_
        curr_node = 0
        for step in rule["decision_path"]:
            assert step["node_id"] == curr_node
            feat_idx = int(tree.feature[curr_node])
            th = float(tree.threshold[curr_node])
            observed_val = float(row.values[0, feat_idx])

            assert step["feature_index"] == feat_idx
            assert step["feature_name"] == PRIMARY_FEATURE_COLUMNS[feat_idx]
            assert step["threshold"] == pytest.approx(th, rel=1e-6)
            assert step["observed_value"] == pytest.approx(observed_val, rel=1e-6)

            if observed_val <= th:
                assert step["operator"] == "<="
                curr_node = int(tree.children_left[curr_node])
            else:
                assert step["operator"] == ">"
                curr_node = int(tree.children_right[curr_node])
            assert step["next_node_id"] == curr_node

        assert curr_node == expected_leaf
        assert rule["path_length"] == len(rule["decision_path"])

    def test_decision_tree_leaf_sample_semantics(self, dt_artifact, test_dataset):
        """Verify leaf sample count, weighted sample count, and class proportions."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[0:1]
        model = dt_artifact["model"]
        expected_leaf = model.apply(row.values)[0]
        tree = model.tree_

        rule = extract_decision_tree_rules(row, dt_artifact)

        # Unweighted sample count from tree_.n_node_samples
        expected_n_samples = int(tree.n_node_samples[expected_leaf])
        assert rule["leaf_sample_count"] == expected_n_samples
        assert rule["leaf_samples"] == expected_n_samples

        # Weighted sample count from tree_.weighted_n_node_samples
        expected_weighted_samples = float(tree.weighted_n_node_samples[expected_leaf])
        assert rule["leaf_weighted_sample_count"] == pytest.approx(
            expected_weighted_samples, rel=1e-6
        )

        # Proportions sum to 1.0
        proportions = rule["leaf_class_proportions"]
        assert pytest.approx(sum(proportions.values()), rel=1e-5) == 1.0

        # Unweighted raw class counts disclosure
        assert rule["leaf_unweighted_counts_available"] is False

    def test_decision_tree_deterministic_reproducibility(self, dt_artifact, test_dataset):
        """Verify identical inputs produce strictly identical extracted rules."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[34110 : 34111]

        res1 = extract_decision_tree_rules(row, dt_artifact)
        res2 = extract_decision_tree_rules(row, dt_artifact)

        assert res1["predicted_class"] == res2["predicted_class"]
        assert res1["leaf_node_id"] == res2["leaf_node_id"]
        assert res1["if_then_rule"] == res2["if_then_rule"]
        assert res1["plain_language_summary"] == res2["plain_language_summary"]


# ==============================================================================
# 2. SHAP Explanation Fidelity & Reliability Validation
# ==============================================================================
class TestSHAPFidelityValidation:
    """Rigorous fidelity validation for TreeExplainer plain-language SHAP explanations."""

    @pytest.mark.parametrize(
        "class_name,row_idx",
        [
            ("Normal", 0),
            ("DDoS", 2810),
            ("Port Scan", 34110),
            ("Botnet", 80277),
            ("Brute Force", 255207),
        ],
    )
    def test_shap_mathematical_additivity_and_efficiency(
        self, dt_artifact, shap_artifact, test_dataset, class_name, row_idx
    ):
        """Verify local efficiency: sum(phi_i) + base_value == model_output within 1e-4."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[row_idx : row_idx + 1]
        model = dt_artifact["model"]
        explainer = shap_artifact["explainer"]

        expected_pred = model.predict(row.values)[0]
        pred_idx = list(model.classes_).index(expected_pred)
        expected_prob = float(model.predict_proba(row.values)[0, pred_idx])

        shap_res = generate_plain_language_shap_explanation(
            x_input=row,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=5,
        )

        assert shap_res["predicted_class"] == str(expected_pred)
        assert shap_res["predicted_class_index"] == pred_idx
        assert shap_res["predicted_probability"] == pytest.approx(expected_prob, rel=1e-6)

        # Efficiency identity verification
        assert shap_res["additivity_holds"] is True
        assert shap_res["additivity_error"] < 1e-4

        # Non-causal disclosure
        assert "not establish independent causal relationships" in shap_res["non_causal_disclaimer"].lower()

    def test_shap_feature_alignment_and_dimensions(
        self, dt_artifact, shap_artifact, test_dataset
    ):
        """Verify feature attributions align with the 76-feature canonical schema."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[0:1]
        explainer = shap_artifact["explainer"]

        shap_res = generate_plain_language_shap_explanation(
            x_input=row,
            dt_model=dt_artifact,
            explainer=explainer,
            top_k=10,
        )

        top_features = shap_res["top_contributing_features"]
        assert len(top_features) == 10

        for item in top_features:
            assert item["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert 0 <= item["feature_index"] < len(PRIMARY_FEATURE_COLUMNS)
            # Verify directionality consistency
            if item["shap_value"] > 0:
                assert item["direction"] == "towards_predicted_class"
            elif item["shap_value"] < 0:
                assert item["direction"] == "away_from_predicted_class"

    def test_shap_deterministic_repeatability(
        self, dt_artifact, shap_artifact, test_dataset
    ):
        """Verify SHAP explanation produces identical attributions on repeat runs."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[2810 : 2811]
        explainer = shap_artifact["explainer"]

        res1 = generate_plain_language_shap_explanation(row, dt_artifact, explainer, top_k=5)
        res2 = generate_plain_language_shap_explanation(row, dt_artifact, explainer, top_k=5)

        assert res1["predicted_probability"] == res2["predicted_probability"]
        assert res1["base_value"] == res2["base_value"]
        assert res1["plain_language_narrative"] == res2["plain_language_narrative"]


# ==============================================================================
# 3. Isolation Forest Fidelity & Reliability Validation
# ==============================================================================
class TestIsolationForestFidelityValidation:
    """Rigorous fidelity validation for Isolation Forest path profiles and sign harmonisation."""

    @pytest.mark.parametrize(
        "label,row_idx,expected_anomaly",
        [
            ("Benign Baseline (Row 0)", 0, False),
            ("Extreme Outlier (Row 266)", 266, True),
            ("Near-Threshold Normal (Row 230305)", 230305, False),
            ("Near-Threshold Anomaly (Row 19857)", 19857, True),
        ],
    )
    def test_isolation_forest_boundary_and_score_fidelity(
        self, if_artifact, test_dataset, label, row_idx, expected_anomaly
    ):
        """Verify anomaly score sign, threshold harmonisation, and decision fidelity."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[row_idx : row_idx + 1]
        model = if_artifact["model"]
        raw_threshold = float(if_artifact["threshold"])

        # 1. Prediction from baseline predict_anomaly
        pred, _ = predict_anomaly(model, row.values, raw_threshold)
        assert bool(pred[0] == 1) == expected_anomaly

        # 2. Path-deviation profile
        profile = compute_isolation_forest_path_profile(row, if_artifact)

        assert profile["is_anomaly"] == expected_anomaly
        expected_verdict = "ANOMALOUS" if expected_anomaly else "NORMAL"
        assert profile["verdict"] == expected_verdict

        # 3. Harmonised score and threshold relationships
        raw_dfunc = float(model.decision_function(row.values)[0])
        assert profile["raw_decision_function"] == pytest.approx(raw_dfunc, rel=1e-6)
        assert profile["raw_threshold"] == pytest.approx(raw_threshold, rel=1e-6)

        # Inverted anomaly scale: A(x) = -dfunc, Tau_anom = -Tau_raw
        assert profile["anomaly_score"] == pytest.approx(-raw_dfunc, rel=1e-6)
        assert profile["anomaly_threshold"] == pytest.approx(-raw_threshold, rel=1e-6)
        assert profile["threshold"] == profile["anomaly_threshold"]

        # Dual mathematical identity:
        # decision_func <= raw_threshold <=> anomaly_score >= anomaly_threshold
        assert (profile["raw_decision_function"] <= profile["raw_threshold"]) == expected_anomaly
        assert (profile["anomaly_score"] >= profile["anomaly_threshold"]) == expected_anomaly

        # 4. Corrected path length exceeds raw depth
        assert profile["mean_path_length"] >= profile["mean_raw_depth"]
        assert profile["total_estimators"] == 100

    def test_isolation_forest_deterministic_repeatability(
        self, if_artifact, test_dataset
    ):
        """Verify identical inputs yield identical Isolation Forest profiles."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[266 : 267]

        prof1 = compute_isolation_forest_path_profile(row, if_artifact)
        prof2 = compute_isolation_forest_path_profile(row, if_artifact)

        assert prof1["anomaly_score"] == prof2["anomaly_score"]
        assert prof1["mean_path_length"] == prof2["mean_path_length"]
        assert prof1["ranked_path_features"] == prof2["ranked_path_features"]


# ==============================================================================
# 4. Cross-Service Consistency and Schema Compliance
# ==============================================================================
class TestCrossServiceConsistencyValidation:
    """Cross-service consistency and 76-feature canonical schema compliance."""

    def test_canonical_76_feature_schema_adherence(
        self, dt_artifact, shap_artifact, if_artifact, test_dataset
    ):
        """Verify all services require and process exactly 76 statistical features."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[0:1]
        explainer = shap_artifact["explainer"]

        assert len(PRIMARY_FEATURE_COLUMNS) == 76
        assert dt_artifact["model"].n_features_in_ == 76
        assert if_artifact["model"].n_features_in_ == 76

        comp = explain_flow_comprehensive(
            x_input=row,
            dt_model=dt_artifact,
            explainer=explainer,
            if_model=if_artifact,
        )

        assert comp["flow_validation"]["feature_count"] == 76
        assert comp["flow_validation"]["status"] == "validated_clean"

    def test_invalid_input_rejection_across_services(
        self, dt_artifact, shap_artifact, if_artifact
    ):
        """Verify all services reject non-76 dimensions, NaNs, and Infs consistently."""
        explainer = shap_artifact["explainer"]

        # 1. Dimension mismatch (75 instead of 76)
        invalid_dim = np.zeros(75)
        with pytest.raises(ValueError, match=r"(76 features|shape.*76)"):
            extract_decision_tree_rules(invalid_dim, dt_artifact)
        with pytest.raises(ValueError, match=r"(76 features|shape.*76)"):
            generate_plain_language_shap_explanation(invalid_dim, dt_artifact, explainer)
        with pytest.raises(ValueError, match=r"(76 features|shape.*76)"):
            compute_isolation_forest_path_profile(invalid_dim, if_artifact)

        # 2. NaN values
        nan_vec = np.zeros(76)
        nan_vec[10] = np.nan
        with pytest.raises(ValueError, match="contains NaN values"):
            extract_decision_tree_rules(nan_vec, dt_artifact)
        with pytest.raises(ValueError, match="contains NaN values"):
            generate_plain_language_shap_explanation(nan_vec, dt_artifact, explainer)
        with pytest.raises(ValueError, match="contains NaN values"):
            compute_isolation_forest_path_profile(nan_vec, if_artifact)

        # 3. Infinite values
        inf_vec = np.zeros(76)
        inf_vec[20] = np.inf
        with pytest.raises(ValueError, match="contains infinite values"):
            extract_decision_tree_rules(inf_vec, dt_artifact)
        with pytest.raises(ValueError, match="contains infinite values"):
            generate_plain_language_shap_explanation(inf_vec, dt_artifact, explainer)
        with pytest.raises(ValueError, match="contains infinite values"):
            compute_isolation_forest_path_profile(inf_vec, if_artifact)

    def test_cross_service_prediction_concordance(
        self, dt_artifact, shap_artifact, test_dataset
    ):
        """Verify Rule extraction and SHAP explanation agree on predicted class."""
        df_feat, _ = test_dataset
        explainer = shap_artifact["explainer"]

        for idx in [0, 2810, 34110, 80277, 255207]:
            row = df_feat.iloc[idx : idx + 1]
            rule = extract_decision_tree_rules(row, dt_artifact)
            shap_res = generate_plain_language_shap_explanation(
                row, dt_artifact, explainer, top_k=5
            )
            assert rule["predicted_class"] == shap_res["predicted_class"]


# ==============================================================================
# 5. Integration Readiness & Serialization Validation (Prompt 03)
# ==============================================================================
class TestExplainabilityIntegrationReadiness:
    """Validation of integration readiness, serialization, and graceful degradation."""

    def test_to_serializable_dict_conversion(self):
        """Verify recursive conversion of NumPy scalars and arrays to native Python types."""
        from src.explainability_services import to_serializable_dict
        import json

        raw_data = {
            "int_val": np.int64(42),
            "float_val": np.float64(3.1415926535),
            "bool_val": np.bool_(True),
            "array_val": np.array([1.1, 2.2, 3.3], dtype=np.float64),
            "path_val": Path("models/decision_tree.joblib"),
            "nested_dict": {
                "sub_int": np.int32(100),
                "sub_list": [np.float32(0.5), np.bool_(False)],
            },
        }

        clean = to_serializable_dict(raw_data)

        # Type checks
        assert type(clean["int_val"]) is int
        assert type(clean["float_val"]) is float
        assert type(clean["bool_val"]) is bool
        assert type(clean["array_val"]) is list
        assert type(clean["path_val"]) is str
        assert type(clean["nested_dict"]["sub_int"]) is int
        assert type(clean["nested_dict"]["sub_list"][0]) is float
        assert type(clean["nested_dict"]["sub_list"][1]) is bool

        # JSON dumps check
        dumped = json.dumps(clean)
        loaded = json.loads(dumped)
        assert loaded["int_val"] == 42
        assert loaded["float_val"] == pytest.approx(3.1415926535, rel=1e-9)

    def test_json_serialization_roundtrip_all_services(
        self, dt_artifact, shap_artifact, if_artifact, test_dataset
    ):
        """Verify all explanation payloads can be JSON-serialized without error."""
        import json
        from src.explainability_services import to_serializable_dict

        df_feat, _ = test_dataset
        row = df_feat.iloc[266 : 267]
        explainer = shap_artifact["explainer"]

        # 1. Rule extraction
        res_rule = extract_decision_tree_rules(row, dt_artifact)
        json_rule = json.dumps(to_serializable_dict(res_rule))
        assert "predicted_class" in json.loads(json_rule)

        # 2. SHAP explanation
        res_shap = generate_plain_language_shap_explanation(row, dt_artifact, explainer, top_k=5)
        json_shap = json.dumps(to_serializable_dict(res_shap))
        assert "explained_model_output" in json.loads(json_shap)

        # 3. IF profile
        res_if = compute_isolation_forest_path_profile(row, if_artifact)
        json_if = json.dumps(to_serializable_dict(res_if))
        assert "anomaly_score" in json.loads(json_if)

        # 4. Comprehensive explanation
        res_comp = explain_flow_comprehensive(row, dt_artifact, explainer, if_artifact)
        json_comp = json.dumps(to_serializable_dict(res_comp))
        loaded_comp = json.loads(json_comp)
        assert "summary" in loaded_comp
        assert loaded_comp["summary"]["predicted_class"] == res_comp["decision_tree_rule_extraction"]["predicted_class"]
        assert loaded_comp["summary"]["anomaly_verdict"] == res_comp["isolation_forest_path_deviation_profile"]["verdict"]

    def test_numerical_precision_preservation(
        self, dt_artifact, shap_artifact, if_artifact, test_dataset
    ):
        """Verify serialization does not degrade numerical float precision."""
        import json
        from src.explainability_services import to_serializable_dict

        df_feat, _ = test_dataset
        row = df_feat.iloc[0 : 1]
        explainer = shap_artifact["explainer"]

        res_comp = explain_flow_comprehensive(row, dt_artifact, explainer, if_artifact)
        serialized = to_serializable_dict(res_comp)
        json_str = json.dumps(serialized)
        restored = json.loads(json_str)

        # Verify exact precision
        orig_score = res_comp["isolation_forest_path_deviation_profile"]["anomaly_score"]
        rest_score = restored["isolation_forest_path_deviation_profile"]["anomaly_score"]
        assert orig_score == pytest.approx(rest_score, rel=1e-12)

        orig_shap = res_comp["decision_tree_plain_language_shap"]["top_contributing_features"][0]["shap_value"]
        rest_shap = restored["decision_tree_plain_language_shap"]["top_contributing_features"][0]["shap_value"]
        assert orig_shap == pytest.approx(rest_shap, rel=1e-12)

    def test_graceful_missing_artifact_handling(
        self, dt_artifact, test_dataset
    ):
        """Verify explain_flow_comprehensive degrades gracefully when SHAP or IF is omitted."""
        df_feat, _ = test_dataset
        row = df_feat.iloc[0 : 1]

        # Call with explainer=None and if_model=None
        comp = explain_flow_comprehensive(
            x_input=row,
            dt_model=dt_artifact,
            explainer=None,
            if_model=None,
        )

        assert comp["decision_tree_rule_extraction"] is not None
        assert comp["decision_tree_plain_language_shap"] is None
        assert comp["isolation_forest_path_deviation_profile"] is None
        assert comp["summary"]["services_active"]["decision_tree_rules"] is True
        assert comp["summary"]["services_active"]["shap_attributions"] is False
        assert comp["summary"]["services_active"]["isolation_forest_profile"] is False
        assert comp["summary"]["anomaly_verdict"] == "N/A"

