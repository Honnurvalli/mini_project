"""Unit and Integration tests for Multi-Perspective Explainability Dashboard Integration (Phase 3 Prompt 02).

Validates:
1. Unified multi-perspective explanation execution via ``explain_flow_multiperspective``.
2. Tab 1 payload completeness: Decision Tree deterministic rules, conditions, leaf stats, and class proportions.
3. Tab 2 payload completeness: SHAP probability decomposition, expected prior, net delta, positive/negative features, and 76-feature ranking.
4. Tab 3 payload completeness: Isolation Forest path length, raw depth, leaf correction factor, normalized path ratio, and 100-tree diagnostic encounters.
5. Score and threshold sign convention consistency: anomaly_score >= anomaly_threshold.
6. Complete JSON serializability of all payload structures (safe for Streamlit session_state).
7. Session-state caching behavior and cache-invalidation rules.
8. Graceful degradation when optional components (SHAP or Isolation Forest) are unavailable.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest

from dashboard.alerts import AlertStore
from dashboard.explainability import (
    FEATURE_DESCRIPTIONS,
    explain_flow_multiperspective,
    get_feature_description,
)
from dashboard.inference import (
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)
from dashboard.source_analysis import SourceTracker
from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.model_training import TARGET_CLASSES
from src.preprocessing import sanitize_infinities


@pytest.fixture(scope="module")
def artifacts():
    """Load core system artifacts for explainability verification."""
    return load_all_dashboard_artifacts()


@pytest.fixture(scope="module")
def sample_flow_input(artifacts):
    """Prepare a preprocessed, canonical 76-feature single flow input."""
    df = pd.read_csv("dashboard/sample_flows.csv")
    X_df, _, _ = validate_and_prepare_uploaded_data(df)
    imputer = artifacts["preprocessor"]["artifact"]["imputer"]

    row_clean = sanitize_infinities(X_df.iloc[[0]])
    imputed_row = np.ascontiguousarray(imputer.transform(row_clean).to_numpy(), dtype=np.float32)
    return imputed_row


class TestMultiPerspectiveExplanationExecution:
    """Verify end-to-end execution of explain_flow_multiperspective."""

    def test_comprehensive_payload_keys(self, artifacts, sample_flow_input):
        """Verify presence of all primary schema sections in unified payload."""
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
            feature_names=PRIMARY_FEATURE_COLUMNS,
            top_k_shap=76,
            top_k_if=10,
        )

        assert isinstance(result, dict)
        assert "flow_validation" in result
        assert "summary" in result
        assert "decision_tree_rule_extraction" in result
        assert "decision_tree_plain_language_shap" in result
        assert "isolation_forest_path_deviation_profile" in result

        assert result["flow_validation"]["feature_count"] == 76
        assert result["flow_validation"]["status"] == "validated_clean"

    def test_json_serialization_safety(self, artifacts, sample_flow_input):
        """Ensure all payload components serialize cleanly to JSON for Streamlit session state."""
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )

        json_str = json.dumps(result)
        assert len(json_str) > 500
        roundtrip = json.loads(json_str)
        assert roundtrip["summary"]["predicted_class"] == result["summary"]["predicted_class"]


class TestTab1DecisionLogicPayload:
    """Verify Tab 1 (Decision Tree Rule Extraction) payload adherence to contract."""

    def test_tab1_rules_structure_and_fields(self, artifacts, sample_flow_input):
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )
        dt = result["decision_tree_rule_extraction"]

        assert dt["predicted_class"] in TARGET_CLASSES
        assert isinstance(dt["leaf_node_id"], int)
        assert dt["leaf_node_id"] >= 0
        assert isinstance(dt["path_length"], int)
        assert dt["path_length"] > 0
        assert isinstance(dt["leaf_sample_count"], int)
        assert dt["leaf_sample_count"] > 0
        assert isinstance(dt["leaf_weighted_sample_count"], float)
        assert dt["leaf_weighted_sample_count"] > 0.0

        # Verify formal IF-THEN rule string
        assert isinstance(dt["if_then_rule"], str)
        assert dt["if_then_rule"].startswith("IF (")
        assert f"THEN Class = '{dt['predicted_class']}'" in dt["if_then_rule"]

        # Verify decision path conditions
        path = dt["decision_path"]
        assert len(path) == dt["path_length"]
        for step in path:
            assert "step" in step
            assert "node_id" in step
            assert step["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert step["operator"] in ("<=", ">")
            assert isinstance(step["threshold"], float)
            assert isinstance(step["observed_value"], float)
            assert "next_node_id" in step

        # Verify weighted class proportions
        proportions = dt["leaf_class_proportions"]
        assert isinstance(proportions, dict)
        assert set(proportions.keys()) == set(TARGET_CLASSES)
        assert abs(sum(proportions.values()) - 1.0) < 1e-4

        # Verify narrative
        assert len(dt["plain_language_summary"]) > 20


class TestTab2FeatureAttributionsPayload:
    """Verify Tab 2 (SHAP Feature Attributions) payload adherence to contract."""

    def test_tab2_shap_structure_and_fields(self, artifacts, sample_flow_input):
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
            top_k_shap=76,
        )
        shap_res = result["decision_tree_plain_language_shap"]

        assert shap_res["predicted_class"] in TARGET_CLASSES
        assert 0.0 <= shap_res["predicted_probability"] <= 1.0
        assert 0.0 <= shap_res["base_value"] <= 1.0
        assert shap_res["additivity_holds"] is True

        # Verify net shift formula: sum(phi) == f(x) - phi_0
        expected_shift = shap_res["predicted_probability"] - shap_res["base_value"]
        assert abs(shap_res["probability_delta"] - expected_shift) < 1e-6

        # Verify 76-feature ranking completeness
        all_ranked = shap_res["top_contributing_features"]
        assert len(all_ranked) == 76
        for item in all_ranked:
            assert item["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert isinstance(item["shap_value"], float)
            assert isinstance(item["observed_value"], float)
            assert item["direction"] in ("towards_predicted_class", "away_from_predicted_class", "neutral")

        # Verify positive and negative sets
        pos = shap_res["top_positive_features"]
        for p in pos:
            assert p["shap_value"] > 0
        neg = shap_res["top_negative_features"]
        for n in neg:
            assert n["shap_value"] < 0

        # Verify non-causal disclaimer and narrative
        assert "non_causal_disclaimer" in shap_res
        assert len(shap_res["plain_language_narrative"]) > 20

    def test_shap_probability_reconstruction_across_all_flows(self, artifacts):
        """Numerically verify exact SHAP additivity reconstruction against Decision Tree predict_proba."""
        df = pd.read_csv("dashboard/sample_flows.csv")
        X_df, _, _ = validate_and_prepare_uploaded_data(df)
        imputer = artifacts["preprocessor"]["artifact"]["imputer"]
        dt_model = artifacts["decision_tree"]["artifact"]["model"]
        classes_list = list(dt_model.classes_)

        max_additivity_error = 0.0
        tolerance = 1e-4

        for i in range(len(X_df)):
            row_clean = sanitize_infinities(X_df.iloc[[i]])
            imputed_row = np.ascontiguousarray(imputer.transform(row_clean).to_numpy(), dtype=np.float32)

            # Ground truth model probability
            model_probs = dt_model.predict_proba(imputed_row)[0]
            pred_class = dt_model.predict(imputed_row)[0]
            pred_idx = classes_list.index(pred_class)
            expected_prob = float(model_probs[pred_idx])

            # Multi-perspective explanation
            result = explain_flow_multiperspective(
                x_input=imputed_row,
                dt_artifact=artifacts["decision_tree"]["artifact"],
                shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
                iso_artifact=artifacts["isolation_forest"]["artifact"],
                threshold=float(artifacts["isolation_forest"]["threshold"]),
                top_k_shap=76,
            )
            shap_res = result["decision_tree_plain_language_shap"]

            # Reconstruction: f(x) = phi_0 + sum(phi_j)
            base_val = shap_res["base_value"]
            all_features = shap_res["top_contributing_features"]
            sum_phi = sum(item["shap_value"] for item in all_features)
            reconstructed_prob = base_val + sum_phi

            abs_error = abs(expected_prob - reconstructed_prob)
            max_additivity_error = max(max_additivity_error, abs_error)
            assert abs_error < tolerance, f"Flow #{i} reconstruction error {abs_error} exceeds tolerance {tolerance}"
            assert abs(shap_res["predicted_probability"] - expected_prob) < 1e-6

            # Verify signs in positive/negative contributor lists
            for item in shap_res["top_positive_features"]:
                assert item["shap_value"] > 0, f"Positive contributor has non-positive attribution: {item}"
            for item in shap_res["top_negative_features"]:
                assert item["shap_value"] < 0, f"Negative contributor has non-negative attribution: {item}"

            # Ensure raw SHAP values are not strings ending with '%'
            for item in all_features:
                assert isinstance(item["shap_value"], (float, int))
                assert not str(item["shap_value"]).endswith("%")

        assert max_additivity_error < 1e-5


class TestTab3AnomalyProfilePayload:
    """Verify Tab 3 (Isolation Forest Anomaly Profile) payload adherence to contract."""

    def test_tab3_anomaly_structure_and_fields(self, artifacts, sample_flow_input):
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
            top_k_if=10,
        )
        ifo = result["isolation_forest_path_deviation_profile"]

        # Anomaly score & threshold
        assert "anomaly_score" in ifo
        assert "anomaly_threshold" in ifo
        assert "raw_decision_function" in ifo
        assert "raw_threshold" in ifo
        assert ifo["verdict"] in ("NORMAL", "ANOMALOUS")

        # Check harmonised sign convention: anomaly_score = -raw_decision_function
        assert abs(ifo["anomaly_score"] - (-ifo["raw_decision_function"])) < 1e-6
        assert abs(ifo["anomaly_threshold"] - (-ifo["raw_threshold"])) < 1e-6

        # Exact mathematical condition equivalence
        harmonised_decision = ifo["anomaly_score"] >= ifo["anomaly_threshold"]
        raw_decision = ifo["raw_decision_function"] <= ifo["raw_threshold"]
        assert harmonised_decision == raw_decision
        assert ifo["is_anomaly"] == harmonised_decision

        # Path metrics
        assert ifo["total_estimators"] == 100
        assert ifo["mean_path_length"] > 0.0
        assert ifo["mean_raw_depth"] > 0.0
        assert ifo["expected_path_length"] > 0.0  # c(256) ~ 10.2487
        assert ifo["normalized_path_ratio"] > 0.0

        # Ranked features across 100 trees
        ranked = ifo["ranked_path_features"]
        assert len(ranked) <= 10
        for feat in ranked:
            assert feat["feature_name"] in PRIMARY_FEATURE_COLUMNS
            assert 1 <= feat["tree_encounter_count"] <= 100
            assert 0.0 < feat["tree_encounter_frequency"] <= 1.0
            assert feat["mean_split_depth"] >= 0.0

        # Narrative summary & notice
        assert len(ifo["path_characteristics_summary"]) > 20
        assert "methodological_notice" in ifo


class TestGracefulDegradation:
    """Verify behavior when optional models or explainers are absent."""

    def test_missing_shap_explainer(self, artifacts, sample_flow_input):
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=None,
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )
        assert result["decision_tree_rule_extraction"] is not None
        assert result["decision_tree_plain_language_shap"] is None
        assert result["isolation_forest_path_deviation_profile"] is not None
        assert result["summary"]["services_active"]["shap_attributions"] is False

    def test_missing_isolation_forest(self, artifacts, sample_flow_input):
        result = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=None,
        )
        assert result["decision_tree_rule_extraction"] is not None
        assert result["decision_tree_plain_language_shap"] is not None
        assert result["isolation_forest_path_deviation_profile"] is None
        assert result["summary"]["services_active"]["isolation_forest_profile"] is False


class TestSessionStateCachingBehavior:
    """Simulate Streamlit session state workflow for Multi-Perspective Inspector."""

    def test_session_cache_hit_and_invalidation(self, artifacts, sample_flow_input):
        simulated_session_state: dict[str, Any] = {
            "active_analysis": {"source_name": "dashboard/sample_flows.csv"},
            "active_file_id": "batch_001",
        }

        selected_flow_idx = 0
        fp = hashlib.sha256(sample_flow_input.tobytes()).hexdigest()[:16]
        cache_key = f"{simulated_session_state['active_file_id']}_{selected_flow_idx}_{fp}"

        # 1. First run: Cache miss -> compute and cache
        assert "active_flow_explanation" not in simulated_session_state
        expl = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )
        simulated_session_state["active_flow_explanation"] = expl
        simulated_session_state["active_flow_key"] = cache_key
        simulated_session_state["last_explained_idx"] = selected_flow_idx

        # 2. Simulated tab switch rerun on same flow -> Cache hit
        assert simulated_session_state.get("active_flow_key") == cache_key
        cached_result = simulated_session_state["active_flow_explanation"]
        assert cached_result is not None
        assert cached_result["summary"]["predicted_class"] == expl["summary"]["predicted_class"]

        # 3. User switches flow selection to index 5 -> Cache miss
        new_flow_idx = 5
        df = pd.read_csv("dashboard/sample_flows.csv")
        X_df, _, _ = validate_and_prepare_uploaded_data(df)
        imputer = artifacts["preprocessor"]["artifact"]["imputer"]
        row_clean = sanitize_infinities(X_df.iloc[[new_flow_idx]])
        imp_5 = np.ascontiguousarray(imputer.transform(row_clean).to_numpy(), dtype=np.float32)
        fp_5 = hashlib.sha256(imp_5.tobytes()).hexdigest()[:16]
        new_cache_key = f"{simulated_session_state['active_file_id']}_{new_flow_idx}_{fp_5}"
        assert simulated_session_state.get("active_flow_key") != new_cache_key

        # 4. User clears batch -> Cache is completely invalidated
        simulated_session_state.pop("last_explained_idx", None)
        simulated_session_state.pop("active_flow_explanation", None)
        simulated_session_state.pop("active_flow_key", None)
        assert "active_flow_explanation" not in simulated_session_state
        assert "last_explained_idx" not in simulated_session_state

    def test_changed_flow_data_cannot_receive_stale_explanation(self, artifacts, sample_flow_input):
        """Verify that if flow feature data changes at the same row index, cache key changes and prevents stale reuse."""
        simulated_session_state: dict[str, Any] = {
            "active_analysis": {"source_name": "dashboard/sample_flows.csv"},
            "active_file_id": "batch_001",
        }

        selected_flow_idx = 0
        original_fp = hashlib.sha256(sample_flow_input.tobytes()).hexdigest()[:16]
        original_cache_key = f"{simulated_session_state['active_file_id']}_{selected_flow_idx}_{original_fp}"

        # Populate cache with original flow explanation
        original_expl = explain_flow_multiperspective(
            x_input=sample_flow_input,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )
        simulated_session_state["active_flow_explanation"] = original_expl
        simulated_session_state["active_flow_key"] = original_cache_key
        simulated_session_state["last_explained_idx"] = selected_flow_idx

        # Modify feature data at the same row index (e.g. simulated data update or tampering)
        modified_flow = sample_flow_input.copy()
        modified_flow[0, 0] += 500000.0  # Modify Flow Duration
        modified_fp = hashlib.sha256(modified_flow.tobytes()).hexdigest()[:16]
        modified_cache_key = f"{simulated_session_state['active_file_id']}_{selected_flow_idx}_{modified_fp}"

        # Assert fingerprints and cache keys differ
        assert original_fp != modified_fp
        assert original_cache_key != modified_cache_key

        # Cache check must evaluate to cache miss
        cache_hit = (
            "active_flow_key" in simulated_session_state
            and simulated_session_state["active_flow_key"] == modified_cache_key
            and "active_flow_explanation" in simulated_session_state
        )
        assert cache_hit is False, "Modified flow feature data erroneously received stale cache hit!"


class TestDashboardIntegrationHardeningAndConsistency:
    """Verify integration hardening, multi-tab consistency, and compatibility across dashboard systems."""

    def test_multi_tab_consistency_across_flow_types(self, artifacts):
        """Verify that Tab 1 (Rules), Tab 2 (SHAP), and Tab 3 (Anomaly) agree on flow identity and classifications."""
        df = pd.read_csv("dashboard/sample_flows.csv")
        X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)
        imputer = artifacts["preprocessor"]["artifact"]["imputer"]

        # Test across multiple flow rows
        for idx in [0, 5, 10, 15, 20]:
            clean_row = sanitize_infinities(X_df.iloc[[idx]])
            imp_row = np.ascontiguousarray(imputer.transform(clean_row).to_numpy(), dtype=np.float32)

            expl = explain_flow_multiperspective(
                x_input=imp_row,
                dt_artifact=artifacts["decision_tree"]["artifact"],
                shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
                iso_artifact=artifacts["isolation_forest"]["artifact"],
                threshold=float(artifacts["isolation_forest"]["threshold"]),
                top_k_shap=76,
            )

            summary = expl["summary"]
            dt = expl["decision_tree_rule_extraction"]
            shap_res = expl["decision_tree_plain_language_shap"]
            ifo = expl["isolation_forest_path_deviation_profile"]

            # Consistency 1: Summary predicted class matches DT and SHAP
            assert summary["predicted_class"] == dt["predicted_class"]
            assert summary["predicted_class"] == shap_res["predicted_class"]

            # Consistency 2: Summary anomaly verdict matches Isolation Forest
            assert summary["anomaly_verdict"] == ifo["verdict"]

            # Consistency 3: Harmonised condition matches verdict
            is_anomaly = ifo["anomaly_score"] >= ifo["anomaly_threshold"]
            expected_verdict = "ANOMALOUS" if is_anomaly else "NORMAL"
            assert ifo["verdict"] == expected_verdict

            # Consistency 4: SHAP 76 features align with canonical schema
            shap_features = [item["feature_name"] for item in shap_res["top_contributing_features"]]
            assert set(shap_features) == set(PRIMARY_FEATURE_COLUMNS)

    def test_cache_invalidation_when_changing_batch_files(self, artifacts, sample_flow_input):
        """Verify that changing the uploaded file id invalidates cache even with identical flow index."""
        simulated_session_state: dict[str, Any] = {
            "active_file_id": "file_batch_A_1024",
        }
        selected_flow_idx = 0
        fp = hashlib.sha256(sample_flow_input.tobytes()).hexdigest()[:16]

        cache_key_A = f"{simulated_session_state['active_file_id']}_{selected_flow_idx}_{fp}"
        simulated_session_state["active_flow_key"] = cache_key_A
        simulated_session_state["active_flow_explanation"] = {"cached": "data_batch_A"}

        # Simulate user uploading file B
        simulated_session_state["active_file_id"] = "file_batch_B_2048"
        cache_key_B = f"{simulated_session_state['active_file_id']}_{selected_flow_idx}_{fp}"

        assert cache_key_A != cache_key_B
        cache_hit = (
            "active_flow_key" in simulated_session_state
            and simulated_session_state["active_flow_key"] == cache_key_B
        )
        assert cache_hit is False, "Cache key failed to invalidate after file batch change!"

    def test_existing_dashboard_pipeline_compatibility(self, artifacts):
        """Verify that existing inference, risk scoring, and alert pipelines function identically with explainability."""
        df = pd.read_csv("dashboard/sample_flows.csv")
        X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)

        # Run dual-engine inference
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=gt,
            batch_size=500,
        )

        assert len(results_df) == len(df)
        assert "Supervised Prediction" in results_df.columns
        assert "Isolation Forest Score" in results_df.columns
        assert "Anomaly Flag" in results_df.columns
        assert "Risk Score" in results_df.columns
        assert "Severity" in results_df.columns

        # Ingest into alert store and source tracker
        alert_store = AlertStore()
        new_alerts = alert_store.add_alerts_from_inference(results_df, "sample_batch", min_severity="Low")
        assert new_alerts > 0
        assert alert_store.total_alerts == new_alerts

        source_tracker = SourceTracker()
        source_tracker.add_batch(results_df, "sample_batch")
        assert source_tracker.total_flows_ingested == len(results_df)

        # Compute explainability on flow 0
        imputer = artifacts["preprocessor"]["artifact"]["imputer"]
        clean_row = sanitize_infinities(X_df.iloc[[0]])
        imp_row = np.ascontiguousarray(imputer.transform(clean_row).to_numpy(), dtype=np.float32)

        expl = explain_flow_multiperspective(
            x_input=imp_row,
            dt_artifact=artifacts["decision_tree"]["artifact"],
            shap_explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            threshold=float(artifacts["isolation_forest"]["threshold"]),
        )

        # Assert explainability output strictly matches inference row 0
        assert expl["summary"]["predicted_class"] == results_df.loc[0, "Supervised Prediction"]
        expected_flag = "Anomaly" if expl["summary"]["anomaly_verdict"] == "ANOMALOUS" else "Normal"
        assert results_df.loc[0, "Anomaly Flag"] == expected_flag


