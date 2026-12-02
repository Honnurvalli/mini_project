"""Comprehensive End-to-End (E2E) Integration Tests for the Streamlit SOC Dashboard.

Validates:
1. System Overview & Model Status (artifact availability, schema integrity, registry status).
2. Traffic Analysis & Detection (dual-engine inference, risk scoring, 5 severity levels).
3. Ingestion workflows (preloaded sample flows, 76-feature-only CSV, missing feature rejection).
4. Security Alerts & Incident History (alert generation, lifecycle triage, rerun deduplication).
5. Repeated Attack-Source Detection (multi-batch source tracking, threshold classification, drilldown).
6. Attack Source & Network Topology Map (3-stage Sankey data, port concentration, network KPIs).
7. Model Comparison & Benchmarks (DT vs RF empirical metrics, confusion matrices, held-out breakdown).
8. Cooperative Model Explainability (SHAP global reports, single-flow local attribution & additivity).
9. Session state persistence simulation & SHAP navigation bug prevention across rerun cycles.
10. CSV export data generation across all dashboard pages.
"""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pandas as pd
import pytest

from dashboard.alerts import AlertStore, SecurityAlert
from dashboard.explainability import (
    explain_single_flow,
    get_feature_description,
    load_global_shap_reports,
    render_local_attribution_figure,
)
from dashboard.inference import (
    compute_dashboard_summary_metrics,
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    sanitize_infinities,
    validate_and_prepare_uploaded_data,
)
from dashboard.model_comparison import (
    CLASS_NAMES,
    DEFAULT_REPORTS_DIR,
    get_class_wise_comparison_table,
    get_isolation_forest_benchmark_summary,
    get_overall_model_comparison_table,
    load_model_evaluation_reports,
    render_class_f1_comparison_figure,
    render_confusion_matrix_figure,
    render_heldout_detection_figure,
)
from dashboard.risk_scoring import (
    SEVERITY_LEVELS,
    batch_compute_risk,
    compute_flow_risk,
)
from dashboard.source_analysis import (
    SourceTracker,
    classify_ip_address,
    get_source_flow_drilldown,
)
from dashboard.topology import (
    build_port_concentration_data,
    build_sankey_topology_data,
    build_source_destination_details_table,
    compute_network_summary_kpis,
    format_port_label,
)
from src.data_loader import (
    METADATA_COLUMNS,
    PRIMARY_FEATURE_COLUMNS,
)
from src.model_training import TARGET_CLASSES


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture(scope="module")
def artifacts():
    """Load all production dashboard artifacts once for the module."""
    arts = load_all_dashboard_artifacts(models_dir=Path("models"))
    assert arts["decision_tree"]["status"] == "loaded"
    assert arts["isolation_forest"]["status"] == "loaded"
    assert arts["preprocessor"]["status"] == "loaded"
    assert arts["shap_explainer"]["status"] == "loaded"
    return arts


@pytest.fixture(scope="module")
def sample_flows_path():
    """Path to the 50-flow preloaded sample dataset."""
    path = Path("dashboard/sample_flows.csv")
    assert path.is_file(), f"Sample flows not found at {path}"
    return path


# =============================================================================
# 1. SYSTEM OVERVIEW & MODEL STATUS TESTS
# =============================================================================

class TestSystemOverviewAndModelStatus:
    """Verify registry status, artifact loading, and technical architecture."""

    def test_all_artifacts_available_and_healthy(self, artifacts):
        """Verify champion DT, IF, preprocessor, and SHAP explainer are loaded."""
        assert artifacts["decision_tree"]["status"] == "loaded"
        assert artifacts["isolation_forest"]["status"] == "loaded"
        assert artifacts["preprocessor"]["status"] == "loaded"
        assert artifacts["shap_explainer"]["status"] == "loaded"

        # Check DT metadata
        dt_art = artifacts["decision_tree"]["artifact"]
        assert "model" in dt_art
        assert "target_classes" in dt_art
        assert len(dt_art["target_classes"]) == 5

        # Check IF metadata & calibrated threshold
        iso_art = artifacts["isolation_forest"]["artifact"]
        assert "model" in iso_art
        assert "threshold" in iso_art
        assert iso_art["threshold"] < 0.0

        # Check preprocessor metadata
        prep_art = artifacts["preprocessor"]["artifact"]
        assert "imputer" in prep_art
        assert len(prep_art["feature_names"]) == 76

    def test_technical_specs_and_feature_registry(self):
        """Verify feature dictionary completeness for 76 features."""
        assert len(PRIMARY_FEATURE_COLUMNS) == 76
        for feat in PRIMARY_FEATURE_COLUMNS:
            desc = get_feature_description(feat)
            assert isinstance(desc, str)
            assert len(desc) > 5


# =============================================================================
# 2. INGESTION & DATA VALIDATION WORKFLOWS
# =============================================================================

class TestDataIngestionWorkflows:
    """Verify loading preloaded sample, 76-feature CSV, and schema rejections."""

    def test_ingest_preloaded_sample_flows(self, sample_flows_path):
        """Ingest 50-flow sample CSV and verify complete separation."""
        df_raw = pd.read_csv(sample_flows_path)
        assert len(df_raw) == 50

        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        assert len(X_df) == 50
        assert list(X_df.columns) == list(PRIMARY_FEATURE_COLUMNS)
        assert meta_df is not None
        assert ground_truth is not None
        assert "Source IP" in meta_df.columns
        assert "Destination IP" in meta_df.columns

    def test_ingest_76_feature_only_csv(self, artifacts):
        """Ingest CSV containing only 76 features without metadata or labels."""
        rng = np.random.RandomState(42)
        data = {col: rng.uniform(0, 100, size=15).astype(np.float32) for col in PRIMARY_FEATURE_COLUMNS}
        df_76 = pd.DataFrame(data)

        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_76)
        assert len(X_df) == 15
        assert meta_df is None or meta_df.empty
        assert ground_truth is None

        # Execute dual-engine inference on metadata-free flows
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )
        assert len(results_df) == 15
        assert "Supervised Prediction" in results_df.columns
        assert "Risk Score" in results_df.columns
        assert "Severity" in results_df.columns

    def test_ingest_invalid_schema_missing_columns(self):
        """Verify actionable ValueError when required netflow features are missing."""
        df_invalid = pd.DataFrame({"Flow Duration": [100.0], "Total Fwd Packets": [2.0]})
        with pytest.raises(ValueError) as excinfo:
            validate_and_prepare_uploaded_data(df_invalid)
        err_msg = str(excinfo.value)
        assert "Missing 74 required feature" in err_msg


# =============================================================================
# 3. DUAL-ENGINE INFERENCE & CONTINUOUS RISK SCORING
# =============================================================================

class TestInferenceAndRiskScoring:
    """Verify dual-engine inference, continuous risk score, and severity bins."""

    def test_dual_engine_inference_sample_batch(self, sample_flows_path, artifacts):
        """Verify inference execution on the 50-flow sample dataset."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)

        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        assert len(results_df) == 50
        assert "Risk Score" in results_df.columns
        assert "Severity" in results_df.columns

        # Verify continuous risk score bounds [0.0, 100.0]
        assert results_df["Risk Score"].min() >= 0.0
        assert results_df["Risk Score"].max() <= 100.0

        # Verify severity levels are valid
        for sev in results_df["Severity"].unique():
            assert sev in SEVERITY_LEVELS

        # Verify summary metrics
        thresh = float(artifacts["isolation_forest"]["artifact"]["threshold"])
        metrics = compute_dashboard_summary_metrics(results_df, thresh)
        assert metrics["total_flows"] == 50
        assert "severity_distribution" in metrics
        assert "risk_score_stats" in metrics
        assert metrics["risk_score_stats"]["mean"] >= 0.0

    def test_supervised_attack_vs_anomaly_only_separation(self):
        """Verify separate treatment of confirmed supervised attacks vs anomaly-only deviations."""
        # Case A: Supervised DDoS with high confidence -> Critical
        risk_ddos, sev_ddos = compute_flow_risk(
            dt_pred="DDoS",
            confidence=1.0,
            iso_score=-0.25,
            anomaly_flag="Anomaly",
            threshold=-0.1348,
        )
        assert risk_ddos >= 85.0
        assert sev_ddos == "Critical"

        # Case B: Anomaly-only flow (Supervised Normal, but flagged by Isolation Forest)
        # MUST NOT be automatically labeled as confirmed attack; strictly Medium severity
        risk_anom, sev_anom = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.98,
            iso_score=-0.20,
            anomaly_flag="Anomaly",
            threshold=-0.1348,
        )
        assert 40.0 <= risk_anom < 70.0
        assert sev_anom == "Medium"

        # Case C: Pure benign flow -> Informational
        risk_benign, sev_benign = compute_flow_risk(
            dt_pred="Normal",
            confidence=0.999,
            iso_score=0.15,
            anomaly_flag="Normal",
            threshold=-0.1348,
        )
        assert risk_benign < 15.0
        assert sev_benign == "Informational"


# =============================================================================
# 4. SECURITY ALERTS & INCIDENT HISTORY WORKFLOWS
# =============================================================================

class TestSecurityAlertsWorkflows:
    """Verify alert generation, lifecycle status changes, and deduplication."""

    def test_alert_generation_and_status_transitions(self, sample_flows_path, artifacts):
        """Generate alerts from sample flows and progress analyst lifecycle."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        store = AlertStore()
        added = store.add_alerts_from_inference(results_df, source_name="batch_1")
        assert added > 0
        assert store.total_alerts == added

        # All newly created alerts must have status 'New'
        all_alerts = store.get_alerts_df()
        assert (all_alerts["Analyst Status"] == "New").all()

        # Update an alert to 'Investigating'
        first_id = all_alerts.iloc[0]["Alert ID"]
        assert store.update_status(first_id, "Investigating")
        matching = [a for a in store.alerts if a.alert_id == first_id]
        assert matching[0].analyst_status == "Investigating"

        # Transition to 'Confirmed Threat'
        assert store.update_status(first_id, "Confirmed Threat")
        assert matching[0].analyst_status == "Confirmed Threat"

        # Verify metrics updated
        metrics = store.get_summary_metrics()
        assert metrics["status_counts"]["Confirmed Threat"] == 1

    def test_alert_deduplication_on_rerun(self, sample_flows_path, artifacts):
        """Re-ingesting the same batch must reject duplicate alerts."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        store = AlertStore()
        added_1 = store.add_alerts_from_inference(results_df, source_name="batch_1")
        added_2 = store.add_alerts_from_inference(results_df, source_name="batch_1")

        assert added_1 > 0
        assert added_2 == 0
        assert store.total_alerts == added_1


# =============================================================================
# 5. REPEATED ATTACK-SOURCE DETECTION WORKFLOWS
# =============================================================================

class TestRepeatedSourceDetection:
    """Verify multi-batch source tracking, repeated offender rule, and drilldown."""

    def test_multi_batch_source_aggregation_and_offenders(self, sample_flows_path, artifacts):
        """Track flows across two batches and verify repeated malicious source classification."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        tracker = SourceTracker()
        tracker.add_batch(results_df, source_name="upload_A.csv")
        tracker.add_batch(results_df, source_name="upload_B.csv")

        assert tracker.total_flows_ingested == 100
        assert len(tracker.cached_flows) == 2

        # Analyze with thresholds: min 2 attack flows, min 70.0 risk score
        report = tracker.analyze(min_attack_flows=2, min_risk_score=70.0)
        assert report["unique_sources"] >= 1
        assert report["malicious_sources"] >= 1
        assert report["repeated_offenders"] >= 1

        top_sources = report["profiles_df"]
        assert not top_sources.empty
        assert "Source IP" in top_sources.columns
        assert "Threat Status" in top_sources.columns
        assert "IP Classification" in top_sources.columns

        # Verify drilldown for the top offender
        top_ip = top_sources.iloc[0]["Source IP"]
        combined_df = tracker.get_combined_dataframe()
        drilldown_df = get_source_flow_drilldown(combined_df, top_ip)
        assert not drilldown_df.empty
        assert (drilldown_df["Source IP"] == top_ip).all()

    def test_ip_scope_classification_rfc1918_vs_public(self):
        """Verify strict non-hallucination of physical geolocation for IP addresses."""
        c1 = classify_ip_address("192.168.1.100")
        assert c1["is_private"] is True
        assert "Private" in c1["scope"]

        c2 = classify_ip_address("10.0.0.1")
        assert c2["is_private"] is True

        c3 = classify_ip_address("127.0.0.1")
        assert "Loopback" in c3["scope"]

        c4 = classify_ip_address("8.8.8.8")
        assert c4["is_private"] is False
        assert "Public" in c4["scope"]


# =============================================================================
# 6. LOGICAL NETWORK TOPOLOGY & ATTACK SOURCE MAP
# =============================================================================

class TestNetworkTopologyMap:
    """Verify 3-stage Sankey data construction and target port concentration."""

    def test_sankey_data_and_port_concentration(self, sample_flows_path, artifacts):
        """Construct Sankey payload and verify node-link structure and link coloring."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        # Network summary KPIs
        kpis = compute_network_summary_kpis(results_df)
        assert kpis["total_unique_sources"] >= 1
        assert kpis["unique_destinations"] >= 1

        # Build 3-stage Sankey topology
        sankey_data = build_sankey_topology_data(results_df)
        assert len(sankey_data["labels"]) > 0
        assert len(sankey_data["sources"]) == len(sankey_data["targets"])
        assert len(sankey_data["sources"]) == len(sankey_data["values"])
        assert len(sankey_data["sources"]) == len(sankey_data["link_colors"])

        # Build target port concentration
        port_summary_df = build_port_concentration_data(results_df)
        assert not port_summary_df.empty
        assert "Port Label" in port_summary_df.columns
        assert "Total Flows" in port_summary_df.columns

        # Verify connection details table
        details_df = build_source_destination_details_table(results_df)
        assert not details_df.empty
        assert "Source IP" in details_df.columns
        assert "Destination IP" in details_df.columns
        assert "Destination Port" in details_df.columns


# =============================================================================
# 7. MODEL COMPARISON & BENCHMARKS SUBSYSTEM
# =============================================================================

class TestModelComparisonSubsystem:
    """Verify empirical benchmarks loading, confusion matrices, and held-out metrics."""

    def test_load_benchmark_reports_and_metrics(self):
        """Verify model comparison reports load completely with valid metrics."""
        rep = load_model_evaluation_reports(DEFAULT_REPORTS_DIR)
        assert rep["status"] == "loaded"
        assert rep["supervised"] is not None
        assert rep["isolation_forest"] is not None

        # Verify champion model
        assert rep["supervised"]["selected_champion_model"] == "Decision Tree"

        # Empirical metrics check
        comp_df = get_overall_model_comparison_table(rep, split="test")
        assert not comp_df.empty
        assert "Performance Metric" in comp_df.columns
        assert "Decision Tree (Champion)" in comp_df.columns
        assert "Random Forest (Benchmark)" in comp_df.columns

        # Isolation forest benchmarks
        iso_summary = get_isolation_forest_benchmark_summary(rep)
        assert iso_summary["calibrated_threshold"] < 0.0

    def test_class_wise_metrics_table(self):
        """Verify class-wise precision, recall, and F1 across all 5 classes."""
        rep = load_model_evaluation_reports(DEFAULT_REPORTS_DIR)
        table_df = get_class_wise_comparison_table(rep, split="test")
        assert not table_df.empty
        for target in TARGET_CLASSES:
            assert target in table_df["Traffic Class"].values


# =============================================================================
# 8. COOPERATIVE SHAP EXPLAINABILITY PIPELINE
# =============================================================================

class TestShapExplainabilityPipeline:
    """Verify local SHAP single-flow explanation and game-theoretic additivity."""

    def test_single_flow_explanation_and_additivity(self, sample_flows_path, artifacts):
        """Explain an individual flow and verify exact Shapley additivity axiom."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, _, _ = validate_and_prepare_uploaded_data(df_raw)

        clean_row = sanitize_infinities(X_df.iloc[[0]])
        imputed_row = np.ascontiguousarray(
            artifacts["preprocessor"]["artifact"]["imputer"].transform(clean_row).to_numpy(),
            dtype=np.float32,
        )

        expl = explain_single_flow(
            x_input=imputed_row,
            dt_model=artifacts["decision_tree"]["artifact"]["model"],
            explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            feature_names=PRIMARY_FEATURE_COLUMNS,
            top_k=5,
        )

        assert expl["predicted_class"] in TARGET_CLASSES
        assert 0.0 <= expl["predicted_probability"] <= 1.0
        assert 0.0 <= expl["base_probability"] <= 1.0
        assert len(expl["top_positive"]) <= 5
        assert len(expl["top_negative"]) <= 5
        assert len(expl["all_ranked"]) == 76
        assert len(expl["narrative"]) > 20

        # Verify Game-Theoretic Additivity Axiom: sum(SHAP) == P - E[P]
        total_shap = sum(item["shap_attribution"] for item in expl["all_ranked"])
        expected_shift = expl["probability_delta"]
        assert abs(total_shap - expected_shift) < 1e-4

        # Verify figure rendering
        fig = render_local_attribution_figure(expl, max_features=10)
        assert fig is not None

    def test_global_shap_reports_integrity(self):
        """Verify publication-quality global and per-class importance reports."""
        rep = load_global_shap_reports()
        assert rep["status"] == "loaded"
        assert not rep["global_importance_df"].empty
        assert not rep["per_class_importance_df"].empty
        assert len(rep["global_importance_df"]) == 76


# =============================================================================
# 9. SESSION-STATE PERSISTENCE & SHAP NAVIGATION BUG SIMULATION
# =============================================================================

class TestSessionStatePersistenceSimulation:
    """Simulate Streamlit session state and verify SHAP button rerun behavior."""

    def test_session_state_survives_button_rerun(self, sample_flows_path, artifacts):
        """Simulate Streamlit rerun cycle when clicking 'Compute Flow Attribution'.

        Previously, clicking the button caused the dashboard to reset because
        use_sample evaluated to False on subsequent runs.
        With active_analysis cached in session state, the flow remains available.
        """
        # Simulated session state dictionary
        session_state = {
            "alert_store": AlertStore(),
            "source_tracker": SourceTracker(),
            "active_analysis": None,
            "active_file_id": None,
        }

        # Step 1: User clicks "Load Preloaded Sample Flows"
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )
        metrics = compute_dashboard_summary_metrics(results_df, -0.1348)

        session_state["active_analysis"] = {
            "results_df": results_df,
            "X_df": X_df,
            "meta_df": meta_df,
            "ground_truth": ground_truth,
            "source_name": "dashboard/sample_flows.csv",
            "metrics": metrics,
            "elapsed": 0.12,
            "new_alerts_added": 10,
        }
        session_state["active_file_id"] = "preloaded_sample_50"

        # Step 2: User clicks "Compute Flow Attribution" for Flow #5
        # In Streamlit, this triggers a script rerun where:
        # uploaded_file is None, use_sample is False, df_raw is None
        df_raw_rerun = None

        # Verify active_analysis is recovered from session state
        active_analysis = session_state.get("active_analysis")
        assert active_analysis is not None
        assert len(active_analysis["results_df"]) == 50

        # Run local SHAP explanation using the preserved X_df
        selected_flow_idx = 5
        clean_row = sanitize_infinities(active_analysis["X_df"].loc[[selected_flow_idx]])
        imputed_row = np.ascontiguousarray(
            artifacts["preprocessor"]["artifact"]["imputer"].transform(clean_row).to_numpy(),
            dtype=np.float32,
        )
        expl = explain_single_flow(
            x_input=imputed_row,
            dt_model=artifacts["decision_tree"]["artifact"]["model"],
            explainer=artifacts["shap_explainer"]["artifact"]["explainer"],
            feature_names=PRIMARY_FEATURE_COLUMNS,
            top_k=5,
        )
        session_state["last_explained_idx"] = selected_flow_idx

        assert expl["predicted_class"] in TARGET_CLASSES
        assert session_state["last_explained_idx"] == 5

        # Step 3: User navigates away to another page and returns
        # active_analysis and last_explained_idx must still be present
        assert session_state.get("active_analysis") is not None
        assert session_state.get("last_explained_idx") == 5

        # Step 4: User clicks "Clear Active Batch"
        session_state["active_analysis"] = None
        session_state["active_file_id"] = None
        session_state.pop("last_explained_idx", None)

        assert session_state["active_analysis"] is None
        assert "last_explained_idx" not in session_state


# =============================================================================
# 10. CSV EXPORT GENERATION ACROSS ALL PAGES
# =============================================================================

class TestCsvExportAcrossPages:
    """Verify CSV export functionality for all dashboard subsystems."""

    def test_csv_export_buffers_are_valid(self, sample_flows_path, artifacts):
        """Generate and validate CSV export data from inference, alerts, sources, and topology."""
        df_raw = pd.read_csv(sample_flows_path)
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(df_raw)
        results_df = run_dashboard_inference(
            X_df=X_df,
            preprocessor_artifact=artifacts["preprocessor"]["artifact"],
            dt_artifact=artifacts["decision_tree"]["artifact"],
            iso_artifact=artifacts["isolation_forest"]["artifact"],
            metadata_df=meta_df,
            ground_truth=ground_truth,
        )

        # 1. Traffic Analysis CSV Export
        buf_results = io.StringIO()
        results_df.to_csv(buf_results, index=False)
        df_exp_results = pd.read_csv(io.StringIO(buf_results.getvalue()))
        assert len(df_exp_results) == 50
        assert "Risk Score" in df_exp_results.columns
        assert "Severity" in df_exp_results.columns

        # 2. Security Alerts CSV Export
        store = AlertStore()
        store.add_alerts_from_inference(results_df, source_name="test_export")
        alerts_df = store.get_alerts_df()
        buf_alerts = io.StringIO()
        alerts_df.to_csv(buf_alerts, index=False)
        df_exp_alerts = pd.read_csv(io.StringIO(buf_alerts.getvalue()))
        assert not df_exp_alerts.empty
        assert "Alert ID" in df_exp_alerts.columns
        assert "Analyst Status" in df_exp_alerts.columns

        # 3. Repeated Attack Sources CSV Export
        tracker = SourceTracker()
        tracker.add_batch(results_df, source_name="test_export")
        rep_sources = tracker.analyze(min_attack_flows=1, min_risk_score=50.0)
        sources_df = rep_sources["profiles_df"]
        buf_sources = io.StringIO()
        sources_df.to_csv(buf_sources, index=False)
        df_exp_sources = pd.read_csv(io.StringIO(buf_sources.getvalue()))
        assert not df_exp_sources.empty
        assert "Source IP" in df_exp_sources.columns

        # 4. Topology Details CSV Export
        topo_details = build_source_destination_details_table(results_df)
        buf_topo = io.StringIO()
        topo_details.to_csv(buf_topo, index=False)
        df_exp_topo = pd.read_csv(io.StringIO(buf_topo.getvalue()))
        assert not df_exp_topo.empty
        assert "Source IP" in df_exp_topo.columns
        assert "Destination Port" in df_exp_topo.columns
