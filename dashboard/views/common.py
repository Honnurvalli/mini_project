"""Shared session state, ingestion helpers, navigation, and technical documentation drawer."""

from __future__ import annotations

import platform
import time
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from dashboard.alerts import AlertStore
from dashboard.explainability import get_feature_description
from dashboard.inference import (
    CASCADE_ROUTING_THRESHOLD,
    ENGINE_MODE_CASCADE,
    ENGINE_MODE_DT,
    MAX_UPLOAD_ROWS,
    analyze_numeric_coercion,
    compute_dashboard_summary_metrics,
    read_csv_with_encoding_fallback,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)
from dashboard.risk_scoring import SEVERITY_LEVELS
from dashboard.source_analysis import SourceTracker
from dashboard.theme import render_section_heading
from src.data_loader import METADATA_COLUMNS, PRIMARY_FEATURE_COLUMNS

# -----------------------------------------------------------------------------
# Six-Page Canonical Navigation Constants
# -----------------------------------------------------------------------------
PAGE_SECURITY_OVERVIEW = "Security Overview"
PAGE_TRAFFIC_ANALYSIS = "Traffic Analysis"
PAGE_AI_EXPLAINABILITY = "AI Detection & Explainability"
PAGE_NETWORK_INTELLIGENCE = "Network Intelligence"
PAGE_SECURITY_ALERTS = "Security Alerts"
PAGE_MODEL_PERFORMANCE = "Model Performance"

NAV_PAGES: tuple[str, ...] = (
    PAGE_SECURITY_OVERVIEW,
    PAGE_TRAFFIC_ANALYSIS,
    PAGE_AI_EXPLAINABILITY,
    PAGE_NETWORK_INTELLIGENCE,
    PAGE_SECURITY_ALERTS,
    PAGE_MODEL_PERFORMANCE,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLE_FLOWS_PATH = PROJECT_ROOT / "dashboard" / "sample_flows.csv"
SAMPLE_76_PATH = PROJECT_ROOT / "dashboard" / "sample_76features_only.csv"

MODE_LABEL_STANDARD = "Standard Production (Decision Tree)"
MODE_LABEL_CASCADE = "Experimental Cascade (DT -> HGBC g0.5)"
ENGINE_MODE_LABELS: dict[str, str] = {
    ENGINE_MODE_DT: MODE_LABEL_STANDARD,
    ENGINE_MODE_CASCADE: MODE_LABEL_CASCADE,
}


def init_session_state() -> None:
    """Initialize required Streamlit session state keys without overwriting active data."""
    if "alert_store" not in st.session_state:
        st.session_state["alert_store"] = AlertStore()
    if "source_tracker" not in st.session_state:
        st.session_state["source_tracker"] = SourceTracker()
    if "active_analysis" not in st.session_state:
        st.session_state["active_analysis"] = None
    if "active_file_id" not in st.session_state:
        st.session_state["active_file_id"] = None
    if "staged_dataset" not in st.session_state:
        st.session_state["staged_dataset"] = None
    if "alert_history" not in st.session_state:
        st.session_state["alert_history"] = []
    if "nav_page" not in st.session_state:
        st.session_state["nav_page"] = PAGE_SECURITY_OVERVIEW
    if "show_tech_docs" not in st.session_state:
        st.session_state["show_tech_docs"] = False
    if "last_handled_upload_id" not in st.session_state:
        st.session_state["last_handled_upload_id"] = None
    if "last_upload_error" not in st.session_state:
        st.session_state["last_upload_error"] = None
    if "supervised_engine_mode" not in st.session_state:
        st.session_state["supervised_engine_mode"] = ENGINE_MODE_DT
    if "active_engine_mode" not in st.session_state:
        st.session_state["active_engine_mode"] = None


def navigate_to(page_name: str) -> None:
    """Queue safe programmatic navigation before sidebar radio renders."""
    if page_name in NAV_PAGES:
        st.session_state["_nav_target"] = page_name


def apply_pending_navigation() -> None:
    """Apply queued navigation target prior to rendering the navigation widget."""
    target = st.session_state.pop("_nav_target", None)
    if target in NAV_PAGES:
        st.session_state["nav_page"] = target


def clear_active_batch() -> None:
    """Reset the active batch and cached flow explanation without clearing cumulative alerts/sources."""
    st.session_state["active_analysis"] = None
    st.session_state["active_file_id"] = None
    st.session_state["active_engine_mode"] = None
    st.session_state["staged_dataset"] = None
    st.session_state["last_upload_error"] = None
    st.session_state.pop("last_explained_idx", None)
    st.session_state.pop("active_flow_explanation", None)
    st.session_state.pop("active_flow_key", None)
    st.session_state.pop("xai_flow_selector", None)


def inspect_prepared_dataset(
    df_raw: pd.DataFrame,
    X_df: pd.DataFrame,
    meta_df: pd.DataFrame,
    ground_truth: pd.Series | None,
    source_name: str,
    file_id: str,
    encoding_used: str = "utf-8",
) -> dict[str, Any]:
    """Build structured dataset metadata and missing-value diagnostics after validation."""
    raw_cols = [str(c).strip() for c in df_raw.columns]
    meta_present = list(meta_df.columns) if meta_df is not None else []
    schema_label = (
        "CICIDS2017 Full Schema (with Metadata)"
        if len(meta_present) >= 4
        else ("Partial Metadata + 76 Features" if meta_present else "76-Feature Baseline Schema")
    )

    nan_count = int(X_df.isna().sum().sum())
    inf_count = 0
    for col in X_df.columns:
        s = X_df[col]
        if pd.api.types.is_numeric_dtype(s):
            inf_count += int((s == float("inf")).sum() + (s == float("-inf")).sum())

    cols_with_missing = int((X_df.isna().sum() > 0).sum())
    coercion_report = analyze_numeric_coercion(df_raw=df_raw, X_df=X_df)

    return {
        "source_name": source_name,
        "file_id": file_id,
        "record_count": int(len(X_df)),
        "raw_column_count": int(len(raw_cols)),
        "feature_count": int(len(X_df.columns)),
        "metadata_columns_count": int(len(meta_present)),
        "metadata_columns": meta_present,
        "ground_truth_present": ground_truth is not None,
        "detected_schema": schema_label,
        "validation_status": "Validated (76/76 canonical features)",
        "missing_value_count": nan_count,
        "infinite_value_count": inf_count,
        "columns_with_missing": cols_with_missing,
        "encoding_used": encoding_used,
        "original_missing_count": coercion_report["original_missing_count"],
        "coerced_invalid_count": coercion_report["coerced_invalid_count"],
        "partially_invalid_columns": coercion_report["partially_invalid_columns"],
        "partial_coercion_details": coercion_report["partial_coercion_details"],
    }


def execute_inference_and_store(
    X_df: pd.DataFrame,
    meta_df: pd.DataFrame,
    ground_truth: pd.Series | None,
    source_name: str,
    file_id: str,
    artifacts: dict[str, Any],
    dataset_info: dict[str, Any] | None = None,
    engine_mode: str | None = None,
) -> dict[str, Any]:
    """Execute dual-engine inference and update active_analysis, alert_store, and source_tracker."""
    prep_info = artifacts["preprocessor"]
    dt_info = artifacts["decision_tree"]
    iso_info = artifacts["isolation_forest"]

    selected_mode = engine_mode or str(st.session_state.get("supervised_engine_mode", ENGINE_MODE_DT))
    use_cascade = selected_mode == ENGINE_MODE_CASCADE
    hgbc_artifact: dict[str, Any] | None = None
    if use_cascade:
        hgbc_info = artifacts.get("hgbc_cascade", {})
        if hgbc_info.get("status") != "loaded" or hgbc_info.get("artifact") is None:
            err_detail = hgbc_info.get("error") or "Experimental Stage-2 HGBC artifact is unavailable."
            raise RuntimeError(f"Experimental Hybrid Cascade cannot run: {err_detail}")
        hgbc_artifact = hgbc_info["artifact"]

    t0 = time.time()
    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_info["artifact"],
        dt_artifact=dt_info["artifact"],
        iso_artifact=iso_info["artifact"],
        metadata_df=meta_df,
        ground_truth=ground_truth,
        batch_size=5000,
        hgbc_artifact=hgbc_artifact,
        use_cascade=use_cascade,
        routing_threshold=CASCADE_ROUTING_THRESHOLD,
    )
    elapsed = max(time.time() - t0, 1e-4)
    threshold_val = float(iso_info["threshold"])
    metrics = compute_dashboard_summary_metrics(results_df, threshold_val)

    alert_store: AlertStore = st.session_state["alert_store"]
    source_tracker: SourceTracker = st.session_state["source_tracker"]

    mode_sig = f"{file_id}::{selected_mode}::{alert_store.compute_batch_signature(results_df, source_name=source_name)}"
    new_alerts_added = alert_store.add_alerts_from_inference(
        results_df=results_df,
        batch_signature=mode_sig,
        source_name=source_name,
        min_severity="Low",
    )
    source_tracker.add_batch(
        results_df=results_df,
        source_name=source_name,
        batch_signature=mode_sig,
    )

    payload = {
        "results_df": results_df,
        "X_df": X_df,
        "meta_df": meta_df,
        "ground_truth": ground_truth,
        "source_name": source_name,
        "metrics": metrics,
        "elapsed": elapsed,
        "new_alerts_added": new_alerts_added,
        "dataset_info": dataset_info,
        "engine_mode": selected_mode,
    }
    st.session_state["active_analysis"] = payload
    st.session_state["active_file_id"] = file_id
    st.session_state["active_engine_mode"] = selected_mode
    st.session_state.pop("last_explained_idx", None)
    st.session_state.pop("active_flow_explanation", None)
    st.session_state.pop("active_flow_key", None)
    st.session_state.pop("xai_flow_selector", None)
    return payload


def load_and_run_sample_csv(
    artifacts: dict[str, Any],
    sample_path: Path = SAMPLE_FLOWS_PATH,
    source_name: str = "dashboard/sample_flows.csv",
    file_id: str = "preloaded_sample_50",
) -> dict[str, Any] | None:
    """Load a preloaded sample CSV, validate via standard pipeline, and run inference."""
    if not sample_path.is_file():
        st.error(f"Preloaded sample file (`{source_name}`) was not found.")
        return None
    df_sample, encoding_used = read_csv_with_encoding_fallback(sample_path)
    X_s, meta_s, gt_s = validate_and_prepare_uploaded_data(df_sample, max_rows=MAX_UPLOAD_ROWS)
    info = inspect_prepared_dataset(
        df_raw=df_sample,
        X_df=X_s,
        meta_df=meta_s,
        ground_truth=gt_s,
        source_name=source_name,
        file_id=file_id,
        encoding_used=encoding_used,
    )
    st.session_state["staged_dataset"] = {
        "X_df": X_s,
        "meta_df": meta_s,
        "ground_truth": gt_s,
        "source_name": source_name,
        "file_id": file_id,
        "dataset_info": info,
    }
    return execute_inference_and_store(
        X_df=X_s,
        meta_df=meta_s,
        ground_truth=gt_s,
        source_name=source_name,
        file_id=file_id,
        artifacts=artifacts,
        dataset_info=info,
    )


def load_and_run_sample_batch(artifacts: dict[str, Any]) -> dict[str, Any] | None:
    """Load dashboard/sample_flows.csv, validate, and run dual-engine analysis."""
    return load_and_run_sample_csv(
        artifacts=artifacts,
        sample_path=SAMPLE_FLOWS_PATH,
        source_name="dashboard/sample_flows.csv",
        file_id="preloaded_sample_50",
    )


def load_and_run_sample_76_batch(artifacts: dict[str, Any]) -> dict[str, Any] | None:
    """Load dashboard/sample_76features_only.csv, validate, and run dual-engine analysis."""
    return load_and_run_sample_csv(
        artifacts=artifacts,
        sample_path=SAMPLE_76_PATH,
        source_name="dashboard/sample_76features_only.csv",
        file_id="preloaded_sample_76",
    )


def render_technical_documentation(artifacts: dict[str, Any], expanded: bool = False) -> None:
    """Render compact collapsible Technical Settings & Documentation section."""
    with st.expander("Technical Settings & Documentation", expanded=expanded):
        st.caption(
            "Reference specifications, preprocessing methodology, model configurations, threshold definitions, "
            "mathematical formulations, and dataset documentation."
        )
        tab_feats, tab_models, tab_formulas, tab_data, tab_sys = st.tabs([
            "76-Feature Spec",
            "Models & Thresholds",
            "Technical Formulas",
            "Dataset & Isolation",
            "System Info",
        ])

        with tab_feats:
            st.markdown("**Canonical 76 Statistical Netflow Features & Descriptions**")
            search_feat = st.text_input(
                "Search feature name or description",
                placeholder="e.g. Init_Win, IAT, Packet Length",
                key="tech_doc_feat_search",
            )
            feat_rows = [
                {
                    "#": idx + 1,
                    "Feature Name": f,
                    "Technical Description": get_feature_description(f),
                }
                for idx, f in enumerate(PRIMARY_FEATURE_COLUMNS)
            ]
            feat_df = pd.DataFrame(feat_rows)
            if search_feat.strip():
                q = search_feat.strip().lower()
                mask = (
                    feat_df["Feature Name"].str.lower().str.contains(q, regex=False)
                    | feat_df["Technical Description"].str.lower().str.contains(q, regex=False)
                )
                feat_df = feat_df[mask]
            st.dataframe(feat_df, width="stretch", hide_index=True, height=340)

        with tab_models:
            st.markdown("**Preprocessing Methodology**")
            st.markdown(
                "- **Infinity Sanitization:** Positive and negative infinities (`+inf`, `-inf`) are converted to `NaN` prior to imputation.\n"
                "- **Training-Fitted Imputation:** Missing values are imputed using the frozen `SimpleImputer(strategy='median')` fitted strictly on the training split (`models/preprocessor.joblib`).\n"
                "- **Duplicate Header Handling:** CICIDS2017 duplicate `Fwd Header Length.1` is dropped cleanly when `Fwd Header Length` is present; ambiguous duplicate headers are rejected.\n"
                "- **Strict Feature Ordering:** Input tensors are aligned to the exact 76 `PRIMARY_FEATURE_COLUMNS` in `float32`."
            )

            st.markdown("**Model Configurations & Threshold Definitions**")
            dt_info = artifacts["decision_tree"]
            iso_info = artifacts["isolation_forest"]
            thresh_raw = float(iso_info.get("threshold", -0.13483178615570068)) if iso_info.get("status") == "loaded" else -0.13483178615570068

            cfg_df = pd.DataFrame([
                {
                    "Component": "Decision Tree (Champion)",
                    "Status": dt_info["status"].upper(),
                    "Role": "Operational Supervised Classifier",
                    "Configuration": "DecisionTreeClassifier(max_depth=20, class_weight='balanced', random_state=42)",
                    "Threshold / Calibration": "predict_proba argmax across 5 modeled classes",
                },
                {
                    "Component": "Isolation Forest (Baseline)",
                    "Status": iso_info["status"].upper(),
                    "Role": "Operational Anomaly Detector",
                    "Configuration": "IsolationForest(n_estimators=100, max_samples=256, max_features=1.0, contamination='auto', random_state=42)",
                    "Threshold / Calibration": f"Raw <= {thresh_raw:.6f} (Harmonised A(x) >= {-thresh_raw:.6f}, 1.0% Val Normal P01)",
                },
                {
                    "Component": "Random Forest (Benchmark)",
                    "Status": artifacts["random_forest"]["status"].upper(),
                    "Role": "Offline Supervised Comparison",
                    "Configuration": "RandomForestClassifier(n_estimators=30, max_depth=15, class_weight='balanced', random_state=42)",
                    "Threshold / Calibration": "Evaluation reference only",
                },
                {
                    "Component": "Candidate H9 Isolation Forest",
                    "Status": "OFFLINE BENCHMARK",
                    "Role": "Experimental Benchmark Candidate",
                    "Configuration": "IsolationForest(n_estimators=100, max_samples=2048, max_depth=11, max_features=0.50, random_state=42)",
                    "Threshold / Calibration": "Split-calibrated 1.0% budget: Raw <= -0.074220 (A(x) >= +0.074220); NOT active in inference",
                },
                {
                    "Component": "SHAP TreeExplainer",
                    "Status": artifacts["shap_explainer"]["status"].upper(),
                    "Role": "Post-Hoc Local & Global Explainability",
                    "Configuration": "Interventional TreeExplainer with 200-flow stratified training background",
                    "Threshold / Calibration": "Additivity verified (< 1e-4 tolerance; max observed error 1.46e-7)",
                },
                {
                    "Component": "HGBC Stage 2 (hgbc_regdeep_g0.5)",
                    "Status": (
                        "OPT-IN ACTIVE (EXPERIMENTAL)"
                        if artifacts.get("hgbc_cascade", {}).get("status") == "loaded"
                        and st.session_state.get("supervised_engine_mode") == ENGINE_MODE_CASCADE
                        else (
                            "STANDBY (OPT-IN)"
                            if artifacts.get("hgbc_cascade", {}).get("status") == "loaded"
                            else "UNAVAILABLE"
                        )
                    ),
                    "Role": "Experimental Hybrid Cascade Stage 2 (DT -> HGBC)",
                    "Configuration": "HistGradientBoostingClassifier(max_iter=300, n_iter_=85, max_leaf_nodes=63, l2=2.0, lr=0.06, gamma=0.5)",
                    "Threshold / Calibration": "Triggered strictly when Stage-1 DT max_prob < 1.0 - 1e-12; SHAP via model_output='raw' (Δz)",
                },
            ])
            st.dataframe(cfg_df, width="stretch", hide_index=True)

        with tab_formulas:
            st.markdown("**1. Isolation Forest Harmonised Score Convention**")
            st.latex(r"A(x) = -\text{decision\_function}(x), \quad \text{Anomaly} \iff A(x) \ge \tau_A \iff \text{decision\_function}(x) \le \tau_{\text{raw}}")
            st.markdown("**2. Deterministic Piecewise Risk Scoring (0.0 – 100.0)**")
            st.markdown(
                "Base weights: `Botnet=80.0`, `DDoS=80.0`, `Brute Force=60.0`, `Port Scan=35.0`, `Normal=5.0`. "
                "Severity tiers: `Critical [85.0–100.0]`, `High [70.0–84.9]`, `Medium [40.0–69.9]`, `Low [15.0–39.9]`, `Informational [0.0–14.9]`."
            )
            st.latex(
                r"\text{Score}_{\text{confirmed}} = \min\!\left(100,\; W_{\text{class}} \cdot P_{\text{conf}} + 15.0 + 5.0 \cdot \min\!\left(1.0, \frac{\tau_{\text{raw}} - S_{\text{iso}}}{0.12}\right)\right)"
            )
            st.latex(
                r"\text{Score}_{\text{anomaly-only}} = 45.0 + 20.0 \cdot \min\!\left(1.0, \frac{\tau_{\text{raw}} - S_{\text{iso}}}{0.12}\right) \in [45.0, 65.0]"
            )
            st.markdown("**3. SHAP Probability Additivity Axiom**")
            st.latex(r"\sum_{j=1}^{76} \phi_{j,c}(x) + E[P(Y=c)] = P(Y=c \mid x)")

        with tab_data:
            st.markdown("**CICIDS2017 Dataset Partitions**")
            st.markdown(
                "- **Total Valid Flows:** 2,830,743 records across 8 capture files (Monday–Friday).\n"
                "- **Dataset A (5 Modeled Classes, 2,575,855 flows):** `Normal` (2,273,097), `Port Scan` (158,930), `DDoS` (128,027), `Brute Force` (13,835), `Botnet` (1,966), split 70% Train (1,803,098) / 15% Validation (386,378) / 15% Test (386,379).\n"
                "- **Dataset C (9 Held-Out Unmodeled Attack Families, 254,888 flows):** `DoS Hulk` (231,073), `DoS GoldenEye` (10,293), `DoS slowloris` (5,796), `DoS Slowhttptest` (5,499), `Web Attack - Brute Force` (1,507), `Web Attack - XSS` (652), `Infiltration` (36), `Web Attack - Sql Injection` (21), `Heartbleed` (11)."
            )
            st.markdown("**Metadata Isolation Policy**")
            st.markdown(
                f"The 7 environmental metadata attributes ({', '.join(f'`{c}`' for c in METADATA_COLUMNS)}) and `Label` "
                "are strictly excluded from model feature matrices and preserved solely for analyst triage, alert tracking, and logical topology mapping."
            )

        with tab_sys:
            sys_rows = [
                {"Property": "Application", "Value": "XAI-NIDS (Phase 4 Dark SOC Frontend)"},
                {"Property": "Execution Mode", "Value": f"Offline Batch Evaluation (Max {MAX_UPLOAD_ROWS:,} flows/upload)"},
                {"Property": "Python Runtime", "Value": platform.python_version()},
                {"Property": "Platform", "Value": platform.platform()},
                {"Property": "Streamlit Version", "Value": st.__version__},
                {"Property": "Active Operational Models", "Value": "Champion Decision Tree + Baseline Isolation Forest"},
                {"Property": "Selected Supervised Mode", "Value": ENGINE_MODE_LABELS.get(st.session_state.get("supervised_engine_mode", ENGINE_MODE_DT), MODE_LABEL_STANDARD)},
                {"Property": "Session Alert Queue", "Value": f"{st.session_state['alert_store'].total_alerts:,} alerts"},
                {"Property": "Session Tracked Flows", "Value": f"{st.session_state['source_tracker'].total_flows_ingested:,} flows"},
            ]
            st.dataframe(pd.DataFrame(sys_rows), width="stretch", hide_index=True)
