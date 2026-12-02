"""Streamlit Modern Dark SOC Dashboard for XAI-NIDS.

Six-page consolidated SOC architecture:
1. Security Overview
2. Traffic Analysis
3. AI Detection & Explainability
4. Network Intelligence
5. Security Alerts
6. Model Performance
"""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import matplotlib
matplotlib.use("Agg")
import streamlit as st

from dashboard.alerts import AlertStore
from dashboard.explainability import load_global_shap_reports
from dashboard.inference import (
    DEFAULT_MODELS_DIR,
    DEFAULT_RESULTS_DIR,
    DEFAULT_SHAP_DIR,
    ENGINE_MODE_CASCADE,
    ENGINE_MODE_DT,
    MAX_UPLOAD_ROWS,
    load_all_dashboard_artifacts,
)
from dashboard.model_comparison import load_model_evaluation_reports
from dashboard.source_analysis import SourceTracker
from dashboard.theme import (
    inject_soc_theme,
    status_badge_html,
)
from dashboard.views.ai_explainability import render_ai_explainability_page
from dashboard.views.common import (
    MODE_LABEL_CASCADE,
    MODE_LABEL_STANDARD,
    NAV_PAGES,
    PAGE_AI_EXPLAINABILITY,
    PAGE_MODEL_PERFORMANCE,
    PAGE_NETWORK_INTELLIGENCE,
    PAGE_SECURITY_ALERTS,
    PAGE_SECURITY_OVERVIEW,
    PAGE_TRAFFIC_ANALYSIS,
    apply_pending_navigation,
    init_session_state,
    render_technical_documentation,
)
from dashboard.views.model_performance import render_model_performance_page
from dashboard.views.network_intelligence import render_network_intelligence_page
from dashboard.views.security_alerts import render_security_alerts_page
from dashboard.views.security_overview import render_security_overview_page
from dashboard.views.traffic_analysis import render_traffic_analysis_page


st.set_page_config(
    page_title="XAI-NIDS | Dark SOC Dashboard",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_soc_theme()


@st.cache_resource(show_spinner="Loading operational models and explainability artifacts...")
def get_cached_artifacts() -> dict:
    """Load model artifacts once and cache in memory."""
    return load_all_dashboard_artifacts(
        models_dir=DEFAULT_MODELS_DIR,
        shap_dir=DEFAULT_SHAP_DIR,
    )


@st.cache_resource(show_spinner="Loading precomputed global SHAP reports...")
def get_cached_shap_reports() -> dict:
    """Load precomputed global and class-wise SHAP summary reports once."""
    return load_global_shap_reports(shap_dir=DEFAULT_SHAP_DIR)


@st.cache_resource(show_spinner="Loading model evaluation and benchmark reports...")
def get_cached_comparison_reports() -> dict:
    """Load precomputed model comparison and benchmark reports once."""
    return load_model_evaluation_reports(reports_dir=DEFAULT_RESULTS_DIR)


artifacts = get_cached_artifacts()
shap_reports = get_cached_shap_reports()
comparison_reports = get_cached_comparison_reports()

init_session_state()
apply_pending_navigation()

alert_store: AlertStore = st.session_state["alert_store"]
source_tracker: SourceTracker = st.session_state["source_tracker"]
dt_info = artifacts["decision_tree"]
iso_info = artifacts["isolation_forest"]
prep_info = artifacts["preprocessor"]
shap_info = artifacts["shap_explainer"]
hgbc_info = artifacts.get("hgbc_cascade", {"status": "unavailable", "error": "Not configured"})
cascade_available = hgbc_info.get("status") == "loaded"
if not cascade_available and st.session_state.get("supervised_engine_mode") == ENGINE_MODE_CASCADE:
    st.session_state["supervised_engine_mode"] = ENGINE_MODE_DT

# -----------------------------------------------------------------------------
# Left Sidebar: Branding, Six-Page Navigation, Telemetry & Model Registry
# -----------------------------------------------------------------------------
with st.sidebar:
    st.markdown(
        """
        <div class="soc-brand">
            <div class="soc-brand-title">XAI-<span class="soc-brand-accent">NIDS</span></div>
            <div class="soc-brand-sub">Explainable AI-Based Network Intrusion Detection System</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    nav_choice = st.radio(
        "SOC Navigation",
        options=list(NAV_PAGES),
        key="nav_page",
        label_visibility="collapsed",
    )

    st.divider()

    # Compact Session Telemetry
    a_metrics = alert_store.get_summary_metrics()
    active_batch = st.session_state.get("active_analysis")
    batch_flows = len(active_batch["results_df"]) if active_batch is not None else 0
    st.markdown(
        f"""
        <div class="soc-sidebar-box">
            <div class="soc-sidebar-box-title">Session Telemetry</div>
            <div class="soc-sidebar-row"><span>Active Batch</span><strong>{batch_flows:,} flows</strong></div>
            <div class="soc-sidebar-row"><span>Open Alerts</span><strong>{a_metrics['open_alerts']:,} / {a_metrics['total']:,}</strong></div>
            <div class="soc-sidebar-row"><span>Tracked Flows</span><strong>{source_tracker.total_flows_ingested:,}</strong></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Compact Operational Model Registry
    dt_badge = status_badge_html("ONLINE", "ok") if dt_info["status"] == "loaded" else status_badge_html("OFFLINE", "err")
    if_badge = status_badge_html("ONLINE", "ok") if iso_info["status"] == "loaded" else status_badge_html("OFFLINE", "err")
    prep_badge = status_badge_html("ONLINE", "ok") if prep_info["status"] == "loaded" else status_badge_html("OFFLINE", "err")
    shap_badge = status_badge_html("ONLINE", "ok") if shap_info["status"] == "loaded" else status_badge_html("N/A", "warn")

    mode_options = [MODE_LABEL_STANDARD, MODE_LABEL_CASCADE] if cascade_available else [MODE_LABEL_STANDARD]
    default_mode_idx = (
        1
        if (cascade_available and st.session_state.get("supervised_engine_mode") == ENGINE_MODE_CASCADE)
        else 0
    )
    selected_mode_label = st.radio(
        "Classification Mode",
        options=mode_options,
        index=default_mode_idx,
        key="supervised_engine_mode_ui",
        help=(
            "Standard Production uses the Champion Decision Tree exclusively. "
            "Experimental Cascade routes uncertain DT flows (max_prob < 1.0 - 1e-12) to Stage-2 HGBC (g0.5)."
        ),
    )
    active_mode = (
        ENGINE_MODE_CASCADE
        if (cascade_available and selected_mode_label == MODE_LABEL_CASCADE)
        else ENGINE_MODE_DT
    )
    st.session_state["supervised_engine_mode"] = active_mode

    if not cascade_available:
        hgbc_badge = status_badge_html("N/A", "warn")
        st.caption(f"Cascade Stage 2 unavailable: {hgbc_info.get('error', 'Missing artifact')}")
    elif active_mode == ENGINE_MODE_CASCADE:
        hgbc_badge = status_badge_html("OPT-IN", "warn")
    else:
        hgbc_badge = status_badge_html("STANDBY", "info")

    if_thresh_txt = f"Cutoff {iso_info['threshold']:.4f}" if iso_info["status"] == "loaded" else "Unavailable"

    st.markdown(
        f"""
        <div class="soc-sidebar-box">
            <div class="soc-sidebar-box-title">Operational Engines</div>
            <div class="soc-sidebar-row"><span>Decision Tree</span>{dt_badge}</div>
            <div class="soc-sidebar-row"><span>HGBC Stage 2 (Exp.)</span>{hgbc_badge}</div>
            <div class="soc-sidebar-row"><span>Isolation Forest</span>{if_badge}</div>
            <div class="soc-sidebar-row"><span>Preprocessor (76)</span>{prep_badge}</div>
            <div class="soc-sidebar-row"><span>SHAP Explainer</span>{shap_badge}</div>
            <div style="font-size:0.74rem;color:#64748B;margin-top:0.25rem;">IF Baseline: {if_thresh_txt}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.toggle(
        "Technical Settings & Docs",
        key="show_tech_docs",
        help="Expand technical specifications, formulas, thresholds, and dataset documentation.",
    )
    st.caption(f"Offline batch mode (max {MAX_UPLOAD_ROWS:,} flows). Metadata excluded from ML inputs.")


# -----------------------------------------------------------------------------
# Page Routing
# -----------------------------------------------------------------------------
if nav_choice == PAGE_SECURITY_OVERVIEW:
    render_security_overview_page(artifacts)
elif nav_choice == PAGE_TRAFFIC_ANALYSIS:
    render_traffic_analysis_page(artifacts)
elif nav_choice == PAGE_AI_EXPLAINABILITY:
    render_ai_explainability_page(artifacts, shap_reports)
elif nav_choice == PAGE_NETWORK_INTELLIGENCE:
    render_network_intelligence_page(artifacts)
elif nav_choice == PAGE_SECURITY_ALERTS:
    render_security_alerts_page(artifacts)
elif nav_choice == PAGE_MODEL_PERFORMANCE:
    render_model_performance_page(comparison_reports)

# Compact Collapsible Technical Settings & Documentation Drawer
st.divider()
render_technical_documentation(
    artifacts=artifacts,
    expanded=bool(st.session_state.get("show_tech_docs", False)),
)
