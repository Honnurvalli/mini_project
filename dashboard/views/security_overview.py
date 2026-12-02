"""Page 1: Security Overview view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

import html
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st

from dashboard.alerts import AlertStore
from dashboard.inference import ENGINE_MODE_CASCADE, ENGINE_MODE_DT
from dashboard.risk_scoring import SEVERITY_LEVELS
from dashboard.source_analysis import SourceTracker
from dashboard.theme import (
    ACCENT_PRIMARY,
    ACCENT_SECONDARY,
    BG_CARD,
    BG_MAIN,
    BORDER_COLOR,
    SEVERITY_COLORS,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    render_app_header,
    render_empty_state,
    render_metric_cards,
    render_section_heading,
    status_badge_html,
    style_dark_matplotlib,
)
from dashboard.views.common import (
    PAGE_SECURITY_ALERTS,
    PAGE_TRAFFIC_ANALYSIS,
    load_and_run_sample_batch,
    navigate_to,
)


def _render_normal_vs_suspicious_chart(results_df: pd.DataFrame) -> plt.Figure:
    """Render clean bar chart comparing Normal, Known Attacks, and Anomaly-Only Suspicious flows."""
    pred = results_df["Supervised Prediction"]
    anom = results_df["Anomaly Flag"]

    normal_cnt = int(((pred == "Normal") & (anom == "Normal")).sum())
    known_attack_cnt = int((pred != "Normal").sum())
    anomaly_only_cnt = int(((pred == "Normal") & (anom == "Anomaly")).sum())

    labels = ["Benign Normal", "Known Attacks (DT)", "Anomaly-Only (IF)"]
    counts = [normal_cnt, known_attack_cnt, anomaly_only_cnt]
    colors = ["#14B8A6", "#EF4444", "#EAB308"]

    fig, ax = plt.subplots(figsize=(5.5, 3.3), dpi=150)
    bars = ax.bar(labels, counts, color=colors, edgecolor="#334155", width=0.55)
    ax.set_ylabel("Flow Count", fontsize=9)
    ax.set_title("Normal vs. Suspicious Traffic", fontsize=10, fontweight="bold")
    max_c = max(counts) if counts else 1
    ax.set_ylim(0, max(max_c * 1.22, 5))

    for bar in bars:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + max(0.3, max_c * 0.03),
            f"{int(h):,}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color=TEXT_PRIMARY,
        )

    style_dark_matplotlib(fig, ax, grid_axis="y")
    fig.tight_layout()
    return fig


def _render_attack_category_chart(results_df: pd.DataFrame) -> plt.Figure:
    """Render horizontal bar chart of known attack categories detected by Decision Tree."""
    attacks = results_df[results_df["Supervised Prediction"] != "Normal"]
    if attacks.empty:
        cats = ["No Known Attacks"]
        vals = [0]
        bar_colors = ["#64748B"]
    else:
        vc = attacks["Supervised Prediction"].value_counts().sort_values(ascending=True)
        cats = vc.index.tolist()
        vals = vc.values.tolist()
        bar_colors = [ACCENT_SECONDARY] * len(cats)

    fig, ax = plt.subplots(figsize=(5.5, 3.3), dpi=150)
    bars = ax.barh(cats, vals, color=bar_colors, edgecolor="#334155", height=0.55)
    ax.set_xlabel("Flow Count", fontsize=9)
    ax.set_title("Known Attack Category Distribution", fontsize=10, fontweight="bold")
    max_v = max(vals) if vals else 1
    ax.set_xlim(0, max(max_v * 1.25, 5))

    for bar in bars:
        w = bar.get_width()
        ax.text(
            w + max(0.2, max_v * 0.03),
            bar.get_y() + bar.get_height() / 2,
            f"{int(w):,}",
            va="center",
            ha="left",
            fontsize=8.5,
            fontweight="bold",
            color=TEXT_PRIMARY,
        )

    style_dark_matplotlib(fig, ax, grid_axis="x")
    fig.tight_layout()
    return fig


def _render_severity_chart(sev_counts: dict[str, int]) -> plt.Figure:
    """Render severity distribution chart using consistent Dark SOC severity colors."""
    levels = list(SEVERITY_LEVELS)
    counts = [int(sev_counts.get(lvl, 0)) for lvl in levels]
    colors = [SEVERITY_COLORS[lvl] for lvl in levels]

    fig, ax = plt.subplots(figsize=(5.5, 3.3), dpi=150)
    bars = ax.bar(levels, counts, color=colors, edgecolor="#334155", width=0.58)
    ax.set_ylabel("Flow Count", fontsize=9)
    ax.set_title("Risk Severity Distribution", fontsize=10, fontweight="bold")
    ax.tick_params(axis="x", labelsize=8)
    max_c = max(counts) if counts else 1
    ax.set_ylim(0, max(max_c * 1.22, 5))

    for bar in bars:
        h = bar.get_height()
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + max(0.3, max_c * 0.03),
            f"{int(h):,}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color=TEXT_PRIMARY,
        )

    style_dark_matplotlib(fig, ax, grid_axis="y")
    fig.tight_layout()
    return fig


def render_security_overview_page(artifacts: dict[str, Any]) -> None:
    """Render Page 1 – Security Overview."""
    active_analysis = st.session_state.get("active_analysis")
    alert_store: AlertStore = st.session_state["alert_store"]
    source_tracker: SourceTracker = st.session_state["source_tracker"]

    badge_text = "BATCH ACTIVE" if active_analysis is not None else "STANDBY"
    badge_variant = "ok" if active_analysis is not None else "neutral"

    render_app_header(
        page_title="Security Overview",
        page_description=(
            "Operational status of the current network-flow analysis, traffic threat distribution, "
            "model readiness, and cumulative session security alerts."
        ),
        badge_text=badge_text,
        badge_variant=badge_variant,
    )
    st.caption(
        "SOC Workflow: 1. Ingest CSV or load sample in Traffic Analysis → 2. Run Dual-Engine Analysis → "
        "3. Inspect local rules & SHAP in AI Explainability → 4. Review Network Intelligence & Security Alerts."
    )

    # -------------------------------------------------------------------------
    # Section A: Key Metrics
    # -------------------------------------------------------------------------
    render_section_heading(
        "Key Security Metrics",
        "Current-batch flow counts alongside cumulative session alert queue status.",
    )

    alert_summary = alert_store.get_summary_metrics()
    active_alert_count = int(alert_summary["open_alerts"])
    total_alerts_count = int(alert_summary["total"])

    if active_analysis is not None:
        metrics = active_analysis["metrics"]
        batch_mode = active_analysis.get("engine_mode", ENGINE_MODE_DT)
        total_flows = int(metrics.get("total_flows", 0))
        normal_flows = int(metrics.get("supervised_normal", 0))
        known_attacks = int(metrics.get("supervised_attacks", 0))
        suspicious_anomalies = int(metrics.get("unsupervised_anomalies", 0))
        normal_pct = (normal_flows / total_flows * 100.0) if total_flows else 0.0
        attack_pct = (known_attacks / total_flows * 100.0) if total_flows else 0.0
        anom_pct = float(metrics.get("anomaly_rate_pct", 0.0))
        source_sub = f"Batch: {active_analysis.get('source_name', 'N/A')}"
        attack_sub = (
            f"{attack_pct:.1f}% Hybrid Cascade matches"
            if batch_mode == ENGINE_MODE_CASCADE
            else f"{attack_pct:.1f}% Decision Tree matches"
        )
    else:
        batch_mode = st.session_state.get("supervised_engine_mode", ENGINE_MODE_DT)
        total_flows = 0
        normal_flows = 0
        known_attacks = 0
        suspicious_anomalies = 0
        normal_pct = 0.0
        attack_pct = 0.0
        anom_pct = 0.0
        source_sub = "No flow batch analysed yet"
        attack_sub = "Experimental Hybrid Cascade" if batch_mode == ENGINE_MODE_CASCADE else "Decision Tree engine"

    render_metric_cards([
        {
            "label": "Total Flows (Current Batch)",
            "value": f"{total_flows:,}",
            "subtext": source_sub,
            "accent": ACCENT_SECONDARY,
        },
        {
            "label": "Normal Flows (Batch)",
            "value": f"{normal_flows:,}",
            "subtext": f"{normal_pct:.1f}% of current batch" if total_flows else "Awaiting batch",
            "accent": ACCENT_PRIMARY,
        },
        {
            "label": "Known Attacks (Batch)",
            "value": f"{known_attacks:,}",
            "subtext": attack_sub,
            "severity": "Critical" if known_attacks > 0 else None,
            "accent": "#EF4444" if known_attacks > 0 else "#64748B",
        },
        {
            "label": "Anomalies (Batch IF)",
            "value": f"{suspicious_anomalies:,}",
            "subtext": f"{anom_pct:.1f}% Isolation Forest outliers" if total_flows else "Isolation Forest engine",
            "severity": "Medium" if suspicious_anomalies > 0 else None,
            "accent": "#EAB308" if suspicious_anomalies > 0 else "#64748B",
        },
        {
            "label": "Open Alerts (Session Queue)",
            "value": f"{active_alert_count:,}",
            "subtext": f"{total_alerts_count:,} cumulative in AlertStore",
            "severity": "High" if active_alert_count > 0 else None,
            "accent": "#F97316" if active_alert_count > 0 else "#64748B",
        },
    ])

    # -------------------------------------------------------------------------
    # Section B: Traffic Distribution
    # -------------------------------------------------------------------------
    render_section_heading(
        "Traffic Distribution",
        "Supervised attack categories, unsupervised anomalies, and risk severity tiers.",
    )

    if active_analysis is None:
        render_empty_state(
            "No Active Flow Analysis",
            "Upload a network-flow CSV in Traffic Analysis or load the preloaded 50-flow demonstration sample to populate traffic distributions.",
        )
        act_c1, act_c2, _ = st.columns([1.2, 1.4, 2.4])
        with act_c1:
            if st.button("Go to Traffic Analysis", type="primary", key="ov_goto_ta"):
                navigate_to(PAGE_TRAFFIC_ANALYSIS)
                st.rerun()
        with act_c2:
            if st.button("Load 50-Flow Sample", key="ov_load_sample"):
                with st.spinner("Running dual-engine inference on 50-flow sample..."):
                    load_and_run_sample_batch(artifacts)
                st.rerun()
    else:
        results_df = active_analysis["results_df"]
        sev_counts = active_analysis["metrics"].get("severity_distribution", {})

        c1, c2, c3 = st.columns(3)
        with c1:
            fig_ns = _render_normal_vs_suspicious_chart(results_df)
            st.pyplot(fig_ns)
            plt.close(fig_ns)
        with c2:
            fig_cat = _render_attack_category_chart(results_df)
            st.pyplot(fig_cat)
            plt.close(fig_cat)
        with c3:
            fig_sev = _render_severity_chart(sev_counts)
            st.pyplot(fig_sev)
            plt.close(fig_sev)
        st.caption(
            "Model scope note: Known attack classifications cover 5 modeled CICIDS2017 classes; "
            "unmodeled families (such as Layer-7 Web Attacks) rely on Isolation Forest anomalies, where baseline sensitivity is weak (0%–1.5% in offline benchmarks)."
        )

    # -------------------------------------------------------------------------
    # Section C: Security Status
    # -------------------------------------------------------------------------
    render_section_heading(
        "Security Status",
        "Active analysis telemetry, operational model availability, and recent session events.",
    )

    st_col1, st_col2 = st.columns([1.15, 1])

    with st_col1:
        st.markdown("**Model & Artifact Availability**")
        dt_ok = artifacts["decision_tree"]["status"] == "loaded"
        iso_ok = artifacts["isolation_forest"]["status"] == "loaded"
        prep_ok = artifacts["preprocessor"]["status"] == "loaded"
        shap_ok = artifacts["shap_explainer"]["status"] == "loaded"
        hgbc_info = artifacts.get("hgbc_cascade", {})
        hgbc_ok = hgbc_info.get("status") == "loaded"
        selected_mode = st.session_state.get("supervised_engine_mode", ENGINE_MODE_DT)

        iso_thresh = artifacts["isolation_forest"].get("threshold")
        thresh_str = f"Threshold: {float(iso_thresh):.4f}" if iso_thresh is not None else "Unavailable"

        model_rows = [
            {
                "Component": "Champion Decision Tree",
                "Role": "Operational Known-Attack Classifier (Default)",
                "Status": "ONLINE" if dt_ok else "OFFLINE",
                "Detail": "5 target classes, max_depth=20",
            },
            {
                "Component": "HGBC Stage 2 (hgbc_regdeep_g0.5)",
                "Role": "Experimental Hybrid Cascade (Opt-In)",
                "Status": (
                    "OPT-IN ACTIVE"
                    if (hgbc_ok and selected_mode == ENGINE_MODE_CASCADE)
                    else ("STANDBY (OPT-IN)" if hgbc_ok else "UNAVAILABLE")
                ),
                "Detail": "Routed when DT max_prob < 1.0 - 1e-12" if hgbc_ok else str(hgbc_info.get("error", "Unavailable")),
            },
            {
                "Component": "Baseline Isolation Forest",
                "Role": "Operational Anomaly Detector",
                "Status": "ONLINE" if iso_ok else "OFFLINE",
                "Detail": thresh_str,
            },
            {
                "Component": "Median Preprocessor",
                "Role": "76-Feature Imputer",
                "Status": "ONLINE" if prep_ok else "OFFLINE",
                "Detail": "Training-fitted SimpleImputer",
            },
            {
                "Component": "SHAP TreeExplainer",
                "Role": "Post-Hoc Attribution Engine",
                "Status": "ONLINE" if shap_ok else "UNAVAILABLE",
                "Detail": "200-flow interventional background",
            },
        ]
        st.dataframe(pd.DataFrame(model_rows), width="stretch", hide_index=True)

    with st_col2:
        st.markdown("**Current Analysis & Alert Status**")
        if active_analysis is not None:
            elapsed = float(active_analysis.get("elapsed", 0.0))
            fps = total_flows / elapsed if elapsed > 0 else 0.0
            safe_src = html.escape(str(active_analysis.get("source_name", "N/A")))
            analysis_line = (
                f"{status_badge_html('ANALYSED', 'ok')} "
                f"<strong>{total_flows:,} flows</strong> from <code>{safe_src}</code> "
                f"({elapsed:.2f}s, {fps:,.0f} flows/s)"
            )
        else:
            analysis_line = f"{status_badge_html('IDLE', 'neutral')} No active batch in memory."

        s_counts = alert_summary["status_counts"]
        sev_c = alert_summary["severity_counts"]
        tracked_flows = source_tracker.total_flows_ingested

        events_html = (
            f"<div class='soc-panel'>"
            f"<div style='margin-bottom:0.55rem;'>{analysis_line}</div>"
            f"<div style='font-size:0.86rem;color:{TEXT_SECONDARY};line-height:1.6;'>"
            f"<div><strong style='color:{TEXT_PRIMARY};'>Active Alerts (Open):</strong> {active_alert_count:,} "
            f"(New: {s_counts['New']:,} &middot; Investigating: {s_counts['Investigating']:,})</div>"
            f"<div><strong style='color:{TEXT_PRIMARY};'>Resolved Alerts:</strong> "
            f"Confirmed Threat: {s_counts['Confirmed Threat']:,} &middot; False Positive: {s_counts['False Positive']:,}</div>"
            f"<div><strong style='color:{TEXT_PRIMARY};'>Severity Queue:</strong> "
            f"<span style='color:{SEVERITY_COLORS['Critical']};'>Critical {sev_c['Critical']:,}</span> &middot; "
            f"<span style='color:{SEVERITY_COLORS['High']};'>High {sev_c['High']:,}</span> &middot; "
            f"<span style='color:{SEVERITY_COLORS['Medium']};'>Medium {sev_c['Medium']:,}</span> &middot; "
            f"<span style='color:{SEVERITY_COLORS['Low']};'>Low {sev_c['Low']:,}</span></div>"
            f"<div><strong style='color:{TEXT_PRIMARY};'>Session Source Telemetry:</strong> {tracked_flows:,} cumulative flows tracked</div>"
            f"</div>"
            f"</div>"
        )
        st.markdown(events_html, unsafe_allow_html=True)

    # -------------------------------------------------------------------------
    # Section D: Recent Alerts
    # -------------------------------------------------------------------------
    render_section_heading(
        "Recent Alerts",
        "Most recent actionable alerts logged during this session.",
    )

    alerts_df = alert_store.get_alerts_df()
    if alerts_df.empty:
        st.caption("No alerts have been generated in this session yet.")
    else:
        recent_df = alerts_df.tail(10).iloc[::-1].copy()
        compact_cols = [
            "Alert ID",
            "Attack Category",
            "Severity",
            "Source IP",
            "Risk Score",
            "Analyst Status",
        ]
        present_cols = [c for c in compact_cols if c in recent_df.columns]
        st.dataframe(
            recent_df[present_cols].rename(
                columns={
                    "Alert ID": "Alert / Flow ID",
                    "Attack Category": "Attack / DT Category",
                    "Source IP": "Source IP",
                    "Analyst Status": "Analyst Status",
                }
            ),
            width="stretch",
            hide_index=True,
        )

    if st.button("View All Security Alerts", key="ov_goto_alerts"):
        navigate_to(PAGE_SECURITY_ALERTS)
        st.rerun()
