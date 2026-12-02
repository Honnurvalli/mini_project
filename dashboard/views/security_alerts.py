"""Page 5: Security Alerts view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

from datetime import datetime
import io
import time
from typing import Any

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from dashboard.alerts import (
    ACTIONABLE_SEVERITIES,
    ANALYST_STATUSES,
    AlertStore,
    render_alert_timeline_figure,
)
from dashboard.theme import (
    ACCENT_PRIMARY,
    ACCENT_SECONDARY,
    SEVERITY_COLORS,
    render_app_header,
    render_empty_state,
    render_metric_cards,
    render_section_heading,
    severity_badge_html,
    status_badge_html,
)
from dashboard.views.common import (
    PAGE_AI_EXPLAINABILITY,
    PAGE_TRAFFIC_ANALYSIS,
    load_and_run_sample_batch,
    navigate_to,
)


def _build_flow_lookup_index(active_analysis: dict[str, Any] | None) -> dict[str, Any] | None:
    """Build O(1) dictionary lookup index over active_analysis['results_df'] to avoid O(N*M) scans."""
    if active_analysis is None:
        return None
    res_df = active_analysis.get("results_df")
    if res_df is None or res_df.empty:
        return None

    has_src = "Source IP" in res_df.columns
    has_dst = "Destination IP" in res_df.columns
    has_risk = "Risk Score" in res_df.columns
    has_pred = "Supervised Prediction" in res_df.columns

    by_full: dict[tuple[str, str, float, str], tuple[int, dict[str, Any]]] = {}
    by_src_dst_risk: dict[tuple[str, str, float], tuple[int, dict[str, Any]]] = {}
    by_src_risk: dict[tuple[str, float], tuple[int, dict[str, Any]]] = {}
    by_src: dict[str, tuple[int, dict[str, Any]]] = {}

    for idx, row in res_df.iterrows():
        idx_int = int(idx)
        row_dict = row.to_dict()
        src = str(row_dict.get("Source IP", "N/A")).strip() if has_src else "N/A"
        dst = str(row_dict.get("Destination IP", "N/A")).strip() if has_dst else "N/A"
        risk_r = round(float(row_dict.get("Risk Score", 0.0)), 1) if has_risk else 0.0
        pred = str(row_dict.get("Supervised Prediction", "")).strip() if has_pred else ""

        by_full.setdefault((src, dst, risk_r, pred), (idx_int, row_dict))
        by_src_dst_risk.setdefault((src, dst, risk_r), (idx_int, row_dict))
        by_src_risk.setdefault((src, risk_r), (idx_int, row_dict))
        by_src.setdefault(src, (idx_int, row_dict))

    return {
        "by_full": by_full,
        "by_src_dst_risk": by_src_dst_risk,
        "by_src_risk": by_src_risk,
        "by_src": by_src,
    }


def _match_flow_context(
    alert_row: pd.Series,
    active_analysis: dict[str, Any] | None,
    lookup_index: dict[str, Any] | None = None,
) -> tuple[int | None, dict[str, Any] | None]:
    """Fast O(1) indexed or fallback lookup of matching flow row in active_analysis for alert details."""
    if active_analysis is None:
        return None, None
    res_df = active_analysis.get("results_df")
    if res_df is None or res_df.empty:
        return None, None

    src_ip = str(alert_row.get("Source IP", "N/A")).strip()
    dst_ip = str(alert_row.get("Destination IP", "N/A")).strip()
    cat = str(alert_row.get("Attack Category", "")).strip()
    risk = round(float(alert_row.get("Risk Score", 0.0)), 1)

    if lookup_index is not None:
        if cat and cat != "Suspicious Anomaly":
            hit = lookup_index["by_full"].get((src_ip, dst_ip, risk, cat))
            if hit is not None:
                return hit
        for key_map, key in (
            ("by_src_dst_risk", (src_ip, dst_ip, risk)),
            ("by_src_risk", (src_ip, risk)),
            ("by_src", src_ip),
        ):
            hit = lookup_index[key_map].get(key)
            if hit is not None:
                return hit
        if src_ip == "N/A":
            first_idx = int(res_df.index[0])
            return first_idx, res_df.iloc[0].to_dict()
        return None, None

    candidates = res_df.copy()
    if src_ip != "N/A" and "Source IP" in candidates.columns:
        candidates = candidates[candidates["Source IP"].astype(str).str.strip() == src_ip]
    if dst_ip != "N/A" and "Destination IP" in candidates.columns and not candidates.empty:
        sub = candidates[candidates["Destination IP"].astype(str).str.strip() == dst_ip]
        if not sub.empty:
            candidates = sub
    if not candidates.empty and "Risk Score" in candidates.columns:
        sub = candidates[candidates["Risk Score"].round(1) == risk]
        if not sub.empty:
            candidates = sub
    if not candidates.empty and cat and cat != "Suspicious Anomaly" and "Supervised Prediction" in candidates.columns:
        sub = candidates[candidates["Supervised Prediction"] == cat]
        if not sub.empty:
            candidates = sub

    if candidates.empty:
        return None, None
    matched_idx = int(candidates.index[0])
    return matched_idx, candidates.iloc[0].to_dict()


def render_security_alerts_page(artifacts: dict[str, Any]) -> None:
    """Render Page 5 – Security Alerts."""
    alert_store: AlertStore = st.session_state["alert_store"]
    active_analysis = st.session_state.get("active_analysis")
    metrics = alert_store.get_summary_metrics()

    render_app_header(
        page_title="Security Alerts",
        page_description=(
            "Central SOC incident queue powered by AlertStore. Triage alert lifecycles "
            "(New → Investigating → Confirmed Threat / False Positive), inspect alert context, and export audit logs."
        ),
        badge_text=f"{metrics['open_alerts']:,} OPEN" if metrics["total"] > 0 else "QUEUE EMPTY",
        badge_variant="warn" if metrics["open_alerts"] > 0 else "neutral",
    )

    if alert_store.total_alerts == 0:
        render_empty_state(
            "No Security Alerts Logged",
            "Actionable alerts (Low through Critical severity) are automatically created when flows are analysed in Traffic Analysis.",
        )
        c1, c2, _ = st.columns([1.2, 1.4, 2.4])
        with c1:
            if st.button("Go to Traffic Analysis", type="primary", key="al_goto_ta"):
                navigate_to(PAGE_TRAFFIC_ANALYSIS)
                st.rerun()
        with c2:
            if st.button("Load 50-Flow Sample", key="al_load_sample"):
                with st.spinner("Running dual-engine inference on 50-flow sample..."):
                    load_and_run_sample_batch(artifacts)
                st.rerun()
        return

    # -------------------------------------------------------------------------
    # Section A: Alert Summary
    # -------------------------------------------------------------------------
    render_section_heading(
        "Alert Summary (Session Cumulative)",
        "Live AlertStore portfolio counts across investigation states and severity levels for this session.",
    )

    s_counts = metrics["status_counts"]
    sev_c = metrics["severity_counts"]
    render_metric_cards([
        {
            "label": "Total Alerts",
            "value": f"{metrics['total']:,}",
            "subtext": f"Avg Risk Score: {metrics['avg_risk_score']:.1f}",
            "accent": ACCENT_SECONDARY,
        },
        {
            "label": "New Alerts",
            "value": f"{s_counts['New']:,}",
            "subtext": "Awaiting initial triage",
            "severity": "High" if s_counts["New"] > 0 else None,
        },
        {
            "label": "Investigating",
            "value": f"{s_counts['Investigating']:,}",
            "subtext": "Active analyst review",
            "severity": "Medium" if s_counts["Investigating"] > 0 else None,
        },
        {
            "label": "Confirmed Threats",
            "value": f"{s_counts['Confirmed Threat']:,}",
            "subtext": "Escalated incidents",
            "severity": "Critical" if s_counts["Confirmed Threat"] > 0 else None,
        },
        {
            "label": "False Positives",
            "value": f"{s_counts['False Positive']:,}",
            "subtext": f"Critical: {sev_c['Critical']:,} | High: {sev_c['High']:,}",
            "accent": ACCENT_PRIMARY,
        },
    ])

    alerts_df_full = alert_store.get_alerts_df()
    with st.expander("Alert Timeline Visualization", expanded=False):
        fig_tl = render_alert_timeline_figure(alerts_df_full)
        if fig_tl is not None:
            st.pyplot(fig_tl)
            plt.close(fig_tl)

    # -------------------------------------------------------------------------
    # Section B: Alert Table
    # -------------------------------------------------------------------------
    render_section_heading(
        "Alert Queue",
        "Filter and search cumulative session alerts.",
    )

    fc1, fc2, fc3, fc4 = st.columns(4)
    filter_sev = fc1.selectbox("Severity", ["All"] + list(ACTIONABLE_SEVERITIES), key="al_filter_sev")
    filter_cat = fc2.selectbox(
        "Detection Category",
        ["All"] + sorted(alerts_df_full["Attack Category"].unique().tolist()),
        key="al_filter_cat",
    )
    filter_stat = fc3.selectbox("Current Status", ["All"] + list(ANALYST_STATUSES), key="al_filter_stat")
    filter_ip = fc4.text_input("Search Source/Dest IP", placeholder="e.g. 172.16.0.1", key="al_filter_ip")

    filtered_alerts = alert_store.filter_alerts(
        severity=filter_sev,
        attack_category=filter_cat,
        analyst_status=filter_stat,
        search_ip=filter_ip,
    )

    st.caption(f"Showing **{len(filtered_alerts):,}** of **{len(alerts_df_full):,}** alerts.")

    # Add Flow Identifier view column via O(1) indexed lookup without mutating AlertStore schema
    lookup_index = _build_flow_lookup_index(active_analysis)
    table_df = filtered_alerts.copy()
    flow_ids = []
    for _, row in table_df.iterrows():
        m_idx, m_row = _match_flow_context(row, active_analysis, lookup_index=lookup_index)
        if m_row is not None and "Flow ID" in m_row:
            flow_ids.append(f"#{m_idx} ({m_row['Flow ID']})")
        elif m_idx is not None:
            flow_ids.append(f"Flow #{m_idx}")
        else:
            flow_ids.append("Prior Batch (Session Queue)")
    table_df.insert(1, "Flow Identifier", flow_ids)
    st.dataframe(table_df, width="stretch", hide_index=True, height=340)

    if filtered_alerts.empty:
        return

    # -------------------------------------------------------------------------
    # Section C: Alert Investigation & Section D: Alert Details
    # -------------------------------------------------------------------------
    render_section_heading(
        "Alert Investigation & Details",
        "Inspect alert telemetry, explanation links, investigation history, and transition lifecycle status.",
    )

    alert_ids_available = filtered_alerts["Alert ID"].tolist()
    target_alert_id = st.selectbox(
        "Select Alert to Investigate",
        options=alert_ids_available,
        format_func=lambda aid: (
            f"{aid} | {alerts_df_full.loc[alerts_df_full['Alert ID'] == aid, 'Attack Category'].values[0]} | "
            f"{alerts_df_full.loc[alerts_df_full['Alert ID'] == aid, 'Severity'].values[0]} | "
            f"Status: {alerts_df_full.loc[alerts_df_full['Alert ID'] == aid, 'Analyst Status'].values[0]}"
        ),
        key="al_selected_id",
    )

    selected_row = alerts_df_full[alerts_df_full["Alert ID"] == target_alert_id].iloc[0]
    matched_idx, matched_flow = _match_flow_context(selected_row, active_analysis, lookup_index=lookup_index)

    det_col, tri_col = st.columns([1.3, 1])

    with det_col:
        st.markdown("**Alert & Flow Details**")
        sev_str = str(selected_row["Severity"])
        stat_str = str(selected_row["Analyst Status"])
        stat_variant = (
            "err" if stat_str == "Confirmed Threat"
            else ("ok" if stat_str == "False Positive" else ("warn" if stat_str == "Investigating" else "info"))
        )
        st.markdown(
            f"{severity_badge_html(sev_str)} {status_badge_html(stat_str, stat_variant)}",
            unsafe_allow_html=True,
        )

        detail_rows = [
            {"Field": "Alert Identifier", "Value": str(selected_row["Alert ID"])},
            {"Field": "Timestamp", "Value": str(selected_row["Timestamp"])},
            {"Field": "Source Address", "Value": str(selected_row["Source IP"])},
            {"Field": "Destination Address", "Value": str(selected_row["Destination IP"])},
            {"Field": "Detection Category", "Value": str(selected_row["Attack Category"])},
            {"Field": "Anomaly Status", "Value": str(selected_row["Anomaly Status"])},
            {"Field": "Risk Score", "Value": f"{float(selected_row['Risk Score']):.1f} / 100.0"},
            {"Field": "Analyst Notes", "Value": str(selected_row.get("Notes", "") or "None")},
        ]
        if matched_flow is not None:
            detail_rows.insert(2, {"Field": "Matched Flow Index", "Value": f"Flow #{matched_idx}"})
            if "Flow ID" in matched_flow:
                detail_rows.insert(3, {"Field": "Flow ID", "Value": str(matched_flow["Flow ID"])})
            if "Analyst Triage Status" in matched_flow:
                detail_rows.append({"Field": "Dual-Engine Triage", "Value": str(matched_flow["Analyst Triage Status"])})

        st.dataframe(pd.DataFrame(detail_rows), width="stretch", hide_index=True)

        # Explanation information / link (always accessible when matched_idx is available)
        cached_expl = st.session_state.get("active_flow_explanation")
        if (
            matched_idx is not None
            and st.session_state.get("last_explained_idx") == matched_idx
            and cached_expl is not None
        ):
            st.markdown("**Cached Explanation Summary**")
            dt_rule = cached_expl.get("decision_tree_rule_extraction", {}).get("if_then_rule", "")
            if dt_rule:
                st.code(dt_rule, language="text")
        if matched_idx is not None:
            if st.button("Open Flow in AI Detection & Explainability", key="al_open_xai"):
                st.session_state["selected_explain_flow_idx"] = matched_idx
                navigate_to(PAGE_AI_EXPLAINABILITY)
                st.rerun()

        # Investigation history for this alert
        history_entries = [
            h for h in st.session_state.get("alert_history", [])
            if h["alert_id"] == target_alert_id
        ]
        if history_entries:
            st.markdown("**Investigation History**")
            st.dataframe(pd.DataFrame(history_entries), width="stretch", hide_index=True)
        else:
            st.caption("Investigation history: Initial state `New` (no transitions logged yet).")

    with tri_col:
        st.markdown("**Lifecycle Status Transition**")
        current_idx = list(ANALYST_STATUSES).index(stat_str) if stat_str in ANALYST_STATUSES else 0
        new_target_status = st.selectbox(
            "New Status",
            options=list(ANALYST_STATUSES),
            index=min(current_idx + 1, len(ANALYST_STATUSES) - 1) if stat_str == "New" else current_idx,
            key="al_new_status",
        )
        analyst_notes = st.text_input(
            "Analyst Notes",
            value=str(selected_row.get("Notes", "") or ""),
            placeholder="Record investigation findings or justification",
            key="al_notes_input",
        )

        if st.button("Apply Status Update", type="primary", key="al_btn_update", width="stretch"):
            prev_status = stat_str
            if alert_store.update_status(target_alert_id, new_target_status, notes=analyst_notes):
                st.session_state["alert_history"].append({
                    "alert_id": target_alert_id,
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "from_status": prev_status,
                    "to_status": new_target_status,
                    "notes": analyst_notes.strip() or "-",
                })
                st.success(f"Alert {target_alert_id} transitioned to {new_target_status}.")
                st.rerun()

        st.divider()
        st.markdown("**Bulk Status Update**")
        st.caption(f"Apply status to all {len(filtered_alerts):,} filtered alerts:")
        bulk_status = st.selectbox("Bulk Target Status", options=list(ANALYST_STATUSES), key="al_bulk_status")
        if st.button(f"Update {len(filtered_alerts)} Filtered Alerts", key="al_btn_bulk", width="stretch"):
            target_ids = filtered_alerts["Alert ID"].tolist()
            prev_status_map = dict(zip(filtered_alerts["Alert ID"], filtered_alerts["Analyst Status"]))
            updated = alert_store.bulk_update_status(target_ids, bulk_status)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for aid in target_ids:
                st.session_state["alert_history"].append({
                    "alert_id": aid,
                    "timestamp": now_str,
                    "from_status": str(prev_status_map.get(aid, "Unknown")),
                    "to_status": bulk_status,
                    "notes": "Bulk triage update",
                })
            st.success(f"Updated {updated} alerts to {bulk_status}.")
            st.rerun()

    # -------------------------------------------------------------------------
    # Section E: Export
    # -------------------------------------------------------------------------
    render_section_heading(
        "Export & Queue Maintenance",
        "Export the cumulative AlertStore ledger to CSV or reset the session alert queue.",
    )
    exp_c1, exp_c2 = st.columns([2, 1])
    with exp_c1:
        export_buf = io.StringIO()
        alerts_df_full.to_csv(export_buf, index=False)
        st.download_button(
            label="Export Alert Ledger (CSV)",
            data=export_buf.getvalue().encode("utf-8"),
            file_name=f"xai_nids_security_alerts_{int(time.time())}.csv",
            mime="text/csv",
            key="al_export_csv",
        )
    with exp_c2:
        confirm_clear = st.checkbox("Confirm queue reset", key="al_confirm_clear")
        if st.button("Clear Alert History", disabled=not confirm_clear, key="al_btn_clear"):
            alert_store.clear()
            st.session_state["alert_history"] = []
            st.rerun()
