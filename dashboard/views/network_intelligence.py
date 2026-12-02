"""Page 4: Network Intelligence view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

import io
import time
from typing import Any

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from dashboard.alerts import AlertStore
from dashboard.risk_scoring import SEVERITY_LEVELS
from dashboard.source_analysis import (
    DEFAULT_MIN_ATTACK_FLOWS,
    DEFAULT_MIN_RISK_SCORE,
    SourceTracker,
    aggregate_sources_from_dataframe,
    get_source_flow_drilldown,
)
from dashboard.theme import (
    ACCENT_PRIMARY,
    ACCENT_SECONDARY,
    BORDER_COLOR,
    TEXT_PRIMARY,
    render_app_header,
    render_empty_state,
    render_metric_cards,
    render_section_heading,
    style_dark_matplotlib,
)
from dashboard.topology import (
    DEFAULT_MAX_SANKEY_DESTINATIONS,
    DEFAULT_MAX_SANKEY_PORTS,
    DEFAULT_MAX_SANKEY_SOURCES,
    build_port_concentration_data,
    build_sankey_topology_data,
    build_source_destination_details_table,
    compute_network_summary_kpis,
    render_port_concentration_figure,
    render_sankey_topology_figure,
)
from dashboard.views.common import (
    PAGE_AI_EXPLAINABILITY,
    PAGE_TRAFFIC_ANALYSIS,
    load_and_run_sample_batch,
    navigate_to,
)


def _apply_network_filters(
    df: pd.DataFrame,
    src_query: str,
    dst_query: str,
    port_filter: str,
    category_filter: str,
    severity_filter: str,
) -> pd.DataFrame:
    """Filter tracked flow records by network intelligence criteria."""
    out = df.copy()
    if src_query.strip() and "Source IP" in out.columns:
        q = src_query.strip().lower()
        out = out[out["Source IP"].astype(str).str.lower().str.contains(q, regex=False)]
    if dst_query.strip() and "Destination IP" in out.columns:
        q = dst_query.strip().lower()
        out = out[out["Destination IP"].astype(str).str.lower().str.contains(q, regex=False)]
    if port_filter != "All" and "Destination Port" in out.columns:
        out = out[out["Destination Port"].astype(str).str.strip() == port_filter]
    if category_filter != "All" and "Supervised Prediction" in out.columns:
        out = out[out["Supervised Prediction"] == category_filter]
    if severity_filter != "All" and "Severity" in out.columns:
        out = out[out["Severity"] == severity_filter]
    return out


def render_network_intelligence_page(artifacts: dict[str, Any]) -> None:
    """Render Page 4 – Network Intelligence."""
    source_tracker: SourceTracker = st.session_state["source_tracker"]
    alert_store: AlertStore = st.session_state["alert_store"]

    render_app_header(
        page_title="Network Intelligence",
        page_description=(
            "Source scope attribution (Private vs. Public), repeated threat-actor tracking, "
            "and three-stage logical network topology (Source Scope → Destination Host → Target Port)."
        ),
        badge_text=f"{source_tracker.total_flows_ingested:,} FLOWS TRACKED" if source_tracker.total_flows_ingested > 0 else "NO FLOWS",
        badge_variant="ok" if source_tracker.total_flows_ingested > 0 else "neutral",
    )

    if source_tracker.total_flows_ingested == 0:
        render_empty_state(
            "No Network Flows Tracked",
            "Analyse a network flow CSV in Traffic Analysis or load the 50-flow sample to populate source intelligence and logical topology.",
        )
        c1, c2, _ = st.columns([1.2, 1.4, 2.4])
        with c1:
            if st.button("Go to Traffic Analysis", type="primary", key="ni_goto_ta"):
                navigate_to(PAGE_TRAFFIC_ANALYSIS)
                st.rerun()
        with c2:
            if st.button("Load 50-Flow Sample", key="ni_load_sample"):
                with st.spinner("Running dual-engine inference on 50-flow sample..."):
                    load_and_run_sample_batch(artifacts)
                st.rerun()
        return

    combined_df = source_tracker.get_combined_dataframe()

    # -------------------------------------------------------------------------
    # Section D (Top Filter Bar): Network Intelligence Filtering
    # -------------------------------------------------------------------------
    render_section_heading(
        "Network Filters",
        "Filter source attribution, repeated-offender profiles, and logical topology views.",
    )

    f1, f2, f3, f4, f5 = st.columns([1.1, 1.1, 0.9, 1.0, 1.0])
    src_query = f1.text_input("Source Address", placeholder="e.g. 172.16.0.1", key="ni_src_filter")
    dst_query = f2.text_input("Destination Address", placeholder="e.g. 192.168.10.50", key="ni_dst_filter")

    port_options = ["All"]
    if "Destination Port" in combined_df.columns:
        ports_clean = (
            pd.to_numeric(combined_df["Destination Port"], errors="coerce")
            .dropna()
            .astype(int)
            .astype(str)
            .unique()
            .tolist()
        )
        port_options.extend(sorted(ports_clean, key=lambda x: int(x)))
    port_filter = f3.selectbox("Destination Port", port_options, key="ni_port_filter")

    cat_options = ["All"]
    if "Supervised Prediction" in combined_df.columns:
        cat_options.extend(sorted(combined_df["Supervised Prediction"].unique().tolist()))
    category_filter = f4.selectbox("Traffic Category", cat_options, key="ni_cat_filter")

    severity_filter = f5.selectbox("Severity", ["All"] + list(SEVERITY_LEVELS), key="ni_sev_filter")

    filters_active = any([
        bool(src_query.strip()),
        bool(dst_query.strip()),
        port_filter != "All",
        category_filter != "All",
        severity_filter != "All",
    ])
    working_df = (
        _apply_network_filters(combined_df, src_query, dst_query, port_filter, category_filter, severity_filter)
        if filters_active
        else combined_df
    )

    if filters_active:
        st.caption(f"Filter active: **{len(working_df):,}** of **{len(combined_df):,}** tracked flows match current criteria.")

    if working_df.empty:
        render_empty_state(
            "No Matching Network Flows",
            "Adjust or clear the network filters above to restore source and topology data.",
        )
        return

    # -------------------------------------------------------------------------
    # Section A & B: Source Analysis and Repeated Source Tracking
    # -------------------------------------------------------------------------
    scope_desc = "Filtered Slice" if filters_active else "Session Cumulative across uploaded batches"
    render_section_heading(
        f"Source Analysis & Repeated Offender Tracking ({scope_desc})",
        "Private vs. Public IP classification, repeated attack-source detection, and session alert correlation.",
    )

    with st.expander("Configure Repeated Offender Detection Thresholds", expanded=False):
        th1, th2 = st.columns(2)
        min_atk_thresh = th1.slider(
            "Minimum Attack Flows for Repeated Offender",
            min_value=1,
            max_value=20,
            value=DEFAULT_MIN_ATTACK_FLOWS,
            key="ni_min_atk",
        )
        min_risk_thresh = th2.slider(
            "Minimum Max Risk Score",
            min_value=0.0,
            max_value=100.0,
            value=DEFAULT_MIN_RISK_SCORE,
            step=5.0,
            key="ni_min_risk",
        )
        st.caption(
            "Repeated Malicious Offender requires `Attack Flows >= min_attack_flows` and `Max Risk Score >= min_risk_score`. "
            "Anomaly-only sources without supervised attack signatures remain classified as Suspicious Anomaly Sources."
        )

    src_report = (
        aggregate_sources_from_dataframe(
            working_df,
            min_attack_flows=min_atk_thresh,
            min_risk_score=min_risk_thresh,
        )
        if filters_active
        else source_tracker.analyze(
            min_attack_flows=min_atk_thresh,
            min_risk_score=min_risk_thresh,
        )
    )
    net_kpis = compute_network_summary_kpis(working_df)

    render_metric_cards([
        {
            "label": "Unique Sources",
            "value": f"{net_kpis['total_unique_sources']:,}",
            "subtext": f"Private: {net_kpis['private_sources']:,} | Public: {net_kpis['public_sources']:,}",
            "accent": ACCENT_SECONDARY,
        },
        {
            "label": "Malicious Sources",
            "value": f"{src_report['malicious_sources']:,}",
            "subtext": "Sources with >= 1 attack flow",
            "severity": "High" if src_report["malicious_sources"] > 0 else None,
        },
        {
            "label": "Repeated Offenders",
            "value": f"{src_report['repeated_offenders']:,}",
            "subtext": f"Threshold: >={min_atk_thresh} attacks, >={min_risk_thresh:.0f} risk",
            "severity": "Critical" if src_report["repeated_offenders"] > 0 else None,
        },
        {
            "label": "Top Malicious Source",
            "value": src_report["most_active_source"] or "None",
            "subtext": f"{src_report['most_active_attack_count']:,} attack flows",
            "accent": ACCENT_PRIMARY,
        },
        {
            "label": "Unique Target Hosts",
            "value": f"{net_kpis['unique_destinations']:,}",
            "subtext": f"Excluded (no IP): {net_kpis['excluded_missing_flows']:,}",
        },
    ])

    profiles_df = src_report["profiles_df"].copy()
    if not profiles_df.empty:
        # Correlate relevant alert counts from AlertStore by Source IP
        alerts_df = alert_store.get_alerts_df()
        if not alerts_df.empty and "Source IP" in alerts_df.columns:
            alert_counts_by_ip = alerts_df["Source IP"].astype(str).str.strip().value_counts().to_dict()
        else:
            alert_counts_by_ip = {}

        profiles_df.insert(
            6,
            "Session Alerts",
            profiles_df["Source IP"].map(lambda ip: int(alert_counts_by_ip.get(str(ip).strip(), 0))),
        )

        sf1, sf2 = st.columns(2)
        selected_status_filter = sf1.selectbox(
            "Filter by Threat Status",
            ["All"] + sorted(profiles_df["Threat Status"].unique().tolist()),
            key="ni_threat_status_filter",
        )
        selected_scope_filter = sf2.selectbox(
            "Filter by IP Classification (Private vs. Public)",
            ["All"] + sorted(profiles_df["IP Classification"].unique().tolist()),
            key="ni_scope_filter",
        )

        filtered_sources = profiles_df.copy()
        if selected_status_filter != "All":
            filtered_sources = filtered_sources[filtered_sources["Threat Status"] == selected_status_filter]
        if selected_scope_filter != "All":
            filtered_sources = filtered_sources[filtered_sources["IP Classification"] == selected_scope_filter]

        st.dataframe(filtered_sources, width="stretch", hide_index=True, height=320)

        # Source IP Drill-Down (synchronized with secondary Threat Status & IP Scope filters)
        with st.expander("Source IP Drill-Down Profile", expanded=False):
            tracked_ips = filtered_sources["Source IP"].tolist() if not filtered_sources.empty else []
            if not tracked_ips:
                st.info("No source IPs match the selected Threat Status / IP Classification filters.")
                selected_ip = None
            else:
                selected_ip = st.selectbox(
                    "Select Source Address",
                    options=tracked_ips,
                    format_func=lambda ip: (
                        f"{ip} | {profiles_df.loc[profiles_df['Source IP'] == ip, 'Threat Status'].values[0]} | "
                        f"Attacks: {profiles_df.loc[profiles_df['Source IP'] == ip, 'Attack Flows'].values[0]} | "
                        f"Max Risk: {profiles_df.loc[profiles_df['Source IP'] == ip, 'Max Risk Score'].values[0]}"
                    ),
                    key="ni_drill_ip",
                )
            ip_profile = next((p for p in src_report["profiles"] if p.source_ip == selected_ip), None) if selected_ip else None
            if ip_profile is not None:
                dc1, dc2, dc3, dc4, dc5 = st.columns(5)
                dc1.metric("Scope", ip_profile.ip_classification.split("(")[0].strip())
                dc2.metric("Total Flows", f"{ip_profile.total_flows:,}")
                dc3.metric("Attack Flows", f"{ip_profile.attack_flows:,}")
                dc4.metric("Session Alerts", f"{alert_counts_by_ip.get(selected_ip, 0):,}")
                dc5.metric("Peak Risk Score", f"{ip_profile.max_risk_score:.1f}")

                ch1, ch2 = st.columns(2)
                with ch1:
                    if ip_profile.attack_categories:
                        cat_s = pd.Series(ip_profile.attack_categories)
                        fig_cat, ax_cat = plt.subplots(figsize=(5.8, 3.0), dpi=150)
                        cat_s.plot(kind="bar", ax=ax_cat, color="#EF4444", edgecolor="#334155")
                        ax_cat.set_title("Attack Categories", fontsize=9.5, fontweight="bold")
                        ax_cat.set_ylabel("Flow Count", fontsize=8.5)
                        fig_cat.autofmt_xdate(rotation=20)
                        style_dark_matplotlib(fig_cat, ax_cat, grid_axis="y")
                        fig_cat.tight_layout()
                        st.pyplot(fig_cat)
                        plt.close(fig_cat)
                    else:
                        st.caption("No supervised attack categories recorded for this source.")

                with ch2:
                    if ip_profile.top_dst_ports:
                        p_labels = [f"Port {p}" for p, _ in ip_profile.top_dst_ports]
                        p_counts = [cnt for _, cnt in ip_profile.top_dst_ports]
                        fig_p, ax_p = plt.subplots(figsize=(5.8, 3.0), dpi=150)
                        ax_p.bar(p_labels, p_counts, color=ACCENT_SECONDARY, edgecolor="#334155")
                        ax_p.set_title("Top Targeted Ports", fontsize=9.5, fontweight="bold")
                        ax_p.set_ylabel("Flow Count", fontsize=8.5)
                        style_dark_matplotlib(fig_p, ax_p, grid_axis="y")
                        fig_p.tight_layout()
                        st.pyplot(fig_p)
                        plt.close(fig_p)
                    else:
                        st.caption("No destination port metadata recorded.")

                drill_df = get_source_flow_drilldown(working_df, selected_ip)
                if not drill_df.empty:
                    st.dataframe(drill_df, width="stretch", hide_index=True, height=250)

                active_analysis = st.session_state.get("active_analysis")
                if active_analysis is not None and not active_analysis["results_df"].empty:
                    active_res = active_analysis["results_df"]
                    if "Source IP" in active_res.columns:
                        ip_flow_indices = active_res[
                            active_res["Source IP"].astype(str).str.strip() == str(selected_ip).strip()
                        ].index.tolist()
                        if ip_flow_indices:
                            j1, j2 = st.columns([2.4, 1], vertical_alignment="bottom")
                            with j1:
                                ni_jump_idx = st.selectbox(
                                    "Inspect flow from this source in AI Detection & Explainability",
                                    options=ip_flow_indices,
                                    format_func=lambda idx: (
                                        f"Flow #{idx} | DT: {active_res.loc[idx, 'Supervised Prediction']} | "
                                        f"IF: {active_res.loc[idx, 'Anomaly Flag']} | Severity: {active_res.loc[idx, 'Severity']} ({active_res.loc[idx, 'Risk Score']:.1f})"
                                    ),
                                    key="ni_jump_flow_idx",
                                )
                            with j2:
                                if st.button("Inspect Flow in Explainability", key="ni_btn_inspect_flow", width="stretch"):
                                    st.session_state["selected_explain_flow_idx"] = int(ni_jump_idx)
                                    navigate_to(PAGE_AI_EXPLAINABILITY)
                                    st.rerun()

        src_csv_buf = io.StringIO()
        profiles_df.to_csv(src_csv_buf, index=False)
        st.download_button(
            label="Export Source Attribution Report (CSV)",
            data=src_csv_buf.getvalue().encode("utf-8"),
            file_name=f"xai_nids_sources_{int(time.time())}.csv",
            mime="text/csv",
            key="ni_export_sources",
        )
    else:
        st.info("No valid Source IP addresses found in the selected flows.")

    # -------------------------------------------------------------------------
    # Section C: Logical Network Topology
    # -------------------------------------------------------------------------
    render_section_heading(
        "Logical Network Topology",
        "Three-stage logical flow mapping: Source Scope → Destination Host → Target Port.",
    )

    with st.expander("Configure Topology Display Limits", expanded=False):
        tc1, tc2, tc3 = st.columns(3)
        max_s = tc1.slider("Max Sources", 5, 30, DEFAULT_MAX_SANKEY_SOURCES, key="ni_max_s")
        max_d = tc2.slider("Max Targets", 3, 20, DEFAULT_MAX_SANKEY_DESTINATIONS, key="ni_max_d")
        max_p = tc3.slider("Max Ports", 3, 20, DEFAULT_MAX_SANKEY_PORTS, key="ni_max_p")

    sankey_payload = build_sankey_topology_data(
        working_df,
        max_sources=max_s,
        max_destinations=max_d,
        max_ports=max_p,
    )
    sankey_fig = render_sankey_topology_figure(sankey_payload)
    if sankey_fig is not None:
        st.plotly_chart(sankey_fig, width="stretch")
    else:
        st.info("Insufficient source/destination metadata to render Sankey topology.")

    port_agg_df = build_port_concentration_data(working_df, top_n=10)
    port_fig = render_port_concentration_figure(port_agg_df)
    if port_fig is not None:
        st.plotly_chart(port_fig, width="stretch")

    details_df = build_source_destination_details_table(working_df)
    if not details_df.empty:
        with st.expander("Source → Destination → Port Connection Triples", expanded=False):
            st.dataframe(details_df, width="stretch", hide_index=True, height=300)

    st.caption(
        "Geolocation & Attribution Policy: RFC 1918 private addresses (e.g. 172.16.0.0/12, 192.168.0.0/16) "
        "are non-routable internal endpoints and are never assigned fabricated geographic coordinates."
    )
