"""Page 6: Model Performance view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

from typing import Any

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from dashboard.model_comparison import (
    get_candidate_h9_benchmark_summary,
    get_class_wise_comparison_table,
    get_h9_executive_comparison_table,
    get_h9_multi_budget_summary,
    get_h9_vs_baseline_comparison_table,
    get_isolation_forest_benchmark_summary,
    get_overall_model_comparison_table,
    render_class_f1_comparison_figure,
    render_confusion_matrix_figure,
    render_h9_aggregate_detection_figure,
    render_h9_comparison_figure,
    render_h9_fpr_comparison_figure,
    render_h9_latency_comparison_figure,
    render_heldout_detection_figure,
)
from dashboard.theme import (
    ACCENT_PRIMARY,
    ACCENT_SECONDARY,
    BORDER_COLOR,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    render_app_header,
    render_metric_cards,
    render_section_heading,
    status_badge_html,
)


def render_model_performance_page(comparison_reports: dict[str, Any]) -> None:
    """Render Page 6 – Model Performance."""
    render_app_header(
        page_title="Model Performance",
        page_description=(
            "Empirical evaluation of operational models (Champion Decision Tree and Baseline Isolation Forest) "
            "alongside offline comparative benchmarks (Random Forest and Candidate H9)."
        ),
        badge_text="OPERATIONAL vs EXPERIMENTAL BENCHMARKS",
        badge_variant="info",
    )

    if comparison_reports.get("status") != "loaded":
        st.error(f"Model evaluation reports unavailable: {comparison_reports.get('error')}")
        return

    # =========================================================================
    # SECTION A: DECISION TREE VERSUS RANDOM FOREST
    # =========================================================================
    render_section_heading(
        "Section A: Decision Tree versus Random Forest (Supervised Classification)",
        "Operational Champion Decision Tree compared against the offline Random Forest benchmark across 5 modeled traffic classes.",
    )

    split_sel = st.radio(
        "Evaluation Partition",
        ["Test Partition (386,379 records — Untouched Holdout)", "Validation Partition (386,378 records)"],
        horizontal=True,
        key="mp_split_radio",
    )
    split_key = "test" if "Test" in split_sel else "validation"

    sup_data = comparison_reports["supervised"]["models"]
    dt_s = sup_data["decision_tree"][split_key]
    rf_s = sup_data["random_forest"][split_key]

    render_metric_cards([
        {
            "label": "DT Overall Accuracy",
            "value": f"{dt_s['accuracy'] * 100:.3f}%",
            "subtext": f"RF: {rf_s['accuracy'] * 100:.3f}%",
            "accent": ACCENT_PRIMARY,
        },
        {
            "label": "DT Macro F1-Score",
            "value": f"{dt_s['f1_macro'] * 100:.2f}%",
            "subtext": f"RF: {rf_s['f1_macro'] * 100:.2f}% ({(dt_s['f1_macro'] - rf_s['f1_macro']) * 100:+.2f} pp)",
            "accent": ACCENT_PRIMARY,
        },
        {
            "label": "DT Normal FPR",
            "value": f"{dt_s['false_positive_rate_normal'] * 100:.3f}%",
            "subtext": f"{dt_s['normal_false_alarms']:,} alarms vs RF {rf_s['normal_false_alarms']:,}",
            "accent": ACCENT_SECONDARY,
        },
        {
            "label": "DT Inference Latency",
            "value": f"{dt_s['prediction_time_sec']:.3f}s",
            "subtext": f"RF: {rf_s['prediction_time_sec']:.3f}s",
        },
        {
            "label": "DT Throughput",
            "value": f"{dt_s['prediction_throughput_fps'] / 1e6:.2f}M/s",
            "subtext": f"RF: {rf_s['prediction_throughput_fps'] / 1e3:.0f}k flows/s",
            "accent": ACCENT_SECONDARY,
        },
    ])

    sup_tab1, sup_tab2, sup_tab3 = st.tabs([
        "Overall Metrics",
        "Class-Wise Performance",
        "Confusion Matrices",
    ])

    with sup_tab1:
        comp_df = get_overall_model_comparison_table(comparison_reports, split=split_key)
        st.dataframe(comp_df, width="stretch", hide_index=True)

    with sup_tab2:
        fig_f1 = render_class_f1_comparison_figure(comparison_reports, split=split_key)
        if fig_f1 is not None:
            st.pyplot(fig_f1)
            plt.close(fig_f1)
        cw_df = get_class_wise_comparison_table(comparison_reports, split=split_key)
        st.dataframe(cw_df, width="stretch", hide_index=True)

    with sup_tab3:
        cm_c1, cm_c2 = st.columns(2)
        with cm_c1:
            dt_cm = sup_data["decision_tree"][split_key]["confusion_matrix"]
            fig_dt_cm = render_confusion_matrix_figure(
                dt_cm,
                title=f"Decision Tree (Champion) — {split_key.title()}",
                cmap_name="Blues",
            )
            st.pyplot(fig_dt_cm)
            plt.close(fig_dt_cm)
        with cm_c2:
            rf_cm = sup_data["random_forest"][split_key]["confusion_matrix"]
            fig_rf_cm = render_confusion_matrix_figure(
                rf_cm,
                title=f"Random Forest (Comparison) — {split_key.title()}",
                cmap_name="Purples",
            )
            st.pyplot(fig_rf_cm)
            plt.close(fig_rf_cm)

        split_title = "Validation" if split_key == "validation" else "Test"
        dt_norm_supp = int(dt_s["per_class"]["Normal"]["support"])
        dt_bot = dt_s["per_class"]["Botnet"]
        rf_bot = rf_s["per_class"]["Botnet"]
        classes_order = rf_s.get("classes", ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"])
        idx_norm = classes_order.index("Normal")
        idx_bot = classes_order.index("Botnet")
        rf_norm_to_bot = int(rf_s["confusion_matrix"][idx_norm][idx_bot])

        with st.expander(f"Botnet & Normal False-Alarm Audit ({split_title} Partition)", expanded=False):
            st.markdown(
                f"- **Decision Tree Normal False Alarms:** {dt_s['normal_false_alarms']:,} / {dt_norm_supp:,} "
                f"({dt_s['false_positive_rate_normal'] * 100:.3f}% FPR); Botnet precision {dt_bot['precision'] * 100:.2f}%, F1 {dt_bot['f1_score'] * 100:.2f}%.\n"
                f"- **Random Forest Normal False Alarms:** {rf_s['normal_false_alarms']:,} / {dt_norm_supp:,} "
                f"({rf_s['false_positive_rate_normal'] * 100:.3f}% FPR); over-predicted Botnet with {rf_norm_to_bot:,} normal false alarms "
                f"(precision {rf_bot['precision'] * 100:.2f}%, F1 {rf_bot['f1_score'] * 100:.2f}%)."
            )

    # =========================================================================
    # SECTION B: BASELINE ISOLATION FOREST (OPERATIONAL)
    # =========================================================================
    render_section_heading(
        "Section B: Baseline Isolation Forest (Active Operational Model)",
        "Unsupervised anomaly detector trained on 100,000 benign flows; active in live dashboard inference.",
    )

    st.markdown(
        f"{status_badge_html('ACTIVE OPERATIONAL MODEL', 'ok')} "
        "<span style='font-size:0.88rem;color:#94A3B8;margin-left:0.4rem;'>"
        "Configuration: <code>n_estimators=100, max_samples=256, max_features=1.0, max_depth=8</code> "
        "(<code>models/isolation_forest.joblib</code>)</span>",
        unsafe_allow_html=True,
    )

    iso_sum = get_isolation_forest_benchmark_summary(comparison_reports)
    if iso_sum:
        render_metric_cards([
            {
                "label": "Calibrated Threshold",
                "value": f"{iso_sum['calibrated_threshold']:.6f}",
                "subtext": "Harmonised A(x) >= +0.134832 (1.0% Val P01)",
                "accent": ACCENT_SECONDARY,
            },
            {
                "label": "Test Benign FPR",
                "value": f"{iso_sum['test_normal_fpr_pct']:.4f}%",
                "subtext": f"{iso_sum['test_normal_false_alarms']:,} / {iso_sum['test_normal_records']:,} flows",
                "accent": ACCENT_PRIMARY,
            },
            {
                "label": "Dataset C Detection",
                "value": f"{iso_sum['heldout_overall_detection_pct']:.2f}%",
                "subtext": f"{iso_sum['heldout_detected_count']:,} / {iso_sum['heldout_total_flows']:,} (legacy cal.)",
            },
            {
                "label": "Training Population",
                "value": f"{iso_sum['training_sample_size']:,}",
                "subtext": "Benign-only stratified across 5 days",
            },
        ])

        b_c1, b_c2 = st.columns([1.15, 1])
        with b_c1:
            fig_held = render_heldout_detection_figure(iso_sum["heldout_df"])
            if fig_held is not None:
                st.pyplot(fig_held)
                plt.close(fig_held)
        with b_c2:
            st.markdown("**Baseline Per-Attack-Family Detection (Dataset C)**")
            st.dataframe(
                iso_sum["heldout_df"][["Held-Out Attack Family", "Total Flows", "Flagged Anomaly", "Detection Rate"]],
                width="stretch",
                hide_index=True,
            )

        st.caption(
            "Calibration note: Production deployment uses legacy full-validation calibration (raw cutoff -0.134832; "
            f"{iso_sum['heldout_overall_detection_pct']:.2f}% = {iso_sum['heldout_detected_count']:,} / {iso_sum['heldout_total_flows']:,} Dataset C detection). "
            "In Section C/D below, split-validation calibration (-0.134316 on held-out half of validation normal flows) yields 22.98% (58,566 / 254,888) "
            "under an identical evaluation protocol against Candidate H9 — reflecting calibration-split refinement rather than contradictory model behavior."
        )

    # =========================================================================
    # SECTION C: CANDIDATE H9 COMPARISON (OFFLINE EXPERIMENTAL)
    # =========================================================================
    render_section_heading(
        "Section C: Candidate H9 Comparison",
        "Offline Experimental Benchmark Candidate evaluated against the active Baseline Isolation Forest.",
    )

    st.markdown(
        f"<div class='soc-panel' style='border-left: 3px solid #EAB308;'>"
        f"<div style='margin-bottom:0.4rem;'>{status_badge_html('Offline Experimental Benchmark Candidate', 'experimental')}</div>"
        f"<div style='font-size:0.88rem;color:{TEXT_SECONDARY};'>"
        f"<strong style='color:{TEXT_PRIMARY};'>Operational Boundary:</strong> Candidate H9 "
        f"(<code>models/experiments/if_candidate_H9.joblib</code>; <code>max_samples=2048, max_depth=11, max_features=0.50</code>) "
        f"is strictly an offline comparative benchmark. The <strong style='color:{TEXT_PRIMARY};'>Baseline Isolation Forest</strong> "
        f"remains the active operational anomaly detector for all dashboard inference, triage, and risk scoring."
        f"</div></div>",
        unsafe_allow_html=True,
    )

    exec_h9_df = get_h9_executive_comparison_table()
    st.dataframe(exec_h9_df, width="stretch", hide_index=True)

    h9_data = get_candidate_h9_benchmark_summary()
    if h9_data.get("status") == "loaded":
        with st.expander("Detailed Candidate H9 vs. Baseline Technical Specifications & Calibration", expanded=False):
            full_h9_df = get_h9_vs_baseline_comparison_table(h9_data)
            st.dataframe(full_h9_df, width="stretch", hide_index=True)

            st.markdown("**Per-Family Breakdown at 1.0% Budget (Split Calibration)**")
            fam_display = h9_data["family_df"].copy()
            fam_display["Baseline Recall (%)"] = fam_display["Baseline Recall (%)"].map(lambda v: f"{v:.2f}%")
            fam_display["Candidate H9 Recall (%)"] = fam_display["Candidate H9 Recall (%)"].map(lambda v: f"{v:.2f}%")
            fam_display["Delta Recall (pp)"] = fam_display["Delta Recall (pp)"].map(lambda v: f"{v:+.2f} pp")
            st.dataframe(fam_display, width="stretch", hide_index=True)

    # =========================================================================
    # SECTION D: COMPARATIVE CHARTS
    # =========================================================================
    render_section_heading(
        "Section D: Comparative Charts (Baseline IF vs. Candidate H9)",
        "Visual comparison of held-out detection, benign false-positive rate, per-family breakdown, and CPU latency.",
    )

    multi_budget_df = get_h9_multi_budget_summary()

    cmp_tab1, cmp_tab2 = st.tabs([
        "Aggregate Detection & FPR Trade-Off",
        "Per-Family Breakdown & CPU Latency",
    ])

    with cmp_tab1:
        row1_c1, row1_c2 = st.columns(2)
        with row1_c1:
            fig_agg = render_h9_aggregate_detection_figure(multi_budget_df)
            if fig_agg is not None:
                st.pyplot(fig_agg)
                plt.close(fig_agg)
        with row1_c2:
            fig_fpr = render_h9_fpr_comparison_figure()
            st.pyplot(fig_fpr)
            plt.close(fig_fpr)

    with cmp_tab2:
        row2_c1, row2_c2 = st.columns(2)
        with row2_c1:
            if h9_data.get("status") == "loaded":
                fig_fam = render_h9_comparison_figure(h9_data["family_df"])
                if fig_fam is not None:
                    st.pyplot(fig_fam)
                    plt.close(fig_fam)
        with row2_c2:
            fig_lat = render_h9_latency_comparison_figure()
            st.pyplot(fig_lat)
            plt.close(fig_lat)

    # =========================================================================
    # SECTION E: INTERPRETATION
    # =========================================================================
    render_section_heading(
        "Section E: Scientific Interpretation & Operational Boundaries",
        "Balanced assessment of Candidate H9 gains, attack-family skew, shared limitations, and compute trade-offs.",
    )

    st.markdown(
        f"""
        <div class="soc-panel" style="font-size:0.9rem;color:{TEXT_SECONDARY};line-height:1.6;">
            <ul style="margin:0;padding-left:1.2rem;">
                <li><strong style="color:{TEXT_PRIMARY};">Aggregate Held-Out Detection Gain:</strong> Candidate H9 increases overall Dataset C detection at the 1.0% operational FPR budget to <strong>55.49%</strong> (141,448 / 254,888 flows), compared with <strong>22.88%</strong> (58,306 flows, legacy calibration) and <strong>22.98%</strong> (58,566 flows, split calibration) for Baseline IF, while maintaining test normal FPR at <strong>0.9678%</strong>.</li>
                <li><strong style="color:{TEXT_PRIMARY};">DoS Hulk Dominance:</strong> <code>DoS Hulk</code> comprises 90.66% of Dataset C (231,073 flows). Of the +82,882 net additional detections by H9 at the 1.0% budget, <strong>+82,658 flows (99.73%)</strong> come from <code>DoS Hulk</code> (24.35% → 60.12%).</li>
                <li><strong style="color:{TEXT_PRIMARY};">Modest &amp; Mixed Non-Hulk Changes:</strong> Across the remaining 23,815 non-Hulk flows at the 1.0% budget, H9 adds +224 detections (+0.94 pp, 9.67% → 10.61%), with small improvements on <code>DoS GoldenEye</code> (+2.57 pp) and slight dips on slow-rate DoS (<code>DoS slowloris</code> -0.85 pp, <code>DoS Slowhttptest</code> -0.15 pp).</li>
                <li><strong style="color:{TEXT_PRIMARY};">Shared Web-Attack Blindness:</strong> Both models exhibit severe Layer-7 limitations: <code>Web Attack - Sql Injection</code> remains at <strong>0.00%</strong> detection across all thresholds, and <code>Web Attack - Brute Force</code> is <strong>0.00%</strong> at the 1.0% budget (with minimal <code>Web Attack - XSS</code> detection: 0.00% baseline vs. 1.53% H9).</li>
                <li><strong style="color:{TEXT_PRIMARY};">Computational Cost Trade-Off:</strong> H9's deeper trees (<code>max_depth=11</code>, <code>max_samples=2048</code>) and subspace subsampling incur a <strong>2.44x latency overhead</strong> (approximately <strong>61,118 flows/s</strong> vs. <strong>149,116 flows/s</strong> for Baseline IF). Baseline Isolation Forest remains the active operational model.</li>
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )
