"""Page 3: AI Detection & Explainability view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

import hashlib
import html
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st

from dashboard.explainability import (
    explain_flow_multiperspective,
    get_feature_description,
    load_global_shap_reports,
    render_local_attribution_figure,
)
from dashboard.inference import ENGINE_MODE_CASCADE, ENGINE_MODE_DT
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
    PAGE_TRAFFIC_ANALYSIS,
    load_and_run_sample_batch,
    navigate_to,
)
from src.data_loader import METADATA_COLUMNS, PRIMARY_FEATURE_COLUMNS
from src.preprocessing import sanitize_infinities
from src.shap_explainability import create_hgbc_raw_tree_explainer


@st.cache_resource(show_spinner="Initializing Stage-2 HGBC TreeExplainer...")
def _get_cached_hgbc_explainer(model_sha256: str, _hgbc_model: Any):
    """Lazily construct and cache the Stage-2 HGBC raw-output TreeExplainer."""
    return create_hgbc_raw_tree_explainer(_hgbc_model)


def _get_agreement_interpretation(dt_pred: str, anomaly_flag: str, triage_status: str) -> tuple[str, str, str]:
    """Return (agreement_label, badge_variant, operational_interpretation) without altering triage logic."""
    is_attack = str(dt_pred).strip() != "Normal"
    is_anom = str(anomaly_flag).strip().upper() in ("ANOMALY", "ANOMALOUS")

    if is_attack and is_anom:
        return (
            "Models Agree (Confirmed Threat)",
            "err",
            f"Both engines flagged this flow: Decision Tree matched '{dt_pred}' and Isolation Forest detected statistical deviation. Triage: {triage_status}.",
        )
    if not is_attack and not is_anom:
        return (
            "Models Agree (Benign Baseline)",
            "ok",
            f"Both engines agree this flow aligns with baseline benign traffic. Triage: {triage_status}.",
        )
    if is_attack and not is_anom:
        return (
            "Model Disagreement (Signature Only)",
            "warn",
            f"Decision Tree matched known attack '{dt_pred}', while Isolation Forest scored the flow within normal baseline density. Triage: {triage_status}.",
        )
    return (
        "Model Disagreement (Anomaly Only)",
        "warn",
        "Decision Tree classified this flow as Normal, but Isolation Forest flagged it as a statistical outlier. "
        "Requires analyst review for potential unmodeled behavior or benign traffic shift without assuming confirmed attack.",
    )


def _render_global_shap_reference(shap_reports: dict[str, Any]) -> None:
    """Render precomputed Global and Class-Wise SHAP reference inside Section B."""
    if shap_reports.get("status") != "loaded":
        st.warning(f"Global SHAP reports unavailable: {shap_reports.get('error', 'Missing files')}")
        return

    global_df = shap_reports["global_importance_df"]
    per_class_df = shap_reports["per_class_importance_df"]
    plots = shap_reports["plots"]

    g_tab1, g_tab2 = st.tabs(["Global Feature Importance", "Class-Wise Feature Drivers"])

    with g_tab1:
        st.caption("Aggregated mean |SHAP| computed over 500 stratified validation flows across all 5 classes.")
        top_n = st.radio("Display depth", ["Top 10", "Top 20", "All 76"], horizontal=True, key="xai_global_depth")
        n_cutoff = 10 if top_n == "Top 10" else (20 if top_n == "Top 20" else len(global_df))

        subset_df = global_df.head(n_cutoff).copy()
        subset_df["description"] = subset_df["feature"].apply(get_feature_description)
        subset_df.columns = ["Rank", "Feature Name", "Mean |SHAP|", "Relative Impact (%)", "Technical Description"]
        st.dataframe(subset_df, width="stretch", hide_index=True, height=300)

        p1, p2 = st.columns(2)
        with p1:
            if "global_bar" in plots:
                with st.container(border=True):
                    st.image(
                        str(plots["global_bar"]),
                        caption="Precomputed Static Reference Plot: Multiclass Stacked Mean |SHAP| Bar Plot",
                        width="stretch",
                    )
        with p2:
            if "global_summary" in plots:
                with st.container(border=True):
                    st.image(
                        str(plots["global_summary"]),
                        caption="Precomputed Static Reference Plot: Global SHAP Summary Beeswarm Plot",
                        width="stretch",
                    )

    with g_tab2:
        selected_cls = st.selectbox(
            "Inspect class-specific SHAP feature drivers",
            ["Botnet", "Brute Force", "DDoS", "Normal", "Port Scan"],
            index=2,
            key="xai_global_cls",
        )
        c1, c2 = st.columns([1.2, 1])
        with c1:
            sorted_df = per_class_df.sort_values(selected_cls, ascending=False).head(10).copy()
            cls_tbl = pd.DataFrame({
                "Rank": np.arange(1, 11),
                "Feature Name": sorted_df["feature"].values,
                "Class Mean |SHAP|": sorted_df[selected_cls].values,
                "Mean Across Classes": sorted_df["mean_across_classes"].values,
                "Technical Description": [get_feature_description(f) for f in sorted_df["feature"]],
            })
            st.dataframe(cls_tbl, width="stretch", hide_index=True)

            domain_notes = {
                "Botnet": "Key statistical drivers include `Init_Win_bytes_backward` and `Init_Win_bytes_forward`, reflecting characteristic TCP window sizes in Ares C2 flows.",
                "Brute Force": "Key drivers include `min_seg_size_forward`, `Bwd Packet Length Min`, and `Fwd IAT Mean` from repetitive small authentication requests.",
                "DDoS": "Key drivers include `min_seg_size_forward`, `Total Length of Fwd Packets`, and `Fwd Packets/s` from high-rate flooding with minimal payload.",
                "Port Scan": "Key drivers include `Total Length of Bwd Packets`, `min_seg_size_forward`, and `Bwd Packet Length Min` from closed/filtered port probes.",
                "Normal": "Key drivers include `Fwd Packet Length Max`, `Init_Win_bytes_forward`, and `Bwd IAT Total` reflecting dynamic MTU transfers.",
            }
            st.caption(domain_notes.get(selected_cls, ""))
        with c2:
            plot_key = f"per_class_{selected_cls.replace(' ', '_').lower()}"
            if plot_key in plots:
                with st.container(border=True):
                    st.image(
                        str(plots[plot_key]),
                        caption=f"Precomputed Static Reference Plot: {selected_cls} Class SHAP Bar Plot",
                        width="stretch",
                    )


def render_ai_explainability_page(
    artifacts: dict[str, Any],
    shap_reports: dict[str, Any],
) -> None:
    """Render Page 3 – AI Detection & Explainability."""
    dt_info = artifacts["decision_tree"]
    iso_info = artifacts["isolation_forest"]
    prep_info = artifacts["preprocessor"]
    shap_info = artifacts["shap_explainer"]

    active_analysis = st.session_state.get("active_analysis")

    render_app_header(
        page_title="AI Detection & Explainability",
        page_description=(
            "Multi-Perspective Flow Inspector combining Decision Tree rule traversal, "
            "game-theoretic SHAP attributions, Isolation Forest path-deviation diagnostics, and model disagreement analysis."
        ),
        badge_text="MULTI-PERSPECTIVE XAI" if active_analysis is not None else "GLOBAL XAI READY",
        badge_variant="ok" if active_analysis is not None else "info",
    )

    if active_analysis is None:
        render_empty_state(
            "No Analysed Flow Batch Loaded",
            "Load or upload a flow batch in Traffic Analysis to inspect single-flow Decision Tree rules, local SHAP waterfalls, "
            "and Isolation Forest path deviations. Precomputed Global SHAP visualizations remain accessible below.",
        )
        b1, b2, _ = st.columns([1.2, 1.4, 2.4])
        with b1:
            if st.button("Go to Traffic Analysis", type="primary", key="xai_goto_ta"):
                navigate_to(PAGE_TRAFFIC_ANALYSIS)
                st.rerun()
        with b2:
            if st.button("Load 50-Flow Sample", key="xai_load_sample"):
                with st.spinner("Running dual-engine inference on 50-flow sample..."):
                    load_and_run_sample_batch(artifacts)
                st.rerun()

        render_section_heading(
            "Global SHAP Reference",
            "Precomputed global and class-wise SHAP feature importance from the Champion Decision Tree.",
        )
        _render_global_shap_reference(shap_reports)
        return

    results_df = active_analysis["results_df"]
    X_df = active_analysis["X_df"]
    meta_df = active_analysis["meta_df"]

    if dt_info["status"] != "loaded" or prep_info["status"] != "loaded" or prep_info.get("artifact") is None:
        st.error("Decision Tree or Preprocessor artifact is unavailable. Explanations cannot be generated.")
        return

    # -------------------------------------------------------------------------
    # Flow Selection Bar & Session-State SHA-256 Caching
    # -------------------------------------------------------------------------
    flow_indices = results_df.index.tolist()
    jumped_flow_idx = st.session_state.pop("selected_explain_flow_idx", None)
    jump_requested = jumped_flow_idx is not None and jumped_flow_idx in flow_indices
    if jump_requested:
        default_idx = jumped_flow_idx
        st.session_state["xai_flow_selector"] = jumped_flow_idx
    else:
        default_idx = st.session_state.get("last_explained_idx", flow_indices[0])
    default_pos = flow_indices.index(default_idx) if default_idx in flow_indices else 0

    def _format_flow_option(idx: Any) -> str:
        row = results_df.loc[idx]
        if "Supervised Decision Stage" in results_df.columns:
            stage_short = "Cascade S2" if bool(row.get("Stage 2 Routed", False)) else "Cascade S1"
        else:
            stage_short = "DT"
        return (
            f"Flow #{idx} | {stage_short}: {row['Supervised Prediction']} ({row['Prediction Confidence']}) | "
            f"IF: {row['Anomaly Flag']} | Severity: {row['Severity']} ({row['Risk Score']:.1f})"
        )

    sel_col1, sel_col2 = st.columns([2.6, 1], vertical_alignment="bottom")
    with sel_col1:
        selected_flow_idx = st.selectbox(
            "Select Flow to Inspect",
            options=flow_indices,
            index=default_pos,
            format_func=_format_flow_option,
            key="xai_flow_selector",
        )
    with sel_col2:
        generate_btn = st.button("Explain Flow Decisions", type="primary", key="btn_explain_flow", width="stretch")

    # Extract 76 canonical features and deterministic fingerprint
    row_raw = X_df.loc[[selected_flow_idx]]
    clean_row = sanitize_infinities(row_raw)
    imputed_out = prep_info["artifact"]["imputer"].transform(clean_row)
    imputed_arr = imputed_out.to_numpy() if hasattr(imputed_out, "to_numpy") else imputed_out
    imputed_row = np.ascontiguousarray(imputed_arr, dtype=np.float32)
    flow_fingerprint = hashlib.sha256(imputed_row.tobytes()).hexdigest()[:16]

    active_fid = st.session_state.get("active_file_id", "default")
    batch_mode = str(active_analysis.get("engine_mode", ENGINE_MODE_DT))
    flow_row_preview = results_df.loc[selected_flow_idx]
    decision_stage_preview = str(flow_row_preview.get("Supervised Decision Stage", "Stage 1: Decision Tree"))
    flow_cache_key = f"{active_fid}_{batch_mode}_{decision_stage_preview}_{selected_flow_idx}_{flow_fingerprint}"

    already_cached_this_flow = (
        "active_flow_key" in st.session_state
        and st.session_state["active_flow_key"] == flow_cache_key
        and "active_flow_explanation" in st.session_state
    )
    compute_needed = (
        generate_btn
        or (jump_requested and not already_cached_this_flow)
        or (
            "last_explained_idx" in st.session_state
            and st.session_state["last_explained_idx"] == selected_flow_idx
            and "active_flow_explanation" not in st.session_state
        )
    )
    cache_hit = not compute_needed and already_cached_this_flow

    expl_result = None
    if compute_needed:
        with st.spinner("Computing Decision Tree rules, SHAP attributions, and Isolation Forest path diagnostics..."):
            try:
                use_cascade = batch_mode == ENGINE_MODE_CASCADE
                hgbc_info = artifacts.get("hgbc_cascade", {})
                hgbc_artifact = hgbc_info.get("artifact") if use_cascade and hgbc_info.get("status") == "loaded" else None
                hgbc_explainer = (
                    _get_cached_hgbc_explainer(
                        str(hgbc_info.get("sha256", "hgbc_g05")),
                        hgbc_artifact["model"],
                    )
                    if hgbc_artifact is not None
                    else None
                )
                expl_result = explain_flow_multiperspective(
                    x_input=imputed_row,
                    dt_artifact=dt_info["artifact"],
                    shap_explainer=shap_info["artifact"]["explainer"] if shap_info.get("status") == "loaded" else None,
                    iso_artifact=iso_info["artifact"] if iso_info.get("status") == "loaded" else None,
                    threshold=float(iso_info.get("threshold", -0.13483178615570068)),
                    feature_names=PRIMARY_FEATURE_COLUMNS,
                    top_k_shap=76,
                    top_k_if=10,
                    hgbc_artifact=hgbc_artifact,
                    hgbc_explainer=hgbc_explainer,
                    use_cascade=use_cascade,
                )
                st.session_state["active_flow_explanation"] = expl_result
                st.session_state["active_flow_key"] = flow_cache_key
                st.session_state["last_explained_idx"] = selected_flow_idx
            except Exception as exc:
                st.error(f"Failed to compute multi-perspective flow explanation: {exc}")
                expl_result = None
    elif cache_hit:
        expl_result = st.session_state.get("active_flow_explanation")

    if expl_result is None:
        st.info(f"Selected **Flow #{selected_flow_idx}**. Click **Explain Flow Decisions** to generate all three explanation perspectives.")
        with st.expander("Global & Class-Wise SHAP Reference", expanded=False):
            _render_global_shap_reference(shap_reports)
        return

    # Summary Banner for Selected Flow
    flow_row = results_df.loc[selected_flow_idx]
    dt_pred = str(flow_row["Supervised Prediction"])
    dt_conf = str(flow_row["Prediction Confidence"])
    anom_flag = str(flow_row["Anomaly Flag"])
    anom_raw_val = float(flow_row["Isolation Forest Score"])
    anom_harm_val = -anom_raw_val
    flow_risk = float(flow_row["Risk Score"])
    flow_sev = str(flow_row["Severity"])
    triage_status = str(flow_row["Analyst Triage Status"])
    cascade_ctx = expl_result.get("cascade_context")
    routed_stage2 = bool(cascade_ctx and cascade_ctx.get("routed_to_stage2"))
    sup_card_label = (
        f"Cascade ({'Stage 2: HGBC' if routed_stage2 else 'Stage 1: DT'})"
        if cascade_ctx
        else "Decision Tree Class"
    )
    sup_card_sub = (
        f"Stage 2 Softmax Conf: {dt_conf} (DT Stage 1: {cascade_ctx.get('stage1_dt_prediction')})"
        if routed_stage2
        else (f"Stage 1 Conf: {dt_conf}" if cascade_ctx else f"Leaf Confidence: {dt_conf}")
    )

    render_metric_cards([
        {"label": "Selected Flow", "value": f"#{selected_flow_idx}", "subtext": str(flow_row.get("Flow ID", active_analysis["source_name"]))},
        {"label": sup_card_label, "value": dt_pred, "subtext": sup_card_sub, "accent": ACCENT_SECONDARY},
        {
            "label": "Isolation Forest",
            "value": anom_flag,
            "subtext": f"A(x): {anom_harm_val:+.4f} (raw {anom_raw_val:+.4f})",
            "accent": "#EAB308" if anom_flag == "Anomaly" else ACCENT_PRIMARY,
        },
        {
            "label": "Risk Score & Severity",
            "value": f"{flow_risk:.1f} ({flow_sev})",
            "subtext": triage_status,
            "severity": flow_sev,
            "accent": SEVERITY_COLORS.get(flow_sev),
        },
    ])
    if routed_stage2:
        st.caption(
            "Score guide: **Stage 2 HGBC (`hgbc_regdeep_g0.5`)** issued the final classification after Stage-1 DT uncertainty escalation "
            "(`max_prob < 1.0 - 1e-12`). Stage-2 SHAP attributions are **raw log-odds/margin shifts (Δz)**, not probability shifts (ΔP). "
            "**Anomaly Score A(x) = -raw decision_function(x)** remains unchanged."
        )
    else:
        st.caption(
            "Score guide: **Leaf Confidence (%)** reflects Decision Tree leaf purity under balanced weights; "
            "**SHAP ΔP** shows how each feature shifts that predicted-class probability from baseline prior φ₀; "
            "**Anomaly Score A(x) = -raw decision_function(x)** measures statistical isolation (not attack probability); "
            "**Risk Score (0–100)** combines both engines cleanly for SOC severity triage."
        )

    # =========================================================================
    # SECTION A: DECISION TREE DETECTION
    # =========================================================================
    render_section_heading(
        "Section A: Stage-1 Decision Tree Routing Trigger" if routed_stage2 else "Section A: Decision Tree Detection",
        (
            "Stage-1 CART rule path that triggered Stage-2 escalation (max_prob < 1.0 - 1e-12); final prediction came from Stage-2 HGBC."
            if routed_stage2
            else "Predicted attack category, model probability confidence, deterministic decision rules, and selected flow details."
        ),
    )
    dt_payload = expl_result.get("decision_tree_rule_extraction")
    if not dt_payload or "error" in dt_payload:
        st.warning("Decision Tree rule extraction unavailable for this flow.")
    else:
        if routed_stage2 and cascade_ctx:
            st.info(
                f"Stage-1 Routing Trigger Only: Decision Tree predicted **{cascade_ctx.get('stage1_dt_prediction')}** "
                f"(`max_prob = {float(cascade_ctx.get('stage1_dt_max_prob', 0.0)):.6f} < 1.0 - 1e-12`), escalating this flow "
                f"to **Stage 2 HGBC (`hgbc_regdeep_g0.5`)**, which issued the final classification **{dt_pred}** ({dt_conf})."
            )
        dt_c1, dt_c2, dt_c3, dt_c4 = st.columns(4)
        dt_c1.metric("Predicted Category", dt_payload.get("predicted_class", dt_pred))
        dt_c2.metric(
            "Leaf Confidence",
            dt_conf,
            help="Leaf probability derived under class_weight='balanced' training; measures leaf purity rather than calibrated posterior probability or severity.",
        )
        dt_c3.metric(
            "Decision Path Length",
            f"{dt_payload.get('path_length', 0)} splits",
            help="Number of threshold split conditions evaluated from the Decision Tree root to this terminating leaf.",
        )
        dt_c4.metric("Terminating Leaf ID", f"Node #{dt_payload.get('leaf_node_id', 'N/A')}")

        st.markdown("**Formal IF-THEN Decision Rule**")
        st.code(dt_payload.get("if_then_rule", ""), language="text")

        dt_left, dt_right = st.columns([1.4, 1])
        with dt_left:
            st.markdown("**Step-by-Step Rule Traversal**")
            path_steps = dt_payload.get("decision_path", [])
            if path_steps:
                path_df = pd.DataFrame([
                    {
                        "Step": s["step"],
                        "Node": s["node_id"],
                        "Feature Tested": s["feature_name"],
                        "Condition": s["condition"],
                        "Observed Value": f"{s['observed_value']:.4f}",
                        "Next Node": s["next_node_id"],
                    }
                    for s in path_steps
                ])
                st.dataframe(path_df, width="stretch", hide_index=True)

            st.info(dt_payload.get("plain_language_summary", ""))

        with dt_right:
            st.markdown("**Selected Flow Details**")
            meta_items = []
            if meta_df is not None and not meta_df.empty and selected_flow_idx in meta_df.index:
                for col in METADATA_COLUMNS:
                    if col in meta_df.columns:
                        meta_items.append({"Attribute": col, "Value": str(meta_df.loc[selected_flow_idx, col])})
            if not meta_items:
                meta_items.append({"Attribute": "Metadata", "Value": "76-feature schema (no IP/Port metadata)"})
            st.dataframe(pd.DataFrame(meta_items), width="stretch", hide_index=True)

            st.markdown("**Leaf Class Proportions (Balanced Weights)**")
            proportions = dt_payload.get("leaf_class_proportions", {})
            if proportions:
                prop_df = pd.DataFrame([
                    {
                        "Class": cls_name,
                        "Probability": f"{dt_payload.get('leaf_weighted_probabilities', {}).get(cls_name, prop) * 100:.2f}%",
                    }
                    for cls_name, prop in proportions.items()
                ])
                st.dataframe(prop_df, width="stretch", hide_index=True)

    # =========================================================================
    # SECTION B: SHAP EXPLANATION
    # =========================================================================
    if routed_stage2:
        render_section_heading(
            "Section B: Stage-2 HGBC SHAP Explanation (Raw Log-Odds / Margin Scale Δz)",
            "TreeExplainer (model_output='raw') contributions explaining how observed features shifted Stage-2 HGBC raw log-odds margin.",
        )
        hgbc_shap_payload = expl_result.get("hgbc_raw_margin_shap")
        if not hgbc_shap_payload or "error" in hgbc_shap_payload:
            err_reason = hgbc_shap_payload.get("error", "Unavailable") if isinstance(hgbc_shap_payload, dict) else "Unavailable"
            st.warning(
                f"Stage-2 HGBC raw-margin SHAP explanation is unavailable for this routed flow ({err_reason}). "
                "Stage-1 routing context and Isolation Forest diagnostics remain valid."
            )
        else:
            hc1, hc2, hc3, hc4 = st.columns(4)
            hc1.metric("Final Class (Stage 2 HGBC)", hgbc_shap_payload.get("predicted_class", dt_pred))
            hc2.metric(
                "Raw Margin z(x) [Log-Odds]",
                f"{hgbc_shap_payload.get('predicted_margin', 0.0):+.4f}",
                delta=f"Softmax P = {hgbc_shap_payload.get('predicted_probability', 0.0) * 100:.2f}%",
                help="Stage-2 HGBC decision_function raw margin z(x) = z₀ + Σφ_j across all 76 features (exact TreeSHAP additivity in log-odds units).",
            )
            hc3.metric(
                "Baseline Margin z₀",
                f"{hgbc_shap_payload.get('base_margin', 0.0):+.4f}",
                help="Stage-2 HGBC TreeExplainer baseline margin prior in raw log-odds units (not a probability).",
            )
            hc4.metric(
                "Net Margin Shift Δz",
                f"{hgbc_shap_payload.get('margin_delta', 0.0):+.4f}",
                help="Sum of all 76 raw log-odds feature shifts Σφ_j moving the HGBC margin from z₀ to z(x); not probability shift ΔP.",
            )

            st.info(hgbc_shap_payload.get("plain_language_narrative", ""))

            all_features = hgbc_shap_payload.get("top_contributing_features", [])
            if all_features:
                chart_dict = {
                    "attribution_scale": "raw_log_odds",
                    "predicted_class": hgbc_shap_payload.get("predicted_class", dt_pred),
                    "predicted_margin": float(hgbc_shap_payload.get("predicted_margin", 0.0)),
                    "base_margin": float(hgbc_shap_payload.get("base_margin", 0.0)),
                    "predicted_probability": float(hgbc_shap_payload.get("predicted_probability", 0.0)),
                    "all_ranked": [
                        {
                            "feature": item["feature_name"],
                            "observed_value": float(item["observed_value"]),
                            "shap_attribution": float(item["shap_value"]),
                        }
                        for item in all_features
                    ],
                }
                fig_local = render_local_attribution_figure(chart_dict, max_features=10)
                st.pyplot(fig_local)
                plt.close(fig_local)
                st.caption(
                    "Scale separation notice: Stage-2 HGBC SHAP bars are **raw log-odds / margin shifts (Δz)**, "
                    "NOT probability shifts (ΔP). Do not compare Δz values directly to Stage-1 Decision Tree ΔP magnitudes."
                )

            pos_col, neg_col = st.columns(2)
            with pos_col:
                st.markdown("**Positive Contributors (+Δz Log-Odds)**")
                pos_features = hgbc_shap_payload.get("top_positive_features", [])[:5]
                if pos_features:
                    pos_df = pd.DataFrame([
                        {
                            "Feature": item["feature_name"],
                            "Value": f"{item['observed_value']:.4f}",
                            "SHAP (+Δz)": f"{item['shap_value']:+.4f}",
                            "Description": get_feature_description(item["feature_name"]),
                        }
                        for item in pos_features
                    ])
                    st.dataframe(pos_df, width="stretch", hide_index=True)
                else:
                    st.caption("No positive log-odds contributors for this class.")

            with neg_col:
                st.markdown("**Negative Contributors (-Δz Log-Odds)**")
                neg_features = hgbc_shap_payload.get("top_negative_features", [])[:5]
                if neg_features:
                    neg_df = pd.DataFrame([
                        {
                            "Feature": item["feature_name"],
                            "Value": f"{item['observed_value']:.4f}",
                            "SHAP (-Δz)": f"{item['shap_value']:+.4f}",
                            "Description": get_feature_description(item["feature_name"]),
                        }
                        for item in neg_features
                    ])
                    st.dataframe(neg_df, width="stretch", hide_index=True)
                else:
                    st.caption("No negative log-odds contributors for this class.")

            with st.expander("Stage-2 HGBC Class Probabilities & 76-Feature Raw Log-Odds Ranking", expanded=False):
                cls_probs = hgbc_shap_payload.get("class_probabilities", {})
                cls_margins = hgbc_shap_payload.get("class_margins", {})
                if cls_probs:
                    st.dataframe(
                        pd.DataFrame([
                            {
                                "Class": c_name,
                                "Softmax Probability": f"{float(c_prob) * 100:.2f}%",
                                "Raw Margin z": f"{float(cls_margins.get(c_name, 0.0)):+.4f}",
                            }
                            for c_name, c_prob in cls_probs.items()
                        ]),
                        width="stretch",
                        hide_index=True,
                    )
                if all_features:
                    full_ranked_df = pd.DataFrame([
                        {
                            "Rank": item.get("rank", idx + 1),
                            "Feature": item["feature_name"],
                            "Observed Value": f"{item['observed_value']:.4f}",
                            "SHAP Attribution (Δz Log-Odds)": f"{item['shap_value']:+.6f}",
                            "Direction": item.get("direction_label", "Neutral"),
                            "Technical Description": get_feature_description(item["feature_name"]),
                        }
                        for idx, item in enumerate(all_features)
                    ])
                    st.dataframe(full_ranked_df, width="stretch", hide_index=True)

            st.caption(
                f"Interpretation note: {hgbc_shap_payload.get('non_causal_disclaimer', '')}"
            )
    else:
        render_section_heading(
            "Section B: SHAP Explanation" if not cascade_ctx else "Section B: Stage-1 Decision Tree SHAP Explanation (Probability Scale ΔP)",
            "Game-theoretic TreeSHAP feature contributions explaining how observed features shifted the Decision Tree's predicted probability.",
        )
        shap_payload = expl_result.get("decision_tree_plain_language_shap")
        if not shap_payload or "error" in shap_payload:
            st.warning("Local SHAP explanation is unavailable for this flow.")
        else:
            sc1, sc2, sc3, sc4 = st.columns(4)
            sc1.metric("Predicted Class", shap_payload.get("predicted_class", dt_pred))
            sc2.metric(
                "Model Probability f(x)",
                f"{shap_payload.get('predicted_probability', 0.0) * 100:.2f}%",
                help="Decision Tree predicted-class probability f(x) = φ₀ + Σφ_j across all 76 features (exact TreeSHAP additivity).",
            )
            sc3.metric(
                "Baseline Prior φ₀",
                f"{shap_payload.get('base_value', 0.0) * 100:.2f}%",
                help="Expected Decision Tree probability prior E[f(X)] across the 200-flow stratified training background.",
            )
            sc4.metric(
                "Net SHAP Shift ΔP",
                f"{shap_payload.get('probability_delta', 0.0):+.4f}",
                help="Sum of all 76 feature probability shifts Σφ_j moving the prediction from baseline prior φ₀ to f(x); not raw log-odds or anomaly risk.",
            )

            st.info(shap_payload.get("plain_language_narrative", ""))

            # Local SHAP visualization using existing render_local_attribution_figure
            all_features = shap_payload.get("top_contributing_features", [])
            if all_features:
                chart_dict = {
                    "predicted_class": shap_payload.get("predicted_class", dt_pred),
                    "predicted_probability": float(shap_payload.get("predicted_probability", 0.0)),
                    "base_probability": float(shap_payload.get("base_value", 0.0)),
                    "all_ranked": [
                        {
                            "feature": item["feature_name"],
                            "observed_value": float(item["observed_value"]),
                            "shap_attribution": float(item["shap_value"]),
                        }
                        for item in all_features
                    ],
                }
                fig_local = render_local_attribution_figure(chart_dict, max_features=10)
                st.pyplot(fig_local)
                plt.close(fig_local)
                st.caption(
                    "Direction note: Teal (+ΔP) increases probability for the predicted class above; "
                    "Red (-ΔP) decreases probability for that class (direction relative to the predicted label, not benign vs. attack)."
                )

            pos_col, neg_col = st.columns(2)
            with pos_col:
                st.markdown("**Positive Contributors (Pushing Toward Class)**")
                pos_features = shap_payload.get("top_positive_features", [])[:5]
                if pos_features:
                    pos_df = pd.DataFrame([
                        {
                            "Feature": item["feature_name"],
                            "Value": f"{item['observed_value']:.4f}",
                            "SHAP (+ΔP)": f"{item['shap_value']:+.4f}",
                            "Description": get_feature_description(item["feature_name"]),
                        }
                        for item in pos_features
                    ])
                    st.dataframe(pos_df, width="stretch", hide_index=True)
                else:
                    st.caption("No positive contributors for this class.")

            with neg_col:
                st.markdown("**Negative Contributors (Pulling Away From Class)**")
                neg_features = shap_payload.get("top_negative_features", [])[:5]
                if neg_features:
                    neg_df = pd.DataFrame([
                        {
                            "Feature": item["feature_name"],
                            "Value": f"{item['observed_value']:.4f}",
                            "SHAP (-ΔP)": f"{item['shap_value']:+.4f}",
                            "Description": get_feature_description(item["feature_name"]),
                        }
                        for item in neg_features
                    ])
                    st.dataframe(neg_df, width="stretch", hide_index=True)
                else:
                    st.caption("No negative contributors for this class.")

            with st.expander("Complete 76-Feature Local SHAP Ranking", expanded=False):
                if all_features:
                    full_ranked_df = pd.DataFrame([
                        {
                            "Rank": item.get("rank", idx + 1),
                            "Feature": item["feature_name"],
                            "Observed Value": f"{item['observed_value']:.4f}",
                            "SHAP Attribution (ΔP)": f"{item['shap_value']:+.6f}",
                            "Direction": item.get("direction_label", "Neutral"),
                            "Technical Description": get_feature_description(item["feature_name"]),
                        }
                        for idx, item in enumerate(all_features)
                    ])
                    st.dataframe(full_ranked_df, width="stretch", hide_index=True)

            st.caption(
                f"Interpretation note: {shap_payload.get('non_causal_disclaimer', 'SHAP attributions quantify statistical contributions inside the trained Decision Tree and do not establish causal proof of attack intent.')}"
            )

    with st.expander("Global & Class-Wise SHAP Visualizations", expanded=False):
        _render_global_shap_reference(shap_reports)

    # =========================================================================
    # SECTION C: ISOLATION FOREST EXPLANATION
    # =========================================================================
    render_section_heading(
        "Section C: Isolation Forest Explanation",
        "Unsupervised anomaly score, calibrated threshold comparison, and 100-tree path-deviation diagnostics.",
    )
    if_payload = expl_result.get("isolation_forest_path_deviation_profile")
    if not if_payload or "error" in if_payload:
        st.warning("Isolation Forest path-deviation profile is unavailable for this flow.")
    else:
        anom_score = float(if_payload.get("anomaly_score", 0.0))
        anom_thresh = float(if_payload.get("anomaly_threshold", 0.134832))
        verdict = str(if_payload.get("verdict", "NORMAL"))

        ic1, ic2, ic3, ic4 = st.columns(4)
        ic1.metric(
            "Anomaly Score A(x)",
            f"{anom_score:+.4f}",
            help=f"Harmonised anomaly score A(x) = -decision_function(x) (raw score: {-anom_score:+.4f}). Higher values indicate stronger deviation, not attack probability.",
        )
        ic2.metric(
            "Anomaly Threshold τ_A",
            f"{anom_thresh:+.4f}",
            help=f"1.0% benign validation cutoff (raw decision_function <= {-anom_thresh:+.4f}).",
        )
        ic3.metric(
            "Decision",
            verdict,
            help="ANOMALY if A(x) >= τ_A (flow falls outside typical normal density); otherwise NORMAL.",
        )
        ic4.metric(
            "Normalized Path Ratio R(x)",
            f"{if_payload.get('normalized_path_ratio', 0.0):.4f}",
            help="Ratio h(x) / c(256); ratios below 1.0 isolate faster than expected benign tree depth.",
        )

        tc1, tc2, tc3, tc4 = st.columns(4)
        tc1.metric(
            "Mean Path Length h(x)",
            f"{if_payload.get('mean_path_length', 0.0):.2f}",
            help="Average adjusted isolation depth across 100 trees; shorter paths mean the flow was easier to isolate statistically.",
        )
        tc2.metric(
            "Mean Split Depth e(x)",
            f"{if_payload.get('mean_raw_depth', 0.0):.2f}",
            help="Unadjusted average number of tree splits traversed across 100 Isolation Forest trees.",
        )
        leaf_corr = if_payload.get("mean_path_length", 0.0) - if_payload.get("mean_raw_depth", 0.0)
        tc3.metric(
            "Leaf Correction c(n)",
            f"{leaf_corr:+.2f}",
            help="Average binary-search adjustment c(n) added for unsplit sample counts at terminating tree leaves.",
        )
        tc4.metric(
            "Expected Path c(256)",
            f"{if_payload.get('expected_path_length', 10.2487):.2f}",
            help="Baseline theoretical average path length for subsample size ψ = 256 benign flows.",
        )

        st.info(if_payload.get("path_characteristics_summary", ""))

        ranked_feats = if_payload.get("ranked_path_features", [])
        if ranked_feats:
            st.markdown("**Top Diagnostic Path-Split Features (across 100 Estimators)**")
            if_df = pd.DataFrame([
                {
                    "Rank": feat["rank"],
                    "Feature Name": feat["feature_name"],
                    "Observed Value": f"{feat['observed_value']:.4f}",
                    "Tree Encounters": f"{feat['tree_encounter_count']} / {if_payload.get('total_estimators', 100)}",
                    "Encounter Rate": f"{feat['tree_encounter_frequency'] * 100:.1f}%",
                    "Mean Split Depth": f"{feat['mean_split_depth']:.2f}",
                    "Min Split Depth": feat["min_split_depth"],
                    "Description": get_feature_description(feat["feature_name"]),
                }
                for feat in ranked_feats
            ])
            st.dataframe(if_df, width="stretch", hide_index=True)

        st.caption(
            "Scope notice: Isolation Forest identifies unusual statistical traffic patterns relative to benign baseline flows "
            "and does not independently assign an exact attack family."
        )

    # =========================================================================
    # SECTION D: MODEL DISAGREEMENT
    # =========================================================================
    render_section_heading(
        "Section D: Model Disagreement & Triage Interpretation",
        "Comparison between supervised Decision Tree classification and unsupervised Isolation Forest anomaly detection.",
    )

    agree_label, agree_variant, agree_text = _get_agreement_interpretation(dt_pred, anom_flag, triage_status)

    st.markdown(
        f"<div class='soc-panel'>"
        f"<div style='margin-bottom:0.5rem;'>{status_badge_html(agree_label, agree_variant)} "
        f"{severity_badge_html(flow_sev)}</div>"
        f"<div style='font-size:0.9rem;line-height:1.5;'>{html.escape(agree_text)}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    d1, d2, d3 = st.columns(3)
    d1.metric(
        "Cascade Classification" if cascade_ctx else "Decision Tree Classification",
        f"{dt_pred} ({dt_conf})",
    )
    d2.metric("Isolation Forest Result", anom_flag)
    d3.metric("Composite Risk & Triage", f"{flow_risk:.1f} ({flow_sev})")

    with st.expander("Batch-Wide Model Agreement Matrix", expanded=False):
        cross_tab = pd.crosstab(
            results_df["Supervised Prediction"],
            results_df["Anomaly Flag"],
            margins=True,
            margins_name="Total",
        )
        st.dataframe(cross_tab, width="stretch")
