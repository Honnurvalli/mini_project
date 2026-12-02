"""Page 2: Traffic Analysis view for the XAI-NIDS Dark SOC Dashboard."""

from __future__ import annotations

import hashlib
import io
import time
from typing import Any

import pandas as pd
import streamlit as st

from dashboard.inference import (
    ENGINE_MODE_CASCADE,
    ENGINE_MODE_DT,
    MAX_UPLOAD_ROWS,
    read_csv_with_encoding_fallback,
    validate_and_prepare_uploaded_data,
)
from dashboard.risk_scoring import SEVERITY_LEVELS
from dashboard.theme import (
    ACCENT_PRIMARY,
    ACCENT_SECONDARY,
    render_app_header,
    render_empty_state,
    render_metric_cards,
    render_section_heading,
    status_badge_html,
)
from dashboard.views.common import (
    ENGINE_MODE_LABELS,
    MODE_LABEL_STANDARD,
    PAGE_AI_EXPLAINABILITY,
    PAGE_NETWORK_INTELLIGENCE,
    PAGE_SECURITY_ALERTS,
    SAMPLE_76_PATH,
    SAMPLE_FLOWS_PATH,
    clear_active_batch,
    execute_inference_and_store,
    inspect_prepared_dataset,
    navigate_to,
)


def _stage_csv_dataframe(
    df_raw: pd.DataFrame,
    source_name: str,
    file_id: str,
    encoding_used: str = "utf-8",
) -> tuple[bool, str | None]:
    """Validate uploaded DataFrame without exposing Python tracebacks."""
    try:
        X_df, meta_df, ground_truth = validate_and_prepare_uploaded_data(
            df_raw,
            max_rows=MAX_UPLOAD_ROWS,
        )
    except ValueError as err:
        st.session_state["staged_dataset"] = None
        return False, str(err)
    except Exception:
        st.session_state["staged_dataset"] = None
        return (
            False,
            "The CSV structure could not be validated against the supported netflow schemas.",
        )

    # Check for columns that became 100% NaN due to invalid non-numeric string values
    all_nan_cols = [c for c in X_df.columns if X_df[c].isna().all()]
    if all_nan_cols:
        preview = ", ".join(all_nan_cols[:5])
        suffix = f" (+{len(all_nan_cols) - 5} more)" if len(all_nan_cols) > 5 else ""
        st.session_state["staged_dataset"] = None
        return (
            False,
            f"Invalid feature values detected: {len(all_nan_cols)} required numeric feature column(s) "
            f"contain no valid numeric values ({preview}{suffix}).",
        )

    info = inspect_prepared_dataset(
        df_raw=df_raw,
        X_df=X_df,
        meta_df=meta_df,
        ground_truth=ground_truth,
        source_name=source_name,
        file_id=file_id,
        encoding_used=encoding_used,
    )
    st.session_state["staged_dataset"] = {
        "X_df": X_df,
        "meta_df": meta_df,
        "ground_truth": ground_truth,
        "source_name": source_name,
        "file_id": file_id,
        "dataset_info": info,
    }
    return True, None


def render_traffic_analysis_page(artifacts: dict[str, Any]) -> None:
    """Render Page 2 – Traffic Analysis."""
    dt_info = artifacts["decision_tree"]
    iso_info = artifacts["isolation_forest"]
    prep_info = artifacts["preprocessor"]

    active_analysis = st.session_state.get("active_analysis")
    badge_text = "BATCH READY" if active_analysis is not None else "AWAITING INPUT"
    badge_variant = "ok" if active_analysis is not None else "info"

    render_app_header(
        page_title="Traffic Analysis",
        page_description=(
            "Ingest netflow CSV files or load the demonstration sample, inspect schema diagnostics, "
            "run dual-engine inference, filter flow verdicts, and export results."
        ),
        badge_text=badge_text,
        badge_variant=badge_variant,
    )

    if dt_info["status"] != "loaded" or iso_info["status"] != "loaded" or prep_info["status"] != "loaded":
        st.error(
            "Required operational model artifacts (Decision Tree, Isolation Forest, or Preprocessor) "
            "are currently unavailable. Check System Info in Technical Settings & Documentation."
        )
        return

    # -------------------------------------------------------------------------
    # Section A: Input Selection & Section F: Upload Validation
    # -------------------------------------------------------------------------
    render_section_heading(
        "Input Selection",
        f"Supported schemas: CICIDS2017 netflow CSV or 76-feature canonical CSV (max {MAX_UPLOAD_ROWS:,} rows).",
    )
    st.caption(
        "Workflow: 1. Upload CSV or select a preloaded sample → 2. Review schema & coercion diagnostics below → "
        "3. Click Run Dual-Engine Analysis → 4. Inspect Explainability, Network Intelligence, or Security Alerts."
    )

    in_col1, in_col2 = st.columns([2, 1])
    with in_col1:
        uploaded_file = st.file_uploader(
            "Upload External Netflow CSV",
            type=["csv"],
            help=f"Maximum {MAX_UPLOAD_ROWS:,} flows per upload.",
            key="traffic_csv_uploader",
        )
    with in_col2:
        st.markdown("**Preloaded Demonstration Samples**")
        sample_available = SAMPLE_FLOWS_PATH.is_file()
        sample_76_available = SAMPLE_76_PATH.is_file()
        load_sample_clicked = st.button(
            "Load 50-Flow Sample",
            disabled=not sample_available,
            key="btn_load_sample",
            width="stretch",
        )
        load_sample_76_clicked = st.button(
            "Load 20-Flow (76-Feature) Sample",
            disabled=not sample_76_available,
            key="btn_load_sample_76",
            width="stretch",
        )
        if active_analysis is not None or st.session_state.get("staged_dataset") is not None:
            if st.button(
                "Clear Active Batch",
                key="btn_clear_batch",
                width="stretch",
            ):
                clear_active_batch()
                st.rerun()

    validation_error: str | None = None

    sample_trigger: tuple[Any, str, str, str] | None = None
    if load_sample_clicked and sample_available:
        sample_trigger = (
            SAMPLE_FLOWS_PATH,
            "dashboard/sample_flows.csv",
            "preloaded_sample_50",
            "Unable to load the preloaded 50-flow sample CSV.",
        )
    elif load_sample_76_clicked and sample_76_available:
        sample_trigger = (
            SAMPLE_76_PATH,
            "dashboard/sample_76features_only.csv",
            "preloaded_sample_76",
            "Unable to load the preloaded 20-flow 76-feature sample CSV.",
        )

    if sample_trigger is not None:
        sample_path, sample_source_name, sample_file_id, sample_err_msg = sample_trigger
        st.session_state["last_upload_error"] = None
        try:
            df_sample, enc_used = read_csv_with_encoding_fallback(sample_path)
            ok, err_msg = _stage_csv_dataframe(
                df_sample,
                sample_source_name,
                sample_file_id,
                encoding_used=enc_used,
            )
            if not ok:
                validation_error = err_msg
        except Exception:
            st.session_state["staged_dataset"] = None
            validation_error = sample_err_msg
    elif uploaded_file is None:
        st.session_state["last_handled_upload_id"] = None
        st.session_state["last_upload_error"] = None
    else:
        base_id = f"{uploaded_file.name}_{uploaded_file.size}"
        if hasattr(uploaded_file, "getvalue"):
            digest = hashlib.sha256(uploaded_file.getvalue()).hexdigest()[:12]
            uploaded_id = f"{base_id}_{digest}"
        else:
            file_id_attr = getattr(uploaded_file, "file_id", None)
            uploaded_id = f"{base_id}_{file_id_attr}" if file_id_attr else base_id

        if uploaded_id != st.session_state.get("last_handled_upload_id"):
            st.session_state["last_handled_upload_id"] = uploaded_id
            if uploaded_file.size == 0:
                st.session_state["staged_dataset"] = None
                validation_error = (
                    "Empty file: The uploaded CSV file is 0 bytes. "
                    "Please select a CSV containing a valid header and at least one flow row."
                )
            else:
                try:
                    df_raw, enc_used = read_csv_with_encoding_fallback(uploaded_file)
                    ok, err_msg = _stage_csv_dataframe(
                        df_raw,
                        uploaded_file.name,
                        uploaded_id,
                        encoding_used=enc_used,
                    )
                    if not ok:
                        validation_error = err_msg
                except pd.errors.EmptyDataError:
                    st.session_state["staged_dataset"] = None
                    validation_error = (
                        "Empty file: The uploaded CSV contains no header or data rows."
                    )
                except pd.errors.ParserError:
                    st.session_state["staged_dataset"] = None
                    validation_error = (
                        "Malformed CSV file: The file could not be parsed as comma-separated values. "
                        "Verify delimiters, quotes, and row lengths."
                    )
                except UnicodeDecodeError:
                    st.session_state["staged_dataset"] = None
                    validation_error = (
                        "Encoding error: The CSV file could not be decoded using UTF-8 or Windows-1252 (cp1252). "
                        "Save the file using UTF-8 or cp1252 encoding."
                    )
                except Exception:
                    st.session_state["staged_dataset"] = None
                    validation_error = (
                        "Malformed CSV file: Unable to read the uploaded file as a valid CSV table."
                    )
            st.session_state["last_upload_error"] = validation_error

    if validation_error is not None:
        st.session_state["staged_dataset"] = None

    active_error = (
        validation_error
        if validation_error is not None
        else st.session_state.get("last_upload_error")
    )
    if active_error is not None:
        st.error(f"Validation Error: {active_error}")

    # Recover dataset metadata only when the current input did not fail validation
    staged_dataset = st.session_state.get("staged_dataset")
    dataset_info = (
        None
        if active_error is not None
        else (
            staged_dataset["dataset_info"]
            if staged_dataset is not None
            else (active_analysis.get("dataset_info") if active_analysis is not None else None)
        )
    )

    # -------------------------------------------------------------------------
    # Section B: Dataset Information
    # -------------------------------------------------------------------------
    render_section_heading(
        "Dataset Information",
        "Schema validation, feature alignment, and missing-value diagnostics prior to inference.",
    )

    if dataset_info is not None:
        render_metric_cards([
            {
                "label": "Filename",
                "value": str(dataset_info["source_name"]).split("/")[-1],
                "subtext": f"Full source: {dataset_info['source_name']}",
                "accent": ACCENT_SECONDARY,
            },
            {
                "label": "Records",
                "value": f"{dataset_info['record_count']:,}",
                "subtext": f"Limit: {MAX_UPLOAD_ROWS:,} rows",
            },
            {
                "label": "Available Features",
                "value": f"{dataset_info['feature_count']} / 76",
                "subtext": f"Metadata isolated: {dataset_info['metadata_columns_count']} cols",
                "accent": ACCENT_PRIMARY,
            },
            {
                "label": "Detected Schema",
                "value": "CICIDS2017" if "CICIDS2017" in dataset_info["detected_schema"] else "76-Feature",
                "subtext": dataset_info["detected_schema"],
            },
            {
                "label": "Validation Status",
                "value": "Validated",
                "subtext": f"Missing/NaN: {dataset_info['missing_value_count']:,} | Inf: {dataset_info['infinite_value_count']:,}",
                "accent": ACCENT_PRIMARY,
            },
        ])
        if dataset_info.get("encoding_used") == "cp1252":
            st.info(
                "Encoding compatibility notice: CSV decoded using Windows-1252 (cp1252) fallback after UTF-8 decoding failed."
            )
        partial_cols = dataset_info.get("partially_invalid_columns") or []
        coerced_invalid_count = int(dataset_info.get("coerced_invalid_count", 0))
        if coerced_invalid_count > 0 and partial_cols:
            details = dataset_info.get("partial_coercion_details") or {}
            col_summary = ", ".join(
                f"{col} ({details[col]['invalid_count']:,} non-numeric)"
                if col in details
                else col
                for col in partial_cols[:5]
            )
            suffix = f" (+{len(partial_cols) - 5} more)" if len(partial_cols) > 5 else ""
            orig_missing = int(dataset_info.get("original_missing_count", 0))
            orig_note = (
                f" (distinct from {orig_missing:,} originally missing value(s))"
                if orig_missing > 0
                else ""
            )
            st.warning(
                f"Partial numeric-conversion warning: {coerced_invalid_count:,} non-numeric string value(s) across "
                f"{len(partial_cols)} feature column(s) [{col_summary}{suffix}] were coerced to NaN{orig_note} "
                "and will be imputed using the frozen training median preprocessor."
            )
        if dataset_info["missing_value_count"] > 0 or dataset_info["infinite_value_count"] > 0:
            st.caption(
                f"Sanitization notice: {dataset_info['missing_value_count']:,} missing/coerced values across "
                f"{dataset_info['columns_with_missing']} column(s) and {dataset_info['infinite_value_count']:,} infinite values "
                "will be imputed using the frozen training median preprocessor."
            )
    else:
        render_empty_state(
            "No Dataset Loaded",
            "Select a CSV file above or load one of the preloaded samples to inspect schema validation and dataset statistics.",
        )

    # -------------------------------------------------------------------------
    # Section C: Analysis Controls
    # -------------------------------------------------------------------------
    selected_mode = str(st.session_state.get("supervised_engine_mode", ENGINE_MODE_DT))
    selected_mode_label = ENGINE_MODE_LABELS.get(selected_mode, MODE_LABEL_STANDARD)

    render_section_heading(
        "Analysis Controls",
        "Execute dual-engine inference using the selected supervised engine mode and unchanged Baseline Isolation Forest.",
    )
    if selected_mode == ENGINE_MODE_CASCADE:
        st.info(
            "Active Mode: **Experimental Hybrid Cascade (`DT -> HGBC g0.5`)** — Stage 1 Decision Tree routes "
            "uncertain flows (`max_prob < 1.0 - 1e-12`) to Stage 2 HGBC; Baseline Isolation Forest remains unchanged."
        )
    else:
        st.caption(
            f"Active Mode: **{selected_mode_label}** — Champion Decision Tree + Baseline Isolation Forest (default production workflow)."
        )

    if staged_dataset is not None:
        active_batch_mode = (
            active_analysis.get("engine_mode", ENGINE_MODE_DT)
            if active_analysis is not None
            else None
        )
        already_analysed = (
            active_analysis is not None
            and st.session_state.get("active_file_id") == staged_dataset["file_id"]
            and active_batch_mode == selected_mode
        )
        mode_switched_since_run = (
            active_analysis is not None
            and st.session_state.get("active_file_id") == staged_dataset["file_id"]
            and active_batch_mode != selected_mode
        )
        ctrl_col1, ctrl_col2 = st.columns([1.4, 3])
        with ctrl_col1:
            btn_label = "Re-run Analysis" if already_analysed else "Run Dual-Engine Analysis"
            run_clicked = st.button(btn_label, type="primary", key="btn_run_analysis", width="stretch")
        with ctrl_col2:
            if already_analysed:
                elapsed = float(active_analysis.get("elapsed", 0.0))
                n_rows = len(active_analysis["results_df"])
                st.markdown(
                    f"{status_badge_html('ANALYSIS COMPLETE', 'ok')} "
                    f"Analysed <strong>{n_rows:,}</strong> flows in <strong>{elapsed:.2f}s</strong> "
                    f"({n_rows / elapsed:,.0f} flows/s) under <strong>{selected_mode_label}</strong>.",
                    unsafe_allow_html=True,
                )
            elif mode_switched_since_run:
                st.warning(
                    f"Classification mode switched to **{selected_mode_label}**. "
                    "Click **Run Dual-Engine Analysis** to re-score this staged batch under the new mode."
                )
            else:
                st.caption("Dataset is validated and staged. Click Run Dual-Engine Analysis to score flows and generate alerts.")

        if run_clicked:
            try:
                with st.spinner(
                    f"Running {selected_mode_label} inference on {staged_dataset['dataset_info']['record_count']:,} flows..."
                ):
                    execute_inference_and_store(
                        X_df=staged_dataset["X_df"],
                        meta_df=staged_dataset["meta_df"],
                        ground_truth=staged_dataset["ground_truth"],
                        source_name=staged_dataset["source_name"],
                        file_id=staged_dataset["file_id"],
                        artifacts=artifacts,
                        dataset_info=staged_dataset["dataset_info"],
                        engine_mode=selected_mode,
                    )
                st.rerun()
            except Exception as exc:
                st.error(
                    f"Inference failed under {selected_mode_label}: {exc}. "
                    "Standard Production (Decision Tree) mode remains available."
                )
    elif active_analysis is not None:
        st.caption("Showing previously analysed batch from active session state.")
    else:
        st.caption("Load and validate a dataset first to enable analysis execution.")

    # Refresh reference after potential execution
    active_analysis = st.session_state.get("active_analysis")
    if active_analysis is None:
        return

    results_df = active_analysis["results_df"]
    metrics = active_analysis["metrics"]
    batch_mode = str(active_analysis.get("engine_mode", ENGINE_MODE_DT))
    is_cascade_batch = batch_mode == ENGINE_MODE_CASCADE
    batch_mode_label = ENGINE_MODE_LABELS.get(batch_mode, MODE_LABEL_STANDARD)

    if batch_mode != selected_mode:
        st.warning(
            f"Displayed results below were generated under **{batch_mode_label}**, while sidebar mode is currently "
            f"**{selected_mode_label}**. Re-run analysis on the staged dataset to update predictions."
        )

    # -------------------------------------------------------------------------
    # Section D: Analysis Results
    # -------------------------------------------------------------------------
    render_section_heading(
        "Analysis Results (Current Batch)",
        f"Mode: {batch_mode_label} — Search and filter individual flow predictions, anomaly scores, risk scores, and triage states.",
    )

    sup_suffix = "Cascade" if is_cascade_batch else "DT"
    render_metric_cards([
        {"label": "Analysed Flows (Batch)", "value": f"{metrics['total_flows']:,}", "accent": ACCENT_SECONDARY},
        {"label": f"Normal ({sup_suffix})", "value": f"{metrics['supervised_normal']:,}", "accent": ACCENT_PRIMARY},
        {
            "label": f"Known Attacks ({sup_suffix})",
            "value": f"{metrics['supervised_attacks']:,}",
            "subtext": f"{(metrics['supervised_attacks']/metrics['total_flows']*100):.1f}% of current batch",
            "severity": "Critical" if metrics["supervised_attacks"] > 0 else None,
        },
        {
            "label": "Anomalies (IF)",
            "value": f"{metrics['unsupervised_anomalies']:,}",
            "subtext": f"{metrics['anomaly_rate_pct']:.1f}% batch alert rate",
            "severity": "Medium" if metrics["unsupervised_anomalies"] > 0 else None,
        },
        {
            "label": "Mean Risk Score",
            "value": f"{metrics.get('risk_score_stats', {}).get('mean', 0.0):.1f}",
            "subtext": f"Batch max: {metrics.get('risk_score_stats', {}).get('max', 0.0):.1f}",
        },
    ])
    if is_cascade_batch:
        routed_cnt = int(metrics.get("cascade_routed_count", 0))
        routed_pct = float(metrics.get("cascade_routed_pct", 0.0))
        reclass_cnt = int(metrics.get("cascade_reclassified_count", 0))
        st.caption(
            f"Experimental Hybrid Cascade Telemetry: **{routed_cnt:,} / {metrics['total_flows']:,}** flows "
            f"(**{routed_pct:.2f}%**) routed to Stage-2 HGBC (`max_prob < 1.0 - 1e-12`); "
            f"**{reclass_cnt:,}** flow label(s) changed relative to Stage-1 Decision Tree."
        )
    st.caption(
        "Detection scope: Supervised models cover the 5 modeled CICIDS2017 classes; unmodeled attacks rely on Isolation Forest anomalies, "
        "which show weak sensitivity to subtle Layer-7 Web Attacks (see Model Performance benchmarks)."
    )

    # Search & Filter Controls
    f1, f2, f3, f4, f5 = st.columns([1.4, 1, 1, 1, 1.2])
    search_query = f1.text_input(
        "Search flows",
        placeholder="Flow #, Flow ID, IP, or class",
        key="ta_search_query",
    )
    selected_class = f2.selectbox(
        f"{sup_suffix} Prediction",
        ["All"] + sorted(results_df["Supervised Prediction"].unique().tolist()),
        key="ta_filter_class",
    )
    selected_flag = f3.selectbox(
        "IF Anomaly",
        ["All", "Normal", "Anomaly"],
        key="ta_filter_flag",
    )
    selected_sev = f4.selectbox(
        "Severity",
        ["All"] + list(SEVERITY_LEVELS),
        key="ta_filter_sev",
    )
    selected_triage = f5.selectbox(
        "Analyst Triage",
        ["All"] + sorted(results_df["Analyst Triage Status"].unique().tolist()),
        key="ta_filter_triage",
    )

    filtered_df = results_df.copy()
    filtered_df.insert(0, "Flow Index", filtered_df.index)

    if selected_class != "All":
        filtered_df = filtered_df[filtered_df["Supervised Prediction"] == selected_class]
    if selected_flag != "All":
        filtered_df = filtered_df[filtered_df["Anomaly Flag"] == selected_flag]
    if selected_sev != "All":
        filtered_df = filtered_df[filtered_df["Severity"] == selected_sev]
    if selected_triage != "All":
        filtered_df = filtered_df[filtered_df["Analyst Triage Status"] == selected_triage]

    if search_query.strip():
        q = search_query.strip().lower()
        search_cols = [
            c for c in ["Flow Index", "Flow ID", "Source IP", "Destination IP", "Supervised Prediction", "Analyst Triage Status"]
            if c in filtered_df.columns
        ]
        mask = pd.Series(False, index=filtered_df.index)
        for col in search_cols:
            mask = mask | filtered_df[col].astype(str).str.lower().str.contains(q, regex=False)
        filtered_df = filtered_df[mask]

    st.caption(f"Displaying **{len(filtered_df):,}** of **{len(results_df):,}** analysed flows.")

    # Separate ground-truth columns from model prediction display
    gt_cols = {"Actual Label", "Supervised Match"}
    excluded_internal = {"Anomaly Score Raw", "Confidence_Value", "Decision Tree Confidence"}
    ordered_cols = [
        c for c in [
            "Flow Index",
            "Flow ID",
            "Source IP",
            "Destination IP",
            "Destination Port",
            "Supervised Prediction",
            "Prediction Confidence",
            "Supervised Decision Stage",
            "Stage 2 Routed",
            "Decision Tree Prediction",
            "Anomaly Flag",
            "Isolation Forest Score",
            "Analyst Triage Status",
            "Risk Score",
            "Severity",
        ]
        if c in filtered_df.columns
    ]
    extra_non_gt = [
        c for c in filtered_df.columns
        if c not in ordered_cols and c not in gt_cols and c not in excluded_internal
    ]
    display_df = filtered_df[ordered_cols + extra_non_gt].rename(
        columns={
            "Supervised Prediction": f"{sup_suffix} Prediction",
            "Anomaly Flag": "IF Flag",
            "Analyst Triage Status": "Analyst Status",
        }
    )
    st.dataframe(display_df, width="stretch", hide_index=True, height=360)

    # Quick cross-page navigation from current batch
    if not filtered_df.empty:
        j_col1, j_col2, j_col3, j_col4 = st.columns([2.1, 1.1, 1.0, 1.0], vertical_alignment="bottom")
        with j_col1:
            jump_idx = st.selectbox(
                "Select flow to inspect in AI Detection & Explainability",
                options=filtered_df.index.tolist(),
                format_func=lambda idx: (
                    f"Flow #{idx} | DT: {results_df.loc[idx, 'Supervised Prediction']} ({results_df.loc[idx, 'Prediction Confidence']}) | "
                    f"IF: {results_df.loc[idx, 'Anomaly Flag']} | Severity: {results_df.loc[idx, 'Severity']} ({results_df.loc[idx, 'Risk Score']:.1f})"
                ),
                key="ta_jump_flow_idx",
            )
        with j_col2:
            if st.button("Inspect in Explainability", key="ta_btn_inspect_flow", width="stretch"):
                st.session_state["selected_explain_flow_idx"] = int(jump_idx)
                navigate_to(PAGE_AI_EXPLAINABILITY)
                st.rerun()
        with j_col3:
            if st.button("Network Intelligence", key="ta_btn_goto_ni", width="stretch"):
                navigate_to(PAGE_NETWORK_INTELLIGENCE)
                st.rerun()
        with j_col4:
            if st.button("Security Alerts", key="ta_btn_goto_al", width="stretch"):
                navigate_to(PAGE_SECURITY_ALERTS)
                st.rerun()

    # Keep ground-truth labels cleanly separated in their own expander
    if "Actual Label" in results_df.columns:
        with st.expander("Ground-Truth Evaluation (Isolated from Model Inputs)", expanded=False):
            acc_pct = metrics.get("accuracy_pct", 0.0)
            st.caption(
                "Ground-truth labels were stripped prior to preprocessing and inference. "
                f"Post-hoc match against uploaded labels: **{acc_pct:.2f}%**."
            )
            gt_display = filtered_df[
                [c for c in ["Flow Index", "Flow ID", "Supervised Prediction", "Actual Label", "Supervised Match"] if c in filtered_df.columns]
            ]
            st.dataframe(gt_display, width="stretch", hide_index=True, height=240)

    # -------------------------------------------------------------------------
    # Section E: Export
    # -------------------------------------------------------------------------
    render_section_heading(
        "Export",
        "Download full dual-engine analysis results as CSV for offline audit or SIEM ingestion.",
    )
    csv_buffer = io.StringIO()
    results_df.to_csv(csv_buffer, index=False)
    csv_bytes = csv_buffer.getvalue().encode("utf-8")

    st.download_button(
        label="Download Analysis Results (CSV)",
        data=csv_bytes,
        file_name=f"xai_nids_results_{int(time.time())}.csv",
        mime="text/csv",
        help="Download all flow predictions, anomaly flags, risk scores, and metadata.",
    )
