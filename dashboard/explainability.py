"""Explainability module for the XAI-NIDS Streamlit Dashboard.

This module provides:
- Technically grounded, non-causal descriptions for all 76 netflow features.
- Single-flow local SHAP explanation generation using the cached TreeExplainer.
- Exact additivity verification against Decision Tree predicted class probabilities.
- Positive and negative feature contribution sorting with baseline probability context.
- Publication-quality waterfall/attribution plot rendering (probability ΔP and raw log-odds Δz).
- Multi-perspective local explanation orchestration across rules, SHAP, and Isolation Forest paths.
- Resilient loading of precomputed global and class-wise SHAP artifacts without recomputation.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from sklearn.tree import DecisionTreeClassifier

from src.data_loader import PRIMARY_FEATURE_COLUMNS

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SHAP_DIR = PROJECT_ROOT / "results" / "shap"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"

# -----------------------------------------------------------------------------
# 76 Feature Descriptions (Technically Grounded & Non-Causal)
# -----------------------------------------------------------------------------
FEATURE_DESCRIPTIONS: dict[str, str] = {
    # Flow Duration & Timing
    "Flow Duration": "Total duration of the bidirectional network flow in microseconds.",
    "Flow IAT Mean": "Mean inter-arrival time between consecutive packets across the entire flow.",
    "Flow IAT Std": "Standard deviation of inter-arrival times between consecutive packets in the flow.",
    "Flow IAT Max": "Maximum observed inter-arrival time between packets across the entire flow.",
    "Flow IAT Min": "Minimum observed inter-arrival time between packets across the entire flow.",
    "Fwd IAT Total": "Total inter-arrival time between packets transmitted in the forward direction.",
    "Fwd IAT Mean": "Mean inter-arrival time between forward packets.",
    "Fwd IAT Std": "Standard deviation of inter-arrival times between forward packets.",
    "Fwd IAT Max": "Maximum observed inter-arrival time between forward packets.",
    "Fwd IAT Min": "Minimum observed inter-arrival time between forward packets.",
    "Bwd IAT Total": "Total inter-arrival time between packets transmitted in the backward direction.",
    "Bwd IAT Mean": "Mean inter-arrival time between backward packets.",
    "Bwd IAT Std": "Standard deviation of inter-arrival times between backward packets.",
    "Bwd IAT Max": "Maximum observed inter-arrival time between backward packets.",
    "Bwd IAT Min": "Minimum observed inter-arrival time between backward packets.",
    "Active Mean": "Mean duration the flow was actively transmitting data before becoming idle.",
    "Active Std": "Standard deviation of active transmission periods.",
    "Active Max": "Maximum continuous time the flow remained active before an idle period.",
    "Active Min": "Minimum continuous time the flow remained active before an idle period.",
    "Idle Mean": "Mean duration the connection remained completely idle without traffic.",
    "Idle Std": "Standard deviation of idle duration periods.",
    "Idle Max": "Maximum continuous idle duration recorded for the connection.",
    "Idle Min": "Minimum continuous idle duration recorded for the connection.",

    # Packet & Volume Counts
    "Total Fwd Packets": "Total count of packets transmitted in the forward (client-to-server) direction.",
    "Total Backward Packets": "Total count of packets transmitted in the backward (server-to-client) direction.",
    "Total Length of Fwd Packets": "Total payload byte volume transmitted in the forward direction.",
    "Total Length of Bwd Packets": "Total payload byte volume transmitted in the backward direction.",
    "Subflow Fwd Packets": "Average number of packets per forward subflow segment.",
    "Subflow Fwd Bytes": "Average payload byte volume per forward subflow segment.",
    "Subflow Bwd Packets": "Average number of packets per backward subflow segment.",
    "Subflow Bwd Bytes": "Average payload byte volume per backward subflow segment.",
    "act_data_pkt_fwd": "Count of forward packets carrying at least 1 byte of TCP data payload.",

    # Packet Length Statistics
    "Fwd Packet Length Max": "Maximum packet length observed in the forward direction.",
    "Fwd Packet Length Min": "Minimum packet length observed in the forward direction.",
    "Fwd Packet Length Mean": "Mean packet length observed in the forward direction.",
    "Fwd Packet Length Std": "Standard deviation of packet lengths in the forward direction.",
    "Bwd Packet Length Max": "Maximum packet length observed in the backward direction.",
    "Bwd Packet Length Min": "Minimum packet length observed in the backward direction.",
    "Bwd Packet Length Mean": "Mean packet length observed in the backward direction.",
    "Bwd Packet Length Std": "Standard deviation of packet lengths in the backward direction.",
    "Min Packet Length": "Minimum packet length observed across all packets in the flow.",
    "Max Packet Length": "Maximum packet length observed across all packets in the flow.",
    "Packet Length Mean": "Mean packet length computed across all packets in the flow.",
    "Packet Length Std": "Standard deviation of packet lengths across all packets in the flow.",
    "Packet Length Variance": "Variance of packet lengths across all packets in the flow.",
    "Average Packet Size": "Average packet size computed over the entire flow.",
    "Avg Fwd Segment Size": "Average TCP segment size transmitted in the forward direction.",
    "Avg Bwd Segment Size": "Average TCP segment size transmitted in the backward direction.",

    # Rates & Throughput
    "Flow Bytes/s": "Total transmission rate in bytes per second across the flow.",
    "Flow Packets/s": "Total transmission rate in packets per second across the flow.",
    "Fwd Packets/s": "Rate of packets transmitted per second in the forward direction.",
    "Bwd Packets/s": "Rate of packets transmitted per second in the backward direction.",
    "Down/Up Ratio": "Ratio of incoming (download/backward) to outgoing (upload/forward) packets.",
    "Fwd Avg Bytes/Bulk": "Average byte volume transmitted per forward bulk data transfer.",
    "Fwd Avg Packets/Bulk": "Average packet count per forward bulk data transfer.",
    "Fwd Avg Bulk Rate": "Average transfer rate during forward bulk data transmission.",
    "Bwd Avg Bytes/Bulk": "Average byte volume transmitted per backward bulk data transfer.",
    "Bwd Avg Packets/Bulk": "Average packet count per backward bulk data transfer.",
    "Bwd Avg Bulk Rate": "Average transfer rate during backward bulk data transmission.",

    # TCP Flags & Header Structures
    "Fwd Header Length": "Total header length in bytes for packets in the forward direction.",
    "Bwd Header Length": "Total header length in bytes for packets in the backward direction.",
    "min_seg_size_forward": "Minimum TCP segment / header size in bytes in the forward direction.",
    "Init_Win_bytes_forward": "TCP initial window size in bytes observed in the forward SYN handshake packet.",
    "Init_Win_bytes_backward": "TCP initial window size in bytes observed in the backward SYN-ACK handshake packet.",
    "Fwd PSH Flags": "Count of forward packets with the TCP Push (PSH) flag set.",
    "Bwd PSH Flags": "Count of backward packets with the TCP Push (PSH) flag set.",
    "Fwd URG Flags": "Count of forward packets with the TCP Urgent (URG) flag set.",
    "Bwd URG Flags": "Count of backward packets with the TCP Urgent (URG) flag set.",
    "FIN Flag Count": "Count of packets in the flow with the TCP Finish (FIN) connection teardown flag set.",
    "SYN Flag Count": "Count of packets in the flow with the TCP Synchronize (SYN) handshake flag set.",
    "RST Flag Count": "Count of packets in the flow with the TCP Reset (RST) abort flag set.",
    "PSH Flag Count": "Count of packets in the flow with the TCP Push (PSH) flag set.",
    "ACK Flag Count": "Count of packets in the flow with the TCP Acknowledgment (ACK) flag set.",
    "URG Flag Count": "Count of packets in the flow with the TCP Urgent (URG) flag set.",
    "CWE Flag Count": "Count of packets in the flow with the TCP Congestion Window Reduced (CWR/CWE) flag set.",
    "ECE Flag Count": "Count of packets in the flow with the TCP ECN-Echo (ECE) flag set.",
}


def get_feature_description(feature_name: str) -> str:
    """Return an analyst-friendly technical description for a given feature."""
    return FEATURE_DESCRIPTIONS.get(
        feature_name,
        f"Statistical netflow aggregate metric: {feature_name}.",
    )


def load_global_shap_reports(
    shap_dir: str | Path = DEFAULT_SHAP_DIR,
) -> dict[str, Any]:
    """Load precomputed global and class-wise SHAP summary CSVs and plot references.

    Parameters
    ----------
    shap_dir : str or Path
        Directory containing generated SHAP reports.

    Returns
    -------
    dict[str, Any]
        Dictionary with loaded DataFrames, plot paths, and availability status.
    """
    s_dir = Path(shap_dir)
    report_dict: dict[str, Any] = {
        "status": "unavailable",
        "global_importance_df": None,
        "per_class_importance_df": None,
        "plots": {},
        "error": None,
    }

    p_global = s_dir / "global_feature_importance.csv"
    p_per_class = s_dir / "per_class_feature_importance.csv"

    try:
        if p_global.is_file() and p_per_class.is_file():
            g_df = pd.read_csv(p_global)
            c_df = pd.read_csv(p_per_class)

            # Pre-rendered plot paths
            plot_map = {
                "global_bar": s_dir / "global_shap_bar_plot.png",
                "global_summary": s_dir / "global_shap_summary_plot.png",
                "per_class_botnet": s_dir / "per_class_shap_bar_botnet.png",
                "per_class_brute_force": s_dir / "per_class_shap_bar_brute_force.png",
                "per_class_ddos": s_dir / "per_class_shap_bar_ddos.png",
                "per_class_normal": s_dir / "per_class_shap_bar_normal.png",
                "per_class_port_scan": s_dir / "per_class_shap_bar_port_scan.png",
            }

            # Filter only existing plots
            valid_plots = {k: p for k, p in plot_map.items() if p.is_file()}

            report_dict = {
                "status": "loaded",
                "global_importance_df": g_df,
                "per_class_importance_df": c_df,
                "plots": valid_plots,
                "error": None,
            }
        else:
            report_dict["error"] = f"Missing SHAP summary CSVs under {s_dir.resolve()}"
    except Exception as exc:
        report_dict["error"] = str(exc)

    return report_dict


def explain_single_flow(
    x_input: np.ndarray | pd.DataFrame,
    dt_model: DecisionTreeClassifier,
    explainer: shap.TreeExplainer,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    top_k: int = 5,
) -> dict[str, Any]:
    """Compute exact SHAP feature attributions for a single network flow prediction.

    Parameters
    ----------
    x_input : np.ndarray or pd.DataFrame
        Single flow feature vector (1, 76) or 1D array of 76 features.
    dt_model : DecisionTreeClassifier
        Champion Decision Tree providing classes_ and predict_proba.
    explainer : shap.TreeExplainer
        Loaded TreeExplainer with 200-sample training background.
    feature_names : Sequence[str]
        List of 76 feature names in model order.
    top_k : int, default=5
        Number of top positive and negative features to highlight.

    Returns
    -------
    dict[str, Any]
        Structured explanation dictionary containing predicted class, probabilities,
        exact additivity verification, and sorted attributions.
    """
    if isinstance(x_input, pd.DataFrame):
        arr = x_input.to_numpy()
    else:
        arr = np.asarray(x_input)

    if arr.ndim == 1:
        arr = arr.reshape(1, -1)

    n_samples, n_features = arr.shape
    if n_samples != 1:
        raise ValueError(f"explain_single_flow expects exactly 1 flow, received {n_samples} flows.")
    if n_features != len(feature_names):
        raise ValueError(f"Expected {len(feature_names)} features, received {n_features}.")

    arr = np.ascontiguousarray(arr, dtype=np.float32)

    # 1. Supervised Prediction & Probabilities
    classes_list = list(dt_model.classes_)
    raw_pred = dt_model.predict(arr)[0]
    pred_probs = dt_model.predict_proba(arr)[0]

    if isinstance(raw_pred, (int, np.integer)):
        pred_idx = int(raw_pred)
        pred_class = str(classes_list[pred_idx])
    else:
        pred_class = str(raw_pred)
        pred_idx = classes_list.index(pred_class)

    expected_prob = float(pred_probs[pred_idx])

    # 2. Compute SHAP values for this single flow
    raw_output = explainer(arr)
    if isinstance(raw_output, shap.Explanation):
        vals = raw_output.values  # (1, 76, 5)
        base_vals = raw_output.base_values  # (1, 5) or (5,)
    elif isinstance(raw_output, list):
        # List of length C, each (1, 76)
        vals = np.stack(raw_output, axis=-1)
        base_vals = getattr(explainer, "expected_value", np.zeros(len(classes_list)))
    elif isinstance(raw_output, np.ndarray):
        vals = raw_output
        base_vals = getattr(explainer, "expected_value", np.zeros(len(classes_list)))
    else:
        raise TypeError(f"Unrecognized SHAP explanation return type: {type(raw_output)}")

    if vals.ndim != 3 or vals.shape != (1, len(feature_names), len(classes_list)):
        raise ValueError(f"Unexpected SHAP values shape: {vals.shape}")

    # Extract attributions for the predicted class
    phi = vals[0, :, pred_idx]
    if base_vals.ndim == 2:
        base_val = float(base_vals[0, pred_idx])
    elif base_vals.ndim == 1:
        base_val = float(base_vals[pred_idx])
    else:
        base_val = float(base_vals)

    # Additivity Verification
    reconstructed_prob = base_val + float(np.sum(phi))
    additivity_error = abs(expected_prob - reconstructed_prob)

    # Positive contributions (pushing probability toward 1.0)
    pos_mask = phi > 0
    pos_indices = np.where(pos_mask)[0]
    pos_sorted = pos_indices[np.argsort(-phi[pos_indices])][:top_k]

    # Negative contributions (pulling probability away from 1.0)
    neg_mask = phi < 0
    neg_indices = np.where(neg_mask)[0]
    neg_sorted = neg_indices[np.argsort(phi[neg_indices])][:top_k]

    top_pos_list = [
        {
            "feature": feature_names[idx],
            "observed_value": float(arr[0, idx]),
            "shap_attribution": float(phi[idx]),
            "direction": "Positive (+)",
            "description": get_feature_description(feature_names[idx]),
        }
        for idx in pos_sorted
    ]

    top_neg_list = [
        {
            "feature": feature_names[idx],
            "observed_value": float(arr[0, idx]),
            "shap_attribution": float(phi[idx]),
            "direction": "Negative (-)",
            "description": get_feature_description(feature_names[idx]),
        }
        for idx in neg_sorted
    ]

    # Complete 76-feature ranking by absolute impact
    all_ranked_indices = np.argsort(-np.abs(phi))
    all_ranked_list = [
        {
            "rank": r + 1,
            "feature": feature_names[idx],
            "observed_value": float(arr[0, idx]),
            "shap_attribution": float(phi[idx]),
            "absolute_attribution": float(abs(phi[idx])),
            "direction": "Positive (+)" if phi[idx] > 0 else ("Negative (-)" if phi[idx] < 0 else "Neutral (0)"),
            "description": get_feature_description(feature_names[idx]),
        }
        for r, idx in enumerate(all_ranked_indices)
    ]

    # Narrative explanation
    top_pos_summary = ", ".join(
        [f"{f['feature']} (+{f['shap_attribution']:.4f}, val={f['observed_value']:.2f})" for f in top_pos_list[:3]]
    ) or "None"
    top_neg_summary = ", ".join(
        [f"{f['feature']} ({f['shap_attribution']:.4f}, val={f['observed_value']:.2f})" for f in top_neg_list[:3]]
    ) or "None"

    delta = expected_prob - base_val
    narrative = (
        f"The Champion Decision Tree classified this flow as '{pred_class}' with probability "
        f"{expected_prob:.4f} (baseline reference expectation: {base_val:.4f}, net shift: {delta:+.4f}). "
        f"The primary positive statistical contributors pushing probability towards '{pred_class}' were: {top_pos_summary}. "
        f"The primary mitigating contributors were: {top_neg_summary}. "
        f"Note: SHAP feature attributions quantify how the decision tree traverses statistical split boundaries; "
        f"they do not establish causal relationships or provide physical proof of malicious activity."
    )

    return {
        "predicted_class": pred_class,
        "predicted_class_index": pred_idx,
        "predicted_probability": expected_prob,
        "base_probability": base_val,
        "probability_delta": delta,
        "additivity_error": additivity_error,
        "additivity_holds": bool(additivity_error < 1e-4),
        "top_positive": top_pos_list,
        "top_negative": top_neg_list,
        "all_ranked": all_ranked_list,
        "class_probabilities": {cls: float(p) for cls, p in zip(classes_list, pred_probs)},
        "narrative": narrative,
        "feature_values": {feature_names[idx]: float(arr[0, idx]) for idx in range(len(feature_names))},
        "phi_vector": phi,
    }


def render_local_attribution_figure(
    explanation_dict: dict[str, Any],
    max_features: int = 10,
) -> plt.Figure:
    """Render a clean, publication-quality horizontal attribution waterfall plot.

    Parameters
    ----------
    explanation_dict : dict[str, Any]
        Dictionary returned by explain_single_flow.
    max_features : int, default=10
        Maximum number of impactful features to display.

    Returns
    -------
    plt.Figure
        Matplotlib Figure object.
    """
    pred_class = explanation_dict["predicted_class"]
    scale = str(explanation_dict.get("attribution_scale", "probability"))
    all_ranked = explanation_dict["all_ranked"][:max_features]

    # Reverse order so the highest-magnitude feature renders at the top of the bar chart
    items = all_ranked[::-1]
    features = [it["feature"] for it in items]
    vals = [it["observed_value"] for it in items]
    attributions = [it["shap_attribution"] for it in items]

    fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")
    y_pos = np.arange(len(items))

    colors = ["#14B8A6" if attr > 0 else "#EF4444" for attr in attributions]
    edge_colors = ["#0F766E" if attr > 0 else "#B91C1C" for attr in attributions]

    bars = ax.barh(y_pos, attributions, color=colors, edgecolor=edge_colors, alpha=0.9, height=0.62)

    # Format y-ticks with feature name and observed value
    y_labels = [f"{feat} = {val:.2f}" for feat, val in zip(features, vals)]
    ax.set_yticks(y_pos)
    ax.set_yticklabels(y_labels, fontsize=8.5, color="#F1F5F9")

    ax.axvline(0, color="#475569", linestyle="-", linewidth=1.0)
    ax.grid(axis="x", linestyle="--", alpha=0.3, color="#475569")
    ax.tick_params(colors="#94A3B8", labelsize=8.5)
    for spine in ax.spines.values():
        spine.set_color("#334155")

    if scale == "raw_log_odds":
        pred_margin = float(explanation_dict.get("predicted_margin", explanation_dict.get("explained_model_output", 0.0)))
        base_margin = float(explanation_dict.get("base_margin", explanation_dict.get("base_value", 0.0)))
        pred_prob = float(explanation_dict.get("predicted_probability", 0.0))
        ax.set_xlabel(
            "SHAP Attribution (Raw Log-Odds / Margin Shift Δz toward predicted class)",
            fontsize=9.5,
            fontweight="bold",
            color="#F1F5F9",
        )
        ax.set_title(
            f"Stage-2 HGBC Attribution: '{pred_class}' (Margin z = {pred_margin:+.3f} vs z0 = {base_margin:+.3f} | Softmax P = {pred_prob:.4f})\n"
            f"Teal (+Δz) pushes log-odds toward '{pred_class}'  |  Red (-Δz) pulls log-odds away (Raw Log-Odds, Not ΔP)",
            fontsize=9.3,
            pad=12,
            fontweight="bold",
            color="#F1F5F9",
        )
    else:
        pred_prob = float(explanation_dict["predicted_probability"])
        base_prob = float(explanation_dict["base_probability"])
        ax.set_xlabel("SHAP Attribution (Probability Shift ΔP toward predicted class)", fontsize=9.5, fontweight="bold", color="#F1F5F9")
        ax.set_title(
            f"Local Attribution: '{pred_class}' (P = {pred_prob:.4f} vs Baseline E[P] = {base_prob:.4f})\n"
            f"Teal (+ΔP) pushes toward '{pred_class}'  |  Red (-ΔP) pulls away from '{pred_class}'",
            fontsize=9.8,
            pad=12,
            fontweight="bold",
            color="#F1F5F9",
        )

    max_pos = max([a for a in attributions if a > 0] + [0.0])
    min_neg = min([a for a in attributions if a < 0] + [0.0])
    span = max(max_pos - min_neg, 0.08)
    left_pad = span * 0.24 if min_neg < 0 else span * 0.06
    right_pad = span * 0.24 if max_pos > 0 else span * 0.06
    ax.set_xlim(min_neg - left_pad, max_pos + right_pad)

    # Add numeric labels at end of bars with collision-safe offset
    offset = span * 0.015
    for bar, attr in zip(bars, attributions):
        width = bar.get_width()
        label_x = width + offset if width >= 0 else width - offset
        ha = "left" if width >= 0 else "right"
        ax.annotate(
            f"{attr:+.4f}",
            xy=(label_x, bar.get_y() + bar.get_height() / 2),
            xytext=(0, 0),
            textcoords="offset points",
            ha=ha,
            va="center",
            fontsize=8,
            fontweight="bold",
            color="#F1F5F9",
        )

    plt.tight_layout()
    return fig


def explain_flow_multiperspective(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_artifact: dict[str, Any] | DecisionTreeClassifier,
    shap_explainer: shap.TreeExplainer | None,
    iso_artifact: dict[str, Any] | Any | None,
    threshold: float | None = None,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    top_k_shap: int = 76,
    top_k_if: int = 10,
    hgbc_artifact: dict[str, Any] | None = None,
    hgbc_explainer: shap.TreeExplainer | None = None,
    use_cascade: bool = False,
) -> dict[str, Any]:
    """Compute unified multi-perspective flow explanation (Rules, SHAP, Anomaly Profile).

    When ``use_cascade=False`` (default Standard Production Mode), delegates identically to
    ``src.explainability_services.explain_flow_comprehensive``. When ``use_cascade=True``
    (Experimental Hybrid Cascade Mode), routes through ``explain_cascade_flow_comprehensive``
    keeping Stage-1 probability SHAP and Stage-2 raw log-odds SHAP strictly separated.
    """
    from src.explainability_services import (
        explain_cascade_flow_comprehensive,
        explain_flow_comprehensive,
        to_serializable_dict,
    )

    if use_cascade:
        raw_explanation = explain_cascade_flow_comprehensive(
            x_input=x_input,
            dt_model=dt_artifact,
            dt_explainer=shap_explainer,
            hgbc_artifact=hgbc_artifact,
            hgbc_explainer=hgbc_explainer,
            if_model=iso_artifact,
            if_threshold=threshold,
            feature_names=feature_names,
            top_k_shap=top_k_shap,
            top_k_if=top_k_if,
        )
    else:
        raw_explanation = explain_flow_comprehensive(
            x_input=x_input,
            dt_model=dt_artifact,
            explainer=shap_explainer,
            if_model=iso_artifact,
            if_threshold=threshold,
            feature_names=feature_names,
            top_k_shap=top_k_shap,
            top_k_if=top_k_if,
        )
    return to_serializable_dict(raw_explanation)

