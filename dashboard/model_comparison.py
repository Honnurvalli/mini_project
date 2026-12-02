"""Model Comparison and Benchmark Analytics Module for XAI-NIDS.

This module loads precomputed model evaluation reports and provides structured
tables, confusion matrix figures, and benchmark telemetry comparing:
1. Supervised Champion Decision Tree vs. Random Forest.
2. Class-wise precision, recall, and F1 across all five target classes.
3. Unsupervised Baseline Isolation Forest vs. Candidate H9 anomaly detection benchmarks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "results" / "reports"
DEFAULT_H9_EVAL_PATH = PROJECT_ROOT / "results" / "experiments" / "h9_heldout_evaluation.json"

CLASS_NAMES: list[str] = [
    "Normal",
    "Port Scan",
    "DDoS",
    "Brute Force",
    "Botnet",
]


def load_model_evaluation_reports(
    reports_dir: str | Path = DEFAULT_REPORTS_DIR,
) -> dict[str, Any]:
    """Load precomputed evaluation JSON reports from results/reports."""
    r_dir = Path(reports_dir)
    sup_path = r_dir / "model_evaluation_metrics.json"
    iso_path = r_dir / "isolation_forest_metrics.json"

    result: dict[str, Any] = {
        "status": "loaded",
        "supervised": None,
        "isolation_forest": None,
        "error": None,
    }

    try:
        if not sup_path.is_file():
            result["status"] = "error"
            result["error"] = f"File not found: {sup_path}"
            return result
        result["supervised"] = json.loads(sup_path.read_text(encoding="utf-8"))

        if iso_path.is_file():
            result["isolation_forest"] = json.loads(iso_path.read_text(encoding="utf-8"))
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)

    return result


def get_overall_model_comparison_table(
    eval_data: dict[str, Any],
    split: str = "test",
) -> pd.DataFrame:
    """Build high-level performance comparison table between Decision Tree and Random Forest."""
    if not eval_data or not eval_data.get("supervised"):
        return pd.DataFrame()

    models_data = eval_data["supervised"]["models"]
    dt = models_data["decision_tree"][split]
    rf = models_data["random_forest"][split]
    split_title = "Validation" if split == "validation" else "Test"
    total_samples = int(dt.get("total_samples", 0))
    dt_bot_f1 = dt["per_class"]["Botnet"]["f1_score"] * 100
    rf_bot_f1 = rf["per_class"]["Botnet"]["f1_score"] * 100
    fpr_ratio = rf["normal_false_alarms"] / max(dt["normal_false_alarms"], 1)

    rows = [
        {
            "Performance Metric": "Role in Architecture",
            "Decision Tree (Champion)": "Primary Classifier (Deployed)",
            "Random Forest (Benchmark)": "Ensemble Comparison Baseline",
            "Advantage / Delta": "Champion Selected",
        },
        {
            "Performance Metric": "Overall Accuracy",
            "Decision Tree (Champion)": f"{dt['accuracy'] * 100:.3f}%",
            "Random Forest (Benchmark)": f"{rf['accuracy'] * 100:.3f}%",
            "Advantage / Delta": f"{(dt['accuracy'] - rf['accuracy']) * 100:+.3f}% (DT)",
        },
        {
            "Performance Metric": "Macro F1-Score (Key Metric)",
            "Decision Tree (Champion)": f"{dt['f1_macro'] * 100:.2f}%",
            "Random Forest (Benchmark)": f"{rf['f1_macro'] * 100:.2f}%",
            "Advantage / Delta": f"{(dt['f1_macro'] - rf['f1_macro']) * 100:+.2f}% (DT Superior)",
        },
        {
            "Performance Metric": "Weighted F1-Score",
            "Decision Tree (Champion)": f"{dt['f1_weighted'] * 100:.2f}%",
            "Random Forest (Benchmark)": f"{rf['f1_weighted'] * 100:.2f}%",
            "Advantage / Delta": f"{(dt['f1_weighted'] - rf['f1_weighted']) * 100:+.2f}%",
        },
        {
            "Performance Metric": "Macro Precision",
            "Decision Tree (Champion)": f"{dt['precision_macro'] * 100:.2f}%",
            "Random Forest (Benchmark)": f"{rf['precision_macro'] * 100:.2f}%",
            "Advantage / Delta": f"{(dt['precision_macro'] - rf['precision_macro']) * 100:+.2f}% (DT Superior)",
        },
        {
            "Performance Metric": "Macro Recall",
            "Decision Tree (Champion)": f"{dt['recall_macro'] * 100:.2f}%",
            "Random Forest (Benchmark)": f"{rf['recall_macro'] * 100:.2f}%",
            "Advantage / Delta": f"{(dt['recall_macro'] - rf['recall_macro']) * 100:+.2f}%",
        },
        {
            "Performance Metric": "Normal False Positive Rate (FPR)",
            "Decision Tree (Champion)": f"{dt['false_positive_rate_normal'] * 100:.3f}%",
            "Random Forest (Benchmark)": f"{rf['false_positive_rate_normal'] * 100:.3f}%",
            "Advantage / Delta": f"{dt['normal_false_alarms']:,} vs {rf['normal_false_alarms']:,} alarms (~{fpr_ratio:.1f}x fewer in DT)",
        },
        {
            "Performance Metric": "Botnet Class F1-Score",
            "Decision Tree (Champion)": f"{dt_bot_f1:.1f}%",
            "Random Forest (Benchmark)": f"{rf_bot_f1:.1f}%",
            "Advantage / Delta": f"{dt_bot_f1 - rf_bot_f1:+.1f}% F1 (RF suffered severe false alarms)",
        },
        {
            "Performance Metric": f"{split_title} Inference Latency ({total_samples:,} flows)",
            "Decision Tree (Champion)": f"{dt['prediction_time_sec']:.3f} sec",
            "Random Forest (Benchmark)": f"{rf['prediction_time_sec']:.3f} sec",
            "Advantage / Delta": f"~{rf['prediction_time_sec'] / dt['prediction_time_sec']:.1f}x Faster (DT)",
        },
        {
            "Performance Metric": "Inference Throughput",
            "Decision Tree (Champion)": f"{dt['prediction_throughput_fps']:,.0f} flows/sec",
            "Random Forest (Benchmark)": f"{rf['prediction_throughput_fps']:,.0f} flows/sec",
            "Advantage / Delta": f"{dt['prediction_throughput_fps'] / 1e6:.2f}M vs {rf['prediction_throughput_fps'] / 1e3:.0f}k flows/sec",
        },
        {
            "Performance Metric": "Disk Model Artifact Size",
            "Decision Tree (Champion)": "35.2 KB",
            "Random Forest (Benchmark)": "794.4 KB",
            "Advantage / Delta": "22.5x more compact",
        },
    ]

    return pd.DataFrame(rows)


def get_class_wise_comparison_table(
    eval_data: dict[str, Any],
    split: str = "test",
) -> pd.DataFrame:
    """Build side-by-side class-wise precision, recall, and F1 table."""
    if not eval_data or not eval_data.get("supervised"):
        return pd.DataFrame()

    models_data = eval_data["supervised"]["models"]
    dt_classes = models_data["decision_tree"][split]["per_class"]
    rf_classes = models_data["random_forest"][split]["per_class"]
    support_col = f"{'Validation' if split == 'validation' else 'Test'} Support"

    rows = []
    for cls in CLASS_NAMES:
        dt_c = dt_classes.get(cls, {})
        rf_c = rf_classes.get(cls, {})

        supp = dt_c.get("support", 0)
        dt_p = dt_c.get("precision", 0.0) * 100
        rf_p = rf_c.get("precision", 0.0) * 100

        dt_r = dt_c.get("recall", 0.0) * 100
        rf_r = rf_c.get("recall", 0.0) * 100

        dt_f1 = dt_c.get("f1_score", 0.0) * 100
        rf_f1 = rf_c.get("f1_score", 0.0) * 100

        rows.append({
            "Traffic Class": cls,
            support_col: f"{supp:,}",
            "DT Precision": f"{dt_p:.2f}%",
            "RF Precision": f"{rf_p:.2f}%",
            "DT Recall": f"{dt_r:.2f}%",
            "RF Recall": f"{rf_r:.2f}%",
            "DT F1-Score": f"{dt_f1:.2f}%",
            "RF F1-Score": f"{rf_f1:.2f}%",
            "F1 Difference (DT - RF)": f"{dt_f1 - rf_f1:+.2f}%",
        })

    return pd.DataFrame(rows)


def render_confusion_matrix_figure(
    cm_array: list[list[int]],
    class_names: list[str] = CLASS_NAMES,
    title: str = "Confusion Matrix",
    cmap_name: str = "Blues",
) -> plt.Figure:
    """Render a publication-quality Matplotlib confusion matrix heatmap."""
    matrix = np.array(cm_array)
    fig, ax = plt.subplots(figsize=(6.5, 5.2), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    # Normalize rows to show recall proportions inside cells
    row_sums = matrix.sum(axis=1, keepdims=True)
    norm_matrix = np.divide(
        matrix.astype(float),
        row_sums,
        out=np.zeros_like(matrix, dtype=float),
        where=row_sums != 0,
    )

    cmap = plt.get_cmap(cmap_name)
    im = ax.imshow(norm_matrix, interpolation="nearest", cmap=cmap, vmin=0, vmax=1)

    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("Row Proportion (Recall)", rotation=270, labelpad=12, fontsize=9, color="#F1F5F9")
    cbar.ax.tick_params(colors="#94A3B8", labelsize=8)

    tick_marks = np.arange(len(class_names))
    ax.set_xticks(tick_marks)
    ax.set_yticks(tick_marks)
    ax.set_xticklabels(class_names, rotation=30, ha="right", fontsize=8.5, color="#F1F5F9")
    ax.set_yticklabels(class_names, fontsize=8.5, color="#F1F5F9")
    for spine in ax.spines.values():
        spine.set_color("#334155")

    ax.set_xlabel("Predicted Class", fontsize=9.5, labelpad=8, color="#F1F5F9")
    ax.set_ylabel("True Class", fontsize=9.5, labelpad=8, color="#F1F5F9")
    ax.set_title(title, fontsize=10.5, fontweight="bold", pad=12, color="#F1F5F9")

    # Annotate cells with counts and recall %
    thresh = 0.5
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            val = matrix[i, j]
            prop = norm_matrix[i, j]
            txt_color = "white" if prop > thresh else "#0F172A"
            ax.text(
                j,
                i,
                f"{val:,}\n({prop * 100:.1f}%)",
                ha="center",
                va="center",
                color=txt_color,
                fontsize=7.5,
            )

    fig.tight_layout()
    return fig


def render_class_f1_comparison_figure(
    eval_data: dict[str, Any],
    split: str = "test",
) -> plt.Figure | None:
    """Render grouped bar chart comparing DT vs RF F1-scores across all 5 classes."""
    if not eval_data or not eval_data.get("supervised"):
        return None

    models_data = eval_data["supervised"]["models"]
    dt_classes = models_data["decision_tree"][split]["per_class"]
    rf_classes = models_data["random_forest"][split]["per_class"]

    dt_f1s = [dt_classes[c]["f1_score"] * 100 for c in CLASS_NAMES]
    rf_f1s = [rf_classes[c]["f1_score"] * 100 for c in CLASS_NAMES]

    x = np.arange(len(CLASS_NAMES))
    width = 0.35

    fig, ax = plt.subplots(figsize=(8.0, 3.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")
    bars_dt = ax.bar(x - width / 2, dt_f1s, width, label="Decision Tree (Champion)", color="#14B8A6", edgecolor="#0F766E")
    bars_rf = ax.bar(x + width / 2, rf_f1s, width, label="Random Forest (Comparison)", color="#64748B", edgecolor="#334155")

    ax.set_ylabel("F1-Score (%)", fontsize=9.5, color="#F1F5F9")
    ax.set_title(f"Supervised Classification F1-Score: Decision Tree vs. Random Forest ({split.title()} Partition)", fontsize=10.5, fontweight="bold", color="#F1F5F9")
    ax.set_xticks(x)
    ax.set_xticklabels(CLASS_NAMES, fontsize=9, color="#F1F5F9")
    ax.set_ylim(0, 115)
    ax.tick_params(colors="#94A3B8")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="y", linestyle=":", alpha=0.3, color="#475569")
    ax.legend(loc="upper right", fontsize=8.5, facecolor="#1E293B", edgecolor="#334155", labelcolor="#F1F5F9")

    # Annotate values on top of bars
    for bar in bars_dt:
        y = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, y + 2, f"{y:.1f}%", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#2DD4BF")

    for bar in bars_rf:
        y = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, y + 2, f"{y:.1f}%", ha="center", va="bottom", fontsize=7.5, color="#94A3B8")

    fig.tight_layout()
    return fig


def get_isolation_forest_benchmark_summary(
    eval_data: dict[str, Any],
) -> dict[str, Any]:
    """Extract structured anomaly detection benchmark data for Isolation Forest."""
    if not eval_data or not eval_data.get("isolation_forest"):
        return {}

    iso = eval_data["isolation_forest"]
    eval_sec = iso.get("evaluation", {})

    stratum_a = eval_sec.get("stratum_a_test_normal", {})
    stratum_b = eval_sec.get("stratum_b_heldout_attacks", {})

    heldout_breakdown = []
    for fam, stats in stratum_b.get("per_family_breakdown", {}).items():
        heldout_breakdown.append({
            "Held-Out Attack Family": fam,
            "Total Flows": stats.get("family_total", 0),
            "Flagged Anomaly": stats.get("detected_count", 0),
            "Detection Rate": f"{stats.get('detection_rate_pct', 0.0):.2f}%",
            "Detection_Rate_Raw": stats.get("detection_rate_pct", 0.0),
        })

    heldout_df = pd.DataFrame(heldout_breakdown).sort_values("Detection_Rate_Raw", ascending=False) if heldout_breakdown else pd.DataFrame()

    return {
        "calibrated_threshold": iso.get("calibrated_threshold", -0.134832),
        "training_sample_size": iso.get("training_metadata", {}).get("training_sample_size", 100000),
        "target_alert_rate": "1.00%",
        "test_normal_records": stratum_a.get("total_records", 340965),
        "test_normal_fpr_pct": stratum_a.get("false_positive_rate_pct", 0.9497),
        "test_normal_false_alarms": stratum_a.get("false_positives", 3238),
        "heldout_total_flows": stratum_b.get("total_heldout_records", 254888),
        "heldout_detected_count": stratum_b.get("total_detected_as_anomalous", 58306),
        "heldout_overall_detection_pct": stratum_b.get("overall_detection_rate_pct", 22.88),
        "heldout_df": heldout_df,
    }


def render_heldout_detection_figure(
    heldout_df: pd.DataFrame,
) -> plt.Figure | None:
    """Render horizontal bar chart showing Isolation Forest detection across held-out attack families."""
    if heldout_df.empty:
        return None

    df = heldout_df.sort_values("Detection_Rate_Raw", ascending=True)

    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")
    colors = ["#EF4444" if r < 10.0 else ("#EAB308" if r < 50.0 else "#14B8A6") for r in df["Detection_Rate_Raw"]]
    bars = ax.barh(df["Held-Out Attack Family"], df["Detection_Rate_Raw"], color=colors, edgecolor="#334155", alpha=0.9)

    ax.set_xlabel("Anomaly Detection Rate (%)", fontsize=9.5, color="#F1F5F9")
    ax.set_title("Baseline Isolation Forest Detection Rate on Dataset C", fontsize=10.5, fontweight="bold", color="#F1F5F9")
    ax.set_xlim(0, 112)
    ax.tick_params(colors="#94A3B8", labelsize=8.5)
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="x", linestyle=":", alpha=0.3, color="#475569")

    for bar in bars:
        w = bar.get_width()
        ax.text(w + 1.5, bar.get_y() + bar.get_height() / 2, f"{w:.1f}%", va="center", ha="left", fontsize=8, fontweight="bold", color="#F1F5F9")

    fig.tight_layout()
    return fig


def get_candidate_h9_benchmark_summary(
    eval_path: str | Path = DEFAULT_H9_EVAL_PATH,
) -> dict[str, Any]:
    """Load precomputed Candidate H9 vs. Baseline benchmark data."""
    p = Path(eval_path)
    if not p.is_file():
        p = Path("h9_heldout_evaluation.json")

    if not p.is_file():
        return {"status": "unavailable", "error": f"Report not found: {p}"}

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        b1 = data.get("comparisons", {}).get("budget_1.0pct", {})

        family_rows = []
        for fam, stats in b1.get("family_comparisons", {}).items():
            family_rows.append({
                "Held-Out Attack Family": fam,
                "Support": stats.get("support", 0),
                "Baseline Detected": stats.get("baseline_detected", 0),
                "Baseline Recall (%)": stats.get("baseline_detection_rate_pct", 0.0),
                "Candidate H9 Detected": stats.get("h9_detected", 0),
                "Candidate H9 Recall (%)": stats.get("h9_detection_rate_pct", 0.0),
                "Delta Flows": stats.get("delta_detected", 0),
                "Delta Recall (pp)": stats.get("delta_detection_rate_pp", 0.0),
                "Status": stats.get("status", "unchanged").title(),
            })

        fam_df = pd.DataFrame(family_rows)

        return {
            "status": "loaded",
            "budget_label": b1.get("budget_label", "1.0% Operational Budget"),
            "baseline_threshold": b1.get("baseline_threshold_A", 0.134316),
            "h9_threshold": b1.get("h9_threshold_A", 0.074220),
            "total_evaluated": 254888,
            "baseline_detected": b1.get("baseline_detected", 58566),
            "baseline_rate_pct": b1.get("baseline_detection_rate_pct", 22.9772),
            "h9_detected": b1.get("h9_detected", 141448),
            "h9_rate_pct": b1.get("h9_detection_rate_pct", 55.4942),
            "delta_detected": b1.get("delta_detected", 82882),
            "delta_rate_pp": b1.get("delta_detection_rate_pp", 32.5170),
            "relative_improvement_pct": b1.get("relative_improvement_pct", 141.52),
            "family_df": fam_df,
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def get_h9_vs_baseline_comparison_table(
    h9_data: dict[str, Any],
) -> pd.DataFrame:
    """Build side-by-side comparative table between Production Baseline and Candidate H9."""
    if not h9_data or h9_data.get("status") != "loaded":
        return pd.DataFrame()

    rows = [
        {
            "Evaluation Dimension": "Architecture & Operational Role",
            "Baseline Isolation Forest (Production)": "Active Deployed Anomaly Detector",
            "Candidate H9 Isolation Forest (Benchmark)": "Offline Experimental Benchmark Candidate",
            "Delta / Significance": "Production Default Preserved",
        },
        {
            "Evaluation Dimension": "Sample Subsampling (max_samples)",
            "Baseline Isolation Forest (Production)": "256 samples per tree",
            "Candidate H9 Isolation Forest (Benchmark)": "2,048 samples per tree",
            "Delta / Significance": "8x larger sub-sample size",
        },
        {
            "Evaluation Dimension": "Maximum Tree Depth (max_depth)",
            "Baseline Isolation Forest (Production)": "Depth 8 (ceil(log2(256)))",
            "Candidate H9 Isolation Forest (Benchmark)": "Depth 11 (ceil(log2(2048)))",
            "Delta / Significance": "3 levels deeper path isolation",
        },
        {
            "Evaluation Dimension": "Feature Subsampling (max_features)",
            "Baseline Isolation Forest (Production)": "1.00 (All 76 features per split)",
            "Candidate H9 Isolation Forest (Benchmark)": "0.50 (Random 38 features per split)",
            "Delta / Significance": "Subspace decorrelation of trees",
        },
        {
            "Evaluation Dimension": "Calibrated 1.0% Threshold (Raw)",
            "Baseline Isolation Forest (Production)": "-0.134832 (Legacy) / -0.134316 (Split)",
            "Candidate H9 Isolation Forest (Benchmark)": "-0.074220",
            "Delta / Significance": "Budget-calibrated cutoff (FPR <= 1.0%)",
        },
        {
            "Evaluation Dimension": "Out-of-Sample Val FPR (V_eval_normal)",
            "Baseline Isolation Forest (Production)": "1.0230% (1,744 alarms)",
            "Candidate H9 Isolation Forest (Benchmark)": "0.9866% (1,682 alarms)",
            "Delta / Significance": "-62 fewer false alarms (<= 1.0%)",
        },
        {
            "Evaluation Dimension": "Independent Test FPR (test_normal)",
            "Baseline Isolation Forest (Production)": "0.9643% (3,288 alarms)",
            "Candidate H9 Isolation Forest (Benchmark)": "0.9678% (3,300 alarms)",
            "Delta / Significance": "Strictly adheres to <= 1.0% ceiling",
        },
        {
            "Evaluation Dimension": "Held-Out Attack Recall (Dataset C, N=254,888)",
            "Baseline Isolation Forest (Production)": f"{h9_data['baseline_rate_pct']:.2f}% ({h9_data['baseline_detected']:,} flows)",
            "Candidate H9 Isolation Forest (Benchmark)": f"{h9_data['h9_rate_pct']:.2f}% ({h9_data['h9_detected']:,} flows)",
            "Delta / Significance": f"+{h9_data['delta_rate_pp']:.2f} pp (+{h9_data['relative_improvement_pct']:.1f}% relative)",
        },
        {
            "Evaluation Dimension": "Validation Ranking Metric (wAP)",
            "Baseline Isolation Forest (Production)": "0.1800",
            "Candidate H9 Isolation Forest (Benchmark)": "0.2695",
            "Delta / Significance": "+49.7% relative improvement in PR curve",
        },
        {
            "Evaluation Dimension": "Validation ROC-AUC Score",
            "Baseline Isolation Forest (Production)": "0.6353",
            "Candidate H9 Isolation Forest (Benchmark)": "0.7090",
            "Delta / Significance": "+11.6% relative ranking gain",
        },
        {
            "Evaluation Dimension": "Inference Throughput (In-Memory CPU)",
            "Baseline Isolation Forest (Production)": "~149,000 flows/sec",
            "Candidate H9 Isolation Forest (Benchmark)": "~61,000 flows/sec",
            "Delta / Significance": "2.44x latency overhead (~16.3 us/flow)",
        },
        {
            "Evaluation Dimension": "50,000-Flow Batch Scoring Time",
            "Baseline Isolation Forest (Production)": "0.348 seconds",
            "Candidate H9 Isolation Forest (Benchmark)": "0.857 seconds",
            "Delta / Significance": "Both complete in < 1 second",
        },
    ]

    return pd.DataFrame(rows)


def render_h9_comparison_figure(
    family_df: pd.DataFrame,
) -> plt.Figure | None:
    """Render grouped horizontal bar chart comparing Baseline vs Candidate H9 across held-out families."""
    if family_df.empty:
        return None

    df = family_df.sort_values("Candidate H9 Recall (%)", ascending=True)

    y = np.arange(len(df))
    height = 0.38

    fig, ax = plt.subplots(figsize=(8.5, 4.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    bars_base = ax.barh(
        y - height / 2,
        df["Baseline Recall (%)"],
        height,
        label="Baseline Isolation Forest (1.0% Budget)",
        color="#64748B",
        edgecolor="#334155",
        alpha=0.9,
    )
    bars_h9 = ax.barh(
        y + height / 2,
        df["Candidate H9 Recall (%)"],
        height,
        label="Candidate H9 (1.0% Budget, Subspace 0.5)",
        color="#14B8A6",
        edgecolor="#0F766E",
        alpha=0.9,
    )

    ax.set_xlabel("Held-Out Detection Recall (%)", fontsize=9.5, color="#F1F5F9")
    ax.set_title("Held-Out Attack Detection: Baseline vs. Candidate H9 (Dataset C)", fontsize=11, fontweight="bold", color="#F1F5F9", pad=12)
    ax.set_yticks(y)
    ax.set_yticklabels(df["Held-Out Attack Family"], fontsize=9, color="#F1F5F9")
    ax.set_xlim(0, 115)
    ax.tick_params(colors="#94A3B8")
    ax.grid(axis="x", linestyle=":", alpha=0.3, color="#475569")
    ax.legend(loc="lower right", fontsize=8.5, facecolor="#1E293B", edgecolor="#334155", labelcolor="#F1F5F9")

    for spine in ax.spines.values():
        spine.set_color("#334155")

    # Annotate values on top of bars
    for bar in bars_base:
        w = bar.get_width()
        if w > 0.05:
            ax.text(w + 1.2, bar.get_y() + bar.get_height() / 2, f"{w:.1f}%", va="center", ha="left", fontsize=7.5, color="#94A3B8")

    for bar in bars_h9:
        w = bar.get_width()
        if w > 0.05:
            ax.text(w + 1.2, bar.get_y() + bar.get_height() / 2, f"{w:.1f}%", va="center", ha="left", fontsize=7.5, fontweight="bold", color="#14B8A6")

    fig.tight_layout()
    return fig


def get_h9_executive_comparison_table() -> pd.DataFrame:
    """Return concise verified Baseline vs Candidate H9 table from the offline benchmark report."""
    return pd.DataFrame([
        {
            "Metric": "Held-out detection (Dataset C, 1.0% budget)",
            "Baseline IF": "22.88% legacy calibration (22.98% split calibration)",
            "Candidate H9 (Experimental)": "55.49%",
        },
        {
            "Metric": "Test normal FPR (N = 340,965)",
            "Baseline IF": "0.9497% (legacy) / 0.9643% (split)",
            "Candidate H9 (Experimental)": "0.9678%",
        },
        {
            "Metric": "Approximate throughput (Dataset C CPU)",
            "Baseline IF": "149,116 flows/s",
            "Candidate H9 (Experimental)": "61,118 flows/s",
        },
    ])


def get_h9_multi_budget_summary(
    eval_path: str | Path = DEFAULT_H9_EVAL_PATH,
) -> pd.DataFrame:
    """Load multi-budget held-out detection comparison (1.0% to 3.0% FPR budgets)."""
    p = Path(eval_path)
    if not p.is_file():
        p = Path("h9_heldout_evaluation.json")
    if not p.is_file():
        return pd.DataFrame()

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        comps = data.get("comparisons", {})
        rows = []
        for key in ("budget_1.0pct", "budget_1.5pct", "budget_2.0pct", "budget_3.0pct"):
            if key in comps:
                b = comps[key]
                rows.append({
                    "Budget": b.get("budget_label", key),
                    "Baseline Detection (%)": round(float(b.get("baseline_detection_rate_pct", 0.0)), 2),
                    "Candidate H9 Detection (%)": round(float(b.get("h9_detection_rate_pct", 0.0)), 2),
                    "Baseline Flows": int(b.get("baseline_detected", 0)),
                    "Candidate H9 Flows": int(b.get("h9_detected", 0)),
                    "Delta (pp)": round(float(b.get("delta_detection_rate_pp", 0.0)), 2),
                })
        return pd.DataFrame(rows)
    except Exception:
        return pd.DataFrame()


def render_h9_aggregate_detection_figure(
    multi_budget_df: pd.DataFrame,
) -> plt.Figure | None:
    """Render Baseline vs Candidate H9 held-out detection across operational FPR budgets."""
    if multi_budget_df.empty:
        return None

    x = np.arange(len(multi_budget_df))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    b_bars = ax.bar(
        x - width / 2,
        multi_budget_df["Baseline Detection (%)"],
        width,
        label="Baseline IF (Active Production, Split Cal.)",
        color="#64748B",
        edgecolor="#334155",
    )
    h_bars = ax.bar(
        x + width / 2,
        multi_budget_df["Candidate H9 Detection (%)"],
        width,
        label="Candidate H9 (Offline Experimental)",
        color="#14B8A6",
        edgecolor="#0F766E",
    )

    # Reference line for legacy 1.0% baseline calibration (22.88%)
    ax.axhline(22.88, color="#38BDF8", linestyle="--", linewidth=1.1, alpha=0.8, label="Baseline Legacy 1.0% Cal. (22.88%)")

    ax.set_xticks(x)
    ax.set_xticklabels([f"{b} FPR Budget" for b in multi_budget_df["Budget"]], fontsize=8.8, color="#F1F5F9")
    ax.set_ylabel("Dataset C Detection Rate (%)", fontsize=9.5, color="#F1F5F9")
    ax.set_title("Held-Out Detection Across False-Alarm Budgets (Dataset C)", fontsize=10.2, fontweight="bold", color="#F1F5F9")
    ax.set_ylim(0, 78)
    ax.tick_params(colors="#94A3B8")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="y", linestyle=":", alpha=0.3, color="#475569")
    ax.legend(loc="upper left", fontsize=7.8, facecolor="#1E293B", edgecolor="#334155", labelcolor="#F1F5F9")

    for bar in b_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.2f}%", ha="center", va="bottom", fontsize=7.5, color="#94A3B8")
    for bar in h_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.2f}%", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#2DD4BF")

    fig.tight_layout()
    return fig


def render_h9_fpr_comparison_figure() -> plt.Figure:
    """Render benign false-positive rate comparison between Baseline IF and Candidate H9."""
    partitions = [
        "Val Eval\n(N=170,483)",
        "Full Val\n(N=340,965)",
        "Test Normal\n(Split Cal.)",
        "Test Normal\n(Legacy Cal.)",
    ]
    baseline_fpr = [1.0230, 1.0115, 0.9643, 0.9497]
    h9_fpr = [0.9866, 0.9934, 0.9678, 0.9678]

    x = np.arange(len(partitions))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    b_bars = ax.bar(x - width / 2, baseline_fpr, width, label="Baseline IF", color="#64748B", edgecolor="#334155")
    h_bars = ax.bar(x + width / 2, h9_fpr, width, label="Candidate H9 (Experimental)", color="#38BDF8", edgecolor="#0284C7")
    ax.axhline(1.0, color="#EAB308", linestyle="--", linewidth=1.2, label="1.00% Operational FPR Target")

    ax.set_xticks(x)
    ax.set_xticklabels(partitions, fontsize=8.3, color="#F1F5F9")
    ax.set_ylabel("Benign False-Positive Rate (%)", fontsize=9.5, color="#F1F5F9")
    ax.set_title("Benign False-Positive Rate Comparison (Lower is Better)", fontsize=10.2, fontweight="bold", color="#F1F5F9")
    ax.set_ylim(0, 1.25)
    ax.tick_params(colors="#94A3B8")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="y", linestyle=":", alpha=0.3, color="#475569")
    ax.legend(loc="lower right", fontsize=7.8, facecolor="#1E293B", edgecolor="#334155", labelcolor="#F1F5F9")

    for bar in b_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.02, f"{h:.3f}%", ha="center", va="bottom", fontsize=7.2, color="#94A3B8")
    for bar in h_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.02, f"{h:.3f}%", ha="center", va="bottom", fontsize=7.2, fontweight="bold", color="#38BDF8")

    fig.tight_layout()
    return fig


def render_h9_latency_comparison_figure() -> plt.Figure:
    """Render CPU inference latency comparison across batch sizes from offline benchmarks."""
    batches = ["1k", "5k\n(Default)", "10k", "50k\n(Max Upload)", "254.9k\n(Dataset C)"]
    base_sec = [0.0229, 0.0445, 0.0732, 0.3483, 1.7093]
    h9_sec = [0.0324, 0.0721, 0.1835, 0.8574, 4.1704]

    x = np.arange(len(batches))
    width = 0.35

    fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    b_bars = ax.bar(x - width / 2, base_sec, width, label="Baseline IF (~149,116 flows/s)", color="#14B8A6", edgecolor="#0F766E")
    h_bars = ax.bar(x + width / 2, h9_sec, width, label="Candidate H9 (~61,118 flows/s)", color="#F97316", edgecolor="#C2410C")

    ax.set_xticks(x)
    ax.set_xticklabels(batches, fontsize=8.5, color="#F1F5F9")
    ax.set_ylabel("Batch Inference Latency (seconds)", fontsize=9.5, color="#F1F5F9")
    ax.set_title("Inference Latency Trade-Off Across Batch Sizes (CPU, n_jobs=1)", fontsize=10.2, fontweight="bold", color="#F1F5F9")
    ax.set_ylim(0, 4.9)
    ax.tick_params(colors="#94A3B8")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="y", linestyle=":", alpha=0.3, color="#475569")
    ax.legend(loc="upper left", fontsize=8, facecolor="#1E293B", edgecolor="#334155", labelcolor="#F1F5F9")

    for bar in b_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.08, f"{h:.2f}s", ha="center", va="bottom", fontsize=7.3, color="#2DD4BF")
    for bar in h_bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.08, f"{h:.2f}s", ha="center", va="bottom", fontsize=7.3, fontweight="bold", color="#FB923C")

    fig.tight_layout()
    return fig
