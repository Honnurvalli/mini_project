"""Generate static high-resolution Figures 9.1 and 9.2 from authoritative JSON metrics."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

MODEL_METRICS_PATH = Path("results/reports/model_evaluation_metrics.json")
ISO_METRICS_PATH = Path("results/reports/isolation_forest_metrics.json")
H9_EVAL_PATH = Path("results/experiments/h9_heldout_evaluation.json")

OUT_FIG_9_1 = Path("results/figures/fig_9_1_supervised_comparison.png")
OUT_FIG_9_2 = Path("results/figures/fig_9_2_baseline_vs_h9_comparison.png")

CLASS_NAMES = ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"]


def _draw_cm_panel(
    ax: plt.Axes,
    cm: np.ndarray,
    title: str,
    cmap_name: str,
) -> None:
    """Plot confusion matrix heatmap with raw count and row-normalized percentage."""
    row_sums = cm.sum(axis=1, keepdims=True)
    row_pct = np.divide(cm, np.maximum(row_sums, 1)) * 100.0

    im = ax.imshow(row_pct, interpolation="nearest", cmap=cmap_name, vmin=0.0, vmax=100.0)
    cbar = ax.figure.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(labelsize=7.5)
    cbar.set_label("Row Recall (%)", fontsize=8)

    n = len(CLASS_NAMES)
    ax.set_xticks(np.arange(n))
    ax.set_yticks(np.arange(n))
    ax.set_xticklabels(CLASS_NAMES, rotation=28, ha="right", fontsize=8.2, color="#1E293B")
    ax.set_yticklabels(CLASS_NAMES, fontsize=8.2, color="#1E293B")
    ax.set_xlabel("Predicted Class", fontsize=9, fontweight="bold", color="#0F172A")
    ax.set_ylabel("Actual Class", fontsize=9, fontweight="bold", color="#0F172A")
    ax.set_title(title, fontsize=10, fontweight="bold", color="#0F172A", pad=10)

    for i in range(n):
        for j in range(n):
            pct = row_pct[i, j]
            val = int(cm[i, j])
            txt_color = "#FFFFFF" if pct >= 52.0 else "#0F172A"
            weight = "bold" if (i == j or val >= 150) else "normal"
            ax.text(
                j,
                i,
                f"{val:,}\n({pct:.1f}%)",
                ha="center",
                va="center",
                fontsize=7.3,
                fontweight=weight,
                color=txt_color,
            )


def generate_fig_9_1(eval_data: dict) -> None:
    """Export Figure 9.1: DT & RF Test Confusion Matrices + Class-Wise F1 Chart."""
    dt_test = eval_data["models"]["decision_tree"]["test"]
    rf_test = eval_data["models"]["random_forest"]["test"]

    cm_dt = np.array(dt_test["confusion_matrix"], dtype=int)
    cm_rf = np.array(rf_test["confusion_matrix"], dtype=int)

    dt_f1 = [dt_test["per_class"][c]["f1_score"] * 100.0 for c in CLASS_NAMES]
    rf_f1 = [rf_test["per_class"][c]["f1_score"] * 100.0 for c in CLASS_NAMES]

    fig = plt.figure(figsize=(17.2, 5.6), dpi=250, facecolor="#FFFFFF")
    gs = fig.add_gridspec(1, 3, width_ratios=[1.05, 1.05, 1.22], wspace=0.48)

    ax_cm_dt = fig.add_subplot(gs[0, 0])
    ax_cm_rf = fig.add_subplot(gs[0, 1])
    ax_f1 = fig.add_subplot(gs[0, 2])

    _draw_cm_panel(
        ax_cm_dt,
        cm_dt,
        "(a) Active Decision Tree (Test N = 386,379)\nAcc: 99.86% | Macro F1: 0.9433 | FPR: 0.142%",
        cmap_name="YlGnBu",
    )
    _draw_cm_panel(
        ax_cm_rf,
        cm_rf,
        "(b) Offline Benchmark RF, 30 Trees (Test N = 386,379)\nAcc: 98.90% | Macro F1: 0.8050 | 3,521 Botnet FP",
        cmap_name="Blues",
    )

    x = np.arange(len(CLASS_NAMES))
    width = 0.34
    offset = 0.20
    bars_dt = ax_f1.bar(
        x - offset, dt_f1, width,
        label=f"Decision Tree (Active, Macro {dt_test['f1_macro']:.4f})",
        color="#0F766E", edgecolor="#134E4A",
    )
    bars_rf = ax_f1.bar(
        x + offset, rf_f1, width,
        label=f"Random Forest (Offline, Macro {rf_test['f1_macro']:.4f})",
        color="#64748B", edgecolor="#334155",
    )

    ax_f1.set_facecolor("#F8FAFC")
    ax_f1.set_xticks(x)
    ax_f1.set_xticklabels(CLASS_NAMES, rotation=20, ha="right", fontsize=8.5, color="#1E293B")
    ax_f1.set_ylabel("F1-Score (%)", fontsize=9, fontweight="bold", color="#0F172A")
    ax_f1.set_ylim(0, 118)
    ax_f1.set_title("(c) Class-Wise Test F1-Score Comparison\n(+61.25 pp DT Advantage on Botnet)", fontsize=10, fontweight="bold", color="#0F172A", pad=10)
    ax_f1.grid(axis="y", linestyle=":", alpha=0.55, color="#94A3B8")
    ax_f1.spines["top"].set_visible(False)
    ax_f1.spines["right"].set_visible(False)
    ax_f1.legend(loc="lower left", fontsize=7.8, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1")

    for bar in bars_dt:
        h = bar.get_height()
        ax_f1.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.1, fontweight="bold", color="#0F766E")
    for bar in bars_rf:
        h = bar.get_height()
        ax_f1.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.1, color="#334155")

    fig.suptitle(
        "Figure 9.1: Supervised Untouched Test Confusion Matrices & Class-Wise F1-Score (Dataset A, N = 386,379)",
        fontsize=12.0,
        fontweight="bold",
        color="#0F172A",
        y=1.03,
    )
    fig.savefig(OUT_FIG_9_1, dpi=250, facecolor="#FFFFFF", bbox_inches="tight")
    plt.close(fig)
    print(f"Saved: {OUT_FIG_9_1}")


def generate_fig_9_2(iso_data: dict, h9_data: dict) -> None:
    """Export Figure 9.2: Baseline IF vs Offline Candidate H9 Multi-Panel Comparison."""
    fig, axes = plt.subplots(2, 2, figsize=(15.5, 11.2), dpi=250, facecolor="#FFFFFF")
    plt.subplots_adjust(hspace=0.35, wspace=0.28)

    # Panel (a): Multi-Budget Detection Sweep + Active Protocol A marker
    ax_a = axes[0, 0]
    ax_a.set_facecolor("#F8FAFC")
    budget_keys = ["budget_1.0pct", "budget_1.5pct", "budget_2.0pct", "budget_3.0pct"]
    budget_labels = ["1.0% Budget", "1.5% Budget", "2.0% Budget", "3.0% Budget"]
    base_rates = [h9_data["comparisons"][k]["baseline_detection_rate_pct"] for k in budget_keys]
    h9_rates = [h9_data["comparisons"][k]["h9_detection_rate_pct"] for k in budget_keys]
    proto_a_rate = iso_data["evaluation"]["stratum_b_heldout_attacks"]["overall_detection_rate_pct"]

    xb = np.arange(len(budget_labels))
    w = 0.35
    b1 = ax_a.bar(xb - w / 2, base_rates, w, label="Baseline IF (Protocol B Split Cal.)", color="#64748B", edgecolor="#334155")
    b2 = ax_a.bar(xb + w / 2, h9_rates, w, label="Candidate H9 (Offline Experimental)", color="#0F766E", edgecolor="#134E4A")
    ax_a.scatter([xb[0] - w / 2], [proto_a_rate], color="#D97706", marker="D", s=45, zorder=5, label=f"Active Canonical IF (Protocol A: {proto_a_rate:.2f}%)")

    ax_a.set_xticks(xb)
    ax_a.set_xticklabels(budget_labels, fontsize=8.8, color="#1E293B")
    ax_a.set_ylabel("Dataset C Detection Rate (%)", fontsize=9, fontweight="bold", color="#0F172A")
    ax_a.set_ylim(0, 74)
    ax_a.set_title("(a) Dataset C Held-Out Detection Across Budgets (N = 254,888)", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax_a.grid(axis="y", linestyle=":", alpha=0.55, color="#94A3B8")
    ax_a.spines["top"].set_visible(False)
    ax_a.spines["right"].set_visible(False)
    ax_a.legend(loc="upper left", fontsize=7.6, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1")

    for bar in b1:
        y = bar.get_height()
        ax_a.text(bar.get_x() + bar.get_width() / 2, y + 1.1, f"{y:.2f}%", ha="center", va="bottom", fontsize=7.8, color="#334155")
    for bar in b2:
        y = bar.get_height()
        ax_a.text(bar.get_x() + bar.get_width() / 2, y + 1.1, f"{y:.2f}%", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#0F766E")

    # Panel (b): Benign False Positive Rate Control (Verified Phase 3 Table 9.9 & iso JSON)
    ax_b = axes[0, 1]
    ax_b.set_facecolor("#F8FAFC")
    benign_splits = [
        "V_cal_normal\n(N=170,482)",
        "V_eval_normal\n(N=170,483)",
        "Full Val Normal\n(N=340,965)",
        "Test Normal\n(N=340,965)",
    ]
    base_fpr = [1.0001, 1.0230, 1.0115, 0.9643]
    h9_fpr = [1.0001, 0.9866, 0.9934, 0.9678]
    proto_a_test_fpr = iso_data["evaluation"]["stratum_a_test_normal"]["false_positive_rate_pct"]

    xf = np.arange(len(benign_splits))
    fb1 = ax_b.bar(xf - w / 2, base_fpr, w, label="Baseline IF (Protocol B Split Cal.)", color="#64748B", edgecolor="#334155")
    fb2 = ax_b.bar(xf + w / 2, h9_fpr, w, label="Candidate H9 (Offline Experimental)", color="#0F766E", edgecolor="#134E4A")
    ax_b.scatter([xf[-1] - w / 2], [proto_a_test_fpr], color="#D97706", marker="D", s=45, zorder=5, label=f"Active Canonical IF (Protocol A: {proto_a_test_fpr:.4f}%)")
    ax_b.axhline(1.00, color="#DC2626", linestyle="--", linewidth=1.3, label="1.00% Target Operational Budget Ceiling")

    ax_b.set_xticks(xf)
    ax_b.set_xticklabels(benign_splits, fontsize=8.3, color="#1E293B")
    ax_b.set_ylabel("False Positive Rate (%)", fontsize=9, fontweight="bold", color="#0F172A")
    ax_b.set_ylim(0, 1.38)
    ax_b.set_title("(b) Benign False-Positive Rate Control Across Partitions", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax_b.grid(axis="y", linestyle=":", alpha=0.55, color="#94A3B8")
    ax_b.spines["top"].set_visible(False)
    ax_b.spines["right"].set_visible(False)
    ax_b.legend(loc="upper right", fontsize=7.3, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1")

    for bar in fb1:
        y = bar.get_height()
        ax_b.text(bar.get_x() + bar.get_width() / 2, y + 0.035, f"{y:.3f}%", ha="center", va="bottom", fontsize=7.3, color="#334155")
    for bar in fb2:
        y = bar.get_height()
        ax_b.text(bar.get_x() + bar.get_width() / 2, y + 0.035, f"{y:.3f}%", ha="center", va="bottom", fontsize=7.3, fontweight="bold", color="#0F766E")

    # Panel (c): Per-Family Held-Out Detection Breakdown at 1.0% Budget
    ax_c = axes[1, 0]
    ax_c.set_facecolor("#F8FAFC")
    fam_comp = h9_data["comparisons"]["budget_1.0pct"]["family_comparisons"]
    ordered_fams = sorted(
        fam_comp.items(),
        key=lambda kv: (kv[1]["h9_detection_rate_pct"], kv[1]["baseline_detection_rate_pct"]),
    )
    fam_labels = [f"{k} (N={v['support']:,})" for k, v in ordered_fams]
    fam_base = [v["baseline_detection_rate_pct"] for _, v in ordered_fams]
    fam_h9 = [v["h9_detection_rate_pct"] for _, v in ordered_fams]

    yc = np.arange(len(fam_labels))
    ch = 0.36
    cb1 = ax_c.barh(yc - ch / 2, fam_base, ch, label="Baseline IF (Protocol B, 1.0%)", color="#64748B", edgecolor="#334155")
    cb2 = ax_c.barh(yc + ch / 2, fam_h9, ch, label="Candidate H9 (1.0% Budget)", color="#0F766E", edgecolor="#134E4A")

    ax_c.set_yticks(yc)
    ax_c.set_yticklabels(fam_labels, fontsize=8.0, color="#1E293B")
    ax_c.set_xlabel("Family Detection Rate (%)", fontsize=9, fontweight="bold", color="#0F172A")
    ax_c.set_xlim(0, 118)
    ax_c.set_title("(c) Per-Family Dataset C Detection Rate (1.0% Budget)\nDoS Hulk = 99.73% of Net Gain | Web Attacks ~0%", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax_c.grid(axis="x", linestyle=":", alpha=0.55, color="#94A3B8")
    ax_c.spines["top"].set_visible(False)
    ax_c.spines["right"].set_visible(False)
    ax_c.legend(loc="lower right", fontsize=7.6, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1")

    for i in range(len(yc)):
        vb = fam_base[i]
        vh = fam_h9[i]
        ax_c.text(vb + 1.2, yc[i] - ch / 2, f"{vb:.2f}%", va="center", ha="left", fontsize=7.0, color="#334155")
        ax_c.text(vh + 1.2, yc[i] + ch / 2, f"{vh:.2f}%", va="center", ha="left", fontsize=7.0, fontweight="bold", color="#0F766E")

    # Panel (d): Warm CPU Batch Scoring Latency (Phase 3 Benchmark Report Section 7 / Table 9.11)
    ax_d = axes[1, 1]
    ax_d.set_facecolor("#F8FAFC")
    batches = ["5,000 Flows\n(Chunk)", "50,000 Flows\n(Max UI Cap)", "254,888 Flows\n(Full Dataset C)"]
    base_sec = [0.0445, 0.3483, 1.7093]
    h9_sec = [0.0721, 0.8574, 4.1704]
    ratios = ["1.62x", "2.46x", "2.44x"]

    xd = np.arange(len(batches))
    db1 = ax_d.bar(xd - w / 2, base_sec, w, label="Baseline IF (n=256, max_features=1.0)", color="#64748B", edgecolor="#334155")
    db2 = ax_d.bar(xd + w / 2, h9_sec, w, label="Candidate H9 (n=2,048, max_features=0.5)", color="#0F766E", edgecolor="#134E4A")
    ax_d.axhline(1.0, color="#0284C7", linestyle=":", linewidth=1.2, label="1.0 s Sub-Second Reference (Max UI Cap)")

    ax_d.set_xticks(xd)
    ax_d.set_xticklabels(batches, fontsize=8.5, color="#1E293B")
    ax_d.set_ylabel("Warm CPU Batch Latency (Seconds)", fontsize=9, fontweight="bold", color="#0F172A")
    ax_d.set_ylim(0, 4.95)
    ax_d.set_title("(d) Warm CPU Batch Latency Comparison\n(149,116 fps Base vs. 61,118 fps H9 on Dataset C)", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax_d.grid(axis="y", linestyle=":", alpha=0.55, color="#94A3B8")
    ax_d.spines["top"].set_visible(False)
    ax_d.spines["right"].set_visible(False)
    ax_d.legend(loc="upper left", fontsize=7.4, frameon=True, facecolor="#FFFFFF", edgecolor="#CBD5E1")

    for idx, bar in enumerate(db1):
        y = bar.get_height()
        ax_d.text(bar.get_x() + bar.get_width() / 2, y + 0.08, f"{y:.4f}s", ha="center", va="bottom", fontsize=7.6, color="#334155")
    for idx, bar in enumerate(db2):
        y = bar.get_height()
        ax_d.text(
            bar.get_x() + bar.get_width() / 2, y + 0.08,
            f"{y:.4f}s\n({ratios[idx]})", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#0F766E",
        )

    fig.suptitle(
        "Figure 9.2: Active Baseline Isolation Forest vs. Offline Experimental Candidate H9 (CICIDS2017 Dataset A & Dataset C)",
        fontsize=12.5,
        fontweight="bold",
        color="#0F172A",
        y=0.96,
    )
    fig.savefig(OUT_FIG_9_2, dpi=250, facecolor="#FFFFFF", bbox_inches="tight")
    plt.close(fig)
    print(f"Saved: {OUT_FIG_9_2}")


def main() -> None:
    OUT_FIG_9_1.parent.mkdir(parents=True, exist_ok=True)
    eval_data = json.loads(MODEL_METRICS_PATH.read_text(encoding="utf-8"))
    iso_data = json.loads(ISO_METRICS_PATH.read_text(encoding="utf-8"))
    h9_data = json.loads(H9_EVAL_PATH.read_text(encoding="utf-8"))

    generate_fig_9_1(eval_data)
    generate_fig_9_2(iso_data, h9_data)


if __name__ == "__main__":
    main()
