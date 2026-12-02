"""Generate static high-resolution Figure 5.1 System Architecture PNG with clean non-overlapping routing."""

from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_PATH = Path("results/figures/fig_5_1_system_architecture.png")


def draw_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    facecolor: str = "#FFFFFF",
    edgecolor: str = "#334155",
    title_color: str = "#0F172A",
    subtitle_color: str = "#475569",
    linestyle: str = "-",
    lw: float = 1.4,
    title_size: float = 9.2,
    sub_size: float = 7.6,
) -> None:
    """Draw a rounded rectangle node with exact bounds (pad=0)."""
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.010",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        linestyle=linestyle,
        zorder=4,
    )
    ax.add_patch(patch)
    cx = x + w / 2
    if subtitle:
        ax.text(
            cx,
            y + h * 0.66,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            zorder=5,
        )
        ax.text(
            cx,
            y + h * 0.30,
            subtitle,
            ha="center",
            va="center",
            fontsize=sub_size,
            color=subtitle_color,
            zorder=5,
        )
    else:
        ax.text(
            cx,
            y + h * 0.50,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            zorder=5,
        )


def draw_tier_bg(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    bg: str,
    border: str,
    label_color: str,
) -> None:
    """Draw a labeled tier container with opaque label badge so connectors never strike text."""
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.012",
        facecolor=bg,
        edgecolor=border,
        linewidth=1.2,
        zorder=1,
    )
    ax.add_patch(patch)
    ax.text(
        x + 0.012,
        y + h - 0.008,
        label,
        ha="left",
        va="top",
        fontsize=8.9,
        fontweight="bold",
        color=label_color,
        bbox=dict(boxstyle="round,pad=0.18", facecolor=bg, edgecolor="none", alpha=1.0),
        zorder=6,
    )


def arrow(
    ax,
    start: tuple[float, float],
    end: tuple[float, float],
    color: str = "#334155",
    style: str = "-",
    rad: float = 0.0,
    lw: float = 1.5,
) -> None:
    """Draw a crisp directional connector arrow."""
    arr = FancyArrowPatch(
        start,
        end,
        arrowstyle="-|>,head_length=5.5,head_width=3.5",
        connectionstyle=f"arc3,rad={rad}",
        color=color,
        linestyle=style,
        linewidth=lw,
        zorder=3,
    )
    ax.add_patch(arr)


def polyline_arrow(
    ax,
    points: list[tuple[float, float]],
    color: str = "#334155",
    style: str = "-",
    lw: float = 1.5,
    label: str = "",
    label_pos: tuple[float, float] | None = None,
) -> None:
    """Draw orthogonal routed polyline ending in an arrowhead."""
    xs = [p[0] for p in points[:-1]]
    ys = [p[1] for p in points[:-1]]
    if len(points) >= 2:
        ax.plot(xs, ys, color=color, linestyle=style, linewidth=lw, zorder=3)
        arr = FancyArrowPatch(
            points[-2],
            points[-1],
            arrowstyle="-|>,head_length=5.5,head_width=3.5",
            color=color,
            linestyle=style,
            linewidth=lw,
            zorder=3,
        )
        ax.add_patch(arr)
    if label and label_pos:
        ax.text(
            label_pos[0],
            label_pos[1],
            label,
            ha="center",
            va="center",
            fontsize=7.6,
            fontweight="bold",
            color=color,
            bbox=dict(boxstyle="round,pad=0.22", facecolor="#FFFFFF", edgecolor=color, linewidth=0.6, alpha=0.96),
            zorder=6,
        )


def main() -> None:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(16.5, 11.8), dpi=250, facecolor="#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.axis("off")

    # Title Block
    ax.text(
        0.50,
        0.985,
        "Figure 5.1: Six-Tier Modular XAI-NIDS System Architecture (Decision-Support Only)",
        ha="center",
        va="top",
        fontsize=14.0,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        0.50,
        0.958,
        "Offline CSV Ingestion | Strict Metadata Isolation | Active Production Engines vs. Offline Experimental Benchmarks",
        ha="center",
        va="top",
        fontsize=9.5,
        color="#475569",
    )

    # =========================================================================
    # TIER 1: Offline CSV Ingestion & Hygiene (y: 0.805 .. 0.935)
    # =========================================================================
    draw_tier_bg(
        ax, 0.02, 0.805, 0.94, 0.130,
        "Tier 1: Offline CSV Ingestion & Hygiene (No Live NIC Packet Capture)",
        bg="#F8FAFC", border="#CBD5E1", label_color="#1E293B",
    )
    draw_box(
        ax, 0.035, 0.822, 0.195, 0.075,
        "Uploaded / Sample Netflow CSV",
        "Max 50,000 rows | sample_flows.csv (50x84)",
        facecolor="#FFFFFF", edgecolor="#475569",
    )
    draw_box(
        ax, 0.265, 0.822, 0.205, 0.075,
        "Schema Validation & Coercion",
        "dashboard/inference.py (9 upload guards)",
        facecolor="#FFFFFF", edgecolor="#0F766E",
    )
    draw_box(
        ax, 0.505, 0.822, 0.210, 0.075,
        "sanitize_infinities + Imputer",
        "Frozen SimpleImputer (preprocessor.joblib)",
        facecolor="#FFFFFF", edgecolor="#0F766E",
    )
    draw_box(
        ax, 0.750, 0.822, 0.195, 0.075,
        "Metadata & Label Quarantine",
        "7 telemetry cols + Label excluded from AI",
        facecolor="#FFFBEB", edgecolor="#D97706", title_color="#92400E", subtitle_color="#78350F",
    )
    arrow(ax, (0.230, 0.860), (0.265, 0.860), color="#334155")
    arrow(ax, (0.470, 0.860), (0.505, 0.860), color="#0F766E")
    polyline_arrow(
        ax,
        [(0.367, 0.822), (0.367, 0.810), (0.847, 0.810), (0.847, 0.822)],
        color="#D97706",
    )

    # =========================================================================
    # TIER 2: Canonical 76-Feature Matrix (y: 0.695 .. 0.782)
    # =========================================================================
    draw_tier_bg(
        ax, 0.02, 0.695, 0.90, 0.087,
        "Tier 2: Canonical 76-Feature Numerical Boundary",
        bg="#ECFEFF", border="#0891B2", label_color="#155E75",
    )
    draw_box(
        ax, 0.10, 0.708, 0.74, 0.044,
        "Canonical 76 Statistical Netflow Features (float32, 5,000-row chunks)",
        "PRIMARY_FEATURE_COLUMNS (Flow ID, IPs, Ports, Protocol, Timestamp & Label strictly excluded from all models)",
        facecolor="#FFFFFF", edgecolor="#0891B2", title_size=9.1, sub_size=7.6,
    )
    arrow(ax, (0.610, 0.822), (0.610, 0.752), color="#0891B2")

    # =========================================================================
    # TIER 3 (Active) & TIER 3B (Offline Benchmarks) (Left column x: 0.02 .. 0.49)
    # =========================================================================
    draw_tier_bg(
        ax, 0.02, 0.515, 0.47, 0.150,
        "Tier 3: Active Production Dual-Engine Core",
        bg="#F0FDFA", border="#0D9488", label_color="#115E59",
    )
    draw_box(
        ax, 0.035, 0.532, 0.210, 0.092,
        "Engine 1: Active Decision Tree",
        "decision_tree.joblib (depth=20, 5 classes)\nTest Acc 99.86% | Macro F1 0.9433",
        facecolor="#FFFFFF", edgecolor="#0F766E", title_size=8.8, sub_size=7.4,
    )
    draw_box(
        ax, 0.265, 0.532, 0.210, 0.092,
        "Engine 2: Active Baseline IF",
        "isolation_forest.joblib (100 trees, n=256)\nProto A tau=-0.134832 | Proto B -0.134316",
        facecolor="#FFFFFF", edgecolor="#0F766E", title_size=8.8, sub_size=7.4,
    )

    draw_tier_bg(
        ax, 0.02, 0.365, 0.47, 0.130,
        "Offline Comparative Benchmarks Only (Page 6 — Non-Active)",
        bg="#F8FAFC", border="#94A3B8", label_color="#475569",
    )
    draw_box(
        ax, 0.035, 0.382, 0.210, 0.075,
        "Random Forest (30 Trees)",
        "random_forest.joblib (Offline Eval Only)\nTest Acc 98.90% | Macro F1 0.8050",
        facecolor="#F1F5F9", edgecolor="#64748B", linestyle="--", title_size=8.6, sub_size=7.3,
    )
    draw_box(
        ax, 0.265, 0.382, 0.210, 0.075,
        "Candidate H9 Isolation Forest",
        "if_candidate_H9.joblib (Experimental Only)\nDataset C 55.49% vs Base 22.98%",
        facecolor="#F1F5F9", edgecolor="#64748B", linestyle="--", title_size=8.6, sub_size=7.3,
    )

    # =========================================================================
    # TIER 4: Post-Hoc Multi-Perspective XAI Core (Right column x: 0.51 .. 0.92)
    # =========================================================================
    draw_tier_bg(
        ax, 0.51, 0.365, 0.41, 0.300,
        "Tier 4: Post-Hoc Multi-Perspective XAI Core (Non-Causal)",
        bg="#EFF6FF", border="#2563EB", label_color="#1E40AF",
    )
    draw_box(
        ax, 0.525, 0.548, 0.180, 0.076,
        "DT Rule Extraction",
        "src/rule_extraction.py\nExact boolean leaf path & purity",
        facecolor="#FFFFFF", edgecolor="#2563EB", title_size=8.7, sub_size=7.3,
    )
    draw_box(
        ax, 0.725, 0.548, 0.180, 0.076,
        "SHAP TreeExplainer",
        "shap_explainer.joblib\nMax additivity err 1.46e-7",
        facecolor="#FFFFFF", edgecolor="#2563EB", title_size=8.7, sub_size=7.3,
    )
    draw_box(
        ax, 0.525, 0.458, 0.380, 0.068,
        "IF Leaf-Corrected Path Deviation & Feature Heuristic",
        "src/anomaly_detection.py (c(256)=10.24869, 100 trees, tau=-0.134832)",
        facecolor="#FFFFFF", edgecolor="#2563EB", title_size=8.7, sub_size=7.3,
    )
    draw_box(
        ax, 0.525, 0.380, 0.380, 0.056,
        "Unified Explanation Payload Service & SHA-256 Cache",
        "src/explainability_services.py + dashboard/explainability.py",
        facecolor="#DBEAFE", edgecolor="#1D4ED8", title_size=8.7, sub_size=7.3,
    )

    # Tier 2 -> Tier 3 & Tier 4 vertical feeders
    arrow(ax, (0.140, 0.708), (0.140, 0.624), color="#0F766E")
    arrow(ax, (0.370, 0.708), (0.370, 0.624), color="#0F766E")
    arrow(ax, (0.615, 0.708), (0.615, 0.624), color="#2563EB")
    arrow(ax, (0.815, 0.708), (0.815, 0.624), color="#2563EB")

    # Tier 4 internal connections
    arrow(ax, (0.715, 0.548), (0.715, 0.526), color="#2563EB")
    arrow(ax, (0.715, 0.458), (0.715, 0.436), color="#2563EB")
    polyline_arrow(
        ax,
        [(0.615, 0.548), (0.615, 0.538), (0.517, 0.538), (0.517, 0.408), (0.525, 0.408)],
        color="#2563EB",
    )
    polyline_arrow(
        ax,
        [(0.815, 0.548), (0.815, 0.538), (0.913, 0.538), (0.913, 0.408), (0.905, 0.408)],
        color="#2563EB",
    )
    # Tier 2 -> Tier 3B dashed offline arrow in center gap (x=0.500), never crossing Tier 3 headers
    polyline_arrow(
        ax,
        [(0.498, 0.708), (0.498, 0.502), (0.140, 0.502), (0.140, 0.457)],
        color="#64748B",
        style="--",
        label="Offline Eval Only",
        label_pos=(0.498, 0.678),
    )
    polyline_arrow(
        ax,
        [(0.498, 0.502), (0.370, 0.502), (0.370, 0.457)],
        color="#64748B",
        style="--",
    )

    # =========================================================================
    # TIER 5: SOC Operational Analytics (y: 0.192 .. 0.340)
    # =========================================================================
    draw_tier_bg(
        ax, 0.02, 0.192, 0.90, 0.148,
        "Tier 5: SOC Operational Analytics (Session-Scoped In-Memory State — Exportable CSV)",
        bg="#F5F3FF", border="#7C3AED", label_color="#5B21B6",
    )
    draw_box(
        ax, 0.035, 0.210, 0.205, 0.088,
        "4-State Triage & Piecewise Risk",
        "dashboard/risk_scoring.py\nCrit>=85 | High>=70 | Med>=40 | Low>=15",
        facecolor="#FFFFFF", edgecolor="#7C3AED", title_size=8.6, sub_size=7.2,
    )
    draw_box(
        ax, 0.258, 0.210, 0.205, 0.088,
        "AlertStore & Audit History",
        "dashboard/alerts.py (Alert>=15.0)\nNew -> Investigating -> Confirmed / FP",
        facecolor="#FFFFFF", edgecolor="#7C3AED", title_size=8.6, sub_size=7.2,
    )
    draw_box(
        ax, 0.481, 0.210, 0.205, 0.088,
        "SourceTracker (RFC 1918 / WAN)",
        "dashboard/source_analysis.py\nRepeated offenders & port breadth",
        facecolor="#FFFFFF", edgecolor="#7C3AED", title_size=8.6, sub_size=7.2,
    )
    draw_box(
        ax, 0.704, 0.210, 0.200, 0.088,
        "3-Stage Logical Sankey",
        "dashboard/topology.py\nSrc -> Proto/Svc -> Dst IP (No fake Geo)",
        facecolor="#FFFFFF", edgecolor="#7C3AED", title_size=8.6, sub_size=7.2,
    )

    # Active engines -> Triage & Risk via clean left corridor
    polyline_arrow(
        ax,
        [(0.035, 0.578), (0.012, 0.578), (0.012, 0.352), (0.138, 0.352), (0.138, 0.298)],
        color="#0F766E",
    )
    polyline_arrow(
        ax,
        [(0.370, 0.532), (0.370, 0.506), (0.500, 0.506), (0.500, 0.352), (0.175, 0.352), (0.175, 0.298)],
        color="#0F766E",
    )
    arrow(ax, (0.240, 0.254), (0.258, 0.254), color="#7C3AED")

    # Metadata Quarantine -> Tier 5 via dedicated right-margin bus (x=0.955) — ZERO overlap!
    polyline_arrow(
        ax,
        [(0.945, 0.860), (0.968, 0.860), (0.968, 0.352), (0.804, 0.352), (0.804, 0.298)],
        color="#D97706",
        label="Quarantined\nMetadata",
        label_pos=(0.968, 0.600),
    )
    polyline_arrow(
        ax,
        [(0.804, 0.352), (0.583, 0.352), (0.583, 0.298)],
        color="#D97706",
    )
    polyline_arrow(
        ax,
        [(0.583, 0.352), (0.360, 0.352), (0.360, 0.298)],
        color="#D97706",
    )

    # =========================================================================
    # TIER 6: Six-Page Modern Dark SOC UI (y: 0.020 .. 0.168)
    # =========================================================================
    draw_tier_bg(
        ax, 0.02, 0.020, 0.90, 0.148,
        "Tier 6: Six-Page Modern Dark SOC Presentation Layer (dashboard/views/*.py — Human Decision Support Only)",
        bg="#0F172A", border="#334155", label_color="#38BDF8",
    )
    pages = [
        ("1. Security Overview", "5 KPIs + Charts + Readiness"),
        ("2. Traffic Analysis", "CSV Upload + Dual Inference"),
        ("3. AI Explainability", "SHAP + Rules + IF Path Dev."),
        ("4. Network Intelligence", "SourceTracker + Sankey"),
        ("5. Security Alerts", "Queue + Status + Audit CSV"),
        ("6. Model Performance", "DT vs RF + Base IF vs H9"),
    ]
    pw = 0.138
    gap = 0.008
    start_x = 0.032
    for idx, (ptitle, psub) in enumerate(pages):
        px = start_x + idx * (pw + gap)
        draw_box(
            ax, px, 0.072, pw, 0.062,
            ptitle, psub,
            facecolor="#1E293B", edgecolor="#14B8A6",
            title_color="#F8FAFC", subtitle_color="#94A3B8",
            title_size=8.0, sub_size=6.8,
        )
    draw_box(
        ax, 0.20, 0.030, 0.54, 0.029,
        "Collapsible Drawer: Technical Settings & Documentation (76 Features, Formulas, Scope & Versions)",
        facecolor="#1E293B", edgecolor="#38BDF8", title_color="#E2E8F0", title_size=7.6,
    )

    # Tier 5 -> Tier 6 crisp short drops
    arrow(ax, (0.101, 0.210), (0.101, 0.134), color="#0D9488")
    arrow(ax, (0.215, 0.210), (0.247, 0.134), color="#0D9488")
    arrow(ax, (0.360, 0.210), (0.685, 0.134), color="#7C3AED")
    arrow(ax, (0.583, 0.210), (0.540, 0.134), color="#0D9488")
    arrow(ax, (0.804, 0.210), (0.555, 0.134), color="#0D9488")

    # Tier 4 XAI -> Page 3 & Offline Benchmarks -> Page 6 routed cleanly outside boxes
    polyline_arrow(
        ax,
        [(0.715, 0.380), (0.715, 0.358), (0.935, 0.358), (0.935, 0.178), (0.393, 0.178), (0.393, 0.134)],
        color="#2563EB",
    )
    polyline_arrow(
        ax,
        [(0.475, 0.420), (0.498, 0.420), (0.498, 0.174), (0.831, 0.174), (0.831, 0.134)],
        color="#64748B",
        style="--",
    )

    fig.savefig(OUT_PATH, dpi=250, facecolor="#FFFFFF", bbox_inches="tight")
    plt.close(fig)
    print(f"Saved: {OUT_PATH}")


if __name__ == "__main__":
    main()
