"""Modern Dark SOC Design System and Reusable UI Components for XAI-NIDS."""

from __future__ import annotations

import html
from typing import Any, Iterable

import matplotlib.pyplot as plt
import plotly.graph_objects as go
import streamlit as st

# -----------------------------------------------------------------------------
# Dark SOC Color Palette
# -----------------------------------------------------------------------------
BG_MAIN = "#0B1120"
BG_SIDEBAR = "#111827"
BG_CARD = "#172033"
BG_SURFACE = "#1E293B"
ACCENT_PRIMARY = "#14B8A6"
ACCENT_SECONDARY = "#38BDF8"
TEXT_PRIMARY = "#F1F5F9"
TEXT_SECONDARY = "#94A3B8"
BORDER_COLOR = "#334155"

SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#EF4444",       # Red
    "High": "#F97316",           # Orange
    "Medium": "#EAB308",         # Yellow
    "Low": "#3B82F6",            # Blue
    "Informational": "#64748B",  # Grey
}

SEVERITY_BG_TINTS: dict[str, str] = {
    "Critical": "rgba(239, 68, 68, 0.14)",
    "High": "rgba(249, 115, 22, 0.14)",
    "Medium": "rgba(234, 179, 8, 0.14)",
    "Low": "rgba(59, 130, 246, 0.14)",
    "Informational": "rgba(100, 116, 139, 0.16)",
}

STATUS_STYLES: dict[str, tuple[str, str, str]] = {
    "ok": ("rgba(20, 184, 166, 0.14)", "#2DD4BF", "rgba(20, 184, 166, 0.35)"),
    "err": ("rgba(239, 68, 68, 0.14)", "#F87171", "rgba(239, 68, 68, 0.35)"),
    "warn": ("rgba(249, 115, 22, 0.14)", "#FB923C", "rgba(249, 115, 22, 0.35)"),
    "info": ("rgba(56, 189, 248, 0.14)", "#38BDF8", "rgba(56, 189, 248, 0.35)"),
    "experimental": ("rgba(234, 179, 8, 0.14)", "#FACC15", "rgba(234, 179, 8, 0.35)"),
    "neutral": ("rgba(100, 116, 139, 0.16)", "#94A3B8", "rgba(100, 116, 139, 0.35)"),
}


def inject_soc_theme() -> None:
    """Inject consistent Modern Dark SOC stylesheet into the Streamlit page."""
    st.markdown(
        f"""
        <style>
            /* Base App & Container */
            .stApp {{
                background-color: {BG_MAIN};
                color: {TEXT_PRIMARY};
            }}
            .block-container {{
                padding-top: 1.4rem;
                padding-bottom: 2.2rem;
                padding-left: 2rem;
                padding-right: 2rem;
                max-width: 1440px;
            }}

            /* Sidebar */
            section[data-testid="stSidebar"] {{
                background-color: {BG_SIDEBAR};
                border-right: 1px solid {BORDER_COLOR};
            }}
            section[data-testid="stSidebar"] .block-container {{
                padding-top: 1.2rem;
                padding-left: 1rem;
                padding-right: 1rem;
            }}

            /* Sidebar Brand */
            .soc-brand {{
                padding-bottom: 0.75rem;
                border-bottom: 1px solid {BORDER_COLOR};
                margin-bottom: 0.75rem;
            }}
            .soc-brand-title {{
                font-size: 1.35rem;
                font-weight: 700;
                letter-spacing: 0.04em;
                color: {TEXT_PRIMARY};
                margin: 0;
                line-height: 1.2;
            }}
            .soc-brand-accent {{
                color: {ACCENT_PRIMARY};
            }}
            .soc-brand-sub {{
                font-size: 0.78rem;
                color: {TEXT_SECONDARY};
                margin-top: 0.25rem;
                line-height: 1.35;
            }}

            /* Compact Application & Page Header */
            .soc-page-header {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-left: 3px solid {ACCENT_PRIMARY};
                border-radius: 8px;
                padding: 1rem 1.25rem;
                margin-bottom: 1.25rem;
            }}
            .soc-header-top {{
                display: flex;
                align-items: center;
                justify-content: space-between;
                flex-wrap: wrap;
                gap: 0.5rem;
                margin-bottom: 0.3rem;
            }}
            .soc-app-kicker {{
                font-size: 0.74rem;
                font-weight: 600;
                letter-spacing: 0.06em;
                text-transform: uppercase;
                color: {ACCENT_PRIMARY};
            }}
            .soc-page-title {{
                font-size: 1.45rem;
                font-weight: 700;
                color: {TEXT_PRIMARY};
                margin: 0;
                line-height: 1.25;
            }}
            .soc-page-desc {{
                font-size: 0.9rem;
                color: {TEXT_SECONDARY};
                margin: 0.25rem 0 0 0;
                line-height: 1.45;
            }}

            /* Section Headings */
            .soc-section-heading {{
                margin-top: 1.1rem;
                margin-bottom: 0.65rem;
                padding-bottom: 0.35rem;
                border-bottom: 1px solid {BORDER_COLOR};
            }}
            .soc-section-title {{
                font-size: 1.05rem;
                font-weight: 600;
                color: {TEXT_PRIMARY};
                margin: 0;
            }}
            .soc-section-desc {{
                font-size: 0.83rem;
                color: {TEXT_SECONDARY};
                margin-top: 0.18rem;
            }}

            /* Rectangular Metric Cards Grid */
            .soc-kpi-grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
                gap: 0.75rem;
                margin-bottom: 1rem;
            }}
            .soc-kpi-card {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-radius: 8px;
                padding: 0.85rem 1rem;
                min-width: 0;
            }}
            .soc-kpi-label {{
                font-size: 0.76rem;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.04em;
                color: {TEXT_SECONDARY};
                margin-bottom: 0.35rem;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }}
            .soc-kpi-value {{
                font-size: 1.45rem;
                font-weight: 700;
                color: {TEXT_PRIMARY};
                line-height: 1.2;
                word-break: break-word;
            }}
            .soc-kpi-sub {{
                font-size: 0.78rem;
                color: {TEXT_SECONDARY};
                margin-top: 0.3rem;
                line-height: 1.3;
            }}

            /* Surface Panels & Empty States */
            .soc-panel {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-radius: 8px;
                padding: 1rem 1.15rem;
                margin-bottom: 0.9rem;
            }}
            .soc-surface {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER_COLOR};
                border-radius: 6px;
                padding: 0.8rem 1rem;
                margin-bottom: 0.75rem;
            }}
            .soc-empty-state {{
                background-color: {BG_CARD};
                border: 1px dashed {BORDER_COLOR};
                border-radius: 8px;
                padding: 1.35rem 1.25rem;
                margin: 0.75rem 0 1rem 0;
            }}
            .soc-empty-title {{
                font-size: 1rem;
                font-weight: 600;
                color: {TEXT_PRIMARY};
                margin-bottom: 0.35rem;
            }}
            .soc-empty-msg {{
                font-size: 0.88rem;
                color: {TEXT_SECONDARY};
                line-height: 1.45;
            }}

            /* Badges */
            .soc-badge {{
                display: inline-block;
                padding: 0.16rem 0.55rem;
                border-radius: 4px;
                font-size: 0.74rem;
                font-weight: 600;
                letter-spacing: 0.02em;
                vertical-align: middle;
            }}

            /* Sidebar Telemetry Box */
            .soc-sidebar-box {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-radius: 6px;
                padding: 0.65rem 0.75rem;
                margin-bottom: 0.65rem;
                font-size: 0.81rem;
                color: {TEXT_SECONDARY};
            }}
            .soc-sidebar-box-title {{
                font-size: 0.74rem;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.04em;
                color: {TEXT_PRIMARY};
                margin-bottom: 0.35rem;
            }}
            .soc-sidebar-row {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 0.15rem 0;
                gap: 0.4rem;
            }}

            /* Streamlit Native Widget Polishing */
            div[data-testid="stMetric"] {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-radius: 8px;
                padding: 0.75rem 0.9rem;
            }}
            div[data-testid="stMetricLabel"] p {{
                color: {TEXT_SECONDARY};
                font-size: 0.8rem;
                font-weight: 600;
            }}
            div[data-testid="stMetricValue"] {{
                color: {TEXT_PRIMARY};
                font-size: 1.35rem;
            }}
            div[data-testid="stExpander"] {{
                background-color: {BG_CARD};
                border: 1px solid {BORDER_COLOR};
                border-radius: 8px;
            }}
            div[data-testid="stTabs"] button[role="tab"] {{
                color: {TEXT_SECONDARY};
                font-weight: 600;
                font-size: 0.88rem;
            }}
            div[data-testid="stTabs"] button[role="tab"][aria-selected="true"] {{
                color: {ACCENT_PRIMARY};
                border-bottom-color: {ACCENT_PRIMARY};
            }}
            .stDataFrame {{
                border: 1px solid {BORDER_COLOR};
                border-radius: 6px;
            }}
            code {{
                color: {ACCENT_SECONDARY};
                background-color: {BG_SURFACE};
            }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def status_badge_html(label: str, variant: str = "info") -> str:
    """Return HTML span for a clean status pill badge."""
    bg, fg, border = STATUS_STYLES.get(variant, STATUS_STYLES["info"])
    safe_label = html.escape(str(label))
    return (
        f"<span class='soc-badge' style='background:{bg};color:{fg};"
        f"border:1px solid {border};'>{safe_label}</span>"
    )


def severity_badge_html(severity: str) -> str:
    """Return HTML span styled with the canonical SOC severity color."""
    sev = str(severity).strip()
    fg = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["Informational"])
    bg = SEVERITY_BG_TINTS.get(sev, SEVERITY_BG_TINTS["Informational"])
    safe_sev = html.escape(sev)
    return (
        f"<span class='soc-badge' style='background:{bg};color:{fg};"
        f"border:1px solid {fg}55;'>{safe_sev}</span>"
    )


def render_app_header(
    page_title: str,
    page_description: str,
    badge_text: str | None = None,
    badge_variant: str = "info",
) -> None:
    """Render the compact application and page header."""
    badge_html = status_badge_html(badge_text, badge_variant) if badge_text else ""
    safe_title = html.escape(page_title)
    safe_desc = html.escape(page_description)
    st.markdown(
        f"""
        <div class="soc-page-header">
            <div class="soc-header-top">
                <span class="soc-app-kicker">XAI-NIDS &middot; Explainable AI-Based Network Intrusion Detection System</span>
                {badge_html}
            </div>
            <h1 class="soc-page-title">{safe_title}</h1>
            <p class="soc-page-desc">{safe_desc}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_heading(title: str, description: str | None = None) -> None:
    """Render a consistent section heading with optional muted description."""
    safe_title = html.escape(title)
    desc_html = (
        f"<div class='soc-section-desc'>{html.escape(description)}</div>"
        if description
        else ""
    )
    st.markdown(
        f"""
        <div class="soc-section-heading">
            <div class="soc-section-title">{safe_title}</div>
            {desc_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_cards(cards: Iterable[dict[str, Any]]) -> None:
    """Render responsive rectangular KPI metric cards.

    Each card dict supports:
    - label (str)
    - value (str)
    - subtext (str, optional)
    - accent (str hex color, optional)
    - severity (str severity key, optional)
    """
    items = []
    for card in cards:
        label = html.escape(str(card.get("label", "")))
        value = html.escape(str(card.get("value", "")))
        subtext = card.get("subtext")
        sev = card.get("severity")
        accent = card.get("accent") or (SEVERITY_COLORS.get(sev) if sev else None)

        border_top = f"border-top: 2px solid {accent};" if accent else ""
        value_style = f"color: {accent};" if sev and accent else ""
        sub_html = (
            f"<div class='soc-kpi-sub'>{html.escape(str(subtext))}</div>"
            if subtext
            else ""
        )
        items.append(
            f"<div class='soc-kpi-card' style='{border_top}'>"
            f"<div class='soc-kpi-label'>{label}</div>"
            f"<div class='soc-kpi-value' style='{value_style}'>{value}</div>"
            f"{sub_html}"
            f"</div>"
        )

    st.markdown(
        f"<div class='soc-kpi-grid'>{''.join(items)}</div>",
        unsafe_allow_html=True,
    )


def render_empty_state(title: str, message: str) -> None:
    """Render a restrained empty-state panel without decorative clutter."""
    st.markdown(
        f"""
        <div class="soc-empty-state">
            <div class="soc-empty-title">{html.escape(title)}</div>
            <div class="soc-empty-msg">{html.escape(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_dark_matplotlib(
    fig: plt.Figure,
    axes: Any,
    grid_axis: str | None = "y",
) -> plt.Figure:
    """Apply consistent Dark SOC styling to Matplotlib figures."""
    fig.patch.set_facecolor(BG_CARD)
    ax_list = axes if isinstance(axes, (list, tuple)) else [axes]
    for ax in ax_list:
        ax.set_facecolor(BG_MAIN)
        ax.tick_params(colors=TEXT_SECONDARY, labelsize=8.5)
        ax.xaxis.label.set_color(TEXT_PRIMARY)
        ax.yaxis.label.set_color(TEXT_PRIMARY)
        ax.title.set_color(TEXT_PRIMARY)
        for spine in ax.spines.values():
            spine.set_color(BORDER_COLOR)
        if grid_axis:
            ax.grid(axis=grid_axis, linestyle=":", alpha=0.35, color="#475569")
        legend = ax.get_legend()
        if legend is not None:
            frame = legend.get_frame()
            frame.set_facecolor(BG_SURFACE)
            frame.set_edgecolor(BORDER_COLOR)
            for text in legend.get_texts():
                text.set_color(TEXT_PRIMARY)
    return fig


def style_dark_plotly(fig: go.Figure, height: int | None = None) -> go.Figure:
    """Apply consistent Dark SOC styling to Plotly figures."""
    layout_kwargs: dict[str, Any] = {
        "paper_bgcolor": BG_CARD,
        "plot_bgcolor": BG_MAIN,
        "font": {"color": TEXT_PRIMARY, "family": "sans-serif", "size": 11},
        "title_font_color": TEXT_PRIMARY,
        "xaxis": {"gridcolor": "#1E293B", "zerolinecolor": BORDER_COLOR, "color": TEXT_SECONDARY},
        "yaxis": {"gridcolor": "#1E293B", "zerolinecolor": BORDER_COLOR, "color": TEXT_SECONDARY},
        "legend": {
            "bgcolor": "rgba(30, 41, 59, 0.85)",
            "bordercolor": BORDER_COLOR,
            "borderwidth": 1,
            "font": {"color": TEXT_PRIMARY},
        },
    }
    if height is not None:
        layout_kwargs["height"] = height
    fig.update_layout(**layout_kwargs)
    return fig
