"""Logical Network Topology and Attack Source Mapping Module for XAI-NIDS.

This module provides:
- Logical network flow topology modeling: Source IP (with scope) -> Destination IP -> Destination Port.
- Interactive Plotly Sankey diagram with intelligent node aggregation to avoid browser overload.
- Port concentration analysis and stacked threat distribution visualizations.
- Source-to-destination connection details table with multi-criteria filtering.
- Network summary KPIs (Private, Public, Unique Targets, Excluded missing metadata).
- Strict geographic policy compliance: private LANs and public IPs are never assigned fictitious coordinates.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
import pandas as pd
import plotly.graph_objects as go

from dashboard.source_analysis import classify_ip_address, is_valid_ip_format

# -----------------------------------------------------------------------------
# Constants & IANA Well-Known Ports Registry
# -----------------------------------------------------------------------------
WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

DEFAULT_MAX_SANKEY_SOURCES: int = 12
DEFAULT_MAX_SANKEY_DESTINATIONS: int = 8
DEFAULT_MAX_SANKEY_PORTS: int = 8

TOPOLOGY_TABLE_COLUMNS: list[str] = [
    "Source IP",
    "IP Scope",
    "Destination IP",
    "Destination Port",
    "Port Service",
    "Observed Flows",
    "Attack Flows",
    "Attack Categories",
    "Avg Risk Score",
    "Max Risk Score",
    "Highest Severity",
]


def format_port_label(port_val: Any) -> tuple[str, str]:
    """Format destination port into a readable label and service name without inventing fake services.

    Returns
    -------
    tuple[str, str]
        (full_label, service_name) e.g. ("Port 80 (HTTP)", "HTTP") or ("Port 54590", "Unknown/Dynamic")
    """
    try:
        port_num = int(float(port_val))
        if port_num in WELL_KNOWN_PORTS:
            service = WELL_KNOWN_PORTS[port_num]
            return f"Port {port_num} ({service})", service
        else:
            return f"Port {port_num}", "Dynamic/Unassigned"
    except (ValueError, TypeError):
        return "Port Unknown", "Unknown"


def compute_network_summary_kpis(df: pd.DataFrame) -> dict[str, Any]:
    """Compute high-level network boundary and source metrics.

    Parameters
    ----------
    df : pd.DataFrame
        Flows DataFrame, optionally containing 'Source IP', 'Destination IP', 'Destination Port'.

    Returns
    -------
    dict[str, Any]
        Dictionary with source counts, scope breakdowns, target counts, and excluded flow counts.
    """
    total_flows = len(df)
    if total_flows == 0:
        return {
            "total_flows": 0,
            "total_unique_sources": 0,
            "private_sources": 0,
            "public_sources": 0,
            "unique_destinations": 0,
            "unique_ports": 0,
            "excluded_missing_flows": 0,
            "valid_flows": 0,
        }

    has_src_ip = "Source IP" in df.columns
    has_dst_ip = "Destination IP" in df.columns
    has_dst_port = "Destination Port" in df.columns

    if not has_src_ip:
        return {
            "total_flows": total_flows,
            "total_unique_sources": 0,
            "private_sources": 0,
            "public_sources": 0,
            "unique_destinations": df["Destination IP"].nunique() if has_dst_ip else 0,
            "unique_ports": df["Destination Port"].nunique() if has_dst_port else 0,
            "excluded_missing_flows": total_flows,
            "valid_flows": 0,
        }

    # Partition valid vs missing/invalid source IPs
    valid_src_mask = df["Source IP"].apply(is_valid_ip_format)
    excluded_missing_flows = int((~valid_src_mask).sum())
    valid_df = df[valid_src_mask]

    if valid_df.empty:
        return {
            "total_flows": total_flows,
            "total_unique_sources": 0,
            "private_sources": 0,
            "public_sources": 0,
            "unique_destinations": 0,
            "unique_ports": 0,
            "excluded_missing_flows": excluded_missing_flows,
            "valid_flows": 0,
        }

    unique_sources = valid_df["Source IP"].astype(str).str.strip().unique()
    total_unique_sources = len(unique_sources)

    private_count = 0
    public_count = 0

    for s_ip in unique_sources:
        info = classify_ip_address(s_ip)
        if info["is_valid"]:
            if info["is_private"]:
                private_count += 1
            else:
                public_count += 1

    unique_destinations = valid_df["Destination IP"].dropna().nunique() if has_dst_ip else 0
    unique_ports = valid_df["Destination Port"].dropna().nunique() if has_dst_port else 0

    return {
        "total_flows": total_flows,
        "total_unique_sources": total_unique_sources,
        "private_sources": private_count,
        "public_sources": public_count,
        "unique_destinations": unique_destinations,
        "unique_ports": unique_ports,
        "excluded_missing_flows": excluded_missing_flows,
        "valid_flows": len(valid_df),
    }


def build_sankey_topology_data(
    df: pd.DataFrame,
    max_sources: int = DEFAULT_MAX_SANKEY_SOURCES,
    max_destinations: int = DEFAULT_MAX_SANKEY_DESTINATIONS,
    max_ports: int = DEFAULT_MAX_SANKEY_PORTS,
) -> dict[str, Any]:
    """Construct multi-stage Sankey topology nodes and links from observed flows.

    Stages:
    Stage 1: Source IP (annotated with Scope: Private LAN, Public WAN, etc.)
    Stage 2: Destination IP (Target Host)
    Stage 3: Destination Port (Service / Port)

    Parameters
    ----------
    df : pd.DataFrame
        Inference flows DataFrame.
    max_sources : int, default=12
        Maximum distinct sources before aggregating into 'Other Sources'.
    max_destinations : int, default=8
        Maximum distinct targets before aggregating into 'Other Targets'.
    max_ports : int, default=8
        Maximum distinct ports before aggregating into 'Other Ports'.

    Returns
    -------
    dict[str, Any]
        Dictionary with 'labels', 'node_colors', 'sources', 'targets', 'values', 'link_colors'.
    """
    if df.empty or "Source IP" not in df.columns:
        return {"labels": [], "node_colors": [], "sources": [], "targets": [], "values": [], "link_colors": []}

    valid_mask = df["Source IP"].apply(is_valid_ip_format)
    working_df = df[valid_mask].copy()
    if working_df.empty:
        return {"labels": [], "node_colors": [], "sources": [], "targets": [], "values": [], "link_colors": []}

    # Ensure Destination IP and Port columns exist
    if "Destination IP" not in working_df.columns:
        working_df["Destination IP"] = "Target Host (Unspecified)"
    else:
        working_df["Destination IP"] = working_df["Destination IP"].fillna("Target Unknown").astype(str).str.strip()

    if "Destination Port" not in working_df.columns:
        working_df["_port_label"] = "Port Unspecified"
    else:
        working_df["_port_label"] = working_df["Destination Port"].apply(lambda p: format_port_label(p)[0])

    # 1. Determine Top Sources
    src_counts = working_df["Source IP"].astype(str).str.strip().value_counts()
    top_src_set = set(src_counts.head(max_sources).index)
    other_src_count = len(src_counts) - len(top_src_set)

    # 2. Determine Top Destinations
    dst_counts = working_df["Destination IP"].value_counts()
    top_dst_set = set(dst_counts.head(max_destinations).index)
    other_dst_count = len(dst_counts) - len(top_dst_set)

    # 3. Determine Top Ports
    port_counts = working_df["_port_label"].value_counts()
    top_port_set = set(port_counts.head(max_ports).index)
    other_port_count = len(port_counts) - len(top_port_set)

    # Assign aggregated mapping
    def map_src(s: str) -> str:
        s_clean = str(s).strip()
        if s_clean in top_src_set:
            info = classify_ip_address(s_clean)
            return f"{s_clean} [{info['scope'].split('(')[0].strip()}]"
        return f"Other Sources ({other_src_count} IPs)"

    def map_dst(d: str) -> str:
        d_clean = str(d).strip()
        if d_clean in top_dst_set:
            return d_clean
        return f"Other Targets ({other_dst_count} IPs)"

    def map_port(p: str) -> str:
        if p in top_port_set:
            return p
        return f"Other Ports ({other_port_count} Ports)"

    working_df["_sankey_src"] = working_df["Source IP"].apply(map_src)
    working_df["_sankey_dst"] = working_df["Destination IP"].apply(map_dst)
    working_df["_sankey_port"] = working_df["_port_label"].apply(map_port)

    # Check attack status for link coloring
    has_pred = "Supervised Prediction" in working_df.columns
    if has_pred:
        working_df["_is_attack"] = working_df["Supervised Prediction"] != "Normal"
    else:
        working_df["_is_attack"] = False

    # Extract unique node lists per stage
    src_nodes = sorted(working_df["_sankey_src"].unique())
    # Ensure "Other Sources" appears at the bottom
    if any("Other Sources" in s for s in src_nodes):
        other_node = [s for s in src_nodes if "Other Sources" in s][0]
        src_nodes.remove(other_node)
        src_nodes.append(other_node)

    dst_nodes = sorted(working_df["_sankey_dst"].unique())
    if any("Other Targets" in d for d in dst_nodes):
        other_dst_node = [d for d in dst_nodes if "Other Targets" in d][0]
        dst_nodes.remove(other_dst_node)
        dst_nodes.append(other_dst_node)

    port_nodes = sorted(working_df["_sankey_port"].unique())
    if any("Other Ports" in p for p in port_nodes):
        other_p_node = [p for p in port_nodes if "Other Ports" in p][0]
        port_nodes.remove(other_p_node)
        port_nodes.append(other_p_node)

    all_labels = src_nodes + dst_nodes + port_nodes
    node_index_map = {name: idx for idx, name in enumerate(all_labels)}

    # Assign node colors
    node_colors: list[str] = []
    for label in all_labels:
        if "Other" in label:
            node_colors.append("#94A3B8")  # Slate gray for aggregated nodes
        elif label in src_nodes:
            if "Public" in label:
                node_colors.append("#EA580C")  # Orange for Public WAN
            elif "Loopback" in label:
                node_colors.append("#10B981")  # Green for Local loopback
            else:
                node_colors.append("#3B82F6")  # Blue for Private LAN
        elif label in dst_nodes:
            node_colors.append("#8B5CF6")      # Purple for Target Destination Hosts
        else:
            node_colors.append("#0D9488")      # Teal for Destination Ports

    sankey_sources: list[int] = []
    sankey_targets: list[int] = []
    sankey_values: list[int] = []
    link_colors: list[str] = []

    # Stage 1 -> Stage 2 (Source -> Destination)
    src_dst_flows = (
        working_df.groupby(["_sankey_src", "_sankey_dst", "_is_attack"])
        .size()
        .reset_index(name="count")
    )
    for _, row in src_dst_flows.iterrows():
        sankey_sources.append(node_index_map[row["_sankey_src"]])
        sankey_targets.append(node_index_map[row["_sankey_dst"]])
        sankey_values.append(int(row["count"]))
        if row["_is_attack"]:
            link_colors.append("rgba(239, 68, 68, 0.45)")  # Semi-transparent red for attacks
        else:
            link_colors.append("rgba(59, 130, 246, 0.30)")  # Semi-transparent blue for benign

    # Stage 2 -> Stage 3 (Destination -> Port)
    dst_port_flows = (
        working_df.groupby(["_sankey_dst", "_sankey_port", "_is_attack"])
        .size()
        .reset_index(name="count")
    )
    for _, row in dst_port_flows.iterrows():
        sankey_sources.append(node_index_map[row["_sankey_dst"]])
        sankey_targets.append(node_index_map[row["_sankey_port"]])
        sankey_values.append(int(row["count"]))
        if row["_is_attack"]:
            link_colors.append("rgba(239, 68, 68, 0.40)")
        else:
            link_colors.append("rgba(13, 148, 136, 0.28)")

    return {
        "labels": all_labels,
        "node_colors": node_colors,
        "sources": sankey_sources,
        "targets": sankey_targets,
        "values": sankey_values,
        "link_colors": link_colors,
        "source_count": len(src_nodes),
        "target_count": len(dst_nodes),
        "port_count": len(port_nodes),
    }


def render_sankey_topology_figure(sankey_data: dict[str, Any]) -> go.Figure | None:
    """Render interactive Plotly Sankey figure representing network flow topology."""
    if not sankey_data or not sankey_data.get("labels"):
        return None

    fig = go.Figure(
        data=[
            go.Sankey(
                arrangement="snap",
                node=dict(
                    pad=16,
                    thickness=20,
                    line=dict(color="#334155", width=0.8),
                    label=sankey_data["labels"],
                    color=sankey_data["node_colors"],
                    hovertemplate="<b>%{label}</b><br>Total Connected Flows: %{value:,}<extra></extra>",
                ),
                link=dict(
                    source=sankey_data["sources"],
                    target=sankey_data["targets"],
                    value=sankey_data["values"],
                    color=sankey_data["link_colors"],
                    hovertemplate="%{source.label} → %{target.label}<br>Observed Flows: %{value:,}<extra></extra>",
                ),
            )
        ]
    )

    fig.update_layout(
        title_text="Observed Logical Flow Paths: Source IP & Scope → Destination Host → Target Port",
        title_font_size=13,
        title_font_color="#F1F5F9",
        font=dict(size=11, family="sans-serif", color="#F1F5F9"),
        paper_bgcolor="#172033",
        plot_bgcolor="#0B1120",
        height=480,
        margin=dict(l=15, r=15, t=44, b=15),
    )

    return fig


def build_port_concentration_data(df: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    """Aggregate flow and threat statistics by Destination Port.

    Parameters
    ----------
    df : pd.DataFrame
        Flows DataFrame.
    top_n : int, default=10
        Top N ports to return.

    Returns
    -------
    pd.DataFrame
        DataFrame with port concentration statistics.
    """
    if df.empty or "Destination Port" not in df.columns:
        return pd.DataFrame(columns=[
            "Destination Port",
            "Port Label",
            "Service Name",
            "Total Flows",
            "Attack Flows",
            "Anomaly Flows",
            "Benign Flows",
            "Malicious %",
            "Primary Threat",
            "Max Risk Score",
            "Targeted Hosts",
        ])

    working_df = df.copy()
    has_pred = "Supervised Prediction" in working_df.columns
    has_anom = "Anomaly Flag" in working_df.columns
    has_risk = "Risk Score" in working_df.columns
    has_dst_ip = "Destination IP" in working_df.columns

    records = []
    # Parse port safely to integers
    valid_ports = pd.to_numeric(working_df["Destination Port"], errors="coerce").dropna().astype(int)
    working_df["_port_int"] = valid_ports

    grouped = working_df.dropna(subset=["_port_int"]).groupby("_port_int", sort=False)

    for port_num, group in grouped:
        total = len(group)
        label, service = format_port_label(port_num)

        if has_pred:
            attack_mask = group["Supervised Prediction"] != "Normal"
            attack_flows = int(attack_mask.sum())
            if attack_flows > 0:
                primary_threat = group.loc[attack_mask, "Supervised Prediction"].mode().iloc[0]
            else:
                primary_threat = "None (Benign)"
        else:
            attack_flows = 0
            primary_threat = "Unclassified"

        anomaly_flows = int((group["Anomaly Flag"] == "Anomaly").sum()) if has_anom else 0
        benign_flows = total - attack_flows
        malicious_pct = round((attack_flows / total) * 100.0, 1) if total > 0 else 0.0

        max_risk = float(group["Risk Score"].max()) if has_risk and not group["Risk Score"].dropna().empty else 0.0
        targeted_hosts = int(group["Destination IP"].dropna().nunique()) if has_dst_ip else 1

        records.append({
            "Destination Port": port_num,
            "Port Label": label,
            "Service Name": service,
            "Total Flows": total,
            "Attack Flows": attack_flows,
            "Anomaly Flows": anomaly_flows,
            "Benign Flows": benign_flows,
            "Malicious %": f"{malicious_pct:.1f}%",
            "Primary Threat": primary_threat,
            "Max Risk Score": round(max_risk, 1),
            "Targeted Hosts": targeted_hosts,
        })

    if not records:
        return pd.DataFrame()

    port_df = pd.DataFrame(records).sort_values("Total Flows", ascending=False).head(top_n)
    return port_df


def render_port_concentration_figure(port_df: pd.DataFrame) -> go.Figure | None:
    """Render interactive stacked bar chart showing attack vs benign flows per port."""
    if port_df.empty:
        return None

    df = port_df.sort_values("Total Flows", ascending=True)

    fig = go.Figure()

    # Attack flows (Red)
    fig.add_trace(
        go.Bar(
            y=df["Port Label"],
            x=df["Attack Flows"],
            name="Confirmed Attack Flows",
            orientation="h",
            marker=dict(color="#DC2626", line=dict(color="#991B1B", width=0.5)),
            hovertemplate="<b>%{y}</b><br>Attack Flows: %{x:,}<extra></extra>",
        )
    )

    # Benign flows (Blue)
    fig.add_trace(
        go.Bar(
            y=df["Port Label"],
            x=df["Benign Flows"],
            name="Benign Traffic Flows",
            orientation="h",
            marker=dict(color="#3B82F6", line=dict(color="#1D4ED8", width=0.5)),
            hovertemplate="<b>%{y}</b><br>Benign Flows: %{x:,}<extra></extra>",
        )
    )

    fig.update_layout(
        barmode="stack",
        title_text="Targeted Destination Port Concentration (Attack vs. Benign Traffic)",
        title_font_size=13,
        title_font_color="#F1F5F9",
        xaxis_title="Observed Flow Count",
        yaxis_title="Target Port & Service",
        font=dict(size=11, family="sans-serif", color="#F1F5F9"),
        paper_bgcolor="#172033",
        plot_bgcolor="#0B1120",
        xaxis=dict(gridcolor="#1E293B", color="#94A3B8"),
        yaxis=dict(gridcolor="#1E293B", color="#F1F5F9"),
        height=380,
        margin=dict(l=15, r=15, t=44, b=15),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            bgcolor="rgba(30, 41, 59, 0.85)",
            bordercolor="#334155",
            borderwidth=1,
            font=dict(color="#F1F5F9"),
        ),
    )

    return fig


def build_source_destination_details_table(
    df: pd.DataFrame,
    filter_scope: str | None = None,
    filter_category: str | None = None,
    filter_severity: str | None = None,
) -> pd.DataFrame:
    """Construct granular connection details table grouped by (Source IP, Destination IP, Port).

    Parameters
    ----------
    df : pd.DataFrame
        Flows DataFrame.
    filter_scope : str, optional
        Network scope filter.
    filter_category : str, optional
        Attack category filter.
    filter_severity : str, optional
        Severity filter.

    Returns
    -------
    pd.DataFrame
        Filtered presentation table.
    """
    if df.empty or "Source IP" not in df.columns:
        return pd.DataFrame(columns=TOPOLOGY_TABLE_COLUMNS)

    valid_mask = df["Source IP"].apply(is_valid_ip_format)
    working_df = df[valid_mask].copy()
    if working_df.empty:
        return pd.DataFrame(columns=TOPOLOGY_TABLE_COLUMNS)

    has_dst_ip = "Destination IP" in working_df.columns
    has_dst_port = "Destination Port" in working_df.columns
    has_pred = "Supervised Prediction" in working_df.columns
    has_risk = "Risk Score" in working_df.columns
    has_sev = "Severity" in working_df.columns

    if not has_dst_ip:
        working_df["Destination IP"] = "Unspecified"
    if not has_dst_port:
        working_df["Destination Port"] = "Unspecified"

    group_cols = ["Source IP", "Destination IP", "Destination Port"]
    records = []

    grouped = working_df.groupby(group_cols, sort=False)

    for (s_ip, d_ip, d_port), group in grouped:
        total = len(group)
        ip_info = classify_ip_address(str(s_ip))
        scope = ip_info["scope"]
        label, service = format_port_label(d_port)

        if has_pred:
            attack_mask = group["Supervised Prediction"] != "Normal"
            attack_count = int(attack_mask.sum())
            if attack_count > 0:
                cat_counts = dict(group.loc[attack_mask, "Supervised Prediction"].value_counts())
                cat_str = ", ".join([f"{k} ({v})" for k, v in cat_counts.items()])
            else:
                cat_str = "None (Benign)"
        else:
            attack_count = 0
            cat_str = "Unclassified"

        scores = group["Risk Score"].dropna().to_numpy() if has_risk else np.array([])
        avg_risk = round(float(np.mean(scores)), 1) if len(scores) > 0 else 0.0
        max_risk = round(float(np.max(scores)), 1) if len(scores) > 0 else 0.0

        highest_sev = "Informational"
        if has_sev:
            sev_hierarchy = ["Critical", "High", "Medium", "Low", "Informational"]
            present_sevs = set(group["Severity"].dropna().unique())
            for h in sev_hierarchy:
                if h in present_sevs:
                    highest_sev = h
                    break

        records.append({
            "Source IP": str(s_ip).strip(),
            "IP Scope": scope,
            "Destination IP": str(d_ip).strip(),
            "Destination Port": str(d_port).strip(),
            "Port Service": service,
            "Observed Flows": total,
            "Attack Flows": attack_count,
            "Attack Categories": cat_str,
            "Avg Risk Score": avg_risk,
            "Max Risk Score": max_risk,
            "Highest Severity": highest_sev,
        })

    if not records:
        return pd.DataFrame(columns=TOPOLOGY_TABLE_COLUMNS)

    res_df = pd.DataFrame(records).sort_values(
        by=["Attack Flows", "Max Risk Score", "Observed Flows"],
        ascending=[False, False, False],
    )

    # Apply Filters
    if filter_scope and filter_scope != "All":
        res_df = res_df[res_df["IP Scope"].str.contains(filter_scope, regex=False)]

    if filter_category and filter_category != "All":
        res_df = res_df[res_df["Attack Categories"].str.contains(filter_category, regex=False)]

    if filter_severity and filter_severity != "All":
        res_df = res_df[res_df["Highest Severity"] == filter_severity]

    return res_df
