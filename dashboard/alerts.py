"""Security alert management and incident history module for XAI-NIDS.

This module provides:
- Structured security alert representation extracted from dual-engine inference and risk scoring.
- In-memory cumulative alert storage across multiple batch uploads during a Streamlit session.
- Safe handling of missing IP addresses, ports, and timestamp metadata.
- Prevention of duplicate alert ingestion across Streamlit reruns.
- Analyst lifecycle triage state tracking: New, Investigating, Confirmed Threat, False Positive.
- Filtering, metrics computation, timeline aggregation, and CSV export.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import re
from typing import Any, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np
import pandas as pd

import warnings

# -----------------------------------------------------------------------------
# Constants & Enums
# -----------------------------------------------------------------------------
ANALYST_STATUSES: tuple[str, ...] = (
    "New",
    "Investigating",
    "Confirmed Threat",
    "False Positive",
)

DEFAULT_ANALYST_STATUS = "New"

ACTIONABLE_SEVERITIES: tuple[str, ...] = (
    "Critical",
    "High",
    "Medium",
    "Low",
)

ALERT_TABLE_COLUMNS: list[str] = [
    "Alert ID",
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Attack Category",
    "Risk Score",
    "Severity",
    "Anomaly Status",
    "Analyst Status",
]


@dataclass
class SecurityAlert:
    """Represents a single security incident alert derived from flow inference."""

    alert_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    attack_category: str
    risk_score: float
    severity: str
    anomaly_status: str
    analyst_status: str = DEFAULT_ANALYST_STATUS
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert alert to dictionary matching standard alert table columns."""
        return {
            "Alert ID": self.alert_id,
            "Timestamp": self.timestamp,
            "Source IP": self.source_ip,
            "Destination IP": self.destination_ip,
            "Attack Category": self.attack_category,
            "Risk Score": self.risk_score,
            "Severity": self.severity,
            "Anomaly Status": self.anomaly_status,
            "Analyst Status": self.analyst_status,
            "Notes": self.notes,
        }


def sanitize_ip(ip_val: Any) -> str:
    """Sanitize and validate an IP address representation, defaulting to 'N/A' if missing."""
    if ip_val is None or pd.isna(ip_val):
        return "N/A"
    s = str(ip_val).strip()
    if not s or s.lower() in ("nan", "none", "null", ""):
        return "N/A"
    return s


def sanitize_timestamp(ts_val: Any) -> str:
    """Sanitize timestamp metadata, falling back to current formatted time if missing."""
    if ts_val is None or pd.isna(ts_val):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    s = str(ts_val).strip()
    if not s or s.lower() in ("nan", "none", "null", ""):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return s


def map_attack_category(dt_pred: str, anomaly_flag: str) -> str:
    """Resolve attack category label from dual-engine outputs."""
    p_clean = str(dt_pred).strip() if dt_pred is not None else "Normal"
    a_clean = str(anomaly_flag).strip() if anomaly_flag is not None else "Normal"

    if p_clean != "Normal":
        return p_clean
    elif a_clean == "Anomaly":
        return "Suspicious Anomaly"
    else:
        return "Normal"


def generate_alerts_from_dataframe(
    results_df: pd.DataFrame,
    start_id: int = 1,
    min_severity: str = "Low",
) -> list[SecurityAlert]:
    """Extract security alerts from inference results DataFrame.

    Parameters
    ----------
    results_df : pd.DataFrame
        DataFrame containing inference predictions, risk scores, and severities.
    start_id : int, default=1
        Starting integer for sequential Alert ID generation (e.g. ALT-00001).
    min_severity : str, default='Low'
        Minimum severity threshold to generate alerts. By default includes
        Critical, High, Medium, and Low (excluding Informational).

    Returns
    -------
    list[SecurityAlert]
        List of generated SecurityAlert objects.
    """
    if results_df.empty:
        return []

    # Map severity hierarchy for filtering
    severity_order = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1,
        "Informational": 0,
    }
    cutoff_val = severity_order.get(min_severity, 1)

    has_src_ip = "Source IP" in results_df.columns
    has_dst_ip = "Destination IP" in results_df.columns
    has_timestamp = "Timestamp" in results_df.columns

    alerts: list[SecurityAlert] = []
    current_num = start_id

    for idx, row in results_df.iterrows():
        sev = str(row.get("Severity", "Informational")).strip()
        sev_rank = severity_order.get(sev, 0)

        # Only create alerts for actionable events meeting or exceeding cutoff
        if sev_rank < cutoff_val:
            continue

        raw_pred = row.get("Supervised Prediction", "Normal")
        raw_anom = row.get("Anomaly Flag", "Normal")
        attack_cat = map_attack_category(raw_pred, raw_anom)
        cls_mode = str(row.get("Classification Mode", "")).strip()
        note_str = ""
        if cls_mode == "Experimental Hybrid Cascade":
            stage_str = str(row.get("Supervised Decision Stage", "")).strip()
            note_str = f"Mode: {cls_mode} ({stage_str})" if stage_str else f"Mode: {cls_mode}"

        risk_val = row.get("Risk Score", 0.0)
        try:
            risk_score = round(float(risk_val), 1)
        except (ValueError, TypeError):
            risk_score = 0.0

        src_ip = sanitize_ip(row.get("Source IP")) if has_src_ip else "N/A"
        dst_ip = sanitize_ip(row.get("Destination IP")) if has_dst_ip else "N/A"
        ts_str = sanitize_timestamp(row.get("Timestamp")) if has_timestamp else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        alert = SecurityAlert(
            alert_id=f"ALT-{current_num:05d}",
            timestamp=ts_str,
            source_ip=src_ip,
            destination_ip=dst_ip,
            attack_category=attack_cat,
            risk_score=risk_score,
            severity=sev,
            anomaly_status=str(raw_anom).strip(),
            analyst_status=DEFAULT_ANALYST_STATUS,
            notes=note_str,
        )
        alerts.append(alert)
        current_num += 1

    return alerts


class AlertStore:
    """In-memory store for cumulative security alerts across multiple batch uploads."""

    def __init__(self) -> None:
        self.alerts: list[SecurityAlert] = []
        self.processed_batch_hashes: set[str] = set()
        self._counter: int = 1

    @property
    def total_alerts(self) -> int:
        return len(self.alerts)

    def compute_batch_signature(self, df: pd.DataFrame, source_name: str = "") -> str:
        """Compute a deterministic hash signature of an inference batch to prevent duplicate ingestion."""
        if df.empty:
            return "empty_batch"
        row_count = len(df)
        cols = "_".join(sorted(df.columns))
        try:
            row_hashes = pd.util.hash_pandas_object(df[sorted(df.columns)], index=False).to_numpy().tobytes()
            body_digest = hashlib.sha256(row_hashes).hexdigest()[:24]
        except Exception:
            first_row = str(df.iloc[0].to_dict()) if row_count > 0 else ""
            last_row = str(df.iloc[-1].to_dict()) if row_count > 0 else ""
            body_digest = f"{first_row}::{last_row}"
        raw = f"{source_name}::{row_count}::{cols}::{body_digest}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def add_alerts_from_inference(
        self,
        results_df: pd.DataFrame,
        batch_signature: str | None = None,
        source_name: str = "",
        min_severity: str = "Low",
    ) -> int:
        """Extract and store alerts from an inference DataFrame, avoiding duplicates on reruns.

        Returns
        -------
        int
            Number of newly added alerts.
        """
        if results_df.empty:
            return 0

        sig = batch_signature or self.compute_batch_signature(results_df, source_name=source_name)
        if sig in self.processed_batch_hashes:
            return 0

        new_alerts = generate_alerts_from_dataframe(
            results_df=results_df,
            start_id=self._counter,
            min_severity=min_severity,
        )

        if new_alerts:
            self.alerts.extend(new_alerts)
            self._counter += len(new_alerts)

        self.processed_batch_hashes.add(sig)
        return len(new_alerts)

    def get_alerts_df(self) -> pd.DataFrame:
        """Convert stored alerts to a pandas DataFrame."""
        if not self.alerts:
            return pd.DataFrame(columns=ALERT_TABLE_COLUMNS)
        data = [a.to_dict() for a in self.alerts]
        df = pd.DataFrame(data)
        # Ensure standard column order
        cols = [c for c in ALERT_TABLE_COLUMNS if c in df.columns]
        extra_cols = [c for c in df.columns if c not in ALERT_TABLE_COLUMNS]
        return df[cols + extra_cols]

    def update_status(self, alert_id: str, new_status: str, notes: str | None = None) -> bool:
        """Update the analyst triage status for a specific alert ID."""
        if new_status not in ANALYST_STATUSES:
            raise ValueError(f"Invalid analyst status '{new_status}'. Must be one of {ANALYST_STATUSES}")

        clean_id = str(alert_id).strip()
        for alert in self.alerts:
            if alert.alert_id == clean_id:
                alert.analyst_status = new_status
                if notes is not None:
                    alert.notes = str(notes).strip()
                return True
        return False

    def bulk_update_status(self, alert_ids: Sequence[str], new_status: str) -> int:
        """Update multiple alerts to a new analyst status."""
        if new_status not in ANALYST_STATUSES:
            raise ValueError(f"Invalid analyst status '{new_status}'. Must be one of {ANALYST_STATUSES}")

        id_set = {str(a_id).strip() for a_id in alert_ids}
        updated_count = 0
        for alert in self.alerts:
            if alert.alert_id in id_set:
                alert.analyst_status = new_status
                updated_count += 1
        return updated_count

    def clear(self) -> None:
        """Clear all stored alerts and reset batch history."""
        self.alerts.clear()
        self.processed_batch_hashes.clear()
        self._counter = 1

    def get_summary_metrics(self) -> dict[str, Any]:
        """Compute aggregated metrics across stored alerts."""
        total = len(self.alerts)
        if total == 0:
            return {
                "total": 0,
                "severity_counts": {s: 0 for s in ACTIONABLE_SEVERITIES},
                "status_counts": {st: 0 for st in ANALYST_STATUSES},
                "category_counts": {},
                "open_alerts": 0,
                "avg_risk_score": 0.0,
            }

        df = self.get_alerts_df()
        sev_counts = {s: int((df["Severity"] == s).sum()) for s in ACTIONABLE_SEVERITIES}
        stat_counts = {st: int((df["Analyst Status"] == st).sum()) for st in ANALYST_STATUSES}
        cat_counts = {str(k): int(v) for k, v in df["Attack Category"].value_counts().items()}
        open_alerts = int((df["Analyst Status"].isin(["New", "Investigating"])).sum())
        avg_risk = float(df["Risk Score"].mean())

        return {
            "total": total,
            "severity_counts": sev_counts,
            "status_counts": stat_counts,
            "category_counts": cat_counts,
            "open_alerts": open_alerts,
            "avg_risk_score": round(avg_risk, 1),
        }

    def filter_alerts(
        self,
        severity: str | None = None,
        attack_category: str | None = None,
        analyst_status: str | None = None,
        search_ip: str | None = None,
    ) -> pd.DataFrame:
        """Filter stored alerts by severity, category, status, and/or IP query."""
        df = self.get_alerts_df()
        if df.empty:
            return df

        if severity and severity != "All":
            df = df[df["Severity"] == severity]

        if attack_category and attack_category != "All":
            df = df[df["Attack Category"] == attack_category]

        if analyst_status and analyst_status != "All":
            df = df[df["Analyst Status"] == analyst_status]

        if search_ip:
            query = str(search_ip).strip().lower()
            if query:
                mask = (
                    df["Source IP"].astype(str).str.lower().str.contains(query, regex=False)
                    | df["Destination IP"].astype(str).str.lower().str.contains(query, regex=False)
                )
                df = df[mask]

        return df


def parse_alert_timestamps(ts_series: pd.Series) -> pd.Series:
    """Parse alert timestamps safely, interpreting CICIDS2017 slash dates as day-first.

    Existing datetime values and unambiguous YYYY-first (ISO) strings are preserved
    without day/month transposition.
    """
    if pd.api.types.is_datetime64_any_dtype(ts_series):
        return ts_series

    iso_re = re.compile(r"^\s*\d{4}[-/]")
    slash_dmy_re = re.compile(r"^\s*\d{1,2}/\d{1,2}/\d{2,4}")

    parsed_vals: list[pd.Timestamp | pd.NaT] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=UserWarning)
        for val in ts_series:
            if val is None or pd.isna(val):
                parsed_vals.append(pd.NaT)
            elif isinstance(val, (datetime, pd.Timestamp, np.datetime64)):
                parsed_vals.append(pd.to_datetime(val, errors="coerce"))
            else:
                s = str(val).strip()
                if not s:
                    parsed_vals.append(pd.NaT)
                elif iso_re.match(s):
                    parsed_vals.append(pd.to_datetime(s, errors="coerce", yearfirst=True))
                elif slash_dmy_re.match(s):
                    parsed_vals.append(pd.to_datetime(s, errors="coerce", dayfirst=True))
                else:
                    parsed_vals.append(pd.to_datetime(s, errors="coerce"))

    return pd.Series(parsed_vals, index=ts_series.index)


def render_alert_timeline_figure(alerts_df: pd.DataFrame) -> plt.Figure | None:
    """Render a timeline visualization of alerts over time or sequence.

    Returns
    -------
    plt.Figure | None
        Matplotlib Figure if alerts exist, else None.
    """
    if alerts_df.empty:
        return None

    df = alerts_df.copy()
    has_valid_dt = False

    parsed_dt = parse_alert_timestamps(df["Timestamp"])
    valid_count = parsed_dt.notna().sum()
    if valid_count >= 2 and parsed_dt.nunique() >= 2:
        has_valid_dt = True
        df["_datetime"] = parsed_dt
        df = df.sort_values("_datetime")
    else:
        # Fall back to sequential order
        df["_datetime"] = np.arange(len(df))

    fig, ax = plt.subplots(figsize=(10, 3.8), dpi=150, facecolor="#172033")
    ax.set_facecolor("#0B1120")

    # Color map for severities (consistent Dark SOC severity palette)
    color_map = {
        "Critical": "#EF4444",
        "High": "#F97316",
        "Medium": "#EAB308",
        "Low": "#3B82F6",
        "Informational": "#64748B",
    }

    # Plot each severity tier as a scatter group
    for sev in ACTIONABLE_SEVERITIES:
        subset = df[df["Severity"] == sev]
        if not subset.empty:
            ax.scatter(
                subset["_datetime"],
                subset["Risk Score"],
                c=color_map.get(sev, "#64748B"),
                label=f"{sev} ({len(subset)})",
                s=55,
                alpha=0.9,
                edgecolors="#0F172A",
                linewidth=0.75,
                zorder=3,
            )

    # Add threshold reference lines
    ax.axhline(85.0, color="#EF4444", linestyle=":", linewidth=1.1, alpha=0.7, label="Critical (85.0)")
    ax.axhline(70.0, color="#F97316", linestyle=":", linewidth=1.1, alpha=0.7, label="High (70.0)")
    ax.axhline(40.0, color="#EAB308", linestyle=":", linewidth=1.1, alpha=0.7, label="Medium (40.0)")

    if has_valid_dt:
        ax.set_xlabel("Flow Timestamp", fontsize=9.5, color="#F1F5F9")
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%m/%d %H:%M"))
        fig.autofmt_xdate(rotation=25)
    else:
        ax.set_xlabel("Alert Incident Sequence Index", fontsize=9.5, color="#F1F5F9")

    ax.set_ylabel("Numerical Risk Score (0-100)", fontsize=9.5, color="#F1F5F9")
    ax.set_ylim(-2, 105)
    ax.tick_params(colors="#94A3B8", labelsize=8.5)
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(True, linestyle="--", alpha=0.3, color="#475569", zorder=1)
    ax.legend(
        loc="lower left",
        fontsize=8,
        facecolor="#1E293B",
        edgecolor="#334155",
        labelcolor="#F1F5F9",
        framealpha=0.92,
        ncol=2,
    )
    fig.tight_layout()

    return fig
