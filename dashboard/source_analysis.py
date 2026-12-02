"""Repeated Malicious Attack-Source Detection and Analysis Module for XAI-NIDS.

This module provides:
- Flow aggregation by Source IP.
- Computation of source-level metrics:
  - Total flows, supervised attacks, unsupervised anomalies, and malicious percentages.
  - Average and maximum risk scores.
  - Multi-class attack category distributions.
  - Target profiling: unique destination IPs and most frequently targeted destination ports.
- Configurable, deterministic thresholds to identify Repeated Malicious Offenders.
- Safe handling of private, loopback, external, and invalid IP addresses without spurious geolocation claims.
- Attribution isolation: flows lacking valid Source IP metadata are excluded from source attribution and explicitly tracked.
- Flow-level drill-down capabilities for granular investigation.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import ipaddress
from typing import Any, Sequence

import numpy as np
import pandas as pd

# -----------------------------------------------------------------------------
# Default Thresholds & Constants
# -----------------------------------------------------------------------------
DEFAULT_MIN_ATTACK_FLOWS: int = 2
DEFAULT_MIN_RISK_SCORE: float = 40.0
DEFAULT_MIN_MALICIOUS_PCT: float = 20.0

# Standard presentation columns for Top Malicious Sources table
SOURCE_TABLE_COLUMNS: list[str] = [
    "Source IP",
    "IP Classification",
    "Threat Status",
    "Total Flows",
    "Attack Flows",
    "Anomaly Flows",
    "Malicious %",
    "Max Risk Score",
    "Avg Risk Score",
    "Targeted Dst IPs",
    "Top Targeted Ports",
    "Primary Attack Category",
]


@dataclass
class SourceProfile:
    """Aggregated threat profile for an individual Source IP."""

    source_ip: str
    ip_classification: str
    threat_status: str
    total_flows: int
    attack_flows: int
    anomaly_flows: int
    benign_flows: int
    malicious_flow_pct: float
    avg_risk_score: float
    max_risk_score: float
    attack_categories: dict[str, int]
    primary_attack_category: str
    unique_dst_ips: int
    target_dst_ips: list[str]
    top_dst_ports: list[tuple[int, int]]
    is_malicious: bool
    is_repeated_offender: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert profile to presentation dictionary."""
        # Format top targeted ports as readable string: "80 (10), 8080 (5)"
        port_str = (
            ", ".join([f"{p} ({cnt})" for p, cnt in self.top_dst_ports])
            if self.top_dst_ports
            else "N/A"
        )
        return {
            "Source IP": self.source_ip,
            "IP Classification": self.ip_classification,
            "Threat Status": self.threat_status,
            "Total Flows": self.total_flows,
            "Attack Flows": self.attack_flows,
            "Anomaly Flows": self.anomaly_flows,
            "Malicious %": f"{self.malicious_flow_pct:.1f}%",
            "Max Risk Score": self.max_risk_score,
            "Avg Risk Score": self.avg_risk_score,
            "Targeted Dst IPs": self.unique_dst_ips,
            "Top Targeted Ports": port_str,
            "Primary Attack Category": self.primary_attack_category,
        }


def classify_ip_address(ip_str: str) -> dict[str, Any]:
    """Safely classify an IP address without making ungrounded geographic assertions.

    Parameters
    ----------
    ip_str : str
        String IP address.

    Returns
    -------
    dict[str, Any]
        Dictionary with 'is_valid', 'scope', 'is_private', and 'disclaimer'.
    """
    clean_str = str(ip_str).strip()
    try:
        ip = ipaddress.ip_address(clean_str)
        if ip.is_loopback:
            scope = "Loopback (Host Internal)"
            is_priv = True
        elif ip.is_private:
            scope = "Private LAN (RFC 1918)"
            is_priv = True
        elif ip.is_link_local:
            scope = "Link-Local Network"
            is_priv = True
        elif ip.is_multicast:
            scope = "Multicast Group"
            is_priv = False
        elif ip.is_reserved:
            scope = "IETF Reserved"
            is_priv = True
        elif ip.is_global:
            scope = "Public WAN / External"
            is_priv = False
        else:
            scope = "Unspecified Network"
            is_priv = False

        return {
            "is_valid": True,
            "is_private": is_priv,
            "scope": scope,
            "disclaimer": "Physical geographic origin cannot be inferred solely from IP string without external GeoIP databases.",
        }
    except (ValueError, AttributeError):
        return {
            "is_valid": False,
            "is_private": False,
            "scope": "Invalid IP Syntax",
            "disclaimer": "String does not conform to standard IPv4 or IPv6 format.",
        }


def is_valid_ip_format(ip_val: Any) -> bool:
    """Check if value is a parseable IPv4 or IPv6 address."""
    if ip_val is None or pd.isna(ip_val):
        return False
    s = str(ip_val).strip()
    if not s or s.lower() in ("n/a", "unknown", "none", "nan", ""):
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except (ValueError, AttributeError):
        return False


def determine_threat_status(
    attack_flows: int,
    anomaly_flows: int,
    max_risk_score: float,
    min_attack_flows: int = DEFAULT_MIN_ATTACK_FLOWS,
    min_risk_score: float = DEFAULT_MIN_RISK_SCORE,
) -> tuple[str, bool, bool]:
    """Determine threat status and offender classification using strict criteria.

    Guarantees:
    - An anomaly alone (without supervised attack signatures) will NEVER be labeled malicious.
    - Repeated offender requires attack_flows >= min_attack_flows AND max_risk_score >= min_risk_score.

    Returns
    -------
    tuple[str, bool, bool]
        (status_label, is_malicious, is_repeated_offender)
    """
    if attack_flows >= min_attack_flows and max_risk_score >= min_risk_score:
        return "🚨 Repeated Malicious Offender", True, True
    elif attack_flows >= 1:
        return "⚠️ Single-Event Attacker", True, False
    elif anomaly_flows >= 1:
        # Strictly distinguished: anomalous pattern, but NOT confirmed malicious attack
        return "🔍 Suspicious Anomaly Source", False, False
    else:
        return "🟢 Benign Source", False, False


def aggregate_sources_from_dataframe(
    results_df: pd.DataFrame,
    min_attack_flows: int = DEFAULT_MIN_ATTACK_FLOWS,
    min_risk_score: float = DEFAULT_MIN_RISK_SCORE,
) -> dict[str, Any]:
    """Aggregate flows by Source IP, calculating threat metrics and offender statuses.

    Parameters
    ----------
    results_df : pd.DataFrame
        Inference results containing 'Supervised Prediction', 'Anomaly Flag', 'Risk Score',
        and optionally 'Source IP', 'Destination IP', 'Destination Port'.
    min_attack_flows : int, default=2
        Minimum confirmed attack flows to qualify as a repeated offender.
    min_risk_score : float, default=40.0
        Minimum max risk score to qualify as repeated offender.

    Returns
    -------
    dict[str, Any]
        Dictionary with aggregated profiles, metrics, and excluded flow counts.
    """
    total_input_flows = len(results_df)
    if total_input_flows == 0:
        return {
            "profiles": [],
            "profiles_df": pd.DataFrame(columns=SOURCE_TABLE_COLUMNS),
            "excluded_missing_count": 0,
            "total_valid_flows": 0,
            "unique_sources": 0,
            "malicious_sources": 0,
            "repeated_offenders": 0,
            "most_active_source": None,
            "most_active_attack_count": 0,
        }

    # Check presence of Source IP column
    if "Source IP" not in results_df.columns:
        return {
            "profiles": [],
            "profiles_df": pd.DataFrame(columns=SOURCE_TABLE_COLUMNS),
            "excluded_missing_count": total_input_flows,
            "total_valid_flows": 0,
            "unique_sources": 0,
            "malicious_sources": 0,
            "repeated_offenders": 0,
            "most_active_source": None,
            "most_active_attack_count": 0,
        }

    # Partition valid vs missing/invalid IPs
    valid_mask = results_df["Source IP"].apply(is_valid_ip_format)
    excluded_missing_count = int((~valid_mask).sum())
    valid_df = results_df[valid_mask].copy()

    if valid_df.empty:
        return {
            "profiles": [],
            "profiles_df": pd.DataFrame(columns=SOURCE_TABLE_COLUMNS),
            "excluded_missing_count": excluded_missing_count,
            "total_valid_flows": 0,
            "unique_sources": 0,
            "malicious_sources": 0,
            "repeated_offenders": 0,
            "most_active_source": None,
            "most_active_attack_count": 0,
        }

    has_dst_ip = "Destination IP" in valid_df.columns
    has_dst_port = "Destination Port" in valid_df.columns

    profiles: list[SourceProfile] = []

    # Group by sanitized Source IP string
    grouped = valid_df.groupby(valid_df["Source IP"].astype(str).str.strip(), sort=False)

    for src_ip, group in grouped:
        total_flows = len(group)
        attack_mask = group["Supervised Prediction"] != "Normal"
        attack_flows = int(attack_mask.sum())
        anomaly_flows = int((group["Anomaly Flag"] == "Anomaly").sum())
        benign_flows = total_flows - attack_flows

        malicious_pct = round((attack_flows / total_flows) * 100.0, 1) if total_flows > 0 else 0.0

        scores = group["Risk Score"].to_numpy()
        avg_risk = round(float(np.mean(scores)), 1) if len(scores) > 0 else 0.0
        max_risk = round(float(np.max(scores)), 1) if len(scores) > 0 else 0.0

        # Attack categories breakdown
        if attack_flows > 0:
            attack_cat_counts = dict(group.loc[attack_mask, "Supervised Prediction"].value_counts())
            primary_cat = group.loc[attack_mask, "Supervised Prediction"].mode().iloc[0]
        elif anomaly_flows > 0:
            attack_cat_counts = {}
            primary_cat = "Suspicious Anomaly"
        else:
            attack_cat_counts = {}
            primary_cat = "None (Benign)"

        # Target destination IPs
        if has_dst_ip:
            target_dst_ips = [str(x).strip() for x in group["Destination IP"].dropna().unique() if str(x).strip()]
            unique_dst_ips = len(target_dst_ips)
        else:
            target_dst_ips = []
            unique_dst_ips = 0

        # Top targeted ports
        top_ports: list[tuple[int, int]] = []
        if has_dst_port:
            valid_ports = pd.to_numeric(group["Destination Port"], errors="coerce").dropna().astype(int)
            if not valid_ports.empty:
                port_counts = valid_ports.value_counts().head(3)
                top_ports = [(int(p), int(cnt)) for p, cnt in port_counts.items()]

        # IP Classification
        ip_info = classify_ip_address(src_ip)
        ip_scope = ip_info["scope"]

        # Determine threat status
        threat_status, is_malicious, is_rep_offender = determine_threat_status(
            attack_flows=attack_flows,
            anomaly_flows=anomaly_flows,
            max_risk_score=max_risk,
            min_attack_flows=min_attack_flows,
            min_risk_score=min_risk_score,
        )

        profile = SourceProfile(
            source_ip=src_ip,
            ip_classification=ip_scope,
            threat_status=threat_status,
            total_flows=total_flows,
            attack_flows=attack_flows,
            anomaly_flows=anomaly_flows,
            benign_flows=benign_flows,
            malicious_flow_pct=malicious_pct,
            avg_risk_score=avg_risk,
            max_risk_score=max_risk,
            attack_categories=attack_cat_counts,
            primary_attack_category=primary_cat,
            unique_dst_ips=unique_dst_ips,
            target_dst_ips=target_dst_ips,
            top_dst_ports=top_ports,
            is_malicious=is_malicious,
            is_repeated_offender=is_rep_offender,
        )
        profiles.append(profile)

    # Sort profiles by threat activity:
    # 1. Repeated offender / Malicious status priority
    # 2. Number of attack flows (descending)
    # 3. Maximum risk score (descending)
    # 4. Total flows (descending)
    profiles.sort(
        key=lambda p: (
            1 if p.is_repeated_offender else (0.5 if p.is_malicious else (0.2 if p.anomaly_flows > 0 else 0)),
            p.attack_flows,
            p.max_risk_score,
            p.total_flows,
        ),
        reverse=True,
    )

    # Summary metrics
    unique_sources = len(profiles)
    malicious_sources = sum(1 for p in profiles if p.is_malicious)
    repeated_offenders = sum(1 for p in profiles if p.is_repeated_offender)

    most_active_source = None
    most_active_attack_count = 0
    if malicious_sources > 0:
        malicious_profiles = [p for p in profiles if p.is_malicious]
        top_offender = max(malicious_profiles, key=lambda p: p.attack_flows)
        most_active_source = top_offender.source_ip
        most_active_attack_count = top_offender.attack_flows

    # Convert to DataFrame
    df_rows = [p.to_dict() for p in profiles]
    profiles_df = pd.DataFrame(df_rows, columns=SOURCE_TABLE_COLUMNS)

    return {
        "profiles": profiles,
        "profiles_df": profiles_df,
        "excluded_missing_count": excluded_missing_count,
        "total_valid_flows": len(valid_df),
        "unique_sources": unique_sources,
        "malicious_sources": malicious_sources,
        "repeated_offenders": repeated_offenders,
        "most_active_source": most_active_source,
        "most_active_attack_count": most_active_attack_count,
    }


def get_source_flow_drilldown(
    results_df: pd.DataFrame,
    source_ip: str,
) -> pd.DataFrame:
    """Extract individual flow records associated with a specific Source IP.

    Returns
    -------
    pd.DataFrame
        Detailed flow records filtered for the requested Source IP.
    """
    if results_df.empty or "Source IP" not in results_df.columns:
        return pd.DataFrame()

    clean_ip = str(source_ip).strip()
    mask = results_df["Source IP"].astype(str).str.strip() == clean_ip
    subset = results_df[mask].copy()

    if subset.empty:
        return pd.DataFrame()

    # Preferred presentation order for flow inspection
    preferred_cols = [
        "Flow ID",
        "Timestamp",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Destination Port",
        "Protocol",
        "Supervised Prediction",
        "Prediction Confidence",
        "Anomaly Flag",
        "Risk Score",
        "Severity",
        "Analyst Triage Status",
    ]

    available_cols = [c for c in preferred_cols if c in subset.columns]
    extra_cols = [
        c for c in subset.columns
        if c not in preferred_cols and c not in ["Anomaly Score Raw", "Confidence_Value", "Decision Tree Confidence"]
    ]

    return subset[available_cols + extra_cols]


class SourceTracker:
    """In-memory manager tracking source aggregation across multiple batch uploads."""

    def __init__(self) -> None:
        self.cached_flows: list[pd.DataFrame] = []
        self.processed_batch_hashes: set[str] = set()

    @property
    def total_flows_ingested(self) -> int:
        return sum(len(df) for df in self.cached_flows)

    def compute_batch_signature(self, df: pd.DataFrame, source_name: str = "") -> str:
        """Deterministic signature to prevent duplicate batch ingestion on Streamlit reruns."""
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

    def add_batch(
        self,
        results_df: pd.DataFrame,
        source_name: str = "",
        batch_signature: str | None = None,
    ) -> bool:
        """Ingest inference results into cumulative tracker, avoiding duplicates.

        Returns
        -------
        bool
            True if newly ingested, False if duplicate or empty.
        """
        if results_df.empty:
            return False

        sig = batch_signature or self.compute_batch_signature(results_df, source_name=source_name)
        if sig in self.processed_batch_hashes:
            return False

        # Store minimal columns needed for source analysis to keep memory footprint very low (< 2 GB)
        relevant_cols = [
            "Source IP",
            "Destination IP",
            "Destination Port",
            "Source Port",
            "Timestamp",
            "Supervised Prediction",
            "Prediction Confidence",
            "Anomaly Flag",
            "Risk Score",
            "Severity",
            "Analyst Triage Status",
            "Flow ID",
            "Protocol",
            "Classification Mode",
            "Supervised Decision Stage",
        ]
        keep_cols = [c for c in relevant_cols if c in results_df.columns]
        self.cached_flows.append(results_df[keep_cols].copy())
        self.processed_batch_hashes.add(sig)
        return True

    def get_combined_dataframe(self) -> pd.DataFrame:
        """Return combined DataFrame across all ingested batches."""
        if not self.cached_flows:
            return pd.DataFrame()
        return pd.concat(self.cached_flows, ignore_index=True)

    def analyze(
        self,
        min_attack_flows: int = DEFAULT_MIN_ATTACK_FLOWS,
        min_risk_score: float = DEFAULT_MIN_RISK_SCORE,
    ) -> dict[str, Any]:
        """Run source aggregation across all cumulative flows in memory."""
        combined_df = self.get_combined_dataframe()
        return aggregate_sources_from_dataframe(
            results_df=combined_df,
            min_attack_flows=min_attack_flows,
            min_risk_score=min_risk_score,
        )

    def clear(self) -> None:
        """Clear all stored flow batches and reset signature history."""
        self.cached_flows.clear()
        self.processed_batch_hashes.clear()
