"""CICIDS2017 dataset loader and ingestion module for XAI-NIDS.

This module provides verified data discovery, chunk-based CSV loading,
schema normalization, duplicate column verification, metadata isolation,
and label mapping for the CICIDS2017 GeneratedLabelledFlows dataset,
strictly following the specification in docs/preprocessing_plan.md.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Generator, Sequence

import pandas as pd

logger = logging.getLogger(__name__)

# Default location of the extracted GeneratedLabelledFlows CSV files
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RAW_DIR = PROJECT_ROOT / "dataset" / "raw" / "cicids2017" / "GeneratedLabelledFlows"

# Verified list of expected CSV files from the CICIDS2017 capture
EXPECTED_CSV_FILES: tuple[str, ...] = (
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
)

# 7 SOC dashboard network telemetry metadata columns (never used as model features)
METADATA_COLUMNS: tuple[str, ...] = (
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
)

# Target label column name
LABEL_COLUMN = "Label"

# Duplicate header column names
ORIGINAL_HEADER_COLUMN = "Fwd Header Length"
DUPLICATE_HEADER_COLUMN = "Fwd Header Length.1"

# Confirmed 5-class supervised mapping
FIVE_CLASS_MAPPING: dict[str, str] = {
    "BENIGN": "Normal",
    "DDoS": "DDoS",
    "PortScan": "Port Scan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Bot": "Botnet",
}

# Known held-out attack categories from CICIDS2017 (excluded from supervised classes)
HELD_OUT_ATTACK_FAMILIES: tuple[str, ...] = (
    "DoS Hulk",
    "DoS GoldenEye",
    "DoS slowloris",
    "DoS Slowhttptest",
    "Web Attack \x96 Brute Force",
    "Web Attack – Brute Force",
    "Web Attack - Brute Force",
    "Web Attack \x96 XSS",
    "Web Attack – XSS",
    "Web Attack - XSS",
    "Web Attack \x96 Sql Injection",
    "Web Attack – Sql Injection",
    "Web Attack - Sql Injection",
    "Infiltration",
    "Heartbleed",
)

# Canonical 76 statistical flow features forming the primary baseline
# (excludes all 7 metadata columns, Label, and duplicate Fwd Header Length.1)
PRIMARY_FEATURE_COLUMNS: tuple[str, ...] = (
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
)


def discover_raw_files(raw_dir: str | Path = DEFAULT_RAW_DIR) -> list[Path]:
    """Locate and verify all 8 extracted GeneratedLabelledFlows CSV files.

    Parameters
    ----------
    raw_dir : str or Path
        Directory where GeneratedLabelledFlows CSV files reside.

    Returns
    -------
    list[Path]
        Sorted list of Paths to the discovered CSV files.

    Raises
    ------
    FileNotFoundError
        If the directory or any of the 8 expected CSV files is missing.
    """
    directory = Path(raw_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"Raw dataset directory not found: {directory.resolve()}")

    discovered = sorted(directory.glob("*.csv"))
    discovered_names = {f.name for f in discovered}

    missing = [f for f in EXPECTED_CSV_FILES if f not in discovered_names]
    if missing:
        raise FileNotFoundError(
            f"Missing expected CSV file(s) in {directory}: {missing}"
        )

    logger.info("Successfully discovered all %d expected CSV files in %s", len(EXPECTED_CSV_FILES), directory)
    return [directory / name for name in EXPECTED_CSV_FILES]


def normalize_column_names(df: pd.DataFrame) -> pd.DataFrame:
    """Strip leading and trailing whitespace from column names.

    Parameters
    ----------
    df : pd.DataFrame
        DataFrame with raw column names.

    Returns
    -------
    pd.DataFrame
        DataFrame with stripped column names.
    """
    df = df.copy(deep=False)
    df.columns = df.columns.str.strip()
    return df


def verify_and_drop_duplicate_header(
    df: pd.DataFrame,
    original_col: str = ORIGINAL_HEADER_COLUMN,
    duplicate_col: str = DUPLICATE_HEADER_COLUMN,
) -> pd.DataFrame:
    """Verify that duplicate column values match the original column, then drop it.

    Parameters
    ----------
    df : pd.DataFrame
        Input DataFrame.
    original_col : str
        Canonical column name (e.g., 'Fwd Header Length').
    duplicate_col : str
        Duplicate column name generated by pandas (e.g., 'Fwd Header Length.1').

    Returns
    -------
    pd.DataFrame
        DataFrame with duplicate column removed.

    Raises
    ------
    ValueError
        If the duplicate column exists and its values do not match the original.
    """
    if duplicate_col not in df.columns:
        return df

    if original_col not in df.columns:
        raise ValueError(
            f"Duplicate column '{duplicate_col}' found, but original column '{original_col}' is missing."
        )

    # Check value-wise equality, accounting for NaNs
    col1 = df[original_col]
    col2 = df[duplicate_col]

    matches = (col1 == col2) | (col1.isna() & col2.isna())
    if not matches.all():
        mismatch_count = (~matches).sum()
        raise ValueError(
            f"Data integrity failure: '{duplicate_col}' differs from '{original_col}' "
            f"in {mismatch_count} row(s)."
        )

    return df.drop(columns=[duplicate_col])


def clean_raw_chunk(
    df: pd.DataFrame,
    verify_duplicate_header: bool = True,
) -> pd.DataFrame:
    """Clean a raw DataFrame chunk from GeneratedLabelledFlows.

    Performs:
    1. Column whitespace stripping.
    2. Duplicate header verification and removal.
    3. Target column normalization to 'Label'.
    4. Removal of trailing empty/padding records with missing labels.

    Parameters
    ----------
    df : pd.DataFrame
        Raw chunk DataFrame.
    verify_duplicate_header : bool
        Whether to verify that the duplicate header column matches before dropping.

    Returns
    -------
    pd.DataFrame
        Cleaned chunk DataFrame with valid records only.
    """
    df = normalize_column_names(df)

    if verify_duplicate_header:
        df = verify_and_drop_duplicate_header(df)

    # Normalize label column name if capitalized differently
    label_cols = [c for c in df.columns if c.lower() == "label"]
    if label_cols and label_cols[0] != LABEL_COLUMN:
        df = df.rename(columns={label_cols[0]: LABEL_COLUMN})

    if LABEL_COLUMN not in df.columns:
        raise ValueError(f"Target column '{LABEL_COLUMN}' not found in DataFrame.")

    # Remove trailing empty/padding rows where Label is NaN
    valid_mask = df[LABEL_COLUMN].notna()
    df = df.loc[valid_mask].copy()

    # Normalize label strings: strip whitespace and standardize known encoding variants
    if not df.empty:
        df[LABEL_COLUMN] = df[LABEL_COLUMN].astype(str).str.strip()
        # Normalize encoding artifacts for Web Attacks (e.g. \x96 to en-dash)
        df[LABEL_COLUMN] = df[LABEL_COLUMN].replace({
            "Web Attack \x96 Brute Force": "Web Attack - Brute Force",
            "Web Attack – Brute Force": "Web Attack - Brute Force",
            "Web Attack  Brute Force": "Web Attack - Brute Force",
            "Web Attack \x96 XSS": "Web Attack - XSS",
            "Web Attack – XSS": "Web Attack - XSS",
            "Web Attack  XSS": "Web Attack - XSS",
            "Web Attack \x96 Sql Injection": "Web Attack - Sql Injection",
            "Web Attack – Sql Injection": "Web Attack - Sql Injection",
            "Web Attack  Sql Injection": "Web Attack - Sql Injection",
        })

    return df


def map_labels(
    labels: pd.Series,
    mapping: dict[str, str] = FIVE_CLASS_MAPPING,
) -> pd.Series:
    """Map raw attack labels to the five operational supervised classes.

    Labels in the 5-class mapping ('BENIGN', 'DDoS', 'PortScan',
    'FTP-Patator', 'SSH-Patator', 'Bot') are mapped to 'Normal', 'DDoS',
    'Port Scan', 'Brute Force', and 'Botnet'.

    All other documented attack families (e.g., 'DoS Hulk', 'GoldenEye',
    'slowloris', 'Web Attacks', 'Infiltration', 'Heartbleed') remain
    unmapped with their distinct family names preserved for held-out evaluation.

    Parameters
    ----------
    labels : pd.Series
        Raw label series.
    mapping : dict[str, str]
        Mapping dictionary for the 5 supervised classes.

    Returns
    -------
    pd.Series
        Mapped label series.
    """
    cleaned = labels.astype(str).str.strip()
    return cleaned.map(lambda lbl: mapping.get(lbl, lbl))


def is_supervised_class(
    labels: pd.Series,
    mapping: dict[str, str] = FIVE_CLASS_MAPPING,
) -> pd.Series:
    """Return a boolean mask indicating which records belong to the 5 supervised classes.

    Parameters
    ----------
    labels : pd.Series
        Raw or mapped label series.
    mapping : dict[str, str]
        Supervised mapping dictionary.

    Returns
    -------
    pd.Series
        Boolean mask (True for the 5 supervised classes, False for held-out attack families).
    """
    raw_supervised = set(mapping.keys())
    target_supervised = set(mapping.values())
    cleaned = labels.astype(str).str.strip()
    return cleaned.isin(raw_supervised | target_supervised)


def separate_features_and_metadata(
    df: pd.DataFrame,
    include_destination_port: bool = False,
    include_protocol: bool = False,
    validate_feature_names: bool = True,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
    """Separate input features, target label, and SOC dashboard metadata.

    Parameters
    ----------
    df : pd.DataFrame
        Cleaned chunk or dataset containing features, metadata, and Label.
    include_destination_port : bool, default=False
        If False (primary baseline), Destination Port is excluded from X and
        retained solely in metadata (76 features).
        If True (feature ablation), Destination Port is included in X (77 features).
    include_protocol : bool, default=False
        If True, Protocol is also included in X (78 features).
    validate_feature_names : bool, default=True
        Whether to validate that X features match PRIMARY_FEATURE_COLUMNS.

    Returns
    -------
    tuple[pd.DataFrame, pd.Series, pd.DataFrame]
        (X, y, meta) where:
        - X: Feature matrix for model inputs.
        - y: Target label Series.
        - meta: Metadata DataFrame containing the 7 network telemetry fields.

    Raises
    ------
    ValueError
        If required metadata columns or label column are missing, or if identifiers
        leak into X.
    """
    if LABEL_COLUMN not in df.columns:
        raise ValueError(f"Target column '{LABEL_COLUMN}' missing from DataFrame.")

    # Verify and extract metadata columns
    missing_meta = [c for c in METADATA_COLUMNS if c not in df.columns]
    if missing_meta:
        raise ValueError(f"Missing required metadata columns: {missing_meta}")

    meta = df[list(METADATA_COLUMNS)].copy()
    y = df[LABEL_COLUMN].copy()

    # Determine which columns to exclude from X
    exclude_from_features = set(METADATA_COLUMNS) | {LABEL_COLUMN}

    if include_destination_port:
        exclude_from_features.remove("Destination Port")
    if include_protocol:
        exclude_from_features.remove("Protocol")

    feature_cols = [c for c in df.columns if c not in exclude_from_features]
    X = df[feature_cols].copy()

    # Strict defensive check: Ensure no identifiers leaked into X
    strictly_prohibited = {"Flow ID", "Source IP", "Destination IP", "Source Port", "Timestamp"}
    leaked = strictly_prohibited.intersection(set(X.columns))
    if leaked:
        raise ValueError(f"Defensive security violation: Identifier(s) leaked into model features: {leaked}")

    # Validate feature count against primary baseline specification
    if validate_feature_names and not include_destination_port and not include_protocol:
        expected_set = set(PRIMARY_FEATURE_COLUMNS)
        actual_set = set(X.columns)
        if actual_set != expected_set:
            diff = actual_set.symmetric_difference(expected_set)
            raise ValueError(
                f"Feature mismatch with primary 76-feature baseline. Difference: {diff}"
            )
        # Ensure exact column ordering
        X = X[list(PRIMARY_FEATURE_COLUMNS)]

    return X, y, meta


def read_cicids2017_csv(
    file_path: str | Path,
    chunksize: int | None = None,
    encoding: str = "cp1252",
    verify_duplicate_header: bool = True,
    map_to_five_class: bool = True,
    include_destination_port: bool = False,
    **read_csv_kwargs,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame] | Generator[tuple[pd.DataFrame, pd.Series, pd.DataFrame], None, None]:
    """Read a CICIDS2017 GeneratedLabelledFlows CSV file with chunking support.

    Handles character encoding, whitespace normalization, duplicate column
    verification, metadata separation, and label mapping.

    Parameters
    ----------
    file_path : str or Path
        Path to the CSV file.
    chunksize : int or None, optional
        If specified, returns a Generator yielding (X_chunk, y_chunk, meta_chunk).
        If None, reads and processes the entire file and returns (X, y, meta).
    encoding : str, default='cp1252'
        Character encoding (Windows-1252 to handle 0x96 byte).
    verify_duplicate_header : bool, default=True
        Verify that Fwd Header Length duplicate matches original before dropping.
    map_to_five_class : bool, default=True
        Whether to apply 5-class mapping to the supervised classes.
    include_destination_port : bool, default=False
        Whether to include Destination Port in feature matrix X.
    **read_csv_kwargs
        Additional arguments forwarded to pd.read_csv.

    Returns
    -------
    tuple[pd.DataFrame, pd.Series, pd.DataFrame] or Generator
        (X, y, meta) tuple or generator of tuples.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path.resolve()}")

    def _process_chunk(chunk: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
        cleaned = clean_raw_chunk(chunk, verify_duplicate_header=verify_duplicate_header)
        if map_to_five_class and not cleaned.empty:
            cleaned[LABEL_COLUMN] = map_labels(cleaned[LABEL_COLUMN])
        return separate_features_and_metadata(
            cleaned,
            include_destination_port=include_destination_port,
        )

    # Chunked execution mode
    if chunksize is not None and chunksize > 0:
        def _chunk_generator() -> Generator[tuple[pd.DataFrame, pd.Series, pd.DataFrame], None, None]:
            reader = pd.read_csv(
                path,
                encoding=encoding,
                chunksize=chunksize,
                low_memory=False,
                **read_csv_kwargs,
            )
            for raw_chunk in reader:
                yield _process_chunk(raw_chunk)

        return _chunk_generator()

    # Full file reading mode
    raw_df = pd.read_csv(path, encoding=encoding, low_memory=False, **read_csv_kwargs)
    return _process_chunk(raw_df)
