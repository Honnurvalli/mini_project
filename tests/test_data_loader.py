"""Unit tests for the CICIDS2017 data loader module (src.data_loader).

Tests cover:
- Column whitespace normalization.
- Duplicate-column equality and mismatch handling.
- Label mapping (5-class supervised and held-out attack preservation).
- Separation of metadata and features (76-feature baseline).
- Missing labels and padded row filtering.
- Chunk-based reading.
- Raw file discovery.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.data_loader import (
    DUPLICATE_HEADER_COLUMN,
    EXPECTED_CSV_FILES,
    FIVE_CLASS_MAPPING,
    HELD_OUT_ATTACK_FAMILIES,
    LABEL_COLUMN,
    METADATA_COLUMNS,
    ORIGINAL_HEADER_COLUMN,
    PRIMARY_FEATURE_COLUMNS,
    clean_raw_chunk,
    discover_raw_files,
    is_supervised_class,
    map_labels,
    normalize_column_names,
    read_cicids2017_csv,
    separate_features_and_metadata,
    verify_and_drop_duplicate_header,
)


def _create_synthetic_raw_dataframe(num_rows: int = 10, include_whitespace: bool = True) -> pd.DataFrame:
    """Helper to create a synthetic DataFrame with all 85 raw columns."""
    data: dict[str, list] = {}

    # Metadata columns
    data["Flow ID"] = [f"192.168.10.{i}-10.0.0.1-5000-80-6" for i in range(num_rows)]
    data["Source IP"] = [f"192.168.10.{i}" for i in range(num_rows)]
    data["Source Port"] = [5000 + i for i in range(num_rows)]
    data["Destination IP"] = ["10.0.0.1"] * num_rows
    data["Destination Port"] = [80] * num_rows
    data["Protocol"] = [6] * num_rows
    data["Timestamp"] = [f"7/7/2017 1:{i:02d}" for i in range(num_rows)]

    # 76 pure statistical features
    for col in PRIMARY_FEATURE_COLUMNS:
        data[col] = [float(i * 10) for i in range(num_rows)]

    # Duplicate header column
    data[DUPLICATE_HEADER_COLUMN] = data[ORIGINAL_HEADER_COLUMN].copy()

    # Target label column
    labels = ["BENIGN", "DDoS", "PortScan", "FTP-Patator", "SSH-Patator", "Bot", "DoS Hulk", "Infiltration", "Heartbleed", "BENIGN"]
    data[LABEL_COLUMN] = [labels[i % len(labels)] for i in range(num_rows)]

    df = pd.DataFrame(data)

    if include_whitespace:
        # Introduce leading/trailing whitespace to column names
        df.columns = [f" {col} " if col != "Flow ID" else col for col in df.columns]

    return df


def test_normalize_column_names() -> None:
    """Test that leading and trailing whitespace is stripped from column names."""
    df = pd.DataFrame({
        " Flow Duration ": [1, 2],
        "  Source IP": ["1.1.1.1", "2.2.2.2"],
        "Destination Port ": [80, 443],
    })
    cleaned = normalize_column_names(df)
    assert list(cleaned.columns) == ["Flow Duration", "Source IP", "Destination Port"]


def test_duplicate_header_equality_and_drop() -> None:
    """Test that matching duplicate header columns are safely verified and dropped."""
    df = pd.DataFrame({
        ORIGINAL_HEADER_COLUMN: [32, 64, 128],
        DUPLICATE_HEADER_COLUMN: [32, 64, 128],
        "Flow Duration": [100, 200, 300],
    })
    result = verify_and_drop_duplicate_header(df)
    assert DUPLICATE_HEADER_COLUMN not in result.columns
    assert ORIGINAL_HEADER_COLUMN in result.columns
    assert list(result[ORIGINAL_HEADER_COLUMN]) == [32, 64, 128]


def test_duplicate_header_mismatch_raises_error() -> None:
    """Test that a mismatch between duplicate header columns raises ValueError."""
    df = pd.DataFrame({
        ORIGINAL_HEADER_COLUMN: [32, 64, 128],
        DUPLICATE_HEADER_COLUMN: [32, 999, 128],  # Mismatch at index 1
        "Flow Duration": [100, 200, 300],
    })
    with pytest.raises(ValueError, match="differs from"):
        verify_and_drop_duplicate_header(df)


def test_five_class_label_mapping() -> None:
    """Test mapping of raw labels to the 5 supervised classes."""
    raw_labels = pd.Series(["BENIGN", "DDoS", "PortScan", "FTP-Patator", "SSH-Patator", "Bot"])
    mapped = map_labels(raw_labels)

    expected = ["Normal", "DDoS", "Port Scan", "Brute Force", "Brute Force", "Botnet"]
    assert list(mapped) == expected


def test_held_out_attack_labels_preserved() -> None:
    """Test that unmodeled attack families are NOT mapped into supervised classes."""
    held_out_series = pd.Series([
        "DoS Hulk",
        "DoS GoldenEye",
        "DoS slowloris",
        "DoS Slowhttptest",
        "Web Attack - Brute Force",
        "Web Attack - XSS",
        "Web Attack - Sql Injection",
        "Infiltration",
        "Heartbleed",
        "Novel_Unknown_Attack",
    ])
    mapped = map_labels(held_out_series)

    # Every held-out category should retain its distinct name
    assert list(mapped) == list(held_out_series)

    # Verify is_supervised_class flags them as False
    mask = is_supervised_class(mapped)
    assert not mask.any()


def test_missing_labels_and_padded_rows_dropped() -> None:
    """Test that trailing padded rows with missing or empty labels are dropped."""
    df = pd.DataFrame({
        "Flow ID": ["f1", "f2", "f3", "f4"],
        "Flow Duration": [10, 20, np.nan, np.nan],
        "Label": ["BENIGN", "DDoS", np.nan, None],
    })
    cleaned = clean_raw_chunk(df, verify_duplicate_header=False)

    # Rows with NaN/None labels must be dropped
    assert len(cleaned) == 2
    assert list(cleaned["Label"]) == ["BENIGN", "DDoS"]


def test_feature_and_metadata_separation() -> None:
    """Test separation of features, target label, and metadata (76-feature baseline)."""
    df = _create_synthetic_raw_dataframe(num_rows=8, include_whitespace=True)
    cleaned = clean_raw_chunk(df)

    X, y, meta = separate_features_and_metadata(cleaned, include_destination_port=False)

    # 1. Feature matrix checks
    assert X.shape == (8, 76)
    assert list(X.columns) == list(PRIMARY_FEATURE_COLUMNS)

    # Ensure prohibited columns are strictly absent from X
    prohibited = {"Flow ID", "Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol", "Timestamp", "Label", DUPLICATE_HEADER_COLUMN}
    assert prohibited.isdisjoint(set(X.columns))

    # 2. Target label checks
    assert len(y) == 8
    assert y.name == "Label"

    # 3. Metadata checks
    assert meta.shape == (8, 7)
    assert list(meta.columns) == list(METADATA_COLUMNS)
    assert meta.index.equals(X.index)


def test_destination_port_ablation_option() -> None:
    """Test that Destination Port can be conditionally included in X for feature ablation."""
    df = _create_synthetic_raw_dataframe(num_rows=5, include_whitespace=True)
    cleaned = clean_raw_chunk(df)

    X, y, meta = separate_features_and_metadata(
        cleaned,
        include_destination_port=True,
        validate_feature_names=False,
    )
    assert X.shape == (5, 77)
    assert "Destination Port" in X.columns
    assert "Source Port" not in X.columns
    assert "Source IP" not in X.columns


def test_defensive_prohibition_on_identifiers() -> None:
    """Test that attempting to include identifiers in X raises ValueError."""
    df = _create_synthetic_raw_dataframe(num_rows=3, include_whitespace=False)
    # Intentionally corrupt metadata extraction so Source IP stays in features
    df = df.rename(columns={"Source IP": "source_ip_corrupt"})
    with pytest.raises(ValueError, match="Missing required metadata columns"):
        separate_features_and_metadata(df)


def test_chunk_based_reading() -> None:
    """Test chunk-based reading with a small synthetic CSV file."""
    total_rows = 25
    df = _create_synthetic_raw_dataframe(num_rows=total_rows, include_whitespace=True)

    with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        df.to_csv(tmp_path, index=False)

    try:
        chunk_size = 10
        chunks = list(read_cicids2017_csv(tmp_path, chunksize=chunk_size, map_to_five_class=True))

        assert len(chunks) == 3
        assert chunks[0][0].shape == (10, 76)
        assert chunks[1][0].shape == (10, 76)
        assert chunks[2][0].shape == (5, 76)

        total_read_rows = sum(len(c[0]) for c in chunks)
        assert total_read_rows == total_rows

        # Verify that mapped labels are present
        assert "Normal" in set(chunks[0][1]) or "DDoS" in set(chunks[0][1])
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_discover_raw_files() -> None:
    """Test discovery of the 8 extracted CSV files in the actual workspace."""
    discovered = discover_raw_files()
    assert len(discovered) == 8
    assert [p.name for p in discovered] == list(EXPECTED_CSV_FILES)

    # Test error handling when an expected file is missing
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        # Create only 7 files
        for fname in EXPECTED_CSV_FILES[:-1]:
            (tmp_path / fname).touch()

        with pytest.raises(FileNotFoundError, match="Missing expected CSV file"):
            discover_raw_files(tmp_path)
