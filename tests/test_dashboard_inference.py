"""Unit tests for Phase 6A Dashboard validation and inference module using lightweight synthetic fixtures.

Tests cover:
- Correct feature order enforcement.
- Missing feature rejection with actionable errors.
- Ambiguous duplicate column rejection vs Fwd Header Length.1 resolution.
- Metadata and ground-truth label exclusion from model feature matrices.
- Preprocessor reuse (infinity sanitization and median imputation without refitting).
- Decision Tree prediction and confidence generation.
- Isolation Forest threshold decision rule.
- Batch inference consistency.
- CSV output structure and summary telemetry.
- Graceful handling of missing model artifacts.
- Empty and oversized upload rejection.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from dashboard.inference import (
    compute_dashboard_summary_metrics,
    load_all_dashboard_artifacts,
    run_dashboard_inference,
    validate_and_prepare_uploaded_data,
)
from src.data_loader import (
    DUPLICATE_HEADER_COLUMN,
    METADATA_COLUMNS,
    ORIGINAL_HEADER_COLUMN,
    PRIMARY_FEATURE_COLUMNS,
)
from src.model_training import TARGET_CLASSES


@pytest.fixture
def synthetic_flow_dataframe():
    """Create a synthetic 10-row DataFrame with metadata, 76 features, and label."""
    rng = np.random.RandomState(42)
    n_rows = 10

    data = {}
    # 1. Metadata
    data["Flow ID"] = [f"flow_{i}" for i in range(n_rows)]
    data["Source IP"] = ["192.168.1.10"] * n_rows
    data["Destination IP"] = ["192.168.1.1"] * n_rows
    data["Source Port"] = rng.randint(1024, 65535, size=n_rows)
    data["Destination Port"] = [80] * n_rows
    data["Protocol"] = [6] * n_rows
    data["Timestamp"] = ["04/07/2017 10:00:00"] * n_rows

    # 2. 76 Features
    for col in PRIMARY_FEATURE_COLUMNS:
        data[col] = rng.uniform(0, 100, size=n_rows).astype(np.float32)

    # 3. Label
    data["Label"] = ["Normal", "DDoS", "Port Scan", "Brute Force", "Botnet"] * 2

    return pd.DataFrame(data)


def test_feature_order_and_validation(synthetic_flow_dataframe):
    """Verify that columns out of order are rearranged to match PRIMARY_FEATURE_COLUMNS."""
    # Reverse column order
    reversed_cols = list(synthetic_flow_dataframe.columns)[::-1]
    df_reversed = synthetic_flow_dataframe[reversed_cols]

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_reversed)

    assert list(X_df.columns) == list(PRIMARY_FEATURE_COLUMNS)
    assert len(X_df.columns) == 76
    assert len(X_df) == len(synthetic_flow_dataframe)


def test_missing_feature_rejection(synthetic_flow_dataframe):
    """Verify that omitting any of the 76 features raises a descriptive ValueError."""
    # Drop two features
    df_missing = synthetic_flow_dataframe.drop(columns=["Flow Duration", "Total Fwd Packets"])

    with pytest.raises(ValueError, match="Missing 2 required feature"):
        validate_and_prepare_uploaded_data(df_missing)


def test_duplicate_column_handling(synthetic_flow_dataframe):
    """Verify Fwd Header Length.1 is resolved and ambiguous duplicate headers are rejected."""
    df = synthetic_flow_dataframe.copy()

    # 1. Known duplicate Fwd Header Length.1 should be resolved
    df[DUPLICATE_HEADER_COLUMN] = df[ORIGINAL_HEADER_COLUMN].copy()
    X_df, meta_df, _ = validate_and_prepare_uploaded_data(df)
    assert DUPLICATE_HEADER_COLUMN not in X_df.columns
    assert len(X_df.columns) == 76

    # 2. Ambiguous duplicate column names should raise ValueError
    df_ambiguous = pd.concat([df, df[["Flow Duration"]]], axis=1)
    with pytest.raises(ValueError, match="Ambiguous duplicate columns detected"):
        validate_and_prepare_uploaded_data(df_ambiguous)


def test_metadata_and_label_exclusion(synthetic_flow_dataframe):
    """Verify metadata and ground-truth labels are completely excluded from X_df."""
    X_df, meta_df, gt = validate_and_prepare_uploaded_data(synthetic_flow_dataframe)

    # Features matrix must NOT have any metadata column or label
    for meta_col in METADATA_COLUMNS:
        assert meta_col not in X_df.columns
    assert "Label" not in X_df.columns
    assert len(X_df.columns) == 76

    # Metadata and label must be captured separately
    assert not meta_df.empty
    assert "Destination Port" in meta_df.columns
    assert gt is not None
    assert len(gt) == len(synthetic_flow_dataframe)


def test_clean_76_feature_csv_support(synthetic_flow_dataframe):
    """Verify that a minimal CSV containing only the 76 features works without metadata."""
    df_76_only = synthetic_flow_dataframe[list(PRIMARY_FEATURE_COLUMNS)].copy()

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df_76_only)

    assert len(X_df.columns) == 76
    assert meta_df.empty
    assert gt is None


def test_preprocessor_reuse_and_infinity_handling(synthetic_flow_dataframe):
    """Verify that infinities and NaNs are imputed using the pre-fitted training preprocessor."""
    artifacts = load_all_dashboard_artifacts()
    prep_art = artifacts["preprocessor"]["artifact"]
    dt_art = artifacts["decision_tree"]["artifact"]
    iso_art = artifacts["isolation_forest"]["artifact"]

    # Insert infinities and NaNs into test data
    df = synthetic_flow_dataframe.copy()
    df.loc[0, "Flow Duration"] = np.inf
    df.loc[1, "Flow Bytes/s"] = -np.inf
    df.loc[2, "Flow Packets/s"] = np.nan

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)
    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_art,
        dt_artifact=dt_art,
        iso_artifact=iso_art,
        metadata_df=meta_df,
        ground_truth=gt,
    )

    assert len(results_df) == len(df)
    assert not results_df["Supervised Prediction"].isna().any()
    assert not results_df["Anomaly Flag"].isna().any()


def test_dual_engine_inference_and_threshold_decision(synthetic_flow_dataframe):
    """Verify Decision Tree predictions and Isolation Forest thresholding."""
    artifacts = load_all_dashboard_artifacts()
    prep_art = artifacts["preprocessor"]["artifact"]
    dt_art = artifacts["decision_tree"]["artifact"]
    iso_art = artifacts["isolation_forest"]["artifact"]
    threshold = float(iso_art["threshold"])

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(synthetic_flow_dataframe)
    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_art,
        dt_artifact=dt_art,
        iso_artifact=iso_art,
        metadata_df=meta_df,
        ground_truth=gt,
    )

    # 1. Supervised predictions must belong to target classes
    for pred in results_df["Supervised Prediction"]:
        assert pred in TARGET_CLASSES

    # 2. Anomaly decision rule check: score <= threshold -> Anomaly, else Normal
    for score, flag in zip(results_df["Anomaly Score Raw"], results_df["Anomaly Flag"]):
        if score <= threshold:
            assert flag == "Anomaly"
        else:
            assert flag == "Normal"

    # 3. Ground truth evaluation columns
    assert "Supervised Match" in results_df.columns
    assert "Actual Label" in results_df.columns


def test_batch_inference_consistency(synthetic_flow_dataframe):
    """Verify that batch_size=2 yields identical predictions to batch_size=10."""
    artifacts = load_all_dashboard_artifacts()
    prep_art = artifacts["preprocessor"]["artifact"]
    dt_art = artifacts["decision_tree"]["artifact"]
    iso_art = artifacts["isolation_forest"]["artifact"]

    X_df, meta_df, _ = validate_and_prepare_uploaded_data(synthetic_flow_dataframe)

    res_batch2 = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_art,
        dt_artifact=dt_art,
        iso_artifact=iso_art,
        batch_size=2,
    )

    res_batch10 = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_art,
        dt_artifact=dt_art,
        iso_artifact=iso_art,
        batch_size=10,
    )

    assert (res_batch2["Supervised Prediction"] == res_batch10["Supervised Prediction"]).all()
    assert (res_batch2["Anomaly Flag"] == res_batch10["Anomaly Flag"]).all()
    assert np.allclose(res_batch2["Anomaly Score Raw"], res_batch10["Anomaly Score Raw"])


def test_summary_metrics_and_csv_export(synthetic_flow_dataframe):
    """Verify summary metrics aggregation and CSV string serialization."""
    artifacts = load_all_dashboard_artifacts()
    prep_art = artifacts["preprocessor"]["artifact"]
    dt_art = artifacts["decision_tree"]["artifact"]
    iso_art = artifacts["isolation_forest"]["artifact"]
    threshold = float(iso_art["threshold"])

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(synthetic_flow_dataframe)
    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=prep_art,
        dt_artifact=dt_art,
        iso_artifact=iso_art,
        metadata_df=meta_df,
        ground_truth=gt,
    )

    metrics = compute_dashboard_summary_metrics(results_df, threshold)

    assert metrics["total_flows"] == len(synthetic_flow_dataframe)
    assert metrics["supervised_attacks"] + metrics["supervised_normal"] == metrics["total_flows"]
    assert 0.0 <= metrics["anomaly_rate_pct"] <= 100.0
    assert "accuracy_pct" in metrics

    # CSV serialization
    csv_str = results_df.to_csv(index=False)
    assert "Supervised Prediction" in csv_str
    assert "Isolation Forest Score" in csv_str
    assert "Analyst Triage Status" in csv_str


def test_missing_artifacts_handling(tmp_path: Path):
    """Verify that non-existent directories return unavailable statuses instead of crashing."""
    registry = load_all_dashboard_artifacts(models_dir=tmp_path / "empty_models")

    assert registry["decision_tree"]["status"] == "unavailable"
    assert registry["isolation_forest"]["status"] == "unavailable"
    assert registry["preprocessor"]["status"] == "unavailable"
    assert "File not found" in registry["decision_tree"]["error"]


def test_empty_and_oversized_upload_rejection():
    """Verify that empty DataFrames and uploads exceeding max_rows are rejected."""
    # Empty
    with pytest.raises(ValueError, match="contains no data rows"):
        validate_and_prepare_uploaded_data(pd.DataFrame())

    # Oversized
    df_large = pd.DataFrame(np.zeros((15, 76)), columns=list(PRIMARY_FEATURE_COLUMNS))
    with pytest.raises(ValueError, match="exceeding the memory safety limit"):
        validate_and_prepare_uploaded_data(df_large, max_rows=10)


def test_header_only_csv_rejection():
    """Verify that a CSV containing valid headers but zero data rows is cleanly rejected."""
    df_headers_only = pd.DataFrame(columns=list(PRIMARY_FEATURE_COLUMNS))
    with pytest.raises(ValueError, match="contains no data rows"):
        validate_and_prepare_uploaded_data(df_headers_only)


def test_non_numeric_corrupted_features_handling(synthetic_flow_dataframe):
    """Verify that non-numeric string corruptions are coerced to NaN and imputed via training medians."""
    artifacts = load_all_dashboard_artifacts()
    df = synthetic_flow_dataframe.copy()

    # Convert corrupted columns to object dtype as pandas does when parsing CSV with mixed text
    df["Flow Duration"] = df["Flow Duration"].astype(object)
    df["Flow Bytes/s"] = df["Flow Bytes/s"].astype(object)
    df["Flow Packets/s"] = df["Flow Packets/s"].astype(object)
    df["Total Fwd Packets"] = df["Total Fwd Packets"].astype(object)

    # Inject string corruptions into numeric feature columns
    df.loc[0, "Flow Duration"] = "corrupted_text"
    df.loc[1, "Flow Bytes/s"] = "N/A"
    df.loc[2, "Flow Packets/s"] = "unknown"
    df.loc[3, "Total Fwd Packets"] = "--"

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)

    # Coerced values must be NaN
    assert np.isnan(X_df.loc[0, "Flow Duration"])
    assert np.isnan(X_df.loc[1, "Flow Bytes/s"])
    assert np.isnan(X_df.loc[2, "Flow Packets/s"])
    assert np.isnan(X_df.loc[3, "Total Fwd Packets"])

    # Inference must succeed through training-fitted median imputation without refitting
    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=artifacts["preprocessor"]["artifact"],
        dt_artifact=artifacts["decision_tree"]["artifact"],
        iso_artifact=artifacts["isolation_forest"]["artifact"],
        metadata_df=meta_df,
        ground_truth=gt,
    )

    assert len(results_df) == len(df)
    assert not results_df["Supervised Prediction"].isna().any()
    assert not results_df["Anomaly Flag"].isna().any()
    assert not results_df["Risk Score"].isna().any()


def test_extra_unrelated_columns_safely_ignored(synthetic_flow_dataframe):
    """Verify that extra unrelated columns are safely ignored and excluded from model inputs."""
    df = synthetic_flow_dataframe.copy()
    df["Analyst_Notes"] = ["Note " + str(i) for i in range(len(df))]
    df["Arbitrary_Telemetry"] = 999.99
    df["Customer_Environment_ID"] = "PROD-VPC-01"

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)

    # Extra columns must NOT be in X_df
    assert "Analyst_Notes" not in X_df.columns
    assert "Arbitrary_Telemetry" not in X_df.columns
    assert "Customer_Environment_ID" not in X_df.columns
    assert len(X_df.columns) == 76
    assert list(X_df.columns) == list(PRIMARY_FEATURE_COLUMNS)


def test_all_missing_feature_column_median_imputation(synthetic_flow_dataframe):
    """Verify that an entire feature column of NaNs is safely imputed with training medians."""
    artifacts = load_all_dashboard_artifacts()
    df = synthetic_flow_dataframe.copy()

    # Set entire column to NaN
    df["Flow Duration"] = np.nan

    X_df, meta_df, gt = validate_and_prepare_uploaded_data(df)
    assert X_df["Flow Duration"].isna().all()

    results_df = run_dashboard_inference(
        X_df=X_df,
        preprocessor_artifact=artifacts["preprocessor"]["artifact"],
        dt_artifact=artifacts["decision_tree"]["artifact"],
        iso_artifact=artifacts["isolation_forest"]["artifact"],
        metadata_df=meta_df,
        ground_truth=gt,
    )

    assert len(results_df) == len(df)
    assert not results_df["Supervised Prediction"].isna().any()
    assert not results_df["Anomaly Flag"].isna().any()


def test_zero_byte_and_malformed_csv_stream_handling():
    """Verify pandas exception types raised by zero-byte and malformed CSV streams for app handling."""
    import io

    # Zero-byte stream
    with pytest.raises(pd.errors.EmptyDataError):
        pd.read_csv(io.StringIO(""))

    # Malformed CSV stream (inconsistent field counts)
    malformed_csv = "col1,col2,col3\n1,2,3\n4,5\n6,7,8,9,10"
    with pytest.raises(pd.errors.ParserError):
        pd.read_csv(io.StringIO(malformed_csv))

