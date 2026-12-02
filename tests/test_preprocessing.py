"""Unit tests for the preprocessing module (src.preprocessing).

Tests cover:
- Infinity sanitization (np.inf and -np.inf to np.nan).
- Separation of 5-class supervised records from held-out attack families.
- Stratified 70/15/15 train/val/test splitting and class preservation.
- Error handling for invalid split ratios and misaligned indices.
- Median imputer fitting strictly on training data (zero data leakage).
- Detection and rejection of leaked metadata columns during fitting.
- Rejection of invalid feature counts during fitting.
- Imputation of test/validation/held-out sets using training statistics.
- Absence of NaNs and infinities in imputed feature matrices.
- Serialization and deserialization of preprocessor artifacts with joblib.
- End-to-end execution of the five-class preprocessing pipeline.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.impute import SimpleImputer

from src.data_loader import (
    METADATA_COLUMNS,
    PRIMARY_FEATURE_COLUMNS,
)
from src.preprocessing import (
    DEFAULT_ARTIFACT_PATH,
    PreprocessedSplits,
    fit_median_imputer,
    impute_features,
    load_preprocessor_artifacts,
    load_processed_split,
    preprocess_five_class_pipeline,
    sanitize_infinities,
    save_preprocessor_artifacts,
    separate_supervised_and_heldout,
    stratified_train_val_test_split,
)


def _create_synthetic_dataset(
    num_rows: int = 200,
    include_heldout: bool = True,
    add_infinities: bool = True,
    add_nans: bool = True,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
    """Helper to create synthetic X (76 features), y, and meta (7 columns)."""
    rng = np.random.RandomState(42)

    # 76 primary numerical features
    feat_data = {
        col: rng.uniform(0.0, 100.0, size=num_rows)
        for col in PRIMARY_FEATURE_COLUMNS
    }
    X = pd.DataFrame(feat_data)

    if add_infinities:
        # Insert some +inf and -inf
        X.iloc[0, 0] = np.inf
        X.iloc[1, 1] = -np.inf
        X.iloc[5, 10] = np.inf

    if add_nans:
        # Insert some NaNs
        X.iloc[2, 0] = np.nan
        X.iloc[3, 2] = np.nan
        X.iloc[5, 0] = np.nan  # overlaps with inf row at col 10

    # Labels: 5 supervised classes + held-out classes
    supervised_labels = ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"]
    heldout_labels = ["DoS Hulk", "Infiltration"]

    if include_heldout:
        # 80% supervised, 20% held-out
        labels = []
        for i in range(num_rows):
            if i % 5 == 0:
                labels.append(rng.choice(heldout_labels))
            else:
                labels.append(rng.choice(supervised_labels))
        y = pd.Series(labels, name="Label")
    else:
        labels = [rng.choice(supervised_labels) for _ in range(num_rows)]
        y = pd.Series(labels, name="Label")

    # 7 metadata columns
    meta_data = {
        "Flow ID": [f"flow_{i}" for i in range(num_rows)],
        "Source IP": ["192.168.1.1"] * num_rows,
        "Source Port": [1000 + i for i in range(num_rows)],
        "Destination IP": ["10.0.0.1"] * num_rows,
        "Destination Port": [80] * num_rows,
        "Protocol": [6] * num_rows,
        "Timestamp": ["07/07/2017 08:30:00"] * num_rows,
    }
    meta = pd.DataFrame(meta_data)

    return X, y, meta


# =========================================================================
# 1. Infinity Sanitization Tests
# =========================================================================


def test_sanitize_infinities() -> None:
    """Test that positive and negative infinities are converted to NaN."""
    df = pd.DataFrame({
        "A": [1.0, np.inf, -np.inf, 4.0],
        "B": [10.0, 20.0, np.nan, 40.0],
        "C": ["str1", "str2", "str3", "str4"],
    })

    cleaned = sanitize_infinities(df)

    assert np.isnan(cleaned.loc[1, "A"])
    assert np.isnan(cleaned.loc[2, "A"])
    assert cleaned.loc[0, "A"] == 1.0
    assert cleaned.loc[3, "A"] == 4.0
    assert np.isnan(cleaned.loc[2, "B"])
    assert cleaned.loc[1, "B"] == 20.0
    assert list(cleaned["C"]) == ["str1", "str2", "str3", "str4"]


def test_sanitize_infinities_no_inf() -> None:
    """Test that DataFrame without infinities is returned unmodified."""
    df = pd.DataFrame({"A": [1.0, 2.0, 3.0], "B": [4.0, 5.0, 6.0]})
    cleaned = sanitize_infinities(df)
    pd.testing.assert_frame_equal(df, cleaned)


# =========================================================================
# 2. Separation of Supervised and Held-Out Sets
# =========================================================================


def test_separate_supervised_and_heldout() -> None:
    """Test proper separation into Dataset A (supervised) and Dataset C (held-out)."""
    X, y, meta = _create_synthetic_dataset(num_rows=100, include_heldout=True)

    (X_sup, y_sup, meta_sup), (X_held, y_held, meta_held) = separate_supervised_and_heldout(X, y, meta)

    # Supervised set must contain only the 5 approved classes
    supervised_classes = {"Normal", "DDoS", "Port Scan", "Brute Force", "Botnet"}
    assert set(y_sup.unique()).issubset(supervised_classes)

    # Held-out set must not contain any of the 5 supervised classes
    assert len(set(y_held.unique()).intersection(supervised_classes)) == 0

    # Total rows must reconcile exactly
    assert len(X_sup) + len(X_held) == 100
    assert len(y_sup) + len(y_held) == 100
    assert len(meta_sup) + len(meta_held) == 100

    # Indices must be aligned across X, y, and meta
    assert X_sup.index.equals(y_sup.index)
    assert X_sup.index.equals(meta_sup.index)
    assert X_held.index.equals(y_held.index)
    assert X_held.index.equals(meta_held.index)


# =========================================================================
# 3. Stratified Splitting Tests
# =========================================================================


def test_stratified_train_val_test_split() -> None:
    """Test 70/15/15 stratified partitioning preserves exact class ratios and index alignment."""
    # Create dataset with known class counts
    class_counts = {"Normal": 100, "Port Scan": 40, "DDoS": 40, "Brute Force": 10, "Botnet": 10}
    rows: list[str] = []
    for cls, cnt in class_counts.items():
        rows.extend([cls] * cnt)

    total_rows = len(rows)  # 200
    y = pd.Series(rows, name="Label")
    X = pd.DataFrame(np.random.randn(total_rows, 76), columns=PRIMARY_FEATURE_COLUMNS)
    meta = pd.DataFrame({"Flow ID": [f"f_{i}" for i in range(total_rows)]})

    (X_tr, y_tr, meta_tr), (X_v, y_v, meta_v), (X_te, y_te, meta_te) = stratified_train_val_test_split(
        X, y, meta, train_size=0.70, val_size=0.15, test_size=0.15, random_state=42
    )

    # Exact expected partition sizes
    assert len(X_tr) == 140
    assert len(X_v) == 30
    assert len(X_te) == 30

    # Check internal index alignment
    assert X_tr.index.equals(y_tr.index) and X_tr.index.equals(meta_tr.index)
    assert X_v.index.equals(y_v.index) and X_v.index.equals(meta_v.index)
    assert X_te.index.equals(y_te.index) and X_te.index.equals(meta_te.index)

    # Check partition disjointness
    tr_idx = set(X_tr.index)
    v_idx = set(X_v.index)
    te_idx = set(X_te.index)
    assert tr_idx.isdisjoint(v_idx)
    assert tr_idx.isdisjoint(te_idx)
    assert v_idx.isdisjoint(te_idx)
    assert tr_idx | v_idx | te_idx == set(X.index)

    # Check class distribution preservation (stratification)
    for cls, cnt in class_counts.items():
        orig_ratio = cnt / total_rows
        tr_ratio = (y_tr == cls).sum() / len(y_tr)
        val_ratio = (y_val_cnt := (y_v == cls).sum()) / len(y_v)
        te_ratio = (y_te == cls).sum() / len(y_te)

        # Proportions must closely match within rounding margin
        assert abs(tr_ratio - orig_ratio) < 0.05
        assert abs(val_ratio - orig_ratio) < 0.05
        assert abs(te_ratio - orig_ratio) < 0.05
        # Rare classes must be present in every partition
        assert (y_tr == cls).sum() > 0
        assert (y_v == cls).sum() > 0
        assert (y_te == cls).sum() > 0


def test_stratified_split_invalid_proportions() -> None:
    """Test that split raises ValueError when fractions do not sum to 1.0."""
    X, y, meta = _create_synthetic_dataset(num_rows=20, include_heldout=False)
    with pytest.raises(ValueError, match="Split sizes must sum to 1.0"):
        stratified_train_val_test_split(X, y, meta, train_size=0.80, val_size=0.15, test_size=0.15)


def test_stratified_split_misaligned_indices() -> None:
    """Test that split raises ValueError when X, y, or meta indices differ."""
    X, y, meta = _create_synthetic_dataset(num_rows=20, include_heldout=False)
    y_misaligned = y.copy()
    y_misaligned.index = range(100, 120)

    with pytest.raises(ValueError, match="Indices of X, y, and meta must be identical"):
        stratified_train_val_test_split(X, y_misaligned, meta)


# =========================================================================
# 4. Median Imputer Fitting and Leakage Prevention Tests
# =========================================================================


def test_fit_median_imputer_valid() -> None:
    """Test median imputer fits properly on 76 features containing inf and nan."""
    X, _, _ = _create_synthetic_dataset(num_rows=50, include_heldout=False, add_infinities=True, add_nans=True)

    imputer = fit_median_imputer(X, expected_feature_count=76)

    assert isinstance(imputer, SimpleImputer)
    assert len(imputer.statistics_) == 76
    # All learned statistics must be finite numbers
    assert np.all(np.isfinite(imputer.statistics_))


def test_fit_median_imputer_rejects_wrong_feature_count() -> None:
    """Test that fit_median_imputer rejects DataFrames with unexpected column counts."""
    df_wrong = pd.DataFrame(np.random.randn(20, 50))
    with pytest.raises(ValueError, match="Expected 76 features in X_train, got 50"):
        fit_median_imputer(df_wrong, expected_feature_count=76)


def test_fit_median_imputer_rejects_leaked_metadata() -> None:
    """Test defensive rejection when metadata columns leak into feature matrix."""
    df_leaked = pd.DataFrame(np.random.randn(20, 76), columns=PRIMARY_FEATURE_COLUMNS)
    # Tamper with one column name to mimic metadata leakage
    cols = list(df_leaked.columns)
    cols[0] = "Destination Port"
    df_leaked.columns = cols

    with pytest.raises(ValueError, match="Metadata column.*detected in training feature matrix"):
        fit_median_imputer(df_leaked, expected_feature_count=76)


def test_zero_data_leakage_imputation() -> None:
    """Verify that imputer strictly applies training statistics to unseen test data."""
    # Training set with known median = 20.0
    df_train = pd.DataFrame({"feat": [10.0, 20.0, 30.0]})
    imputer = fit_median_imputer(df_train, expected_feature_count=1)

    assert imputer.statistics_[0] == 20.0

    # Unseen test set with an extreme distribution and a NaN
    df_test = pd.DataFrame({"feat": [1000.0, 2000.0, np.nan, np.inf]})
    df_test_imputed = impute_features(imputer, df_test)

    # The missing and infinite test values must be imputed with 20.0 (from train), NOT test median
    assert df_test_imputed.loc[2, "feat"] == 20.0
    assert df_test_imputed.loc[3, "feat"] == 20.0
    assert df_test_imputed.loc[0, "feat"] == 1000.0
    assert df_test_imputed.loc[1, "feat"] == 2000.0


# =========================================================================
# 5. Feature Imputation and Post-Imputation Integrity Tests
# =========================================================================


def test_impute_features_removes_all_nan_and_inf() -> None:
    """Test that impute_features leaves zero NaNs and zero infinities."""
    X, _, _ = _create_synthetic_dataset(num_rows=40, include_heldout=False, add_infinities=True, add_nans=True)
    imputer = fit_median_imputer(X, expected_feature_count=76)

    # Impute dirty data
    X_imputed = impute_features(imputer, X)

    assert isinstance(X_imputed, pd.DataFrame)
    assert X_imputed.shape == (40, 76)
    assert X_imputed.isna().sum().sum() == 0
    assert np.isinf(X_imputed.to_numpy()).sum() == 0
    assert X_imputed.index.equals(X.index)
    assert list(X_imputed.columns) == list(X.columns)


# =========================================================================
# 6. Artifact Serialization and Deserialization Tests
# =========================================================================


def test_save_and_load_preprocessor_artifacts(tmp_path: Path) -> None:
    """Test joblib persistence and reloading of fitted preprocessor."""
    X, _, _ = _create_synthetic_dataset(num_rows=30, include_heldout=False)
    imputer = fit_median_imputer(X, expected_feature_count=76)
    feature_names = list(X.columns)
    sample_meta = {"total_rows": 30, "status": "verified"}

    artifact_file = tmp_path / "test_preprocessor.joblib"
    saved_path = save_preprocessor_artifacts(
        imputer=imputer,
        feature_names=feature_names,
        output_path=artifact_file,
        metadata=sample_meta,
    )

    assert saved_path.is_file()

    # Load back
    loaded = load_preprocessor_artifacts(artifact_file)

    assert "imputer" in loaded
    assert "feature_names" in loaded
    assert "num_features" in loaded
    assert "metadata" in loaded

    assert loaded["feature_names"] == feature_names
    assert loaded["num_features"] == 76
    assert loaded["metadata"] == sample_meta

    # Verify loaded imputer produces identical results
    test_df = pd.DataFrame(np.random.randn(5, 76), columns=PRIMARY_FEATURE_COLUMNS)
    test_df.iloc[0, 0] = np.nan
    orig_res = impute_features(imputer, test_df)
    loaded_res = impute_features(loaded["imputer"], test_df)
    pd.testing.assert_frame_equal(orig_res, loaded_res)


def test_load_nonexistent_artifact_raises() -> None:
    """Test load_preprocessor_artifacts raises FileNotFoundError for missing path."""
    with pytest.raises(FileNotFoundError, match="Preprocessor artifact not found"):
        load_preprocessor_artifacts("nonexistent/path/preprocessor.joblib")


# =========================================================================
# 7. End-to-End Five-Class Preprocessing Pipeline Tests
# =========================================================================


def test_preprocess_five_class_pipeline_end_to_end(tmp_path: Path) -> None:
    """Test the complete 5-class preprocessing pipeline."""
    X, y, meta = _create_synthetic_dataset(
        num_rows=200,
        include_heldout=True,
        add_infinities=True,
        add_nans=True,
    )

    artifact_path = tmp_path / "e2e_preprocessor.joblib"

    splits, heldout = preprocess_five_class_pipeline(
        X, y, meta, random_state=42, artifact_path=artifact_path
    )

    # 1. Verify splits container
    assert isinstance(splits, PreprocessedSplits)
    assert splits.train_size + splits.val_size + splits.test_size == splits.total_size

    # 2. Verify 76 features in all partitions
    assert splits.X_train.shape[1] == 76
    assert splits.X_val.shape[1] == 76
    assert splits.X_test.shape[1] == 76
    assert splits.feature_names == list(PRIMARY_FEATURE_COLUMNS)

    # 3. Verify zero NaNs and zero infinities in all feature matrices
    assert splits.X_train.isna().sum().sum() == 0
    assert np.isinf(splits.X_train.to_numpy()).sum() == 0
    assert splits.X_val.isna().sum().sum() == 0
    assert np.isinf(splits.X_val.to_numpy()).sum() == 0
    assert splits.X_test.isna().sum().sum() == 0
    assert np.isinf(splits.X_test.to_numpy()).sum() == 0

    # 4. Verify 7 metadata columns preserved outside feature matrices
    assert splits.meta_train.shape[1] == 7
    assert splits.meta_val.shape[1] == 7
    assert splits.meta_test.shape[1] == 7
    assert list(splits.meta_train.columns) == list(METADATA_COLUMNS)

    # 5. Verify supervised labels only in y splits
    supervised_set = {"Normal", "DDoS", "Port Scan", "Brute Force", "Botnet"}
    assert set(splits.y_train.unique()).issubset(supervised_set)
    assert set(splits.y_val.unique()).issubset(supervised_set)
    assert set(splits.y_test.unique()).issubset(supervised_set)

    # 6. Verify held-out dataset isolation and imputation
    assert heldout is not None
    X_held, y_held, meta_held = heldout
    assert X_held.shape[1] == 76
    assert X_held.isna().sum().sum() == 0
    assert np.isinf(X_held.to_numpy()).sum() == 0
    assert meta_held.shape[1] == 7
    assert len(set(y_held.unique()).intersection(supervised_set)) == 0

    # 7. Verify artifact serialization
    assert artifact_path.is_file()
    loaded_art = load_preprocessor_artifacts(artifact_path)
    assert loaded_art["num_features"] == 76
    assert loaded_art["metadata"]["total_size"] == splits.total_size


def test_preprocess_five_class_pipeline_no_supervised_records_raises() -> None:
    """Test that pipeline raises ValueError if no supervised records are present."""
    X = pd.DataFrame(np.ones((10, 76)), columns=PRIMARY_FEATURE_COLUMNS)
    y = pd.Series(["DoS Hulk"] * 10, name="Label")
    meta = pd.DataFrame({"Flow ID": range(10)})

    with pytest.raises(ValueError, match="No supervised 5-class records found"):
        preprocess_five_class_pipeline(X, y, meta, artifact_path=None)


def test_preprocess_five_class_pipeline_no_heldout() -> None:
    """Test pipeline execution when no held-out records exist."""
    # Balanced classes with 30 rows each (150 total) to satisfy stratified split requirements
    supervised_labels = ["Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"]
    y_list = [cls for cls in supervised_labels for _ in range(30)]
    n_rows = len(y_list)
    X = pd.DataFrame(np.random.randn(n_rows, 76), columns=PRIMARY_FEATURE_COLUMNS)
    y = pd.Series(y_list, name="Label")
    meta = pd.DataFrame({"Flow ID": [f"f_{i}" for i in range(n_rows)]})

    splits, heldout = preprocess_five_class_pipeline(X, y, meta, artifact_path=None)

    assert isinstance(splits, PreprocessedSplits)
    assert heldout is None
    assert splits.total_size == 150


def test_preprocessed_splits_summary_dict() -> None:
    """Test PreprocessedSplits summary_dict returns complete split statistics."""
    X = pd.DataFrame(np.ones((10, 76)), columns=PRIMARY_FEATURE_COLUMNS)
    y = pd.Series(["Normal"] * 10)
    meta = pd.DataFrame({"Source Port": range(10)})

    splits = PreprocessedSplits(
        X_train=X.iloc[:6],
        y_train=y.iloc[:6],
        meta_train=meta.iloc[:6],
        X_val=X.iloc[6:8],
        y_val=y.iloc[6:8],
        meta_val=meta.iloc[6:8],
        X_test=X.iloc[8:],
        y_test=y.iloc[8:],
        meta_test=meta.iloc[8:],
    )

    summary = splits.summary_dict()
    assert summary["total_size"] == 10
    assert summary["train_size"] == 6
    assert summary["val_size"] == 2
    assert summary["test_size"] == 2
    assert summary["num_features"] == 76
    assert summary["class_distribution_train"] == {"Normal": 6}
    assert summary["class_distribution_val"] == {"Normal": 2}
    assert summary["class_distribution_test"] == {"Normal": 2}


# =========================================================================
# 8. load_processed_split Tests
# =========================================================================


def test_load_processed_split_valid(tmp_path: Path) -> None:
    """Test loading preprocessed split from disk."""
    X = pd.DataFrame(np.ones((5, 76)), columns=PRIMARY_FEATURE_COLUMNS, index=range(5))
    y = pd.DataFrame({"Label": ["Normal"] * 5}, index=range(5))
    meta = pd.DataFrame({"Flow ID": [f"f_{i}" for i in range(5)]}, index=range(5))

    X.to_parquet(tmp_path / "train_features.parquet")
    y.to_parquet(tmp_path / "train_labels.parquet")
    meta.to_parquet(tmp_path / "train_metadata.parquet")

    X_l, y_l, meta_l = load_processed_split("train", processed_dir=tmp_path)

    assert X_l.shape == (5, 76)
    assert len(y_l) == 5
    assert list(y_l) == ["Normal"] * 5
    assert meta_l.shape == (5, 1)
    assert X_l.index.equals(y_l.index)


def test_load_processed_split_invalid_name() -> None:
    """Test ValueError for invalid split name."""
    with pytest.raises(ValueError, match="Invalid split name 'invalid'"):
        load_processed_split("invalid")


def test_load_processed_split_missing_file(tmp_path: Path) -> None:
    """Test FileNotFoundError when parquet file does not exist."""
    with pytest.raises(FileNotFoundError, match="Processed artifact not found"):
        load_processed_split("train", processed_dir=tmp_path)


