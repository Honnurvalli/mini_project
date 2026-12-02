"""Unit tests for the Isolation Forest anomaly detection module (src.anomaly_detection).

Tests cover:
- Isolation Forest training and reproducibility.
- Anomaly score directionality (lower score = more anomalous).
- Batched scoring consistency.
- Threshold calibration logic on benign validation records.
- Predict anomaly classification relative to threshold.
- Artifact serialization and deserialization roundtrips.
- Defensive guards on benign training sampling.
- Distribution summary statistics computation.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest

from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.anomaly_detection import (
    calibrate_anomaly_threshold,
    compute_distribution_stats,
    load_anomaly_detector,
    predict_anomaly,
    sample_benign_training_data,
    save_anomaly_detector,
    score_samples_batched,
    train_isolation_forest,
)


def _create_synthetic_features(n_samples: int = 100) -> np.ndarray:
    """Helper to generate synthetic 76-feature float32 matrix."""
    rng = np.random.RandomState(42)
    return rng.randn(n_samples, len(PRIMARY_FEATURE_COLUMNS)).astype(np.float32)


def test_train_isolation_forest() -> None:
    """Test Isolation Forest training, parameter preservation, and reproducibility."""
    X = _create_synthetic_features(n_samples=100)

    model, elapsed = train_isolation_forest(
        X, n_estimators=10, max_samples=32, contamination="auto", random_state=42, n_jobs=1
    )

    assert isinstance(model, IsolationForest)
    assert len(model.estimators_) == 10
    assert elapsed > 0.0

    # Reproducibility check
    model2, _ = train_isolation_forest(
        X, n_estimators=10, max_samples=32, contamination="auto", random_state=42, n_jobs=1
    )
    s1 = model.decision_function(X)
    s2 = model2.decision_function(X)
    np.testing.assert_allclose(s1, s2)


def test_score_direction_and_batching() -> None:
    """Verify that lower scores represent outliers and that batching preserves exact scores."""
    rng = np.random.RandomState(42)
    n_features = len(PRIMARY_FEATURE_COLUMNS)

    # Inliers cluster around 0.0; Outliers cluster around 50.0
    X_inliers = rng.normal(loc=0.0, scale=1.0, size=(100, n_features)).astype(np.float32)
    X_outliers = rng.normal(loc=50.0, scale=1.0, size=(20, n_features)).astype(np.float32)

    model, _ = train_isolation_forest(X_inliers, n_estimators=20, max_samples=64, random_state=42)

    # Score directionality check
    scores_in = score_samples_batched(model, X_inliers, batch_size=25)
    scores_out = score_samples_batched(model, X_outliers, batch_size=5)

    assert np.mean(scores_in) > np.mean(scores_out), (
        "Inliers must have higher decision_function scores than outliers."
    )

    # Batched scoring vs direct scoring equivalence
    direct_scores = model.decision_function(X_inliers)
    np.testing.assert_allclose(scores_in, direct_scores, atol=1e-6)


def test_predict_anomaly_threshold() -> None:
    """Test that decision_function scores <= threshold are classified as anomaly (1)."""
    model = IsolationForest(n_estimators=10, max_samples=32, random_state=42)
    X = _create_synthetic_features(n_samples=50)
    model.fit(X)

    # Arbitrary threshold separating top half and bottom half
    raw_scores = model.decision_function(X)
    median_thresh = float(np.median(raw_scores))

    preds, returned_scores = predict_anomaly(model, X, threshold=median_thresh, batch_size=20)

    assert len(preds) == 50
    assert len(returned_scores) == 50
    np.testing.assert_allclose(returned_scores, raw_scores, atol=1e-6)

    # Verify classification logic: score <= threshold -> 1 (Anomaly), else 0 (Normal)
    expected_preds = (raw_scores <= median_thresh).astype(np.int8)
    np.testing.assert_array_equal(preds, expected_preds)


def test_save_and_load_anomaly_detector(tmp_path: Path) -> None:
    """Test serialization, deserialization, and prediction consistency."""
    X = _create_synthetic_features(n_samples=40)
    model, _ = train_isolation_forest(X, n_estimators=5, max_samples=32, random_state=42)
    threshold = -0.05
    meta = {"calibration": "1st_percentile", "alert_rate": 0.01}

    out_file = tmp_path / "test_if.joblib"
    saved_path = save_anomaly_detector(model, out_file, threshold=threshold, metadata=meta)

    assert saved_path.is_file()

    loaded = load_anomaly_detector(out_file)
    assert "model" in loaded
    assert "threshold" in loaded
    assert "feature_names" in loaded
    assert "metadata" in loaded

    assert loaded["threshold"] == -0.05
    assert loaded["metadata"] == meta
    assert loaded["feature_names"] == list(PRIMARY_FEATURE_COLUMNS)

    # Verify loaded model predictions match original
    p_orig, s_orig = predict_anomaly(model, X, threshold=threshold)
    p_loaded, s_loaded = predict_anomaly(loaded["model"], X, threshold=loaded["threshold"])
    np.testing.assert_array_equal(p_orig, p_loaded)
    np.testing.assert_allclose(s_orig, s_loaded, atol=1e-6)


def test_load_nonexistent_raises() -> None:
    """Test load_anomaly_detector raises FileNotFoundError for missing path."""
    with pytest.raises(FileNotFoundError, match="Anomaly detector artifact not found"):
        load_anomaly_detector("nonexistent/path/detector.joblib")


def test_compute_distribution_stats() -> None:
    """Test score distribution summary statistics computation."""
    data = np.arange(1, 101, dtype=np.float64)  # 1 to 100
    stats = compute_distribution_stats(data)

    assert stats["min"] == 1.0
    assert stats["max"] == 100.0
    assert stats["median"] == 50.5
    assert abs(stats["mean"] - 50.5) < 1e-5
    assert "p01" in stats and "q25" in stats and "q75" in stats and "p99" in stats


def test_sample_benign_training_data_guard_size(tmp_path: Path) -> None:
    """Test defensive error when requested sample size exceeds available benign records."""
    # Create mini dataset with only 10 benign records
    n_cols = len(PRIMARY_FEATURE_COLUMNS)
    X = pd.DataFrame(np.zeros((10, n_cols)), columns=PRIMARY_FEATURE_COLUMNS)
    y = pd.DataFrame({"Label": ["Normal"] * 10})
    meta = pd.DataFrame({"Timestamp": ["03/07/2017 08:30"] * 10})

    X.to_parquet(tmp_path / "train_features.parquet")
    y.to_parquet(tmp_path / "train_labels.parquet")
    meta.to_parquet(tmp_path / "train_metadata.parquet")

    with pytest.raises(ValueError, match="Requested sample_size .* exceeds available"):
        sample_benign_training_data(processed_dir=tmp_path, sample_size=100)
