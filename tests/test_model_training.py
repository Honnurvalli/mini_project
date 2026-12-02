"""Unit tests for the supervised classification model training module (src.model_training).

Tests cover:
- Metric computation (accuracy, macro/weighted precision/recall/F1, FPR, confusion matrix).
- Decision Tree training, class preservation, and reproducibility.
- Random Forest training, class preservation, and reproducibility.
- Serialization and deserialization of model artifacts.
- Prediction consistency of reloaded models.
- Verification that all 5 classes are handled and predicted.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.model_training import (
    TARGET_CLASSES,
    compute_evaluation_metrics,
    load_feature_array,
    load_trained_model,
    save_trained_model,
    train_decision_tree,
    train_random_forest,
)


def _create_synthetic_data(num_rows: int = 100) -> tuple[np.ndarray, np.ndarray]:
    """Helper to create synthetic 76-feature float32 matrix and 5-class labels."""
    rng = np.random.RandomState(42)
    X = rng.randn(num_rows, len(PRIMARY_FEATURE_COLUMNS)).astype(np.float32)

    # Balanced 5-class labels
    labels = []
    for i in range(num_rows):
        labels.append(TARGET_CLASSES[i % len(TARGET_CLASSES)])
    y = np.array(labels, dtype=object)

    return X, y


def test_compute_evaluation_metrics() -> None:
    """Test comprehensive metric computation including FPR and per-class metrics."""
    y_true = np.array(["Normal", "Normal", "DDoS", "Port Scan", "Brute Force", "Botnet"])
    # Introduce one false alarm on Normal (Normal -> DDoS) and one correct
    y_pred = np.array(["Normal", "DDoS", "DDoS", "Port Scan", "Brute Force", "Botnet"])

    metrics = compute_evaluation_metrics(
        y_true=y_true,
        y_pred=y_pred,
        model_name="TestModel",
        split_name="validation",
        elapsed_train=1.5,
        elapsed_predict=0.05,
        class_order=TARGET_CLASSES,
    )

    assert metrics["model_name"] == "TestModel"
    assert metrics["split"] == "validation"
    assert metrics["total_samples"] == 6
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert 0.0 <= metrics["f1_macro"] <= 1.0
    assert 0.0 <= metrics["f1_weighted"] <= 1.0

    # Normal: 1 correct out of 2 -> FPR = 1/2 = 0.5
    assert metrics["false_positive_rate_normal"] == 0.5
    assert metrics["normal_false_alarms"] == 1

    # Check per-class dictionary
    assert set(metrics["per_class"].keys()) == set(TARGET_CLASSES)
    assert metrics["per_class"]["Normal"]["support"] == 2
    assert metrics["per_class"]["DDoS"]["support"] == 1

    # Check confusion matrix shape (5x5)
    cm = np.array(metrics["confusion_matrix"])
    assert cm.shape == (5, 5)


def test_train_decision_tree() -> None:
    """Test Decision Tree training, reproducibility, and 5-class coverage."""
    X, y = _create_synthetic_data(num_rows=100)

    dt, elapsed = train_decision_tree(
        X, y, random_state=42, max_depth=10, min_samples_split=2, min_samples_leaf=1
    )

    assert isinstance(dt, DecisionTreeClassifier)
    assert elapsed > 0.0
    assert set(dt.classes_) == set(TARGET_CLASSES)

    # Test prediction
    preds = dt.predict(X)
    assert len(preds) == len(y)
    assert set(preds).issubset(set(TARGET_CLASSES))

    # Verify reproducibility with same random seed
    dt2, _ = train_decision_tree(
        X, y, random_state=42, max_depth=10, min_samples_split=2, min_samples_leaf=1
    )
    assert np.array_equal(dt.predict(X), dt2.predict(X))


def test_train_random_forest() -> None:
    """Test Random Forest training, reproducibility, and 5-class coverage."""
    X, y = _create_synthetic_data(num_rows=100)

    rf, elapsed = train_random_forest(
        X, y, n_estimators=3, max_depth=5, random_state=42, n_jobs=1
    )

    assert isinstance(rf, RandomForestClassifier)
    assert len(rf.estimators_) == 3
    assert elapsed > 0.0
    assert set(rf.classes_) == set(TARGET_CLASSES)

    preds = rf.predict(X)
    assert len(preds) == len(y)
    assert set(preds).issubset(set(TARGET_CLASSES))

    # Verify reproducibility
    rf2, _ = train_random_forest(
        X, y, n_estimators=3, max_depth=5, random_state=42, n_jobs=1
    )
    assert np.array_equal(rf.predict(X), rf2.predict(X))


def test_save_and_load_trained_model(tmp_path: Path) -> None:
    """Test model serialization, deserialization, and prediction consistency."""
    X, y = _create_synthetic_data(num_rows=50)
    dt, _ = train_decision_tree(X, y, random_state=42, max_depth=5)
    sample_meta = {"accuracy": 0.99, "model": "DT"}

    model_file = tmp_path / "test_dt.joblib"
    saved_path = save_trained_model(dt, model_file, metadata=sample_meta)

    assert saved_path.is_file()

    # Load back
    loaded = load_trained_model(model_file)
    assert "model" in loaded
    assert "feature_names" in loaded
    assert "target_classes" in loaded
    assert "metadata" in loaded

    assert loaded["metadata"] == sample_meta
    assert loaded["feature_names"] == list(PRIMARY_FEATURE_COLUMNS)
    assert loaded["target_classes"] == list(TARGET_CLASSES)

    # Verify predictions from loaded model are 100% identical
    orig_preds = dt.predict(X)
    loaded_preds = loaded["model"].predict(X)
    assert np.array_equal(orig_preds, loaded_preds)


def test_load_trained_model_nonexistent_raises() -> None:
    """Test load_trained_model raises FileNotFoundError for missing path."""
    with pytest.raises(FileNotFoundError, match="Model file not found"):
        load_trained_model("nonexistent/model.joblib")


def test_load_feature_array_missing_file(tmp_path: Path) -> None:
    """Test load_feature_array raises FileNotFoundError when parquet file is missing."""
    with pytest.raises(FileNotFoundError, match="Feature file not found"):
        load_feature_array("missing_split", processed_dir=tmp_path)
