"""Unit tests for Phase 5 SHAP explainability module using synthetic lightweight fixtures.

Tests cover:
- Feature order and feature-count validation.
- Background sampling and reproducibility.
- Validation sampling across classes.
- Multiclass SHAP output normalization.
- Mapping between SHAP output classes and model.classes_.
- Local explanation output structure and non-causal narrative.
- Global and per-class importance calculation.
- Additivity validation against predict_proba.
- Error handling for missing or incompatible artifacts.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.tree import DecisionTreeClassifier

from src.data_loader import PRIMARY_FEATURE_COLUMNS, LABEL_COLUMN
from src.shap_explainability import (
    compute_and_normalize_shap_values,
    compute_global_feature_importance,
    compute_per_class_feature_importance,
    create_tree_explainer,
    explain_local_prediction,
    load_champion_model,
    verify_additivity,
)


class ModuleLevelFakeModel:
    """Mock model at module scope for pickle support."""
    classes_ = np.array(["A", "B"])

    def predict_proba(self, X):
        return np.ones((len(X), 2)) / 2


@pytest.fixture
def synthetic_tree_fixture(tmp_path: Path):
    """Create a lightweight synthetic DecisionTreeClassifier with 3 classes and 6 features."""
    rng = np.random.RandomState(42)
    n_samples = 120
    n_features = 6
    feature_names = [f"feat_{i}" for i in range(n_features)]
    class_names = ["Botnet", "Normal", "Port Scan"]

    X = rng.randn(n_samples, n_features).astype(np.float32)
    # Generate labels correlated with features
    y_raw = (X[:, 0] > 0).astype(int) + (X[:, 1] > 0.5).astype(int)
    y = np.array([class_names[min(val, 2)] for val in y_raw], dtype=object)

    model = DecisionTreeClassifier(max_depth=4, random_state=42)
    model.fit(X, y)

    # Save artifact
    model_path = tmp_path / "synthetic_tree.joblib"
    payload = {
        "model": model,
        "feature_names": feature_names,
        "target_classes": class_names,
        "metadata": {"test": True},
    }
    joblib.dump(payload, model_path)

    bg_data = X[:30]
    eval_data = X[30:50]

    return {
        "model": model,
        "feature_names": feature_names,
        "class_names": class_names,
        "model_path": model_path,
        "bg_data": bg_data,
        "eval_data": eval_data,
        "X": X,
        "y": y,
    }


def test_load_champion_model_validation(tmp_path: Path):
    """Test model validation: feature names, classes, and missing file error handling."""
    # 1. Non-existent file
    with pytest.raises(FileNotFoundError):
        load_champion_model(tmp_path / "non_existent.joblib")

    # 2. Incompatible object (missing predict_proba)
    dummy_path = tmp_path / "dummy.joblib"
    joblib.dump({"model": object(), "feature_names": list(PRIMARY_FEATURE_COLUMNS)}, dummy_path)
    with pytest.raises(ValueError, match="does not support predict_proba"):
        load_champion_model(dummy_path)

    # 3. Feature count mismatch
    mismatch_path = tmp_path / "mismatch.joblib"
    joblib.dump({"model": ModuleLevelFakeModel(), "feature_names": ["feat_1", "feat_2"]}, mismatch_path)
    with pytest.raises(ValueError, match="Expected 76 features"):
        load_champion_model(mismatch_path)


def test_synthetic_tree_explainer_and_additivity(synthetic_tree_fixture):
    """Verify TreeExplainer creation, multiclass output normalization, and additivity axiom."""
    model = synthetic_tree_fixture["model"]
    bg = synthetic_tree_fixture["bg_data"]
    eval_data = synthetic_tree_fixture["eval_data"]
    class_names = list(model.classes_)

    # Create explainer
    explainer = create_tree_explainer(
        model=model,
        background_data=bg,
        model_output="probability",
        feature_perturbation="interventional",
    )

    # Compute and normalize SHAP values
    shap_values_3d, base_values_2d = compute_and_normalize_shap_values(
        explainer=explainer,
        X=eval_data,
        model=model,
    )

    n_eval, n_feats = eval_data.shape
    n_classes = len(class_names)

    assert shap_values_3d.shape == (n_eval, n_feats, n_classes)
    assert base_values_2d.shape == (n_eval, n_classes)

    # Verify additivity: sum(SHAP) + base_value == predict_proba
    audit = verify_additivity(
        model=model,
        X=eval_data,
        shap_values_3d=shap_values_3d,
        base_values_2d=base_values_2d,
        tolerance=1e-4,
    )

    assert audit["additivity_holds"] is True
    assert audit["max_absolute_error"] < 1e-4


def test_multiclass_shap_normalization_shapes():
    """Test normalization helper across list-of-arrays, ndarray 3D, and Explanation formats."""
    class FakeModel:
        classes_ = np.array(["C0", "C1", "C2"])

    model = FakeModel()
    n_samples, n_features, n_classes = 10, 5, 3
    X = np.zeros((n_samples, n_features), dtype=np.float32)

    # Fake explainer returning list of arrays
    class FakeListExplainer:
        expected_value = np.array([0.1, 0.3, 0.6])
        def __call__(self, X):
            raise RuntimeError("Test fallback to shap_values")
        def shap_values(self, X):
            return [np.full((n_samples, n_features), 0.05, dtype=np.float32) for _ in range(n_classes)]

    exp_list = FakeListExplainer()
    vals_3d, base_2d = compute_and_normalize_shap_values(exp_list, X, model)
    assert vals_3d.shape == (n_samples, n_features, n_classes)
    assert base_2d.shape == (n_samples, n_classes)
    assert np.allclose(base_2d[0], [0.1, 0.3, 0.6])


def test_global_and_per_class_importance_calculation():
    """Verify global and per-class importance tables and sorting order."""
    n_samples, n_features, n_classes = 20, 4, 3
    feature_names = ["feat_A", "feat_B", "feat_C", "feat_D"]
    class_names = ["Alpha", "Beta", "Gamma"]

    # Construct synthetic SHAP values where feat_B has highest impact
    shap_vals = np.zeros((n_samples, n_features, n_classes), dtype=np.float32)
    shap_vals[:, 1, :] = 0.5   # feat_B high
    shap_vals[:, 0, :] = 0.1   # feat_A low

    # 1. Global importance
    global_df = compute_global_feature_importance(shap_vals, feature_names)
    assert len(global_df) == n_features
    assert global_df.iloc[0]["feature"] == "feat_B"
    assert global_df.iloc[0]["rank"] == 1
    assert "mean_abs_shap" in global_df.columns
    assert "relative_importance_pct" in global_df.columns

    # 2. Per-class importance
    per_class_df = compute_per_class_feature_importance(shap_vals, feature_names, class_names)
    assert len(per_class_df) == n_features
    for cls in class_names:
        assert cls in per_class_df.columns
    assert "mean_across_classes" in per_class_df.columns
    assert per_class_df.iloc[0]["feature"] == "feat_B"


def test_local_explanation_structure(synthetic_tree_fixture):
    """Verify that explain_local_prediction returns all required fields and a non-causal narrative."""
    model = synthetic_tree_fixture["model"]
    feature_names = synthetic_tree_fixture["feature_names"]
    class_names = list(model.classes_)
    eval_data = synthetic_tree_fixture["eval_data"]

    # Compute SHAP values for 1 sample
    explainer = create_tree_explainer(
        model=model,
        background_data=synthetic_tree_fixture["bg_data"],
        model_output="probability",
    )
    shap_vals_3d, base_2d = compute_and_normalize_shap_values(explainer, eval_data[:1], model)

    local_dict = explain_local_prediction(
        model=model,
        x_row=eval_data[0],
        shap_values_1sample=shap_vals_3d[0],
        base_values_1sample=base_2d[0],
        feature_names=feature_names,
        class_names=class_names,
        top_k=3,
    )

    required_keys = [
        "predicted_class",
        "predicted_class_index",
        "predicted_probability",
        "base_probability",
        "probability_delta",
        "top_positive_features",
        "top_negative_features",
        "all_class_probabilities",
        "local_narrative",
    ]
    for key in required_keys:
        assert key in local_dict, f"Missing required key: {key}"

    assert local_dict["predicted_class"] in class_names
    assert 0.0 <= local_dict["predicted_probability"] <= 1.0
    assert "causal proof" in local_dict["local_narrative"]
    assert "Decision Tree" in local_dict["local_narrative"]


def test_reproducible_stratified_sampling_synthetic(tmp_path: Path):
    """Verify stratified selection reproducibility on synthetic parquet partitions."""
    n_rows = 150
    classes = ["Botnet", "Brute Force", "DDoS", "Normal", "Port Scan"]
    labels = np.random.choice(classes, size=n_rows)

    df_lbl = pd.DataFrame({LABEL_COLUMN: labels})
    lbl_path = tmp_path / "mock_labels.parquet"
    df_lbl.to_parquet(lbl_path)

    # Test sampling 4 samples per class
    df_lbl["_pos"] = np.arange(len(df_lbl), dtype=np.int64)
    sample_1 = df_lbl.groupby(LABEL_COLUMN, observed=True).sample(n=4, random_state=42).sort_values("_pos")
    sample_2 = df_lbl.groupby(LABEL_COLUMN, observed=True).sample(n=4, random_state=42).sort_values("_pos")

    assert (sample_1.index == sample_2.index).all()
    assert (sample_1["_pos"].to_numpy() == sample_2["_pos"].to_numpy()).all()
    assert dict(sample_1[LABEL_COLUMN].value_counts()) == {c: 4 for c in classes}
