"""Explainable AI (SHAP) module for the champion Decision Tree classifier.

This module implements:
- Stratified sampling of training background records (200 rows across 5 classes).
- Stratified sampling of validation explanation records (500 rows across 5 classes).
- Memory-conscious column-by-column feature ingestion from processed Parquet partitions.
- Exact SHAP TreeExplainer construction with interventional probability perturbation.
- Additivity verification against predicted class probabilities within numerical tolerance.
- Global and per-class mean absolute SHAP feature importance calculation.
- Local feature attribution with non-causal probability delta interpretation.
- Publication-quality visualizations (global summary, global stacked bars, per-class bars, local waterfalls).
- Artifact serialization for Streamlit dashboard integration.
"""

from __future__ import annotations

import gc
import json
import logging
import time
from pathlib import Path
from typing import Any, Sequence

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import shap

from src.data_loader import PRIMARY_FEATURE_COLUMNS, LABEL_COLUMN
from src.model_training import TARGET_CLASSES, load_trained_model

logger = logging.getLogger(__name__)

# Default directories and parameters
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "dataset" / "processed"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_SHAP_DIR = PROJECT_ROOT / "results" / "shap"
DEFAULT_RANDOM_STATE = 42
BACKGROUND_PER_CLASS = 40  # 40 * 5 = 200 background rows
VALIDATION_PER_CLASS = 100  # 100 * 5 = 500 validation explanation rows


def load_champion_model(
    model_path: str | Path = DEFAULT_MODELS_DIR / "decision_tree.joblib",
) -> tuple[Any, list[str], list[str]]:
    """Load the champion Decision Tree classifier and validate feature/class specifications.

    Parameters
    ----------
    model_path : str or Path, default="models/decision_tree.joblib"
        Path to the saved Decision Tree joblib artifact.

    Returns
    -------
    tuple[Any, list[str], list[str]]
        (model, feature_names, target_classes)
    """
    path = Path(model_path)
    artifact = load_trained_model(path)

    model = artifact["model"]
    feature_names = list(artifact.get("feature_names", PRIMARY_FEATURE_COLUMNS))
    target_classes = list(artifact.get("target_classes", TARGET_CLASSES))

    if not hasattr(model, "predict_proba"):
        raise ValueError(f"Loaded model {type(model)} does not support predict_proba.")
    if not hasattr(model, "classes_"):
        raise ValueError(f"Loaded model {type(model)} has no classes_ attribute.")

    if len(feature_names) != len(PRIMARY_FEATURE_COLUMNS):
        raise ValueError(
            f"Expected {len(PRIMARY_FEATURE_COLUMNS)} features, found {len(feature_names)}."
        )

    logger.info(
        "Loaded champion model: %s with %d features and %d classes: %s",
        type(model).__name__,
        len(feature_names),
        len(model.classes_),
        model.classes_.tolist(),
    )
    return model, feature_names, target_classes


def select_training_background(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    n_samples_per_class: int = BACKGROUND_PER_CLASS,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> tuple[np.ndarray, pd.Series, list[int]]:
    """Select a reproducible, class-stratified background sample from the training partition.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    n_samples_per_class : int, default=40
        Number of background samples per class (total = 5 * n_samples_per_class).
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    tuple[np.ndarray, pd.Series, list[int]]
        (X_bg, y_bg, bg_partition_indices)
    """
    proc_dir = Path(processed_dir)
    lbl_file = proc_dir / "train_labels.parquet"
    feat_file = proc_dir / "train_features.parquet"

    for f in (lbl_file, feat_file):
        if not f.is_file():
            raise FileNotFoundError(f"Required training partition file missing: {f.resolve()}")

    lbl_df = pd.read_parquet(lbl_file)
    lbl_df["_pos"] = np.arange(len(lbl_df), dtype=np.int64)

    sampled = lbl_df.groupby(LABEL_COLUMN, observed=True).sample(
        n=n_samples_per_class, random_state=random_state
    ).sort_values("_pos")

    pos_indices = sampled["_pos"].to_numpy()
    bg_partition_indices = sampled.index.tolist()
    y_bg = sampled[LABEL_COLUMN].copy()

    n_samples = len(pos_indices)
    n_features = len(PRIMARY_FEATURE_COLUMNS)
    X_bg = np.empty((n_samples, n_features), dtype=np.float32)

    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        col_tab = pq.read_table(feat_file, columns=[col])
        X_bg[:, j] = col_tab.column(0).to_numpy()[pos_indices]

    del lbl_df, sampled
    gc.collect()

    logger.info(
        "Extracted training background: %d samples (%s) across %d features.",
        len(X_bg),
        dict(y_bg.value_counts()),
        n_features,
    )
    return X_bg, y_bg, bg_partition_indices


def select_validation_samples(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    n_samples_per_class: int = VALIDATION_PER_CLASS,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> tuple[np.ndarray, pd.Series, list[int]]:
    """Select a reproducible, class-stratified explanation sample from the validation partition.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    n_samples_per_class : int, default=100
        Number of explanation samples per class (total = 5 * n_samples_per_class).
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    tuple[np.ndarray, pd.Series, list[int]]
        (X_val, y_val, val_partition_indices)
    """
    proc_dir = Path(processed_dir)
    lbl_file = proc_dir / "val_labels.parquet"
    feat_file = proc_dir / "val_features.parquet"

    for f in (lbl_file, feat_file):
        if not f.is_file():
            raise FileNotFoundError(f"Required validation partition file missing: {f.resolve()}")

    lbl_df = pd.read_parquet(lbl_file)
    lbl_df["_pos"] = np.arange(len(lbl_df), dtype=np.int64)

    sampled = lbl_df.groupby(LABEL_COLUMN, observed=True).sample(
        n=n_samples_per_class, random_state=random_state
    ).sort_values("_pos")

    pos_indices = sampled["_pos"].to_numpy()
    val_partition_indices = sampled.index.tolist()
    y_val = sampled[LABEL_COLUMN].copy()

    n_samples = len(pos_indices)
    n_features = len(PRIMARY_FEATURE_COLUMNS)
    X_val = np.empty((n_samples, n_features), dtype=np.float32)

    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        col_tab = pq.read_table(feat_file, columns=[col])
        X_val[:, j] = col_tab.column(0).to_numpy()[pos_indices]

    del lbl_df, sampled
    gc.collect()

    logger.info(
        "Extracted validation explanation set: %d samples (%s) across %d features.",
        len(X_val),
        dict(y_val.value_counts()),
        n_features,
    )
    return X_val, y_val, val_partition_indices


def create_tree_explainer(
    model: Any,
    background_data: np.ndarray,
    model_output: str = "probability",
    feature_perturbation: str = "interventional",
) -> shap.TreeExplainer:
    """Create a SHAP TreeExplainer with background masking and interventional probability output.

    Parameters
    ----------
    model : Any
        Fitted DecisionTreeClassifier.
    background_data : np.ndarray
        Background feature matrix (e.g. 200 x 76).
    model_output : str, default="probability"
        Output space for explanations ('probability' or 'raw').
    feature_perturbation : str, default="interventional"
        Feature perturbation mode ('interventional' or 'tree_path_dependent').

    Returns
    -------
    shap.TreeExplainer
        Configured TreeExplainer instance.
    """
    try:
        masker = shap.maskers.Independent(background_data, max_samples=len(background_data))
        explainer = shap.TreeExplainer(
            model,
            data=masker,
            feature_perturbation=feature_perturbation,
            model_output=model_output,
        )
        logger.info(
            "Created TreeExplainer (mode=%s, output=%s, background_samples=%d).",
            feature_perturbation,
            model_output,
            len(background_data),
        )
        return explainer
    except Exception as exc:
        logger.warning(
            "Interventional TreeExplainer failed (%s). Falling back to tree_path_dependent.", exc
        )
        # Compatible fallback
        explainer = shap.TreeExplainer(
            model,
            feature_perturbation="tree_path_dependent",
            model_output=model_output,
        )
        return explainer


def compute_and_normalize_shap_values(
    explainer: shap.TreeExplainer,
    X: np.ndarray,
    model: Any,
) -> tuple[np.ndarray, np.ndarray]:
    """Compute and standardize multiclass SHAP values into an (N, D, C) array and (N, C) base values.

    Parameters
    ----------
    explainer : shap.TreeExplainer
        Configured TreeExplainer.
    X : np.ndarray
        Evaluation feature matrix of shape (N, D).
    model : Any
        Underlying classification model providing classes_.

    Returns
    -------
    tuple[np.ndarray, np.ndarray]
        (shap_values_3d, base_values_2d) where:
        shap_values_3d: np.ndarray of shape (N, D, C)
        base_values_2d: np.ndarray of shape (N, C)
    """
    n_samples, n_features = X.shape
    n_classes = len(model.classes_)

    # Compute raw output via explainer call or shap_values
    try:
        raw_output = explainer(X)
    except Exception:
        raw_output = explainer.shap_values(X)

    # 1. Normalize shap_values to (N, D, C)
    if isinstance(raw_output, shap.Explanation):
        vals = raw_output.values
        if vals.ndim == 2:  # Binary case (N, D) -> (N, D, 2)
            shap_values_3d = np.stack([-vals, vals], axis=-1).astype(np.float32)
        elif vals.ndim == 3:  # Multiclass (N, D, C)
            shap_values_3d = vals.astype(np.float32)
        else:
            raise ValueError(f"Unexpected Explanation.values ndim: {vals.ndim}")

        base_raw = raw_output.base_values
        if np.isscalar(base_raw):
            base_values_2d = np.full((n_samples, n_classes), float(base_raw), dtype=np.float32)
        elif isinstance(base_raw, np.ndarray):
            if base_raw.ndim == 1:
                if len(base_raw) == n_classes:
                    base_values_2d = np.tile(base_raw, (n_samples, 1)).astype(np.float32)
                else:
                    base_values_2d = np.repeat(base_raw[:, np.newaxis], n_classes, axis=1).astype(np.float32)
            elif base_raw.ndim == 2:
                base_values_2d = base_raw.astype(np.float32)
            else:
                base_values_2d = np.full((n_samples, n_classes), 0.0, dtype=np.float32)
        else:
            base_values_2d = np.full((n_samples, n_classes), 0.0, dtype=np.float32)

    elif isinstance(raw_output, list):
        # List of length C, each of shape (N, D)
        shap_values_3d = np.stack(raw_output, axis=-1).astype(np.float32)
        ev = getattr(explainer, "expected_value", np.zeros(n_classes))
        if np.isscalar(ev):
            base_values_2d = np.full((n_samples, n_classes), float(ev), dtype=np.float32)
        else:
            base_values_2d = np.tile(np.asarray(ev, dtype=np.float32), (n_samples, 1))

    elif isinstance(raw_output, np.ndarray):
        if raw_output.ndim == 3:
            shap_values_3d = raw_output.astype(np.float32)
        elif raw_output.ndim == 2:
            shap_values_3d = np.stack([-raw_output, raw_output], axis=-1).astype(np.float32)
        else:
            raise ValueError(f"Unexpected ndarray ndim: {raw_output.ndim}")

        ev = getattr(explainer, "expected_value", np.zeros(n_classes))
        if np.isscalar(ev):
            base_values_2d = np.full((n_samples, n_classes), float(ev), dtype=np.float32)
        else:
            base_values_2d = np.tile(np.asarray(ev, dtype=np.float32), (n_samples, 1))

    else:
        raise TypeError(f"Unrecognized SHAP output type: {type(raw_output)}")

    # Verify dimensions
    if shap_values_3d.shape != (n_samples, n_features, n_classes):
        raise ValueError(
            f"Shape mismatch: expected ({n_samples}, {n_features}, {n_classes}), got {shap_values_3d.shape}"
        )
    if base_values_2d.shape != (n_samples, n_classes):
        raise ValueError(
            f"Base values shape mismatch: expected ({n_samples}, {n_classes}), got {base_values_2d.shape}"
        )

    return shap_values_3d, base_values_2d


def verify_additivity(
    model: Any,
    X: np.ndarray,
    shap_values_3d: np.ndarray,
    base_values_2d: np.ndarray,
    tolerance: float = 1e-4,
) -> dict[str, Any]:
    """Verify the SHAP efficiency / additivity axiom against predicted probabilities.

    Parameters
    ----------
    model : Any
        Model providing predict_proba(X).
    X : np.ndarray
        Feature matrix (N, D).
    shap_values_3d : np.ndarray
        SHAP values of shape (N, D, C).
    base_values_2d : np.ndarray
        Base values of shape (N, C).
    tolerance : float, default=1e-4
        Allowable numerical deviation.

    Returns
    -------
    dict[str, Any]
        Audit dictionary with max error, mean error, and status.
    """
    predicted_probs = model.predict_proba(X)
    reconstructed_probs = shap_values_3d.sum(axis=1) + base_values_2d

    abs_diff = np.abs(reconstructed_probs - predicted_probs)
    max_err = float(np.max(abs_diff))
    mean_err = float(np.mean(abs_diff))
    holds = bool(max_err <= tolerance)

    logger.info(
        "Additivity check: max_error=%.2e, mean_error=%.2e, tolerance=%.2e (holds=%s)",
        max_err,
        mean_err,
        tolerance,
        holds,
    )

    return {
        "max_absolute_error": max_err,
        "mean_absolute_error": mean_err,
        "tolerance": float(tolerance),
        "additivity_holds": holds,
        "sample_size": len(X),
        "num_classes": shap_values_3d.shape[2],
    }


def compute_global_feature_importance(
    shap_values_3d: np.ndarray,
    feature_names: Sequence[str],
) -> pd.DataFrame:
    """Compute overall global feature importance as mean absolute SHAP value across samples and classes.

    Parameters
    ----------
    shap_values_3d : np.ndarray
        Array of shape (N, D, C).
    feature_names : Sequence[str]
        List of D feature names.

    Returns
    -------
    pd.DataFrame
        Ranked DataFrame with ['rank', 'feature', 'mean_abs_shap', 'relative_importance_pct'].
    """
    # Mean absolute SHAP value across all samples and classes
    mean_abs = np.mean(np.abs(shap_values_3d), axis=(0, 2))
    sorted_idx = np.argsort(-mean_abs)

    total_importance = np.sum(mean_abs)
    if total_importance > 0:
        rel_pct = (mean_abs[sorted_idx] / total_importance) * 100.0
    else:
        rel_pct = np.zeros_like(mean_abs)

    df = pd.DataFrame(
        {
            "rank": np.arange(1, len(feature_names) + 1),
            "feature": [feature_names[i] for i in sorted_idx],
            "mean_abs_shap": mean_abs[sorted_idx],
            "relative_importance_pct": rel_pct,
        }
    )
    return df


def compute_per_class_feature_importance(
    shap_values_3d: np.ndarray,
    feature_names: Sequence[str],
    class_names: Sequence[str],
) -> pd.DataFrame:
    """Compute per-class feature importance as mean absolute SHAP value for each class.

    Parameters
    ----------
    shap_values_3d : np.ndarray
        Array of shape (N, D, C).
    feature_names : Sequence[str]
        List of D feature names.
    class_names : Sequence[str]
        List of C class names matching dimension 2.

    Returns
    -------
    pd.DataFrame
        DataFrame with feature, individual class columns, and mean_across_classes.
    """
    records = []
    n_classes = len(class_names)

    for j, feat in enumerate(feature_names):
        row = {"feature": feat}
        cls_scores = []
        for c, cls_name in enumerate(class_names):
            score = float(np.mean(np.abs(shap_values_3d[:, j, c])))
            row[cls_name] = score
            cls_scores.append(score)
        row["mean_across_classes"] = float(np.mean(cls_scores))
        records.append(row)

    df = pd.DataFrame(records)
    df = df.sort_values("mean_across_classes", ascending=False).reset_index(drop=True)
    df.insert(0, "rank", np.arange(1, len(df) + 1))
    return df


def explain_local_prediction(
    model: Any,
    x_row: np.ndarray,
    shap_values_1sample: np.ndarray,
    base_values_1sample: np.ndarray,
    feature_names: Sequence[str],
    class_names: Sequence[str],
    top_k: int = 5,
) -> dict[str, Any]:
    """Generate a structured, non-causal local explanation for an individual flow prediction.

    Parameters
    ----------
    model : Any
        Fitted model.
    x_row : np.ndarray
        1D feature vector of length D.
    shap_values_1sample : np.ndarray
        2D array of shape (D, C) containing SHAP values for this sample.
    base_values_1sample : np.ndarray
        1D array of shape (C,) containing base expected values.
    feature_names : Sequence[str]
        List of D feature names.
    class_names : Sequence[str]
        List of C class names.
    top_k : int, default=5
        Number of top positive and negative features to report.

    Returns
    -------
    dict[str, Any]
        Structured explanation dictionary.
    """
    x_2d = x_row.reshape(1, -1)
    raw_pred = model.predict(x_2d)[0]
    pred_probs = model.predict_proba(x_2d)[0]

    # Map predicted class to index in model.classes_
    classes_list = list(model.classes_)
    if isinstance(raw_pred, (int, np.integer)):
        pred_idx = int(raw_pred)
        pred_class = str(classes_list[pred_idx])
    else:
        pred_class = str(raw_pred)
        pred_idx = classes_list.index(pred_class)

    pred_prob = float(pred_probs[pred_idx])
    base_prob = float(base_values_1sample[pred_idx])
    delta_prob = pred_prob - base_prob

    # Feature attributions for the predicted class
    phi = shap_values_1sample[:, pred_idx]

    # Positive contributions (pushing probability towards 1.0)
    pos_mask = phi > 0
    pos_indices = np.where(pos_mask)[0]
    pos_sorted = pos_indices[np.argsort(-phi[pos_indices])][:top_k]

    # Negative contributions (pushing probability away from 1.0)
    neg_mask = phi < 0
    neg_indices = np.where(neg_mask)[0]
    neg_sorted = neg_indices[np.argsort(phi[neg_indices])][:top_k]

    top_positive = [
        {
            "feature": feature_names[idx],
            "feature_value": float(x_row[idx]),
            "shap_attribution": float(phi[idx]),
        }
        for idx in pos_sorted
    ]

    top_negative = [
        {
            "feature": feature_names[idx],
            "feature_value": float(x_row[idx]),
            "shap_attribution": float(phi[idx]),
        }
        for idx in neg_sorted
    ]

    # Non-causal narrative text
    pos_summary = ", ".join(
        [f"{f['feature']} (+{f['shap_attribution']:.4f}, val={f['feature_value']:.2f})" for f in top_positive[:3]]
    ) or "None"
    neg_summary = ", ".join(
        [f"{f['feature']} ({f['shap_attribution']:.4f}, val={f['feature_value']:.2f})" for f in top_negative[:3]]
    ) or "None"

    narrative = (
        f"The Decision Tree predicted '{pred_class}' with probability {pred_prob:.4f} "
        f"(baseline background expectation: {base_prob:.4f}, delta: {delta_prob:+.4f}). "
        f"The primary positive statistical contributors driving the probability increase were: {pos_summary}. "
        f"The primary mitigating contributors were: {neg_summary}. "
        f"Note: SHAP feature attributions reflect internal tree split boundaries on the statistical netflow distribution "
        f"and do not constitute causal proof or ground truth verification."
    )

    return {
        "predicted_class": pred_class,
        "predicted_class_index": pred_idx,
        "predicted_probability": pred_prob,
        "base_probability": base_prob,
        "probability_delta": delta_prob,
        "top_positive_features": top_positive,
        "top_negative_features": top_negative,
        "all_class_probabilities": {cls: float(p) for cls, p in zip(classes_list, pred_probs)},
        "local_narrative": narrative,
    }


def generate_shap_visualizations(
    shap_values_3d: np.ndarray,
    base_values_2d: np.ndarray,
    X_val: np.ndarray,
    y_val: pd.Series,
    y_pred: np.ndarray,
    feature_names: Sequence[str],
    class_names: Sequence[str],
    output_dir: str | Path = DEFAULT_SHAP_DIR,
    top_n_features: int = 15,
) -> dict[str, Path]:
    """Generate and save global, per-class, and representative local explanation visualizations.

    Parameters
    ----------
    shap_values_3d : np.ndarray
        Array of shape (N, D, C).
    base_values_2d : np.ndarray
        Base values of shape (N, C).
    X_val : np.ndarray
        Feature matrix (N, D).
    y_val : pd.Series
        True labels.
    y_pred : np.ndarray
        Predicted labels.
    feature_names : Sequence[str]
        List of D feature names.
    class_names : Sequence[str]
        List of C class names.
    output_dir : str or Path
        Directory to save plot images.
    top_n_features : int, default=15
        Number of top features to display in summary and bar plots.

    Returns
    -------
    dict[str, Path]
        Dictionary mapping plot name to saved Path.
    """
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    saved_plots: dict[str, Path] = {}

    n_samples, n_features, n_classes = shap_values_3d.shape

    # -------------------------------------------------------------------------
    # 1. Global SHAP Multiclass Bar Plot (Stacked by Class)
    # -------------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(10, 8), dpi=150)
    # Convert 3D array to list of length C
    shap_list = [shap_values_3d[:, :, c] for c in range(n_classes)]
    shap.summary_plot(
        shap_list,
        X_val,
        feature_names=list(feature_names),
        class_names=list(class_names),
        plot_type="bar",
        max_display=top_n_features,
        show=False,
    )
    plt.title("Global Multiclass Feature Importance (Mean |SHAP Value| by Class)", fontsize=13, pad=12)
    plt.xlabel("Mean |SHAP Value| (Average Impact on Model Probability)", fontsize=11)
    bar_path = out_dir / "global_shap_bar_plot.png"
    plt.savefig(bar_path, bbox_inches="tight")
    plt.close()
    saved_plots["global_bar"] = bar_path
    logger.info("Saved %s", bar_path.resolve())

    # -------------------------------------------------------------------------
    # 2. Global SHAP Summary Beeswarm Plot (Aggregated Across Classes)
    # -------------------------------------------------------------------------
    # Aggregate absolute SHAP values across classes for beeswarm representation
    agg_shap = np.mean(np.abs(shap_values_3d), axis=2)
    fig, ax = plt.subplots(figsize=(10, 8), dpi=150)
    shap.summary_plot(
        agg_shap,
        X_val,
        feature_names=list(feature_names),
        max_display=top_n_features,
        show=False,
    )
    plt.title("Global Feature Impact Distribution (Mean |SHAP Value| Across Classes)", fontsize=13, pad=12)
    plt.xlabel("Mean |SHAP Attribution| (Impact Magnitude on Prediction)", fontsize=11)
    summary_path = out_dir / "global_shap_summary_plot.png"
    plt.savefig(summary_path, bbox_inches="tight")
    plt.close()
    saved_plots["global_summary"] = summary_path
    logger.info("Saved %s", summary_path.resolve())

    # -------------------------------------------------------------------------
    # 3. Per-Class Feature Importance Bar Plots
    # -------------------------------------------------------------------------
    for c, cls_name in enumerate(class_names):
        cls_scores = np.mean(np.abs(shap_values_3d[:, :, c]), axis=0)
        sorted_indices = np.argsort(cls_scores)[-top_n_features:]

        fig, ax = plt.subplots(figsize=(9, 6), dpi=150)
        y_pos = np.arange(len(sorted_indices))
        ax.barh(y_pos, cls_scores[sorted_indices], color="#1f77b4", edgecolor="#0e4166", alpha=0.85)
        ax.set_yticks(y_pos)
        ax.set_yticklabels([feature_names[i] for i in sorted_indices], fontsize=9)
        ax.set_xlabel("Mean |SHAP Value| (Impact on Class Probability)", fontsize=10)
        ax.set_title(f"Class Feature Importance: {cls_name} (Top {top_n_features})", fontsize=12, pad=10)
        ax.grid(axis="x", linestyle="--", alpha=0.5)

        safe_cls_name = cls_name.replace(" ", "_").lower()
        cls_path = out_dir / f"per_class_shap_bar_{safe_cls_name}.png"
        plt.savefig(cls_path, bbox_inches="tight")
        plt.close()
        saved_plots[f"per_class_{safe_cls_name}"] = cls_path
        logger.info("Saved %s", cls_path.resolve())

    # -------------------------------------------------------------------------
    # 4. Representative Local Explanations (One Sample per Target Class)
    # -------------------------------------------------------------------------
    y_val_array = y_val.to_numpy()
    for cls_name in class_names:
        # Find first sample where true label matches cls_name and prediction is correct
        match_indices = np.where((y_val_array == cls_name) & (y_pred == cls_name))[0]
        if len(match_indices) == 0:
            match_indices = np.where(y_val_array == cls_name)[0]
        if len(match_indices) == 0:
            continue

        sample_idx = int(match_indices[0])
        x_sample = X_val[sample_idx]
        shap_sample = shap_values_3d[sample_idx]
        base_sample = base_values_2d[sample_idx]

        cls_c = list(class_names).index(cls_name)
        phi = shap_sample[:, cls_c]
        base_p = base_sample[cls_c]

        # Top 5 positive and top 5 negative
        pos_idx = np.where(phi > 0)[0]
        neg_idx = np.where(phi < 0)[0]
        top_pos = pos_idx[np.argsort(-phi[pos_idx])][:5]
        top_neg = neg_idx[np.argsort(phi[neg_idx])][:5]
        chosen_indices = np.concatenate([top_pos, top_neg])
        # Sort chosen indices by magnitude of phi
        chosen_indices = chosen_indices[np.argsort(np.abs(phi[chosen_indices]))]

        fig, ax = plt.subplots(figsize=(9, 5), dpi=150)
        y_pos = np.arange(len(chosen_indices))
        bar_colors = ["#2ca02c" if phi[i] > 0 else "#d62728" for i in chosen_indices]

        ax.barh(y_pos, phi[chosen_indices], color=bar_colors, alpha=0.85, edgecolor="#333333")
        labels = [f"{feature_names[i]} ({x_sample[i]:.2f})" for i in chosen_indices]
        ax.set_yticks(y_pos)
        ax.set_yticklabels(labels, fontsize=8)
        ax.axvline(0, color="#333333", linestyle="-", linewidth=0.8)
        ax.set_xlabel("SHAP Attribution (Probability Delta)", fontsize=10)
        ax.set_title(
            f"Local Attribution: Sample {sample_idx} (Predicted {cls_name})\n"
            f"Baseline E[P]={base_p:.3f} -> Predicted P={base_p + phi.sum():.3f}",
            fontsize=11,
            pad=10,
        )
        ax.grid(axis="x", linestyle="--", alpha=0.4)

        safe_cls_name = cls_name.replace(" ", "_").lower()
        local_path = out_dir / f"local_explanation_{safe_cls_name}.png"
        plt.savefig(local_path, bbox_inches="tight")
        plt.close()
        saved_plots[f"local_{safe_cls_name}"] = local_path
        logger.info("Saved %s", local_path.resolve())

    return saved_plots


def save_shap_artifacts(
    global_df: pd.DataFrame,
    per_class_df: pd.DataFrame,
    validation_summary_df: pd.DataFrame,
    shap_values_3d: np.ndarray,
    base_values_2d: np.ndarray,
    feature_names: Sequence[str],
    class_names: Sequence[str],
    y_val: pd.Series,
    y_pred: np.ndarray,
    y_proba: np.ndarray,
    val_indices: list[int],
    explainer: shap.TreeExplainer,
    X_bg: np.ndarray,
    y_bg: pd.Series,
    bg_indices: list[int],
    output_dir: str | Path = DEFAULT_SHAP_DIR,
    models_dir: str | Path = DEFAULT_MODELS_DIR,
) -> dict[str, Path]:
    """Save all tabular, compressed arrays, and reusable explainer artifacts to disk.

    Parameters
    ----------
    global_df : pd.DataFrame
        Global importance DataFrame.
    per_class_df : pd.DataFrame
        Per-class importance DataFrame.
    validation_summary_df : pd.DataFrame
        Validation instances summary DataFrame.
    shap_values_3d : np.ndarray
        (500, 76, 5) float32.
    base_values_2d : np.ndarray
        (500, 5) float32.
    feature_names : Sequence[str]
        76 feature names.
    class_names : Sequence[str]
        5 target class names.
    y_val : pd.Series
        True validation labels.
    y_pred : np.ndarray
        Predicted validation labels.
    y_proba : np.ndarray
        Predicted probabilities.
    val_indices : list[int]
        Partition indices of validation sample.
    explainer : shap.TreeExplainer
        Fitted explainer.
    X_bg : np.ndarray
        Background features (200, 76).
    y_bg : pd.Series
        Background labels.
    bg_indices : list[int]
        Background partition indices.
    output_dir : str or Path
        Target directory for SHAP reports.
    models_dir : str or Path
        Target directory for explainer artifact.

    Returns
    -------
    dict[str, Path]
        Dictionary of saved file paths.
    """
    out_dir = Path(output_dir)
    mod_dir = Path(models_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    mod_dir.mkdir(parents=True, exist_ok=True)

    saved_files: dict[str, Path] = {}

    # 1. Global feature importance CSV
    p_global = out_dir / "global_feature_importance.csv"
    global_df.to_csv(p_global, index=False)
    saved_files["global_importance_csv"] = p_global

    # 2. Per-class feature importance CSV
    p_per_class = out_dir / "per_class_feature_importance.csv"
    per_class_df.to_csv(p_per_class, index=False)
    saved_files["per_class_importance_csv"] = p_per_class

    # 3. Validation instances summary CSV
    p_val_summary = out_dir / "validation_samples_summary.csv"
    validation_summary_df.to_csv(p_val_summary, index=False)
    saved_files["validation_summary_csv"] = p_val_summary

    # 4. Compressed validation SHAP values artifact
    p_val_shap = out_dir / "shap_values_validation_500.joblib"
    val_payload = {
        "shap_values_3d": shap_values_3d,
        "base_values_2d": base_values_2d,
        "feature_names": list(feature_names),
        "class_names": list(class_names),
        "y_true": y_val.to_numpy(),
        "y_pred": y_pred,
        "y_proba": y_proba,
        "val_indices": val_indices,
    }
    joblib.dump(val_payload, p_val_shap, compress=3)
    saved_files["validation_shap_joblib"] = p_val_shap

    # 5. Reusable explainer and background artifact for dashboard
    p_explainer = mod_dir / "shap_explainer.joblib"
    explainer_payload = {
        "explainer": explainer,
        "background_data": X_bg,
        "background_labels": y_bg.to_numpy(),
        "background_indices": bg_indices,
        "feature_names": list(feature_names),
        "class_names": list(class_names),
        "base_values": getattr(explainer, "expected_value", base_values_2d[0]),
        "metadata": {
            "model_output": "probability",
            "feature_perturbation": "interventional",
            "shap_version": shap.__version__,
            "background_sample_size": len(X_bg),
            "target_classes": list(class_names),
        },
    }
    joblib.dump(explainer_payload, p_explainer, compress=3)
    saved_files["explainer_joblib"] = p_explainer

    logger.info("Saved all SHAP artifacts to %s and %s", out_dir.resolve(), mod_dir.resolve())
    return saved_files


def run_shap_pipeline(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    models_dir: str | Path = DEFAULT_MODELS_DIR,
    output_dir: str | Path = DEFAULT_SHAP_DIR,
    background_samples_per_class: int = BACKGROUND_PER_CLASS,
    validation_samples_per_class: int = VALIDATION_PER_CLASS,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> dict[str, Any]:
    """Execute the complete SHAP explainability pipeline.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    models_dir : str or Path
        Directory containing trained models.
    output_dir : str or Path
        Directory to save SHAP outputs and visualizations.
    background_samples_per_class : int, default=40
        Background samples per class (200 total).
    validation_samples_per_class : int, default=100
        Validation samples per class (500 total).
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    dict[str, Any]
        Audit dictionary with timings, metrics, and artifact paths.
    """
    proc_dir = Path(processed_dir)
    mod_dir = Path(models_dir)
    out_dir = Path(output_dir)

    logger.info("=" * 70)
    logger.info("PHASE 5: SHAP EXPLAINABILITY PIPELINE")
    logger.info("=" * 70)

    # 1. Load champion model and validate features
    model, feature_names, target_classes = load_champion_model(mod_dir / "decision_tree.joblib")
    class_names = list(model.classes_)

    # 2. Select reproducible background from training data
    t0_bg = time.time()
    X_bg, y_bg, bg_indices = select_training_background(
        processed_dir=proc_dir,
        n_samples_per_class=background_samples_per_class,
        random_state=random_state,
    )
    t_bg = time.time() - t0_bg

    # 3. Select reproducible explanation instances from validation data
    t0_val = time.time()
    X_val, y_val, val_indices = select_validation_samples(
        processed_dir=proc_dir,
        n_samples_per_class=validation_samples_per_class,
        random_state=random_state,
    )
    t_val = time.time() - t0_val

    # 4. Predict probabilities on validation sample
    y_pred = model.predict(X_val)
    y_proba = model.predict_proba(X_val)

    # 5. Initialize TreeExplainer
    t0_exp = time.time()
    explainer = create_tree_explainer(
        model=model,
        background_data=X_bg,
        model_output="probability",
        feature_perturbation="interventional",
    )
    t_exp = time.time() - t0_exp

    # 6. Compute and normalize SHAP values
    t0_shap = time.time()
    shap_values_3d, base_values_2d = compute_and_normalize_shap_values(
        explainer=explainer,
        X=X_val,
        model=model,
    )
    t_shap = time.time() - t0_shap

    # 7. Additivity verification
    additivity_audit = verify_additivity(
        model=model,
        X=X_val,
        shap_values_3d=shap_values_3d,
        base_values_2d=base_values_2d,
        tolerance=1e-4,
    )

    # 8. Compute global and per-class feature importance
    global_df = compute_global_feature_importance(shap_values_3d, feature_names)
    per_class_df = compute_per_class_feature_importance(shap_values_3d, feature_names, class_names)

    # 9. Build validation instances summary table
    summary_rows = []
    for i in range(len(X_val)):
        true_lbl = str(y_val.iloc[i])
        pred_lbl = str(y_pred[i])
        pred_c = class_names.index(pred_lbl)
        p_val = float(y_proba[i, pred_c])

        local_info = explain_local_prediction(
            model=model,
            x_row=X_val[i],
            shap_values_1sample=shap_values_3d[i],
            base_values_1sample=base_values_2d[i],
            feature_names=feature_names,
            class_names=class_names,
            top_k=2,
        )

        top_pos = local_info["top_positive_features"]
        top_neg = local_info["top_negative_features"]

        summary_rows.append(
            {
                "sample_id": i,
                "partition_index": val_indices[i],
                "true_label": true_lbl,
                "predicted_label": pred_lbl,
                "prediction_correct": bool(true_lbl == pred_lbl),
                "predicted_probability": p_val,
                "top_positive_feature_1": top_pos[0]["feature"] if len(top_pos) > 0 else "None",
                "top_positive_attribution_1": top_pos[0]["shap_attribution"] if len(top_pos) > 0 else 0.0,
                "top_positive_feature_2": top_pos[1]["feature"] if len(top_pos) > 1 else "None",
                "top_positive_attribution_2": top_pos[1]["shap_attribution"] if len(top_pos) > 1 else 0.0,
                "top_negative_feature_1": top_neg[0]["feature"] if len(top_neg) > 0 else "None",
                "top_negative_attribution_1": top_neg[0]["shap_attribution"] if len(top_neg) > 0 else 0.0,
            }
        )
    val_summary_df = pd.DataFrame(summary_rows)

    # 10. Generate representative local explanation examples (1 per class)
    local_examples = {}
    for cls_name in class_names:
        match_idx = np.where((y_val.to_numpy() == cls_name) & (y_pred == cls_name))[0]
        if len(match_idx) == 0:
            match_idx = np.where(y_val.to_numpy() == cls_name)[0]
        if len(match_idx) > 0:
            idx = int(match_idx[0])
            local_examples[cls_name] = explain_local_prediction(
                model=model,
                x_row=X_val[idx],
                shap_values_1sample=shap_values_3d[idx],
                base_values_1sample=base_values_2d[idx],
                feature_names=feature_names,
                class_names=class_names,
                top_k=5,
            )

    # 11. Generate publication visualizations
    t0_viz = time.time()
    saved_plots = generate_shap_visualizations(
        shap_values_3d=shap_values_3d,
        base_values_2d=base_values_2d,
        X_val=X_val,
        y_val=y_val,
        y_pred=y_pred,
        feature_names=feature_names,
        class_names=class_names,
        output_dir=out_dir,
    )
    t_viz = time.time() - t0_viz

    # 12. Save all artifacts
    saved_artifacts = save_shap_artifacts(
        global_df=global_df,
        per_class_df=per_class_df,
        validation_summary_df=val_summary_df,
        shap_values_3d=shap_values_3d,
        base_values_2d=base_values_2d,
        feature_names=feature_names,
        class_names=class_names,
        y_val=y_val,
        y_pred=y_pred,
        y_proba=y_proba,
        val_indices=val_indices,
        explainer=explainer,
        X_bg=X_bg,
        y_bg=y_bg,
        bg_indices=bg_indices,
        output_dir=out_dir,
        models_dir=mod_dir,
    )

    # Build comprehensive audit dictionary
    audit_results = {
        "pipeline": "Phase 5 SHAP Explainability",
        "model_name": type(model).__name__,
        "model_classes": class_names,
        "feature_count": len(feature_names),
        "background_sample": {
            "total_samples": len(X_bg),
            "per_class_counts": {str(k): int(v) for k, v in y_bg.value_counts().items()},
            "selection_time_sec": t_bg,
        },
        "validation_sample": {
            "total_samples": len(X_val),
            "per_class_counts": {str(k): int(v) for k, v in y_val.value_counts().items()},
            "selection_time_sec": t_val,
        },
        "explainer_config": {
            "type": "TreeExplainer",
            "model_output": "probability",
            "feature_perturbation": "interventional",
            "shap_version": shap.__version__,
            "init_time_sec": t_exp,
            "computation_time_sec": t_shap,
            "shap_values_shape": list(shap_values_3d.shape),
            "base_values_shape": list(base_values_2d.shape),
        },
        "additivity_verification": additivity_audit,
        "visualization": {
            "render_time_sec": t_viz,
            "saved_plots": {k: str(v) for k, v in saved_plots.items()},
        },
        "top_10_global_features": global_df.head(10)[["rank", "feature", "mean_abs_shap"]].to_dict(orient="records"),
        "local_examples": local_examples,
        "saved_artifacts": {k: str(v) for k, v in saved_artifacts.items()},
    }

    logger.info("=" * 70)
    logger.info("PHASE 5 SHAP PIPELINE COMPLETE")
    logger.info("=" * 70)

    return audit_results


def generate_plain_language_shap_explanation(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_model: Any,
    explainer: shap.TreeExplainer,
    feature_names: Sequence[str] | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """Generate a concise, plain-language explanation from numerical SHAP attributions.

    Translates mathematical SHAP values into understandable sentences for security analysts
    and academic reviewers while preserving exact numerical values and additivity.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector (1, 76) or 1D array of 76 features.
    dt_model : DecisionTreeClassifier or dict
        Fitted Decision Tree providing classes_ and predict_proba, or artifact dict.
    explainer : shap.TreeExplainer
        Loaded TreeExplainer fitted with the training background distribution.
    feature_names : Sequence[str] or None, default=None
        List of 76 feature names in model order. Defaults to PRIMARY_FEATURE_COLUMNS.
    top_k : int, default=5
        Number of top positive and negative features to highlight.

    Returns
    -------
    dict[str, Any]
        Structured explanation dictionary containing:
        - 'predicted_class': Predicted attack or benign class.
        - 'predicted_class_index': Integer index of predicted class in model.classes_.
        - 'predicted_probability': Explained model output probability.
        - 'base_value': Background baseline reference probability.
        - 'probability_delta': Difference between predicted and base probability.
        - 'additivity_holds': Boolean indicating exact additivity within numerical tolerance.
        - 'additivity_error': Absolute difference between predicted probability and reconstructed sum.
        - 'top_contributing_features': Ranked list of top contributing features by |SHAP|.
        - 'top_positive_features': Features pushing towards the predicted class.
        - 'top_negative_features': Features pushing away from the predicted class.
        - 'plain_language_sentences': Formatted natural-language statements for each top feature.
        - 'plain_language_narrative': Concise narrative paragraph explaining the prediction.
        - 'non_causal_disclaimer': Methodological disclosure regarding non-causality.
    """
    # 1. Unpack model if dict
    actual_model: Any
    if isinstance(dt_model, dict):
        if "model" not in dt_model:
            raise KeyError("Model dictionary missing required 'model' key.")
        actual_model = dt_model["model"]
        if feature_names is None:
            feature_names = dt_model.get("feature_names", PRIMARY_FEATURE_COLUMNS)
    else:
        actual_model = dt_model

    if not hasattr(actual_model, "classes_") or not hasattr(actual_model, "predict_proba"):
        raise ValueError("Model must provide classes_ and predict_proba attributes.")

    if feature_names is None:
        feature_names = PRIMARY_FEATURE_COLUMNS
    feature_names = list(feature_names)

    # 2. Validate input dimensions
    if isinstance(x_input, pd.DataFrame):
        if len(x_input) != 1:
            raise ValueError(f"Expected 1 flow record, got {len(x_input)} rows.")
        if set(feature_names).issubset(set(x_input.columns)):
            arr = x_input[feature_names].to_numpy(dtype=np.float32)
        else:
            arr = x_input.to_numpy(dtype=np.float32)
    elif isinstance(x_input, pd.Series):
        if set(feature_names).issubset(set(x_input.index)):
            arr = x_input[feature_names].to_numpy(dtype=np.float32).reshape(1, -1)
        else:
            arr = x_input.to_numpy(dtype=np.float32).reshape(1, -1)
    else:
        arr = np.asarray(x_input, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        elif arr.ndim != 2:
            raise ValueError(f"Expected 1D or 2D array, got shape {arr.shape}.")

    if arr.shape != (1, len(feature_names)):
        raise ValueError(
            f"Expected shape (1, {len(feature_names)}), got {arr.shape}."
        )

    if np.isnan(arr).any():
        raise ValueError("Input feature vector contains NaN values.")
    if np.isinf(arr).any():
        raise ValueError("Input feature vector contains infinite values.")

    arr = np.ascontiguousarray(arr, dtype=np.float32)

    # 3. Model prediction and class probabilities
    classes_list = list(actual_model.classes_)
    raw_pred = actual_model.predict(arr)[0]
    pred_probs = actual_model.predict_proba(arr)[0]

    if isinstance(raw_pred, (int, np.integer)):
        pred_idx = int(raw_pred)
        pred_class = str(classes_list[pred_idx])
    else:
        pred_class = str(raw_pred)
        pred_idx = classes_list.index(pred_class)

    pred_prob = float(pred_probs[pred_idx])

    # 4. Compute SHAP values using the existing frozen explainer
    raw_output = explainer(arr)
    if isinstance(raw_output, shap.Explanation):
        vals = raw_output.values
        base_raw = raw_output.base_values
    elif isinstance(raw_output, list):
        vals = np.stack(raw_output, axis=-1)
        base_raw = getattr(explainer, "expected_value", np.zeros(len(classes_list)))
    elif isinstance(raw_output, np.ndarray):
        vals = raw_output
        base_raw = getattr(explainer, "expected_value", np.zeros(len(classes_list)))
    else:
        raise TypeError(f"Unrecognized SHAP return type: {type(raw_output)}")

    # Handle multiclass vs binary output shapes
    n_classes = len(classes_list)
    if vals.ndim == 3:
        phi = vals[0, :, pred_idx]
        if np.isscalar(base_raw):
            base_prob = float(base_raw)
        elif isinstance(base_raw, np.ndarray):
            if base_raw.ndim == 2:
                base_prob = float(base_raw[0, pred_idx])
            elif base_raw.ndim == 1:
                base_prob = float(base_raw[pred_idx])
            else:
                base_prob = float(base_raw.flat[0])
        else:
            base_prob = float(base_raw[pred_idx])
    elif vals.ndim == 2:
        # Binary case with single 1D attribution vector
        if n_classes == 2:
            phi = vals[0, :] if pred_idx == 1 else -vals[0, :]
            base_prob = float(base_raw[0] if hasattr(base_raw, "__len__") else base_raw)
            if pred_idx == 0:
                base_prob = 1.0 - base_prob
        else:
            phi = vals[0, :]
            base_prob = float(base_raw[0] if hasattr(base_raw, "__len__") else base_raw)
    else:
        raise ValueError(f"Unexpected SHAP values dimensionality: {vals.ndim}")

    phi = np.asarray(phi, dtype=np.float64)
    base_prob = float(base_prob)
    delta_prob = pred_prob - base_prob

    # Additivity check: sum(phi) + base_prob == pred_prob
    reconstructed_prob = base_prob + float(np.sum(phi))
    additivity_error = abs(pred_prob - reconstructed_prob)
    additivity_holds = bool(additivity_error <= 1e-4)

    # 5. Extract positive and negative contributing features
    pos_mask = phi > 0
    pos_indices = np.where(pos_mask)[0]
    pos_sorted = pos_indices[np.argsort(-phi[pos_indices])]

    neg_mask = phi < 0
    neg_indices = np.where(neg_mask)[0]
    neg_sorted = neg_indices[np.argsort(phi[neg_indices])]

    # Combined ranking by absolute attribution
    all_sorted = np.argsort(-np.abs(phi))

    top_positive: list[dict[str, Any]] = []
    for idx in pos_sorted[:top_k]:
        top_positive.append(
            {
                "feature_name": feature_names[idx],
                "feature_index": int(idx),
                "observed_value": float(arr[0, idx]),
                "shap_value": float(phi[idx]),
                "direction": "towards_predicted_class",
                "direction_label": "Pushes towards predicted class",
                "sentence": (
                    f"'{feature_names[idx]}' (observed value: {float(arr[0, idx]):.4g}) contributed "
                    f"positively (+{float(phi[idx]):.4f}) towards the predicted class '{pred_class}', "
                    f"increasing its predicted probability."
                ),
            }
        )

    top_negative: list[dict[str, Any]] = []
    for idx in neg_sorted[:top_k]:
        top_negative.append(
            {
                "feature_name": feature_names[idx],
                "feature_index": int(idx),
                "observed_value": float(arr[0, idx]),
                "shap_value": float(phi[idx]),
                "direction": "away_from_predicted_class",
                "direction_label": "Pushes away from predicted class",
                "sentence": (
                    f"'{feature_names[idx]}' (observed value: {float(arr[0, idx]):.4g}) contributed "
                    f"against (-{abs(float(phi[idx])):.4f}) the predicted class '{pred_class}', "
                    f"reducing its predicted probability."
                ),
            }
        )

    top_ranked: list[dict[str, Any]] = []
    for rank, idx in enumerate(all_sorted[:top_k]):
        phi_val = float(phi[idx])
        direction = (
            "towards_predicted_class"
            if phi_val > 0
            else ("away_from_predicted_class" if phi_val < 0 else "neutral")
        )
        direction_label = (
            "Pushes towards predicted class"
            if phi_val > 0
            else ("Pushes away from predicted class" if phi_val < 0 else "Neutral")
        )
        if phi_val > 0:
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(arr[0, idx]):.4g}) contributed "
                f"positively (+{phi_val:.4f}) towards the predicted class '{pred_class}'."
            )
        elif phi_val < 0:
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(arr[0, idx]):.4g}) contributed "
                f"against (-{abs(phi_val):.4f}) the predicted class '{pred_class}'."
            )
        else:
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(arr[0, idx]):.4g}) had no net attribution "
                f"(0.0000) on the predicted class '{pred_class}'."
            )

        top_ranked.append(
            {
                "rank": rank + 1,
                "feature_name": feature_names[idx],
                "feature_index": int(idx),
                "observed_value": float(arr[0, idx]),
                "shap_value": phi_val,
                "absolute_shap": abs(phi_val),
                "direction": direction,
                "direction_label": direction_label,
                "sentence": sentence,
            }
        )

    # 6. Concise plain-language narrative synthesis
    pos_summary = ", ".join(
        [f"'{f['feature_name']}' (+{f['shap_value']:.4f})" for f in top_positive[:3]]
    ) or "None"
    neg_summary = ", ".join(
        [f"'{f['feature_name']}' ({f['shap_value']:.4f})" for f in top_negative[:3]]
    ) or "None"

    plain_language_narrative = (
        f"The Decision Tree predicted '{pred_class}' with probability {pred_prob:.2%} "
        f"(baseline background expectation: {base_prob:.2%}, net shift: {delta_prob:+.2%}). "
        f"Among the primary statistical netflow indicators, {pos_summary} contributed positively "
        f"towards the predicted class, while {neg_summary} contributed against it."
    )

    non_causal_disclaimer = (
        "Notice: SHAP feature attributions reflect statistical split boundary contributions within "
        "the decision tree relative to the background baseline. They do not establish independent "
        "causal relationships or prove that a feature independently caused an attack."
    )

    plain_sentences = [f["sentence"] for f in top_ranked]

    return {
        "predicted_class": pred_class,
        "predicted_class_index": pred_idx,
        "predicted_probability": pred_prob,
        "base_value": base_prob,
        "explained_model_output": pred_prob,
        "probability_delta": delta_prob,
        "additivity_holds": additivity_holds,
        "additivity_error": float(additivity_error),
        "attribution_scale": "probability",
        "attribution_unit": "ΔP (probability shift)",
        "model_stage": "Stage 1: Decision Tree",
        "top_contributing_features": top_ranked,
        "top_positive_features": top_positive,
        "top_negative_features": top_negative,
        "plain_language_sentences": plain_sentences,
        "plain_language_narrative": plain_language_narrative,
        "non_causal_disclaimer": non_causal_disclaimer,
    }


def create_hgbc_raw_tree_explainer(hgbc_model: Any) -> shap.TreeExplainer:
    """Construct a TreeExplainer for HistGradientBoostingClassifier using raw log-odds output.

    Verified compatible with ``shap==0.54.1`` and ``scikit-learn==1.9.1`` where
    multiclass ``model_output="probability"`` raises ``NotImplementedError``.
    """
    return shap.TreeExplainer(hgbc_model, model_output="raw")


def _validate_single_flow_float32(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    feature_names: Sequence[str],
) -> np.ndarray:
    """Validate and coerce a single flow input into a contiguous (1, D) float32 array."""
    if isinstance(x_input, pd.DataFrame):
        if len(x_input) != 1:
            raise ValueError(f"Expected 1 flow record, got {len(x_input)} rows.")
        if set(feature_names).issubset(set(x_input.columns)):
            arr = x_input[list(feature_names)].to_numpy(dtype=np.float32)
        else:
            arr = x_input.to_numpy(dtype=np.float32)
    elif isinstance(x_input, pd.Series):
        if set(feature_names).issubset(set(x_input.index)):
            arr = x_input[list(feature_names)].to_numpy(dtype=np.float32).reshape(1, -1)
        else:
            arr = x_input.to_numpy(dtype=np.float32).reshape(1, -1)
    else:
        arr = np.asarray(x_input, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        elif arr.ndim != 2:
            raise ValueError(f"Expected 1D or 2D array, got shape {arr.shape}.")

    if arr.shape != (1, len(feature_names)):
        raise ValueError(f"Expected shape (1, {len(feature_names)}), got {arr.shape}.")
    if np.isnan(arr).any():
        raise ValueError("Input feature vector contains NaN values.")
    if np.isinf(arr).any():
        raise ValueError("Input feature vector contains infinite values.")
    return np.ascontiguousarray(arr, dtype=np.float32)


def _format_shap_feature_rankings(
    phi: np.ndarray,
    x_vec: np.ndarray,
    feature_names: Sequence[str],
    pred_class: str,
    top_k: int,
    scale_noun: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Build sorted positive, negative, and overall ranked SHAP feature contribution lists."""
    pos_indices = np.where(phi > 0)[0]
    pos_sorted = pos_indices[np.argsort(-phi[pos_indices])]
    neg_indices = np.where(phi < 0)[0]
    neg_sorted = neg_indices[np.argsort(phi[neg_indices])]
    all_sorted = np.argsort(-np.abs(phi))

    top_positive = [
        {
            "feature_name": feature_names[idx],
            "feature_index": int(idx),
            "observed_value": float(x_vec[idx]),
            "shap_value": float(phi[idx]),
            "direction": "towards_predicted_class",
            "direction_label": "Pushes towards predicted class",
            "sentence": (
                f"'{feature_names[idx]}' (observed value: {float(x_vec[idx]):.4g}) contributed "
                f"positively (+{float(phi[idx]):.4f}) towards '{pred_class}' in {scale_noun}."
            ),
        }
        for idx in pos_sorted[:top_k]
    ]

    top_negative = [
        {
            "feature_name": feature_names[idx],
            "feature_index": int(idx),
            "observed_value": float(x_vec[idx]),
            "shap_value": float(phi[idx]),
            "direction": "away_from_predicted_class",
            "direction_label": "Pushes away from predicted class",
            "sentence": (
                f"'{feature_names[idx]}' (observed value: {float(x_vec[idx]):.4g}) contributed "
                f"against (-{abs(float(phi[idx])):.4f}) '{pred_class}' in {scale_noun}."
            ),
        }
        for idx in neg_sorted[:top_k]
    ]

    top_ranked: list[dict[str, Any]] = []
    for rank, idx in enumerate(all_sorted[:top_k]):
        phi_val = float(phi[idx])
        if phi_val > 0:
            direction = "towards_predicted_class"
            direction_label = "Pushes towards predicted class"
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(x_vec[idx]):.4g}) contributed "
                f"positively (+{phi_val:.4f}) towards '{pred_class}' in {scale_noun}."
            )
        elif phi_val < 0:
            direction = "away_from_predicted_class"
            direction_label = "Pushes away from predicted class"
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(x_vec[idx]):.4g}) contributed "
                f"against (-{abs(phi_val):.4f}) '{pred_class}' in {scale_noun}."
            )
        else:
            direction = "neutral"
            direction_label = "Neutral"
            sentence = (
                f"'{feature_names[idx]}' (observed value: {float(x_vec[idx]):.4g}) had no net "
                f"attribution (0.0000) on '{pred_class}'."
            )
        top_ranked.append(
            {
                "rank": rank + 1,
                "feature_name": feature_names[idx],
                "feature_index": int(idx),
                "observed_value": float(x_vec[idx]),
                "shap_value": phi_val,
                "absolute_shap": abs(phi_val),
                "direction": direction,
                "direction_label": direction_label,
                "sentence": sentence,
            }
        )
    return top_positive, top_negative, top_ranked


def generate_hgbc_raw_shap_explanation(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    hgbc_artifact: dict[str, Any],
    explainer: shap.TreeExplainer | None = None,
    feature_names: Sequence[str] | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """Generate a Stage-2 HGBC SHAP explanation strictly on the raw log-odds/margin scale (Δz).

    Decodes integer HGBC class indices through ``hgbc_artifact['target_classes']`` and verifies
    both raw margin additivity and softmax probability consistency.
    """
    if not isinstance(hgbc_artifact, dict) or "model" not in hgbc_artifact:
        raise ValueError("HGBC artifact must be a dictionary containing 'model'.")
    if "target_classes" not in hgbc_artifact or not hgbc_artifact["target_classes"]:
        raise ValueError("HGBC artifact missing required 'target_classes' label mapping.")

    model = hgbc_artifact["model"]
    target_classes = [str(c) for c in hgbc_artifact["target_classes"]]
    if feature_names is None:
        feature_names = hgbc_artifact.get("feature_names", PRIMARY_FEATURE_COLUMNS)
    feature_names = list(feature_names)

    if not hasattr(model, "classes_") or not hasattr(model, "predict_proba") or not hasattr(model, "decision_function"):
        raise ValueError("HGBC model must provide classes_, predict_proba, and decision_function.")

    arr = _validate_single_flow_float32(x_input, feature_names)

    classes_list = list(model.classes_)
    if len(classes_list) != len(target_classes):
        raise ValueError(
            f"HGBC classes_ length ({len(classes_list)}) does not match target_classes length ({len(target_classes)})."
        )

    raw_pred = model.predict(arr)[0]
    pred_probs = np.asarray(model.predict_proba(arr)[0], dtype=np.float64)
    raw_margins = np.asarray(model.decision_function(arr)[0], dtype=np.float64)

    if raw_pred not in classes_list:
        raise ValueError(f"Predicted class '{raw_pred}' not present in HGBC classes_ {classes_list}.")
    class_pos = classes_list.index(raw_pred)

    if isinstance(raw_pred, (int, np.integer)):
        cls_idx = int(raw_pred)
        if cls_idx < 0 or cls_idx >= len(target_classes):
            raise ValueError(f"HGBC class index {cls_idx} out of bounds for target_classes.")
        pred_class = target_classes[cls_idx]
    else:
        pred_class = str(raw_pred)
        if pred_class not in target_classes:
            raise ValueError(f"Predicted label '{pred_class}' not found in target_classes {target_classes}.")
        cls_idx = target_classes.index(pred_class)

    active_explainer = explainer if explainer is not None else create_hgbc_raw_tree_explainer(model)
    raw_output = active_explainer(arr)
    if isinstance(raw_output, shap.Explanation):
        vals = np.asarray(raw_output.values, dtype=np.float64)
        base_raw = np.asarray(raw_output.base_values, dtype=np.float64)
    else:
        raise TypeError(f"Expected shap.Explanation from HGBC TreeExplainer, got {type(raw_output)}.")

    if vals.ndim != 3 or vals.shape != (1, len(feature_names), len(classes_list)):
        raise ValueError(f"Unexpected HGBC SHAP shape {vals.shape}; expected (1, {len(feature_names)}, {len(classes_list)}).")

    base_vec = base_raw[0] if base_raw.ndim == 2 else base_raw
    if base_vec.shape != (len(classes_list),):
        raise ValueError(f"Unexpected HGBC base_values shape {base_raw.shape}.")

    phi = np.asarray(vals[0, :, class_pos], dtype=np.float64)
    base_margin = float(base_vec[class_pos])
    pred_margin = float(raw_margins[class_pos])
    pred_prob = float(pred_probs[class_pos])
    margin_delta = pred_margin - base_margin

    reconstructed_margin = base_margin + float(np.sum(phi))
    additivity_error = abs(pred_margin - reconstructed_margin)
    additivity_holds = bool(additivity_error <= 1e-4)

    all_reconstructed_margins = np.asarray(base_vec, dtype=np.float64) + np.sum(vals[0, :, :], axis=0)
    shifted = all_reconstructed_margins - np.max(all_reconstructed_margins)
    exp_m = np.exp(shifted)
    softmax_probs = exp_m / np.sum(exp_m)
    softmax_error = float(np.max(np.abs(softmax_probs - pred_probs)))
    softmax_consistent = bool(softmax_error <= 1e-4)

    top_positive, top_negative, top_ranked = _format_shap_feature_rankings(
        phi=phi,
        x_vec=arr[0],
        feature_names=feature_names,
        pred_class=pred_class,
        top_k=top_k,
        scale_noun="raw log-odds margin units (Δz)",
    )

    pos_summary = ", ".join(
        [f"'{f['feature_name']}' ({f['shap_value']:+.4f} Δz)" for f in top_positive[:3]]
    ) or "None"
    neg_summary = ", ".join(
        [f"'{f['feature_name']}' ({f['shap_value']:+.4f} Δz)" for f in top_negative[:3]]
    ) or "None"

    decoded_class_probs: dict[str, float] = {}
    decoded_class_margins: dict[str, float] = {}
    for pos, c_val in enumerate(classes_list):
        c_name = target_classes[int(c_val)] if isinstance(c_val, (int, np.integer)) else str(c_val)
        decoded_class_probs[c_name] = float(pred_probs[pos])
        decoded_class_margins[c_name] = float(raw_margins[pos])

    plain_language_narrative = (
        f"Stage 2 HGBC (hgbc_regdeep_g0.5) predicted '{pred_class}' with softmax probability {pred_prob:.2%} "
        f"(raw log-odds margin z = {pred_margin:+.4f}, baseline margin z₀ = {base_margin:+.4f}, "
        f"net margin shift Δz = {margin_delta:+.4f}). "
        f"In raw log-odds units (not probability ΔP), {pos_summary} pushed margin towards '{pred_class}', "
        f"while {neg_summary} pulled margin away."
    )
    non_causal_disclaimer = (
        "Notice: Stage-2 HGBC SHAP attributions quantify statistical split contributions in raw log-odds / "
        "margin units (Δz) via tree_path_dependent TreeExplainer (model_output='raw'). They are not "
        "probability shifts (ΔP) and do not establish causal proof of attack activity."
    )

    return {
        "attribution_scale": "raw_log_odds",
        "attribution_unit": "Δz (raw log-odds margin)",
        "model_stage": "Stage 2: HGBC (g0.5)",
        "predicted_class": pred_class,
        "predicted_class_index": cls_idx,
        "predicted_probability": pred_prob,
        "predicted_margin": pred_margin,
        "base_margin": base_margin,
        "base_value": base_margin,
        "explained_model_output": pred_margin,
        "margin_delta": margin_delta,
        "additivity_holds": additivity_holds,
        "additivity_error": float(additivity_error),
        "softmax_error": softmax_error,
        "softmax_consistent": softmax_consistent,
        "class_probabilities": decoded_class_probs,
        "class_margins": decoded_class_margins,
        "top_contributing_features": top_ranked,
        "top_positive_features": top_positive,
        "top_negative_features": top_negative,
        "plain_language_sentences": [f["sentence"] for f in top_ranked],
        "plain_language_narrative": plain_language_narrative,
        "non_causal_disclaimer": non_causal_disclaimer,
    }

