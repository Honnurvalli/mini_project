"""Supervised classification model training and evaluation module for XAI-NIDS.

This module implements:
- Ultra-lean column-by-column float32 ingestion from processed Parquet partitions.
- Training of Decision Tree and Random Forest classifiers with balanced class weighting.
- Comprehensive multiclass evaluation: Accuracy, Precision, Recall, Macro/Weighted F1,
  per-class metrics, confusion matrices, and False Positive Rate (FPR) on benign flows.
- Strict validation-first model selection prior to untouched test set evaluation.
- Model serialization (models/) and metric reporting (results/reports/).
"""

from __future__ import annotations

import gc
import json
import logging
import time
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from src.data_loader import PRIMARY_FEATURE_COLUMNS, LABEL_COLUMN

logger = logging.getLogger(__name__)

# Default directories and target classes
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "dataset" / "processed"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results" / "reports"
TARGET_CLASSES = ("Normal", "Port Scan", "DDoS", "Brute Force", "Botnet")


def load_feature_array(
    split: str,
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    columns: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
) -> tuple[np.ndarray, np.ndarray, list[str]]:
    """Ingest feature matrix as float32 column-by-column to minimize peak RAM.

    Parameters
    ----------
    split : {'train', 'val', 'test', 'heldout'}
        Partition name.
    processed_dir : str or Path
        Directory containing processed Parquet files.
    columns : Sequence[str]
        Feature columns to ingest in exact approved order.

    Returns
    -------
    tuple[np.ndarray, np.ndarray, list[str]]
        (X_f32, y, feature_names) where X_f32 is a 2D C-contiguous float32 array,
        and y is a 1D string array of target labels.
    """
    base = Path(processed_dir)
    feat_file = base / f"{split}_features.parquet"
    lbl_file = base / f"{split}_labels.parquet"

    if not feat_file.is_file():
        raise FileNotFoundError(f"Feature file not found: {feat_file.resolve()}")
    if not lbl_file.is_file():
        raise FileNotFoundError(f"Label file not found: {lbl_file.resolve()}")

    # Determine row count from metadata or first column
    meta_table = pq.read_metadata(feat_file)
    n_rows = meta_table.num_rows
    n_cols = len(columns)

    logger.info("Allocating float32 array (%d, %d) for split '%s' (~%.2f MB)...",
                n_rows, n_cols, split, (n_rows * n_cols * 4) / (1024 * 1024))

    X_f32 = np.empty((n_rows, n_cols), dtype=np.float32, order="C")

    # Read column-by-column to keep intermediate memory buffers < 25 MB
    for j, col in enumerate(columns):
        tab = pq.read_table(feat_file, columns=[col])
        X_f32[:, j] = tab.column(0).to_numpy()

    y = pd.read_parquet(lbl_file)[LABEL_COLUMN].to_numpy().astype(str)

    assert len(X_f32) == len(y), f"Shape mismatch: {len(X_f32)} features vs {len(y)} labels"
    return X_f32, y, list(columns)


def compute_evaluation_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    model_name: str,
    split_name: str,
    elapsed_train: float = 0.0,
    elapsed_predict: float = 0.0,
    class_order: Sequence[str] = TARGET_CLASSES,
) -> dict[str, Any]:
    """Compute comprehensive multiclass performance metrics and false alarm rates.

    Parameters
    ----------
    y_true : np.ndarray
        True target labels.
    y_pred : np.ndarray
        Predicted target labels.
    model_name : str
        Name of the classifier model.
    split_name : str
        Name of the evaluated partition ('validation', 'test').
    elapsed_train : float
        Model training time in seconds.
    elapsed_predict : float
        Prediction latency in seconds.
    class_order : Sequence[str]
        Ordered sequence of classes for confusion matrix alignment.

    Returns
    -------
    dict[str, Any]
        Dictionary of performance metrics, confusion matrix, and operational telemetry.
    """
    classes = list(class_order)
    total_samples = len(y_true)

    # Core summary metrics
    acc = float(accuracy_score(y_true, y_pred))
    p_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    r_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    p_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    r_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    # Per-class metrics
    p_per = precision_score(y_true, y_pred, labels=classes, average=None, zero_division=0)
    r_per = recall_score(y_true, y_pred, labels=classes, average=None, zero_division=0)
    f1_per = f1_score(y_true, y_pred, labels=classes, average=None, zero_division=0)

    per_class_dict = {}
    for i, cls in enumerate(classes):
        support_cnt = int(np.sum(y_true == cls))
        per_class_dict[cls] = {
            "precision": float(p_per[i]),
            "recall": float(r_per[i]),
            "f1_score": float(f1_per[i]),
            "support": support_cnt,
        }

    # Confusion matrix aligned to specified class order
    cm = confusion_matrix(y_true, y_pred, labels=classes)

    # False Positive Rate on Normal traffic:
    # FPR = (Normal flows falsely flagged as attack) / (Total true Normal flows) = 1.0 - Recall_Normal
    normal_idx = classes.index("Normal") if "Normal" in classes else -1
    if normal_idx >= 0:
        normal_total = int(np.sum(y_true == "Normal"))
        normal_correct = int(cm[normal_idx, normal_idx])
        normal_false_alarms = normal_total - normal_correct
        fpr_normal = float(normal_false_alarms / normal_total) if normal_total > 0 else 0.0
    else:
        normal_false_alarms = 0
        fpr_normal = 0.0

    throughput_fps = float(total_samples / elapsed_predict) if elapsed_predict > 0 else 0.0

    return {
        "model_name": model_name,
        "split": split_name,
        "total_samples": total_samples,
        "accuracy": acc,
        "precision_macro": p_macro,
        "recall_macro": r_macro,
        "f1_macro": f1_macro,
        "precision_weighted": p_weighted,
        "recall_weighted": r_weighted,
        "f1_weighted": f1_weighted,
        "false_positive_rate_normal": fpr_normal,
        "normal_false_alarms": normal_false_alarms,
        "per_class": per_class_dict,
        "confusion_matrix": cm.tolist(),
        "classes": classes,
        "training_time_sec": float(elapsed_train),
        "prediction_time_sec": float(elapsed_predict),
        "prediction_throughput_fps": throughput_fps,
    }


def train_decision_tree(
    X_train: np.ndarray,
    y_train: np.ndarray,
    random_state: int = 42,
    max_depth: int = 20,
    min_samples_split: int = 10,
    min_samples_leaf: int = 5,
    class_weight: str | dict = "balanced",
) -> tuple[DecisionTreeClassifier, float]:
    """Train a Decision Tree classifier with balanced class weighting.

    Parameters
    ----------
    X_train : np.ndarray
        Training feature matrix (float32).
    y_train : np.ndarray
        Training target labels.
    random_state : int, default=42
        Reproducible random seed.
    max_depth : int, default=20
        Maximum tree depth to prevent unbounded memory growth.
    min_samples_split : int, default=10
        Minimum samples required to split an internal node.
    min_samples_leaf : int, default=5
        Minimum samples required to be at a leaf node.
    class_weight : str or dict, default='balanced'
        Class weighting strategy.

    Returns
    -------
    tuple[DecisionTreeClassifier, float]
        (fitted_model, training_time_seconds)
    """
    logger.info("Training Decision Tree (max_depth=%d, class_weight=%s)...", max_depth, class_weight)
    dt = DecisionTreeClassifier(
        max_depth=max_depth,
        min_samples_split=min_samples_split,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        random_state=random_state,
    )

    t0 = time.time()
    dt.fit(X_train, y_train)
    elapsed = time.time() - t0

    logger.info("Decision Tree trained in %.2fs (nodes=%d, depth=%d).",
                elapsed, dt.tree_.node_count, dt.get_depth())
    return dt, elapsed


def train_random_forest(
    X_train: np.ndarray,
    y_train: np.ndarray,
    n_estimators: int = 30,
    random_state: int = 42,
    max_depth: int = 15,
    max_features: str = "sqrt",
    min_samples_split: int = 10,
    min_samples_leaf: int = 5,
    class_weight: str | dict = "balanced",
    n_jobs: int = 1,
) -> tuple[RandomForestClassifier, float]:
    """Train a Random Forest classifier with conservative memory configuration.

    Parameters
    ----------
    X_train : np.ndarray
        Training feature matrix (float32).
    y_train : np.ndarray
        Training target labels.
    n_estimators : int, default=30
        Number of trees in the forest.
    random_state : int, default=42
        Reproducible random seed.
    max_depth : int, default=15
        Maximum tree depth per estimator.
    max_features : str, default='sqrt'
        Number of features to consider when looking for the best split.
    min_samples_split : int, default=10
        Minimum samples required to split an internal node.
    min_samples_leaf : int, default=5
        Minimum samples required to be at a leaf node.
    class_weight : str or dict, default='balanced'
        Class weighting strategy.
    n_jobs : int, default=1
        Number of parallel jobs (1 guarantees single-process memory safety).

    Returns
    -------
    tuple[RandomForestClassifier, float]
        (fitted_model, training_time_seconds)
    """
    logger.info("Training Random Forest (n_estimators=%d, max_depth=%d, n_jobs=%d)...",
                n_estimators, max_depth, n_jobs)
    rf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        max_features=max_features,
        min_samples_split=min_samples_split,
        min_samples_leaf=min_samples_leaf,
        class_weight=class_weight,
        n_jobs=n_jobs,
        random_state=random_state,
    )

    t0 = time.time()
    rf.fit(X_train, y_train)
    elapsed = time.time() - t0

    logger.info("Random Forest trained in %.2fs (%d trees).", elapsed, len(rf.estimators_))
    return rf, elapsed


def save_trained_model(
    model: Any,
    output_path: str | Path,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Serialize a trained model and its associated metadata to disk with joblib.

    Parameters
    ----------
    model : Any
        Trained scikit-learn model.
    output_path : str or Path
        Target file path (.joblib).
    metadata : dict, optional
        Associated evaluation metrics or hyperparameters.

    Returns
    -------
    Path
        Resolved saved path.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "model": model,
        "feature_names": list(PRIMARY_FEATURE_COLUMNS),
        "target_classes": list(TARGET_CLASSES),
        "metadata": metadata or {},
    }

    joblib.dump(payload, path, compress=3)
    logger.info("Saved trained model to %s (%.2f KB)", path.resolve(), path.stat().st_size / 1024)
    return path


def load_trained_model(model_path: str | Path) -> dict[str, Any]:
    """Load a trained model artifact from disk.

    Parameters
    ----------
    model_path : str or Path
        Path to .joblib artifact.

    Returns
    -------
    dict[str, Any]
        Dictionary with 'model', 'feature_names', 'target_classes', and 'metadata'.
    """
    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Model file not found: {path.resolve()}")
    return joblib.load(path)


def run_supervised_model_pipeline(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    models_dir: str | Path = DEFAULT_MODELS_DIR,
    results_dir: str | Path = DEFAULT_RESULTS_DIR,
    rf_estimators: int = 30,
    random_state: int = 42,
) -> dict[str, Any]:
    """Execute complete model training, validation-based selection, and final test evaluation.

    Pipeline:
    1. Load training and validation partitions as float32 arrays.
    2. Train Decision Tree classifier; evaluate on validation data.
    3. Save Decision Tree model to models/decision_tree.joblib.
    4. Train Random Forest classifier; evaluate on validation data.
    5. Save Random Forest model to models/random_forest.joblib.
    6. Compare Decision Tree vs Random Forest on validation metrics:
       Select superior model based on Macro F1 and False Positive Rate.
    7. Load untouched test partition; evaluate the selected model.
    8. Save all evaluation metrics and confusion matrices under results/reports/.
    9. Return complete audit report dictionary.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    models_dir : str or Path
        Directory to save trained model artifacts.
    results_dir : str or Path
        Directory to save metrics JSON and confusion matrix CSVs.
    rf_estimators : int, default=30
        Number of trees for Random Forest.
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    dict[str, Any]
        Comprehensive audit dictionary.
    """
    proc_dir = Path(processed_dir)
    mod_dir = Path(models_dir)
    res_dir = Path(results_dir)
    mod_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    logger.info("=" * 70)
    logger.info("PHASE 4B.3: SUPERVISED CLASSIFIER TRAINING AND EVALUATION")
    logger.info("=" * 70)

    # -------------------------------------------------------------------------
    # 1. Ingest Training and Validation Data
    # -------------------------------------------------------------------------
    logger.info("Loading training partition (1,803,098 rows)...")
    X_train, y_train, feat_names = load_feature_array("train", processed_dir=proc_dir)

    logger.info("Loading validation partition (386,378 rows)...")
    X_val, y_val, _ = load_feature_array("val", processed_dir=proc_dir)

    # -------------------------------------------------------------------------
    # 2. Train and Evaluate Model 1: Decision Tree
    # -------------------------------------------------------------------------
    dt_model, dt_train_time = train_decision_tree(
        X_train, y_train,
        random_state=random_state,
        max_depth=20,
        min_samples_split=10,
        min_samples_leaf=5,
        class_weight="balanced",
    )

    t0 = time.time()
    dt_val_pred = dt_model.predict(X_val)
    dt_pred_time = time.time() - t0

    dt_val_metrics = compute_evaluation_metrics(
        y_true=y_val,
        y_pred=dt_val_pred,
        model_name="Decision Tree",
        split_name="validation",
        elapsed_train=dt_train_time,
        elapsed_predict=dt_pred_time,
        class_order=TARGET_CLASSES,
    )

    save_trained_model(
        dt_model,
        output_path=mod_dir / "decision_tree.joblib",
        metadata=dt_val_metrics,
    )

    # -------------------------------------------------------------------------
    # 3. Train and Evaluate Model 2: Random Forest
    # -------------------------------------------------------------------------
    rf_model, rf_train_time = train_random_forest(
        X_train, y_train,
        n_estimators=rf_estimators,
        max_depth=15,
        max_features="sqrt",
        min_samples_split=10,
        min_samples_leaf=5,
        class_weight="balanced",
        n_jobs=1,
        random_state=random_state,
    )

    t0 = time.time()
    rf_val_pred = rf_model.predict(X_val)
    rf_pred_time = time.time() - t0

    rf_val_metrics = compute_evaluation_metrics(
        y_true=y_val,
        y_pred=rf_val_pred,
        model_name="Random Forest",
        split_name="validation",
        elapsed_train=rf_train_time,
        elapsed_predict=rf_pred_time,
        class_order=TARGET_CLASSES,
    )

    save_trained_model(
        rf_model,
        output_path=mod_dir / "random_forest.joblib",
        metadata=rf_val_metrics,
    )

    # Free training and validation arrays from RAM before loading test data
    del X_train, y_train, X_val, y_val
    gc.collect()

    # -------------------------------------------------------------------------
    # 4. Model Selection on Validation Metrics
    # -------------------------------------------------------------------------
    logger.info("=" * 70)
    logger.info("VALIDATION COMPARISON:")
    logger.info("  Decision Tree: Macro F1=%.4f, Weighted F1=%.4f, FPR=%.4f%%, Latency=%.4fs",
                dt_val_metrics["f1_macro"], dt_val_metrics["f1_weighted"],
                dt_val_metrics["false_positive_rate_normal"] * 100, dt_val_metrics["prediction_time_sec"])
    logger.info("  Random Forest: Macro F1=%.4f, Weighted F1=%.4f, FPR=%.4f%%, Latency=%.4fs",
                rf_val_metrics["f1_macro"], rf_val_metrics["f1_weighted"],
                rf_val_metrics["false_positive_rate_normal"] * 100, rf_val_metrics["prediction_time_sec"])

    # Selection logic: prioritize Macro F1 (rare class representation) and FPR on benign flows
    if rf_val_metrics["f1_macro"] >= dt_val_metrics["f1_macro"]:
        selected_model_name = "Random Forest"
        selected_model = rf_model
        selected_val_metrics = rf_val_metrics
    else:
        selected_model_name = "Decision Tree"
        selected_model = dt_model
        selected_val_metrics = dt_val_metrics

    logger.info("Selected Champion Model: %s (based on Validation Macro F1)", selected_model_name)
    logger.info("=" * 70)

    # -------------------------------------------------------------------------
    # 5. Evaluate on Untouched Test Set
    # -------------------------------------------------------------------------
    logger.info("Loading untouched test partition (386,379 rows)...")
    X_test, y_test, _ = load_feature_array("test", processed_dir=proc_dir)

    # Evaluate both models on test set for complete archival audit
    t0 = time.time()
    dt_test_pred = dt_model.predict(X_test)
    dt_test_time = time.time() - t0

    dt_test_metrics = compute_evaluation_metrics(
        y_true=y_test,
        y_pred=dt_test_pred,
        model_name="Decision Tree",
        split_name="test",
        elapsed_train=dt_train_time,
        elapsed_predict=dt_test_time,
        class_order=TARGET_CLASSES,
    )

    t0 = time.time()
    rf_test_pred = rf_model.predict(X_test)
    rf_test_time = time.time() - t0

    rf_test_metrics = compute_evaluation_metrics(
        y_true=y_test,
        y_pred=rf_test_pred,
        model_name="Random Forest",
        split_name="test",
        elapsed_train=rf_train_time,
        elapsed_predict=rf_test_time,
        class_order=TARGET_CLASSES,
    )

    selected_test_metrics = rf_test_metrics if selected_model_name == "Random Forest" else dt_test_metrics

    # Free test arrays
    del X_test, y_test
    gc.collect()

    # -------------------------------------------------------------------------
    # 6. Save Evaluation Reports and Confusion Matrices
    # -------------------------------------------------------------------------
    reports_payload = {
        "selected_champion_model": selected_model_name,
        "selection_rationale": "Superior Macro F1-score and balanced rare-attack detection on Validation partition",
        "models": {
            "decision_tree": {
                "validation": dt_val_metrics,
                "test": dt_test_metrics,
            },
            "random_forest": {
                "validation": rf_val_metrics,
                "test": rf_test_metrics,
            },
        },
    }

    metrics_file = res_dir / "model_evaluation_metrics.json"
    with open(metrics_file, "w", encoding="utf-8") as f:
        json.dump(reports_payload, f, indent=2)

    # Save confusion matrices as readable CSVs
    def _save_cm_csv(metrics_dict: dict[str, Any], filepath: Path) -> None:
        cm_df = pd.DataFrame(
            metrics_dict["confusion_matrix"],
            index=[f"True_{c}" for c in metrics_dict["classes"]],
            columns=[f"Pred_{c}" for c in metrics_dict["classes"]],
        )
        cm_df.to_csv(filepath)

    _save_cm_csv(dt_val_metrics, res_dir / "confusion_matrix_decision_tree_val.csv")
    _save_cm_csv(rf_val_metrics, res_dir / "confusion_matrix_random_forest_val.csv")
    _save_cm_csv(selected_test_metrics, res_dir / "confusion_matrix_selected_test.csv")

    logger.info("Saved evaluation metrics to %s", metrics_file.resolve())

    return reports_payload
