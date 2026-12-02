"""Isolation Forest anomaly detection module for XAI-NIDS.

This module implements:
- Stratified benign training sampling across capture days from the training partition.
- Training of an unsupervised Isolation Forest anomaly detector on benign network flows.
- Threshold calibration using strictly benign validation records (1st percentile).
- Batched anomaly scoring and prediction logic for memory safety.
- Multi-tier evaluation:
  A. Untouched test normal false alarm rate and score distribution.
  B. Held-out attack families (Dataset C) detection rates overall and per family.
  C. Five-class test partition detection rates and binary classification metrics.
- Model artifact serialization (models/) and evaluation reporting (results/reports/).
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
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from src.data_loader import LABEL_COLUMN, PRIMARY_FEATURE_COLUMNS

logger = logging.getLogger(__name__)

# Default directory configurations and parameters
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "dataset" / "processed"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results" / "reports"
TARGET_SAMPLE_SIZE = 100000
DEFAULT_RANDOM_STATE = 42
DEFAULT_CALIBRATION_PERCENTILE = 1.0  # 1st percentile -> ~1% benign validation alert rate


def compute_c_factor(n: int) -> float:
    """Compute the exact Isolation Forest average path length correction factor c(n).

    Formula (Liu, Ting, and Zhou, 2008):
        c(n) = 2 * H(n - 1) - (2 * (n - 1) / n)
    where H(k) = sum(1/i for i in 1..k) is the exact harmonic number.

    Boundary conditions:
        n <= 1 -> 0.0
        n == 2 -> 1.0

    Parameters
    ----------
    n : int
        Number of samples (e.g. max_samples or leaf sample count n_leaf).

    Returns
    -------
    float
        Average path length correction factor c(n).
    """
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    harmonic_sum = float(np.sum(1.0 / np.arange(1, n, dtype=np.float64)))
    return float(2.0 * harmonic_sum - (2.0 * (n - 1) / n))


def compute_distribution_stats(values: np.ndarray) -> dict[str, float]:
    """Compute standard summary statistics for score distributions."""
    return {
        "min": float(np.min(values)),
        "p01": float(np.percentile(values, 1.0)),
        "p05": float(np.percentile(values, 5.0)),
        "q25": float(np.percentile(values, 25.0)),
        "median": float(np.median(values)),
        "mean": float(np.mean(values)),
        "std": float(np.std(values)),
        "q75": float(np.percentile(values, 75.0)),
        "p95": float(np.percentile(values, 95.0)),
        "p99": float(np.percentile(values, 99.0)),
        "max": float(np.max(values)),
    }


def sample_benign_training_data(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    sample_size: int = TARGET_SAMPLE_SIZE,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> tuple[np.ndarray, dict[str, int], list[int]]:
    """Extract a representative sample of benign training records stratified across capture days.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    sample_size : int, default=100000
        Target sample count. Must be positive and <= available benign training rows.
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    tuple[np.ndarray, dict[str, int], list[int]]
        (X_train_benign, day_sample_counts, sampled_global_indices)
    """
    proc_dir = Path(processed_dir)
    lbl_file = proc_dir / "train_labels.parquet"
    meta_file = proc_dir / "train_metadata.parquet"
    feat_file = proc_dir / "train_features.parquet"

    for f in (lbl_file, meta_file, feat_file):
        if not f.is_file():
            raise FileNotFoundError(f"Required partition file not found: {f.resolve()}")

    # 1. Load train labels and isolate strictly Normal / benign flows
    lbl_df = pd.read_parquet(lbl_file)
    benign_mask = lbl_df[LABEL_COLUMN] == "Normal"
    benign_indices = lbl_df.index[benign_mask].to_numpy()
    total_benign_available = len(benign_indices)

    logger.info("Found %d total benign records in training partition.", total_benign_available)

    if sample_size > total_benign_available:
        raise ValueError(
            f"Requested sample_size ({sample_size}) exceeds available benign training records ({total_benign_available})."
        )

    # 2. Extract capture day string from metadata Timestamp
    meta_df = pd.read_parquet(meta_file, columns=["Timestamp"])
    benign_meta_dates = meta_df.loc[benign_indices, "Timestamp"].str.split(" ").str[0]

    # 3. Stratified sample across all 5 capture days
    sampled_indices, _ = train_test_split(
        benign_indices,
        train_size=sample_size,
        stratify=benign_meta_dates,
        random_state=random_state,
    )

    # Calculate actual per-day sample counts
    sampled_days_series = meta_df.loc[sampled_indices, "Timestamp"].str.split(" ").str[0]
    day_counts = {str(k): int(v) for k, v in sampled_days_series.value_counts().items()}

    logger.info("Stratified sampling complete across %d days: %s", len(day_counts), day_counts)

    # 4. Ingest 76 features as float32 column-by-column for the sampled records
    train_indices_array = lbl_df.index.to_numpy()
    sorter = np.argsort(train_indices_array)
    pos_indices = sorter[np.searchsorted(train_indices_array, sampled_indices, sorter=sorter)]

    n_cols = len(PRIMARY_FEATURE_COLUMNS)
    X_train_benign = np.empty((sample_size, n_cols), dtype=np.float32, order="C")

    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        tab = pq.read_table(feat_file, columns=[col])
        X_train_benign[:, j] = tab.column(0).to_numpy()[pos_indices]

    del lbl_df, meta_df
    gc.collect()

    return X_train_benign, day_counts, sampled_indices.tolist()


def train_isolation_forest(
    X_train_benign: np.ndarray,
    n_estimators: int = 100,
    max_samples: int | float = 256,
    contamination: str | float = "auto",
    random_state: int = DEFAULT_RANDOM_STATE,
    n_jobs: int = 1,
) -> tuple[IsolationForest, float]:
    """Fit an Isolation Forest anomaly detector on benign feature vectors.

    Parameters
    ----------
    X_train_benign : np.ndarray
        Sample of benign training records (float32).
    n_estimators : int, default=100
        Number of isolation trees in the ensemble.
    max_samples : int or float, default=256
        Number of samples drawn from X to train each base estimator.
    contamination : str or float, default='auto'
        Expected proportion of outliers in the data.
    random_state : int, default=42
        Reproducible random seed.
    n_jobs : int, default=1
        Parallel threads (1 ensures single-process memory safety).

    Returns
    -------
    tuple[IsolationForest, float]
        (fitted_model, training_elapsed_seconds)
    """
    logger.info("Training Isolation Forest (n_estimators=%d, max_samples=%s, contamination=%s, n_jobs=%d)...",
                n_estimators, max_samples, contamination, n_jobs)

    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        contamination=contamination,
        random_state=random_state,
        n_jobs=n_jobs,
    )

    t0 = time.time()
    model.fit(X_train_benign)
    elapsed = time.time() - t0

    logger.info("Isolation Forest fitted in %.2fs on %d records.", elapsed, len(X_train_benign))
    return model, elapsed


def score_samples_batched(
    model: IsolationForest,
    X: np.ndarray,
    batch_size: int = 50000,
) -> np.ndarray:
    """Compute anomaly decision_function scores in memory-conscious batches.

    Lower scores indicate more anomalous observations.

    Parameters
    ----------
    model : IsolationForest
        Fitted Isolation Forest.
    X : np.ndarray
        Feature matrix (float32).
    batch_size : int, default=50000
        Batch size to bound memory consumption.

    Returns
    -------
    np.ndarray
        1D float array of decision function scores.
    """
    n_samples = len(X)
    scores = np.empty(n_samples, dtype=np.float32)

    for start in range(0, n_samples, batch_size):
        end = min(start + batch_size, n_samples)
        scores[start:end] = model.decision_function(X[start:end])

    return scores


def calibrate_anomaly_threshold(
    model: IsolationForest,
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    percentile: float = DEFAULT_CALIBRATION_PERCENTILE,
    batch_size: int = 50000,
) -> tuple[float, dict[str, Any]]:
    """Calibrate anomaly alert threshold using ONLY benign validation records.

    The threshold is placed at the specified percentile (e.g. 1st percentile)
    of benign validation scores, fixing the expected benign validation alert rate to ~1%.

    Parameters
    ----------
    model : IsolationForest
        Fitted Isolation Forest.
    processed_dir : str or Path
        Directory containing processed Parquet files.
    percentile : float, default=1.0
        Percentile of benign scores to use as the anomaly threshold.
    batch_size : int, default=50000
        Batch size for scoring.

    Returns
    -------
    tuple[float, dict[str, Any]]
        (calibrated_threshold, calibration_metadata)
    """
    proc_dir = Path(processed_dir)
    lbl_file = proc_dir / "val_labels.parquet"
    feat_file = proc_dir / "val_features.parquet"

    lbl_df = pd.read_parquet(lbl_file)
    benign_mask = lbl_df[LABEL_COLUMN] == "Normal"
    benign_indices = lbl_df.index[benign_mask].to_numpy()
    n_val_benign = len(benign_indices)

    logger.info("Calibrating threshold on %d benign validation flows at percentile=%.2f...",
                n_val_benign, percentile)

    # Ingest validation benign features
    val_indices_array = lbl_df.index.to_numpy()
    sorter_v = np.argsort(val_indices_array)
    pos_v = sorter_v[np.searchsorted(val_indices_array, benign_indices, sorter=sorter_v)]

    n_cols = len(PRIMARY_FEATURE_COLUMNS)
    X_val_benign = np.empty((n_val_benign, n_cols), dtype=np.float32, order="C")
    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        tab = pq.read_table(feat_file, columns=[col])
        X_val_benign[:, j] = tab.column(0).to_numpy()[pos_v]

    # Compute scores and calibrate threshold
    t0 = time.time()
    val_scores = score_samples_batched(model, X_val_benign, batch_size=batch_size)
    elapsed_scoring = time.time() - t0

    threshold = float(np.percentile(val_scores, percentile))
    alert_count = int(np.sum(val_scores <= threshold))
    alert_rate = float(alert_count / n_val_benign)

    logger.info("Calibrated threshold: %.6f (Validation Alert Rate: %.4f%%, %d/%d)",
                threshold, alert_rate * 100, alert_count, n_val_benign)

    stats = {
        "calibration_dataset": "validation_normal",
        "sample_size": n_val_benign,
        "percentile": percentile,
        "calibrated_threshold": threshold,
        "actual_alert_count": alert_count,
        "actual_alert_rate": alert_rate,
        "elapsed_scoring_sec": elapsed_scoring,
        "score_distribution": compute_distribution_stats(val_scores),
    }

    del lbl_df, X_val_benign, val_scores
    gc.collect()

    return threshold, stats


def predict_anomaly(
    model: IsolationForest,
    X: np.ndarray,
    threshold: float,
    batch_size: int = 50000,
) -> tuple[np.ndarray, np.ndarray]:
    """Classify feature vectors as Normal (0) or Anomaly (1) relative to threshold.

    Parameters
    ----------
    model : IsolationForest
        Fitted Isolation Forest.
    X : np.ndarray
        Feature matrix (float32).
    threshold : float
        Locked anomaly score threshold (score <= threshold -> Anomaly).
    batch_size : int, default=50000
        Batch scoring size.

    Returns
    -------
    tuple[np.ndarray, np.ndarray]
        (is_anomaly_array, raw_scores_array)
        where is_anomaly is integer 1 (Anomaly) or 0 (Normal).
    """
    scores = score_samples_batched(model, X, batch_size=batch_size)
    is_anomaly = (scores <= threshold).astype(np.int8)
    return is_anomaly, scores


def save_anomaly_detector(
    model: IsolationForest,
    output_path: str | Path,
    threshold: float,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Serialize fitted Isolation Forest, calibrated threshold, and metadata to disk.

    Parameters
    ----------
    model : IsolationForest
        Fitted Isolation Forest.
    output_path : str or Path
        Target artifact destination (.joblib).
    threshold : float
        Locked anomaly score threshold.
    metadata : dict, optional
        Associated training and calibration telemetry.

    Returns
    -------
    Path
        Resolved saved path.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "model": model,
        "threshold": threshold,
        "feature_names": list(PRIMARY_FEATURE_COLUMNS),
        "num_features": len(PRIMARY_FEATURE_COLUMNS),
        "model_type": "IsolationForest",
        "metadata": metadata or {},
    }

    joblib.dump(payload, path, compress=3)
    logger.info("Saved anomaly detector to %s (%.2f KB)", path.resolve(), path.stat().st_size / 1024)
    return path


def load_anomaly_detector(model_path: str | Path) -> dict[str, Any]:
    """Load serialized Isolation Forest artifact from disk.

    Parameters
    ----------
    model_path : str or Path
        Path to .joblib artifact.

    Returns
    -------
    dict[str, Any]
        Dictionary containing 'model', 'threshold', 'feature_names', 'num_features', and 'metadata'.
    """
    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Anomaly detector artifact not found: {path.resolve()}")
    return joblib.load(path)


def evaluate_anomaly_detector(
    model: IsolationForest,
    threshold: float,
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    batch_size: int = 50000,
) -> dict[str, Any]:
    """Evaluate locked anomaly detector and threshold across test normal, held-out, and 5-class sets.

    Parameters
    ----------
    model : IsolationForest
        Fitted Isolation Forest.
    threshold : float
        Locked anomaly threshold.
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    batch_size : int, default=50000
        Batch size for memory-conscious inference.

    Returns
    -------
    dict[str, Any]
        Comprehensive evaluation report dictionary.
    """
    proc_dir = Path(processed_dir)
    n_cols = len(PRIMARY_FEATURE_COLUMNS)

    # =========================================================================
    # Part A: Normal Records from Untouched Test Partition
    # =========================================================================
    logger.info("Evaluating Stratum A: Normal records from untouched test partition...")
    lbl_te = pd.read_parquet(proc_dir / "test_labels.parquet")[LABEL_COLUMN]
    test_normal_mask = lbl_te == "Normal"
    n_test_normal = int(test_normal_mask.sum())
    normal_indices_pos = np.where(test_normal_mask.to_numpy())[0]

    X_test_normal = np.empty((n_test_normal, n_cols), dtype=np.float32, order="C")
    feat_te_file = proc_dir / "test_features.parquet"
    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        tab = pq.read_table(feat_te_file, columns=[col])
        X_test_normal[:, j] = tab.column(0).to_numpy()[normal_indices_pos]

    t0 = time.time()
    normal_pred, normal_scores = predict_anomaly(model, X_test_normal, threshold, batch_size=batch_size)
    elapsed_normal = time.time() - t0

    fp_count = int(np.sum(normal_pred == 1))
    tn_count = int(n_test_normal - fp_count)
    fpr_normal = float(fp_count / n_test_normal)

    stratum_a_results = {
        "dataset_stratum": "Test_Normal_Untouched",
        "total_records": n_test_normal,
        "true_negatives": tn_count,
        "false_positives": fp_count,
        "false_positive_rate": fpr_normal,
        "false_positive_rate_pct": fpr_normal * 100,
        "elapsed_scoring_sec": elapsed_normal,
        "throughput_fps": float(n_test_normal / elapsed_normal) if elapsed_normal > 0 else 0.0,
        "score_distribution": compute_distribution_stats(normal_scores),
    }

    del X_test_normal, normal_pred, normal_scores
    gc.collect()

    # =========================================================================
    # Part B: Held-Out Attack Partition (Dataset C - 9 Unseen Attack Families)
    # =========================================================================
    logger.info("Evaluating Stratum B: Held-out attack families (Dataset C)...")
    lbl_h = pd.read_parquet(proc_dir / "heldout_labels.parquet")[LABEL_COLUMN]
    n_heldout = len(lbl_h)

    X_heldout = np.empty((n_heldout, n_cols), dtype=np.float32, order="C")
    feat_h_file = proc_dir / "heldout_features.parquet"
    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        tab = pq.read_table(feat_h_file, columns=[col])
        X_heldout[:, j] = tab.column(0).to_numpy()

    t0 = time.time()
    heldout_pred, heldout_scores = predict_anomaly(model, X_heldout, threshold, batch_size=batch_size)
    elapsed_heldout = time.time() - t0

    total_heldout_detected = int(np.sum(heldout_pred == 1))
    overall_heldout_rate = float(total_heldout_detected / n_heldout)

    per_family_results: dict[str, dict[str, Any]] = {}
    for fam in sorted(lbl_h.unique()):
        fam_mask = (lbl_h == fam).to_numpy()
        fam_total = int(np.sum(fam_mask))
        fam_detected = int(np.sum(heldout_pred[fam_mask] == 1))
        fam_rate = float(fam_detected / fam_total) if fam_total > 0 else 0.0
        fam_scores = heldout_scores[fam_mask]

        per_family_results[fam] = {
            "family_total": fam_total,
            "detected_count": fam_detected,
            "detection_rate": fam_rate,
            "detection_rate_pct": fam_rate * 100,
            "score_distribution": compute_distribution_stats(fam_scores),
        }

    stratum_b_results = {
        "dataset_stratum": "Heldout_Attack_Families_Dataset_C",
        "total_heldout_records": n_heldout,
        "total_detected_as_anomalous": total_heldout_detected,
        "overall_detection_rate": overall_heldout_rate,
        "overall_detection_rate_pct": overall_heldout_rate * 100,
        "elapsed_scoring_sec": elapsed_heldout,
        "throughput_fps": float(n_heldout / elapsed_heldout) if elapsed_heldout > 0 else 0.0,
        "per_family_breakdown": per_family_results,
        "score_distribution": compute_distribution_stats(heldout_scores),
    }

    del X_heldout, heldout_pred, heldout_scores
    gc.collect()

    # =========================================================================
    # Part C: Complete Five-Class Test Partition (Supplementary Analysis)
    # =========================================================================
    logger.info("Evaluating Stratum C: Complete five-class test partition...")
    n_test = len(lbl_te)
    X_test = np.empty((n_test, n_cols), dtype=np.float32, order="C")
    for j, col in enumerate(PRIMARY_FEATURE_COLUMNS):
        tab = pq.read_table(feat_te_file, columns=[col])
        X_test[:, j] = tab.column(0).to_numpy()

    t0 = time.time()
    test_pred, test_scores = predict_anomaly(model, X_test, threshold, batch_size=batch_size)
    elapsed_test = time.time() - t0

    # Per-class detection rates across all 5 classes
    per_class_test: dict[str, dict[str, Any]] = {}
    for cls in ("Normal", "Port Scan", "DDoS", "Brute Force", "Botnet"):
        cls_mask = (lbl_te == cls).to_numpy()
        cls_total = int(np.sum(cls_mask))
        cls_detected = int(np.sum(test_pred[cls_mask] == 1))
        cls_rate = float(cls_detected / cls_total) if cls_total > 0 else 0.0

        per_class_test[cls] = {
            "total_records": cls_total,
            "anomalies_flagged": cls_detected,
            "anomaly_rate": cls_rate,
            "anomaly_rate_pct": cls_rate * 100,
            "role": "False Positive Rate (FPR)" if cls == "Normal" else "Anomaly Detection Rate",
        }

    # Binary anomaly detection metrics:
    # Ground truth: 0 = Normal, 1 = Attack (Port Scan, DDoS, Brute Force, Botnet)
    y_true_binary = (lbl_te != "Normal").astype(np.int8).to_numpy()
    y_pred_binary = test_pred

    # Invert scores for AUC (higher raw decision_function = normal; so -scores = anomaly score)
    inverted_anomaly_scores = -test_scores

    cm_binary = confusion_matrix(y_true_binary, y_pred_binary, labels=[0, 1])
    bin_tn, bin_fp, bin_fn, bin_tp = cm_binary.ravel()

    bin_prec = float(precision_score(y_true_binary, y_pred_binary, zero_division=0))
    bin_rec = float(recall_score(y_true_binary, y_pred_binary, zero_division=0))
    bin_f1 = float(f1_score(y_true_binary, y_pred_binary, zero_division=0))
    roc_auc = float(roc_auc_score(y_true_binary, inverted_anomaly_scores))
    pr_auc = float(average_precision_score(y_true_binary, inverted_anomaly_scores))

    stratum_c_results = {
        "dataset_stratum": "Five_Class_Test_Partition_Supplementary",
        "total_test_records": n_test,
        "elapsed_scoring_sec": elapsed_test,
        "throughput_fps": float(n_test / elapsed_test) if elapsed_test > 0 else 0.0,
        "per_class_breakdown": per_class_test,
        "binary_evaluation": {
            "confusion_matrix": {
                "true_negative_normal": int(bin_tn),
                "false_positive_normal": int(bin_fp),
                "false_negative_attack": int(bin_fn),
                "true_positive_attack": int(bin_tp),
            },
            "precision": bin_prec,
            "recall": bin_rec,
            "f1_score": bin_f1,
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
        },
    }

    del X_test, test_pred, test_scores, y_true_binary, inverted_anomaly_scores
    gc.collect()

    return {
        "calibrated_threshold": threshold,
        "stratum_a_test_normal": stratum_a_results,
        "stratum_b_heldout_attacks": stratum_b_results,
        "stratum_c_five_class_test": stratum_c_results,
    }


def run_anomaly_detection_pipeline(
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
    models_dir: str | Path = DEFAULT_MODELS_DIR,
    results_dir: str | Path = DEFAULT_RESULTS_DIR,
    sample_size: int = TARGET_SAMPLE_SIZE,
    percentile: float = DEFAULT_CALIBRATION_PERCENTILE,
    random_state: int = DEFAULT_RANDOM_STATE,
) -> dict[str, Any]:
    """Execute complete end-to-end Isolation Forest training, calibration, and evaluation.

    Pipeline:
    1. Sample 100,000 benign training records stratified across capture days.
    2. Fit Isolation Forest model strictly on benign training flows.
    3. Calibrate anomaly threshold using strictly benign validation records (1st percentile).
    4. Save trained detector artifact to models/isolation_forest.joblib.
    5. Evaluate on untouched test normal flows, held-out attack families, and 5-class test set.
    6. Save metrics and CSV reports under results/reports/.
    7. Return structured telemetry dictionary.

    Parameters
    ----------
    processed_dir : str or Path
        Directory containing processed Parquet partitions.
    models_dir : str or Path
        Directory to save model artifacts.
    results_dir : str or Path
        Directory to save report JSON and CSV files.
    sample_size : int, default=100000
        Number of benign training flows to sample.
    percentile : float, default=1.0
        Percentile for threshold calibration on benign validation data.
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    dict[str, Any]
        Full evaluation report dictionary.
    """
    proc_dir = Path(processed_dir)
    mod_dir = Path(models_dir)
    res_dir = Path(results_dir)
    mod_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    logger.info("=" * 70)
    logger.info("STARTING PHASE 4B.4: ISOLATION FOREST ANOMALY DETECTION")
    logger.info("=" * 70)

    # 1. Sample benign training data
    X_train_benign, day_counts, sampled_idx = sample_benign_training_data(
        processed_dir=proc_dir,
        sample_size=sample_size,
        random_state=random_state,
    )

    # 2. Train Isolation Forest
    model, train_time = train_isolation_forest(
        X_train_benign,
        n_estimators=100,
        max_samples=256,
        contamination="auto",
        random_state=random_state,
        n_jobs=1,
    )

    # Free training sample array
    del X_train_benign
    gc.collect()

    # 3. Calibrate threshold on benign validation data
    threshold, cal_stats = calibrate_anomaly_threshold(
        model=model,
        processed_dir=proc_dir,
        percentile=percentile,
        batch_size=50000,
    )

    # 4. Save trained detector artifact
    model_metadata = {
        "training_sample_size": sample_size,
        "capture_day_distribution": day_counts,
        "n_estimators": 100,
        "max_samples": 256,
        "contamination": "auto",
        "random_state": random_state,
        "n_jobs": 1,
        "training_time_sec": train_time,
        "calibration_stats": cal_stats,
    }

    model_path = mod_dir / "isolation_forest.joblib"
    save_anomaly_detector(
        model=model,
        output_path=model_path,
        threshold=threshold,
        metadata=model_metadata,
    )

    # 5. Comprehensive Multi-Stratum Evaluation
    eval_results = evaluate_anomaly_detector(
        model=model,
        threshold=threshold,
        processed_dir=proc_dir,
        batch_size=50000,
    )

    # 6. Save Evaluation Reports to results/reports/
    report_payload = {
        "model_name": "IsolationForest",
        "training_metadata": model_metadata,
        "calibrated_threshold": threshold,
        "calibration_stats": cal_stats,
        "evaluation": eval_results,
    }

    metrics_json_file = res_dir / "isolation_forest_metrics.json"
    with open(metrics_json_file, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=2)

    # Export CSV 1: Held-out attack families breakdown
    heldout_breakdown_df = pd.DataFrame.from_dict(
        eval_results["stratum_b_heldout_attacks"]["per_family_breakdown"],
        orient="index",
    )
    heldout_breakdown_df.index.name = "Attack_Family"
    heldout_breakdown_csv = res_dir / "isolation_forest_heldout_breakdown.csv"
    heldout_breakdown_df.to_csv(heldout_breakdown_csv)

    # Export CSV 2: Test 5-class breakdown
    test_class_breakdown_df = pd.DataFrame.from_dict(
        eval_results["stratum_c_five_class_test"]["per_class_breakdown"],
        orient="index",
    )
    test_class_breakdown_df.index.name = "Class"
    test_class_breakdown_csv = res_dir / "isolation_forest_test_class_breakdown.csv"
    test_class_breakdown_df.to_csv(test_class_breakdown_csv)

    # Export CSV 3: Binary confusion matrix on test partition
    bin_cm = eval_results["stratum_c_five_class_test"]["binary_evaluation"]["confusion_matrix"]
    bin_cm_df = pd.DataFrame(
        [
            [bin_cm["true_negative_normal"], bin_cm["false_positive_normal"]],
            [bin_cm["false_negative_attack"], bin_cm["true_positive_attack"]],
        ],
        index=["Actual_Normal", "Actual_Attack"],
        columns=["Pred_Normal", "Pred_Anomaly"],
    )
    bin_cm_csv = res_dir / "confusion_matrix_isolation_forest_binary_test.csv"
    bin_cm_df.to_csv(bin_cm_csv)

    logger.info("Saved all evaluation metrics and CSV summaries to %s", res_dir.resolve())
    return report_payload


def compute_isolation_forest_path_profile(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    model: IsolationForest | dict[str, Any],
    threshold: float | None = None,
    feature_names: Sequence[str] | None = None,
    top_k: int = 10,
) -> dict[str, Any]:
    """Compute a descriptive Isolation Forest Path-Deviation Profile for a single network flow.

    Extracts path traversal characteristics across all estimators in the frozen Isolation Forest,
    identifying the features most frequently encountered along the flow's isolation trajectories
    and their observed values.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector (1, 76) or 1D array of 76 features.
    model : IsolationForest or dict
        Fitted Isolation Forest estimator or loaded dictionary artifact.
    threshold : float or None, default=None
        Anomaly decision threshold. If None, loaded from artifact dictionary or default (+0.134316).
    feature_names : Sequence[str] or None, default=None
        List of 76 feature names in model order. Defaults to PRIMARY_FEATURE_COLUMNS.
    top_k : int, default=10
        Number of top frequently encountered features to include in the profile summary.

    Returns
    -------
    dict[str, Any]
        Structured Path-Deviation Profile dictionary containing:
        - 'anomaly_score': Exact frozen anomaly score: A(x) = -decision_function(x).
        - 'threshold': Harmonized anomaly decision threshold on the anomaly_score scale (+0.134832).
        - 'anomaly_threshold': Harmonized anomaly decision threshold (+0.134832).
        - 'raw_decision_function': Raw scikit-learn decision_function(x) value (-0.175896).
        - 'raw_threshold': Raw scikit-learn decision threshold (-0.134832).
        - 'is_anomaly': Boolean indicating whether anomaly_score >= threshold (decision_func <= raw_threshold).
        - 'verdict': Text verdict ("ANOMALOUS" or "NORMAL").
        - 'mean_path_length': Observed mean isolation tree depth h(x) across estimators.
        - 'mean_raw_depth': Mean raw split depth e(x) before leaf-size correction.
        - 'expected_path_length': Theoretical average path length c(n) for subsample size n.
        - 'normalized_path_ratio': Normalized path length ratio R(x) = mean_h(x) / c(n).
        - 'isolation_depth_ratio': Alias for normalized_path_ratio.
        - 'standard_anomaly_score': Standard Isolation Forest score s(x) = 2^(-R(x)).
        - 'total_estimators': Number of isolation trees evaluated.
        - 'ranked_path_features': Top features ranked by tree encounter frequency.
        - 'path_characteristics_summary': Concise descriptive summary of the flow's trajectory.
        - 'methodological_notice': Explicit disclosure regarding non-causality and diagnostic nature.
    """
    # 1. Unpack model artifact if dict
    actual_model: IsolationForest
    if isinstance(model, dict):
        if "model" not in model:
            raise KeyError("Model dictionary missing required 'model' key.")
        actual_model = model["model"]
        if threshold is None:
            threshold = float(model.get("threshold", -0.13483178615570068))
        if feature_names is None:
            feature_names = model.get("feature_names", PRIMARY_FEATURE_COLUMNS)
    else:
        actual_model = model
        if threshold is None:
            threshold = -0.13483178615570068

    # Harmonize threshold representations
    # Raw scikit-learn decision_function threshold is negative (e.g. -0.134832)
    # Harmonized anomaly threshold (on higher-is-more-anomalous scale) is positive (e.g. +0.134832)
    if threshold <= 0:
        raw_threshold = float(threshold)
        anomaly_threshold = float(-threshold)
    else:
        anomaly_threshold = float(threshold)
        raw_threshold = float(-threshold)

    if not isinstance(actual_model, IsolationForest):
        raise TypeError(
            f"Expected IsolationForest estimator, received {type(actual_model).__name__}."
        )
    if not hasattr(actual_model, "estimators_"):
        raise ValueError("Provided Isolation Forest is not fitted.")

    if feature_names is None:
        feature_names = PRIMARY_FEATURE_COLUMNS
    feature_names = list(feature_names)
    n_features = len(feature_names)

    # 2. Validate input dimensions and sanitize
    if isinstance(x_input, pd.DataFrame):
        if len(x_input) != 1:
            raise ValueError(f"Expected 1 flow record, got {len(x_input)} rows.")
        if set(feature_names).issubset(set(x_input.columns)):
            arr = x_input[feature_names].to_numpy(dtype=np.float64)[0]
        else:
            if x_input.shape[1] != n_features:
                raise ValueError(f"Expected {n_features} features, got {x_input.shape[1]}.")
            arr = x_input.to_numpy(dtype=np.float64)[0]
    elif isinstance(x_input, pd.Series):
        if set(feature_names).issubset(set(x_input.index)):
            arr = x_input[feature_names].to_numpy(dtype=np.float64)
        else:
            if len(x_input) != n_features:
                raise ValueError(f"Expected {n_features} features, got {len(x_input)}.")
            arr = x_input.to_numpy(dtype=np.float64)
    else:
        arr = np.asarray(x_input, dtype=np.float64)
        if arr.ndim == 2:
            if arr.shape[0] != 1:
                raise ValueError(f"Expected 1 sample row, got {arr.shape[0]} rows.")
            arr = arr[0]
        elif arr.ndim != 1:
            raise ValueError(f"Expected 1D or 2D array of length {n_features}, got shape {arr.shape}.")

        if len(arr) != n_features:
            raise ValueError(f"Expected {n_features} features, got {len(arr)}.")

    if np.isnan(arr).any():
        raise ValueError("Input feature vector contains NaN values; imputation required.")
    if np.isinf(arr).any():
        raise ValueError("Input feature vector contains infinite values; sanitization required.")

    arr_2d = np.ascontiguousarray(arr.reshape(1, -1), dtype=np.float64)

    # 3. Exact frozen anomaly score and decision
    # Anomaly score convention: A(x) = -decision_function(x)
    decision_func = float(actual_model.decision_function(arr_2d)[0])
    anomaly_score = float(-decision_func)

    # Anomaly decision preserves the calibrated decision threshold behavior:
    # On raw decision_function scale: decision_func <= raw_threshold triggers anomaly.
    # On harmonized anomaly_score scale: anomaly_score >= anomaly_threshold triggers anomaly.
    # Because (-anomaly_score <= -anomaly_threshold) <=> (anomaly_score >= anomaly_threshold),
    # both formulations are mathematically and numerically identical.
    is_anomaly = bool(decision_func <= raw_threshold)
    verdict = "ANOMALOUS" if is_anomaly else "NORMAL"

    # 4. Tree path traversal across all estimators
    estimators = actual_model.estimators_
    n_estimators = len(estimators)
    estimators_features = getattr(actual_model, "estimators_features_", None)

    feature_encounter_counts = np.zeros(n_features, dtype=int)
    feature_split_counts = np.zeros(n_features, dtype=int)
    feature_depths: list[list[int]] = [[] for _ in range(n_features)]
    path_lengths: list[float] = []
    raw_depths: list[int] = []

    for e_idx, est in enumerate(estimators):
        tree = est.tree_
        left = tree.children_left
        right = tree.children_right
        feat_indices = tree.feature
        thresholds = tree.threshold
        n_node_samples = tree.n_node_samples

        # Feature mapping from tree-local to canonical
        if estimators_features is not None:
            features_map = estimators_features[e_idx]
        else:
            features_map = np.arange(n_features)

        curr_node = 0
        depth = 0
        tree_seen: set[int] = set()

        while left[curr_node] != right[curr_node]:
            local_feat = int(feat_indices[curr_node])
            orig_feat = int(features_map[local_feat])

            feature_split_counts[orig_feat] += 1
            feature_depths[orig_feat].append(depth)
            tree_seen.add(orig_feat)

            th = float(thresholds[curr_node])
            if arr[orig_feat] <= th:
                curr_node = int(left[curr_node])
            else:
                curr_node = int(right[curr_node])
            depth += 1

        leaf_node = int(curr_node)
        n_leaf = int(n_node_samples[leaf_node])
        c_n_leaf = compute_c_factor(n_leaf)
        corrected_h = float(depth + c_n_leaf)

        path_lengths.append(corrected_h)
        raw_depths.append(depth)
        for f in tree_seen:
            feature_encounter_counts[f] += 1

    # 5. Path length statistics and theoretical baseline
    mean_path_length = float(np.mean(path_lengths))
    min_path_length = float(np.min(path_lengths))
    max_path_length = float(np.max(path_lengths))
    std_path_length = float(np.std(path_lengths))

    mean_raw_depth = float(np.mean(raw_depths))
    min_raw_depth = int(np.min(raw_depths))
    max_raw_depth = int(np.max(raw_depths))

    # Read actual max_samples from model configuration
    n_subsample = int(getattr(actual_model, "max_samples_", getattr(actual_model, "max_samples", 256)))
    expected_c_n = compute_c_factor(n_subsample)

    # Normalized path-length ratio R(x) = mean_h(x) / c(max_samples)
    normalized_path_ratio = float(mean_path_length / expected_c_n) if expected_c_n > 0 else 1.0
    # Standard Isolation Forest anomaly score: s(x) = 2 ** (-R(x))
    standard_anomaly_score = float(2.0 ** (-normalized_path_ratio))
    isolation_depth_ratio = normalized_path_ratio

    # 6. Rank features by path encounter frequency and depth
    encountered_indices = np.where(feature_encounter_counts > 0)[0]
    sorted_indices = sorted(
        encountered_indices,
        key=lambda idx: (-feature_encounter_counts[idx], np.mean(feature_depths[idx])),
    )

    ranked_features: list[dict[str, Any]] = []
    for rank, idx in enumerate(sorted_indices[:top_k]):
        mean_d = float(np.mean(feature_depths[idx]))
        min_d = int(np.min(feature_depths[idx]))
        ranked_features.append(
            {
                "rank": rank + 1,
                "feature_name": feature_names[idx],
                "feature_index": int(idx),
                "observed_value": float(arr[idx]),
                "tree_encounter_count": int(feature_encounter_counts[idx]),
                "tree_encounter_frequency": float(feature_encounter_counts[idx] / n_estimators),
                "total_split_count": int(feature_split_counts[idx]),
                "mean_split_depth": mean_d,
                "min_split_depth": min_d,
            }
        )

    # 7. Descriptive path narrative
    top_summary_parts = [
        f"'{f['feature_name']}' (in {f['tree_encounter_count']}/{n_estimators} trees, mean depth: {f['mean_split_depth']:.1f})"
        for f in ranked_features[:3]
    ]
    top_summary_str = ", ".join(top_summary_parts) if top_summary_parts else "None"

    comparison_op = ">=" if is_anomaly else "<"
    path_summary = (
        f"Isolation Forest Path-Deviation Profile: The flow received an anomaly score of "
        f"{anomaly_score:+.4f} (calibrated anomaly threshold: {anomaly_threshold:+.4f}, "
        f"comparison: {anomaly_score:+.4f} {comparison_op} {anomaly_threshold:+.4f}, verdict: {verdict}). "
        f"Across the {n_estimators} isolation trees, the flow was isolated at a mean corrected path length of "
        f"{mean_path_length:.2f} (mean raw split depth: {mean_raw_depth:.2f}, theoretical reference c(n): {expected_c_n:.2f}, "
        f"normalized path ratio R(x): {normalized_path_ratio:.2f}). Shorter corrected paths indicate greater "
        f"isolation relative to the model's reference population. The statistical features most frequently "
        f"encountered along the flow's isolation trajectories were: {top_summary_str}."
    )

    methodological_notice = (
        "Methodological Notice: This Isolation Forest Path-Deviation Profile is a descriptive "
        "path-based diagnostic reflecting tree split traversal frequencies across isolation trees. "
        "It is NOT a mathematically exact feature attribution method (such as SHAP) and does not imply "
        "that frequently encountered features independently caused the anomaly or that other features "
        "are benign."
    )

    return {
        "anomaly_score": anomaly_score,
        "threshold": anomaly_threshold,
        "anomaly_threshold": anomaly_threshold,
        "raw_decision_function": decision_func,
        "raw_threshold": raw_threshold,
        "is_anomaly": is_anomaly,
        "verdict": verdict,
        "mean_path_length": mean_path_length,
        "min_path_length": min_path_length,
        "max_path_length": max_path_length,
        "std_path_length": std_path_length,
        "mean_raw_depth": mean_raw_depth,
        "min_raw_depth": min_raw_depth,
        "max_raw_depth": max_raw_depth,
        "expected_path_length": expected_c_n,
        "normalized_path_ratio": normalized_path_ratio,
        "isolation_depth_ratio": isolation_depth_ratio,
        "standard_anomaly_score": standard_anomaly_score,
        "total_estimators": n_estimators,
        "ranked_path_features": ranked_features,
        "path_characteristics_summary": path_summary,
        "methodological_notice": methodological_notice,
    }

