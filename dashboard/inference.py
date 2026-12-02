"""Core inference and validation module for the XAI-NIDS Streamlit Dashboard.

This module provides:
- Resilient loading of trained artifacts (Decision Tree, Random Forest, Isolation Forest,
  Preprocessor, SHAP Explainer, and opt-in Stage-2 HGBC Cascade with SHA-256 verification).
- Strict schema validation supporting both full CICIDS2017-style CSVs and clean 76-feature CSVs.
- Total separation of metadata and ground-truth labels from model feature inputs.
- Safe handling of missing and infinite values using the pre-fitted training median imputer only.
- Memory-conscious batch processing to accommodate constrained RAM (~2 GB).
- Dual-engine inference reporting: Supervised attack classification (with optional opt-in
  DT -> HGBC cascade) and Unsupervised anomaly detection.
"""

from __future__ import annotations

import hashlib
import io
import logging
import warnings
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import IsolationForest

# Filter benign scikit-learn feature name mismatch warnings during inference
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")

from src.data_loader import (
    PRIMARY_FEATURE_COLUMNS,
    METADATA_COLUMNS,
    LABEL_COLUMN,
    DUPLICATE_HEADER_COLUMN,
    ORIGINAL_HEADER_COLUMN,
)
from src.preprocessing import sanitize_infinities, load_preprocessor_artifacts
from src.model_training import load_trained_model, TARGET_CLASSES
from src.anomaly_detection import load_anomaly_detector

try:
    from dashboard.risk_scoring import (
        batch_compute_risk,
        get_severity_counts,
        SEVERITY_LEVELS,
    )
except ImportError:
    from risk_scoring import (
        batch_compute_risk,
        get_severity_counts,
        SEVERITY_LEVELS,
    )

logger = logging.getLogger(__name__)

# Constants
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results" / "reports"
DEFAULT_SHAP_DIR = PROJECT_ROOT / "results" / "shap"
DEFAULT_CASCADE_SUBPATH = Path("experiments") / "hgbc_regdeep_g0.5.joblib"
MAX_UPLOAD_ROWS = 50000  # Enforced to protect system memory (~2 GB RAM)
DEFAULT_BATCH_SIZE = 5000
CASCADE_ROUTING_THRESHOLD = 1.0 - 1e-12
ENGINE_MODE_DT = "dt_baseline"
ENGINE_MODE_CASCADE = "hybrid_cascade"
EXPECTED_DT_SHA256 = "af8fab2fa6b4f0384627ad6a9d7d9232e0607153f92fd2f537765fb013240cc5"
EXPECTED_HGBC_G05_SHA256 = "d47529493af014f8902bd66c56931339a748e132ee345bb5856414adf1913bf8"


def compute_file_sha256(file_path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest for a file."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def validate_hgbc_cascade_artifact(
    artifact: Any,
    expected_features: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
) -> tuple[Any, list[str]]:
    """Validate an experimental Stage-2 HGBC artifact and its integer-to-class label mapping."""
    if not isinstance(artifact, dict) or "model" not in artifact:
        raise ValueError("Invalid HGBC cascade artifact: expected dictionary containing 'model'.")

    model = artifact["model"]
    if (
        not hasattr(model, "predict_proba")
        or not hasattr(model, "decision_function")
        or not hasattr(model, "classes_")
    ):
        raise ValueError("Invalid HGBC cascade model: missing predict_proba, decision_function, or classes_.")

    if "target_classes" not in artifact or not artifact["target_classes"]:
        raise ValueError("Invalid HGBC cascade artifact: missing 'target_classes' label mapping.")

    target_classes = [str(c) for c in artifact["target_classes"]]
    if len(target_classes) != len(TARGET_CLASSES) or set(target_classes) != set(TARGET_CLASSES):
        raise ValueError(
            f"Invalid HGBC target_classes {target_classes}; expected permutation of {list(TARGET_CLASSES)}."
        )

    classes_list = list(model.classes_)
    if len(classes_list) != len(target_classes):
        raise ValueError(
            f"HGBC classes_ length ({len(classes_list)}) does not match target_classes ({len(target_classes)})."
        )

    for cls_val in classes_list:
        if isinstance(cls_val, (int, np.integer)):
            idx = int(cls_val)
            if idx < 0 or idx >= len(target_classes):
                raise ValueError(f"Invalid HGBC class index {idx} for {len(target_classes)} target classes.")
        elif str(cls_val) not in target_classes:
            raise ValueError(f"Unrecognized HGBC class label '{cls_val}' not in target_classes.")

    feature_names = artifact.get("feature_names")
    if feature_names is None or list(feature_names) != list(expected_features):
        raise ValueError("HGBC cascade feature_names do not match canonical 76-feature order.")

    return model, target_classes


def load_all_dashboard_artifacts(
    models_dir: str | Path = DEFAULT_MODELS_DIR,
    shap_dir: str | Path = DEFAULT_SHAP_DIR,
    verify_cascade_hash: bool = True,
) -> dict[str, Any]:
    """Load all model, preprocessor, and explainer artifacts with graceful error handling.

    Parameters
    ----------
    models_dir : str or Path
        Directory containing model joblib files.
    shap_dir : str or Path
        Directory containing SHAP reports and artifacts.
    verify_cascade_hash : bool, default=True
        Whether to enforce SHA-256 verification for the experimental Stage-2 HGBC artifact.

    Returns
    -------
    dict[str, Any]
        Dictionary with loaded artifacts, status flags, and metadata.
    """
    m_dir = Path(models_dir)
    s_dir = Path(shap_dir)

    status_registry: dict[str, Any] = {
        "preprocessor": {"status": "unavailable", "artifact": None, "error": None},
        "decision_tree": {"status": "unavailable", "artifact": None, "error": None},
        "random_forest": {"status": "unavailable", "artifact": None, "error": None},
        "isolation_forest": {"status": "unavailable", "artifact": None, "error": None},
        "shap_explainer": {"status": "unavailable", "artifact": None, "error": None},
        "hgbc_cascade": {"status": "unavailable", "artifact": None, "error": None},
        "feature_names": list(PRIMARY_FEATURE_COLUMNS),
        "target_classes": list(TARGET_CLASSES),
        "expected_feature_count": len(PRIMARY_FEATURE_COLUMNS),
    }

    # 1. Load Preprocessor
    prep_path = m_dir / "preprocessor.joblib"
    try:
        if prep_path.is_file():
            prep_artifact = load_preprocessor_artifacts(prep_path)
            status_registry["preprocessor"] = {
                "status": "loaded",
                "artifact": prep_artifact,
                "error": None,
                "path": str(prep_path),
            }
        else:
            status_registry["preprocessor"]["error"] = f"File not found: {prep_path}"
    except Exception as exc:
        status_registry["preprocessor"]["error"] = str(exc)

    # 2. Load Decision Tree (Champion Classifier)
    dt_path = m_dir / "decision_tree.joblib"
    try:
        if dt_path.is_file():
            dt_artifact = load_trained_model(dt_path)
            status_registry["decision_tree"] = {
                "status": "loaded",
                "artifact": dt_artifact,
                "error": None,
                "path": str(dt_path),
                "classes": list(dt_artifact["model"].classes_),
            }
        else:
            status_registry["decision_tree"]["error"] = f"File not found: {dt_path}"
    except Exception as exc:
        status_registry["decision_tree"]["error"] = str(exc)

    # 3. Load Random Forest (Comparison Model)
    rf_path = m_dir / "random_forest.joblib"
    try:
        if rf_path.is_file():
            rf_artifact = load_trained_model(rf_path)
            status_registry["random_forest"] = {
                "status": "loaded",
                "artifact": rf_artifact,
                "error": None,
                "path": str(rf_path),
                "classes": list(rf_artifact["model"].classes_),
            }
        else:
            status_registry["random_forest"]["error"] = f"File not found: {rf_path}"
    except Exception as exc:
        status_registry["random_forest"]["error"] = str(exc)

    # 4. Load Isolation Forest (Anomaly Detector)
    iso_path = m_dir / "isolation_forest.joblib"
    try:
        if iso_path.is_file():
            iso_artifact = load_anomaly_detector(iso_path)
            status_registry["isolation_forest"] = {
                "status": "loaded",
                "artifact": iso_artifact,
                "error": None,
                "path": str(iso_path),
                "threshold": float(iso_artifact["threshold"]),
            }
        else:
            status_registry["isolation_forest"]["error"] = f"File not found: {iso_path}"
    except Exception as exc:
        status_registry["isolation_forest"]["error"] = str(exc)

    # 5. Check SHAP Explainer Artifact
    shap_path = m_dir / "shap_explainer.joblib"
    try:
        if shap_path.is_file():
            shap_payload = joblib.load(shap_path)
            status_registry["shap_explainer"] = {
                "status": "loaded",
                "artifact": shap_payload,
                "error": None,
                "path": str(shap_path),
            }
        else:
            status_registry["shap_explainer"]["error"] = f"File not found: {shap_path}"
    except Exception as exc:
        status_registry["shap_explainer"]["error"] = str(exc)

    # 6. Load Optional Experimental Stage-2 HGBC Cascade Artifact (Opt-In Only)
    cascade_path = m_dir / DEFAULT_CASCADE_SUBPATH
    try:
        if cascade_path.is_file():
            actual_sha256 = compute_file_sha256(cascade_path)
            hash_matches = actual_sha256 == EXPECTED_HGBC_G05_SHA256
            if verify_cascade_hash and not hash_matches:
                status_registry["hgbc_cascade"] = {
                    "status": "unavailable",
                    "artifact": None,
                    "error": (
                        f"SHA-256 verification failed for {cascade_path}: "
                        f"expected {EXPECTED_HGBC_G05_SHA256[:12]}..., got {actual_sha256[:12]}..."
                    ),
                    "path": str(cascade_path),
                    "sha256": actual_sha256,
                    "hash_verified": False,
                }
            else:
                cascade_artifact = joblib.load(cascade_path)
                _, validated_classes = validate_hgbc_cascade_artifact(cascade_artifact)
                status_registry["hgbc_cascade"] = {
                    "status": "loaded",
                    "artifact": cascade_artifact,
                    "error": None,
                    "path": str(cascade_path),
                    "sha256": actual_sha256,
                    "hash_verified": hash_matches,
                    "classes": validated_classes,
                    "candidate_id": str(cascade_artifact.get("candidate_id", "hgbc_regdeep_g0.5")),
                    "gamma": cascade_artifact.get("gamma"),
                    "n_iter_": cascade_artifact.get("n_iter_"),
                    "routing_threshold": CASCADE_ROUTING_THRESHOLD,
                }
        else:
            status_registry["hgbc_cascade"]["error"] = f"File not found: {cascade_path}"
    except Exception as exc:
        status_registry["hgbc_cascade"] = {
            "status": "unavailable",
            "artifact": None,
            "error": str(exc),
            "path": str(cascade_path),
        }

    return status_registry


def read_csv_with_encoding_fallback(
    source: Any,
    **read_csv_kwargs: Any,
) -> tuple[pd.DataFrame, str]:
    """Read a CSV from bytes, file-like upload, or path using UTF-8 with cp1252 fallback.

    Parameters
    ----------
    source : bytes, bytearray, Path, str, or file-like
        Uploaded CSV payload or filesystem path.
    **read_csv_kwargs : Any
        Optional keyword arguments forwarded to ``pandas.read_csv``.

    Returns
    -------
    tuple[pd.DataFrame, str]
        ``(dataframe, encoding_used)`` where ``encoding_used`` is ``"utf-8"`` or ``"cp1252"``.
    """
    raw_bytes: bytes | None = None
    if isinstance(source, (bytes, bytearray)):
        raw_bytes = bytes(source)
    elif isinstance(source, Path):
        raw_bytes = source.read_bytes()
    elif isinstance(source, str):
        raw_bytes = Path(source).read_bytes()
    elif hasattr(source, "getvalue"):
        raw_bytes = bytes(source.getvalue())
    elif hasattr(source, "read"):
        if hasattr(source, "seek"):
            source.seek(0)
        raw_bytes = source.read()
        if isinstance(raw_bytes, str):
            raw_bytes = raw_bytes.encode("utf-8")

    last_unicode_err: UnicodeDecodeError | None = None
    for enc in ("utf-8", "cp1252"):
        try:
            buf = io.BytesIO(raw_bytes) if raw_bytes is not None else source
            if raw_bytes is None and hasattr(buf, "seek"):
                buf.seek(0)
            kwargs = dict(read_csv_kwargs)
            kwargs["encoding"] = enc
            return pd.read_csv(buf, **kwargs), enc
        except UnicodeDecodeError as exc:
            last_unicode_err = exc
            continue

    assert last_unicode_err is not None
    raise last_unicode_err


def analyze_numeric_coercion(
    df_raw: pd.DataFrame,
    X_df: pd.DataFrame | None = None,
    feature_columns: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
) -> dict[str, Any]:
    """Inspect canonical feature columns for original NaNs vs. coerced non-numeric strings."""
    working = df_raw.copy()
    working.columns = working.columns.str.strip()
    if DUPLICATE_HEADER_COLUMN in working.columns and ORIGINAL_HEADER_COLUMN in working.columns:
        working = working.drop(columns=[DUPLICATE_HEADER_COLUMN])

    total_rows = int(len(working))
    original_missing_total = 0
    coerced_invalid_total = 0
    partially_invalid_cols: list[str] = []
    all_invalid_cols: list[str] = []
    partial_coercion_details: dict[str, dict[str, int]] = {}

    for col in feature_columns:
        if col not in working.columns:
            continue
        orig_series = working[col]
        orig_missing_mask = orig_series.isna()
        orig_missing_count = int(orig_missing_mask.sum())
        original_missing_total += orig_missing_count

        if pd.api.types.is_numeric_dtype(orig_series):
            continue

        coerced = pd.to_numeric(orig_series, errors="coerce")
        coerced_invalid_mask = (~orig_missing_mask) & coerced.isna()
        coerced_invalid_count = int(coerced_invalid_mask.sum())
        if coerced_invalid_count == 0:
            continue

        coerced_invalid_total += coerced_invalid_count
        valid_count = int(coerced.notna().sum())
        if valid_count == 0:
            all_invalid_cols.append(col)
        else:
            partially_invalid_cols.append(col)
            partial_coercion_details[col] = {
                "invalid_count": coerced_invalid_count,
                "original_missing_count": orig_missing_count,
                "valid_count": valid_count,
            }

    total_missing_in_x = (
        int(X_df.isna().sum().sum())
        if X_df is not None
        else int(original_missing_total + coerced_invalid_total)
    )
    return {
        "total_rows": total_rows,
        "original_missing_count": original_missing_total,
        "coerced_invalid_count": coerced_invalid_total,
        "total_missing_or_coerced": total_missing_in_x,
        "partially_invalid_columns": partially_invalid_cols,
        "all_invalid_columns": all_invalid_cols,
        "partial_coercion_details": partial_coercion_details,
    }


def validate_and_prepare_uploaded_data(
    df: pd.DataFrame,
    max_rows: int = MAX_UPLOAD_ROWS,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series | None]:
    """Validate uploaded CSV schema, separate metadata and labels, and enforce the 76 features.

    Parameters
    ----------
    df : pd.DataFrame
        Raw uploaded DataFrame.
    max_rows : int, default=50000
        Maximum allowed row count to protect memory.

    Returns
    -------
    tuple[pd.DataFrame, pd.DataFrame, pd.Series | None]
        (X_features_df, metadata_df, ground_truth_series_or_None)

    Raises
    ------
    ValueError
        If the file is empty, exceeds size limits, has missing required features, or ambiguous duplicates.
    """
    if df.empty or len(df) == 0:
        raise ValueError(
            "The uploaded CSV file contains no data rows (empty or headers-only). "
            "Please upload a CSV containing at least one network flow record."
        )

    if len(df) > max_rows:
        raise ValueError(
            f"Uploaded data contains {len(df):,} flows, exceeding the memory safety limit of {max_rows:,} rows. "
            f"Please upload a smaller batch."
        )

    working_df = df.copy()

    # 1. Normalize column names (strip whitespace)
    working_df.columns = working_df.columns.str.strip()

    # 2. Check for ambiguous duplicate column names (e.g. repeated identical headers)
    # Handle known duplicate: Fwd Header Length.1
    if DUPLICATE_HEADER_COLUMN in working_df.columns and ORIGINAL_HEADER_COLUMN in working_df.columns:
        working_df = working_df.drop(columns=[DUPLICATE_HEADER_COLUMN])

    if working_df.columns.duplicated().any():
        dups = working_df.columns[working_df.columns.duplicated()].unique().tolist()
        raise ValueError(
            f"Ambiguous duplicate columns detected in uploaded CSV: {dups}. "
            f"Please ensure all column names are unique."
        )

    # 3. Extract metadata fields if present (Destination Port, Flow ID, IP, Port, Timestamp, Protocol)
    present_metadata = [c for c in METADATA_COLUMNS if c in working_df.columns]
    if present_metadata:
        metadata_df = working_df[present_metadata].copy()
    else:
        metadata_df = pd.DataFrame(index=working_df.index)

    # 4. Extract ground truth Label if present (never fed into model)
    label_cols = [c for c in working_df.columns if c.lower() == "label"]
    ground_truth: pd.Series | None = None
    if label_cols:
        raw_labels = working_df[label_cols[0]].copy()
        # Clean label strings if string
        if raw_labels.dtype == object or pd.api.types.is_string_dtype(raw_labels):
            ground_truth = raw_labels.astype(str).str.strip()
        else:
            ground_truth = raw_labels

    # 5. Check presence of all 76 required primary statistical features
    missing_features = [col for col in PRIMARY_FEATURE_COLUMNS if col not in working_df.columns]
    if missing_features:
        missing_preview = missing_features[:10]
        suffix = f" ... and {len(missing_features) - 10} more" if len(missing_features) > 10 else ""
        raise ValueError(
            f"Schema validation failed: Missing {len(missing_features)} required feature(s) out of 76:\n"
            f"{missing_preview}{suffix}.\n"
            f"Please ensure your CSV provides all 76 netflow statistical features."
        )

    # 6. Extract exact 76 features in the strict training order
    X_features_df = working_df[list(PRIMARY_FEATURE_COLUMNS)].copy()

    # 7. Convert feature columns to numeric, coercing invalid values to NaN for imputation
    for col in PRIMARY_FEATURE_COLUMNS:
        if not pd.api.types.is_numeric_dtype(X_features_df[col]):
            X_features_df[col] = pd.to_numeric(X_features_df[col], errors="coerce")

    return X_features_df, metadata_df, ground_truth


def _decode_hgbc_predictions(
    hgbc_model: Any,
    hgbc_target_classes: Sequence[str],
    X_routed: np.ndarray,
) -> tuple[list[str], list[float]]:
    """Run Stage-2 HGBC inference and decode integer class indices via target_classes."""
    hg_probas = np.asarray(hgbc_model.predict_proba(X_routed), dtype=np.float64)
    hg_raw_preds = hgbc_model.predict(X_routed)
    model_classes = list(hgbc_model.classes_)
    class_pos_map = {c: pos for pos, c in enumerate(model_classes)}

    decoded_labels: list[str] = []
    decoded_confs: list[float] = []
    n_classes = len(hgbc_target_classes)

    for row_idx, raw_pred in enumerate(hg_raw_preds):
        if raw_pred not in class_pos_map:
            raise ValueError(f"Stage-2 HGBC produced unknown class key '{raw_pred}' not in {model_classes}.")
        col_pos = class_pos_map[raw_pred]
        if isinstance(raw_pred, (int, np.integer)):
            cls_idx = int(raw_pred)
            if cls_idx < 0 or cls_idx >= n_classes:
                raise ValueError(f"Stage-2 HGBC class index {cls_idx} out of bounds for {n_classes} target classes.")
            label = str(hgbc_target_classes[cls_idx])
        else:
            label = str(raw_pred)
            if label not in hgbc_target_classes:
                raise ValueError(f"Stage-2 HGBC label '{label}' not in target_classes {list(hgbc_target_classes)}.")
        decoded_labels.append(label)
        decoded_confs.append(float(hg_probas[row_idx, col_pos]))

    return decoded_labels, decoded_confs


def run_dashboard_inference(
    X_df: pd.DataFrame,
    preprocessor_artifact: dict[str, Any],
    dt_artifact: dict[str, Any],
    iso_artifact: dict[str, Any],
    metadata_df: pd.DataFrame | None = None,
    ground_truth: pd.Series | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    hgbc_artifact: dict[str, Any] | None = None,
    use_cascade: bool = False,
    routing_threshold: float = CASCADE_ROUTING_THRESHOLD,
) -> pd.DataFrame:
    """Execute dual-engine inference across uploaded flows using memory-conscious batching.

    In default Standard Production Mode (``use_cascade=False``), uses the Champion Decision Tree
    exclusively for supervised classification alongside the unchanged Isolation Forest.
    In Experimental Hybrid Cascade Mode (``use_cascade=True``), flows with Stage-1 DT
    ``max_prob < routing_threshold`` are routed to Stage-2 HGBC (``hgbc_regdeep_g0.5``)
    and decoded via ``hgbc_artifact['target_classes']``.
    """
    if X_df is None or len(X_df) == 0:
        raise ValueError("Input feature DataFrame is empty; at least one flow record is required.")
    if list(X_df.columns) != list(PRIMARY_FEATURE_COLUMNS):
        raise ValueError(
            "Input feature DataFrame does not match the canonical 76 PRIMARY_FEATURE_COLUMNS order."
        )

    imputer = preprocessor_artifact["imputer"]
    dt_model: DecisionTreeClassifier = dt_artifact["model"]
    iso_model: IsolationForest = iso_artifact["model"]
    threshold: float = float(iso_artifact["threshold"])

    hgbc_model: Any = None
    hgbc_target_classes: list[str] = []
    if use_cascade:
        hgbc_model, hgbc_target_classes = validate_hgbc_cascade_artifact(hgbc_artifact)

    n_flows = len(X_df)

    pred_classes: list[str] = []
    pred_confidences: list[float] = []
    iso_scores: list[float] = []
    anomaly_flags: list[str] = []
    combined_statuses: list[str] = []
    dt_orig_preds: list[str] = []
    dt_orig_confs: list[float] = []
    stage_labels: list[str] = []
    routed_flags: list[bool] = []

    # Batch iteration to prevent RAM spikes
    for start_idx in range(0, n_flows, batch_size):
        end_idx = min(start_idx + batch_size, n_flows)
        X_batch_raw = X_df.iloc[start_idx:end_idx]

        # 1. Sanitize infinities to NaN
        X_batch_clean = sanitize_infinities(X_batch_raw)

        # 2. Transform with pre-fitted median imputer (pass DataFrame with column names, then strip to float32 numpy)
        imputed_out = imputer.transform(X_batch_clean)
        if isinstance(imputed_out, pd.DataFrame):
            X_batch_imputed = np.ascontiguousarray(imputed_out.to_numpy(), dtype=np.float32)
        else:
            X_batch_imputed = np.ascontiguousarray(imputed_out, dtype=np.float32)

        # 3. Stage-1 Supervised Prediction & Probabilities
        dt_preds = dt_model.predict(X_batch_imputed)
        dt_probas = dt_model.predict_proba(X_batch_imputed)
        batch_dt_conf = dt_probas.max(axis=1)

        final_batch_preds = [str(p) for p in dt_preds]
        final_batch_confs = [float(c) for c in batch_dt_conf]
        batch_stages = ["Stage 1: Decision Tree"] * len(X_batch_imputed)
        batch_routed = [False] * len(X_batch_imputed)

        if use_cascade:
            route_mask = batch_dt_conf < routing_threshold
            if np.any(route_mask):
                routed_indices = np.where(route_mask)[0]
                X_routed = np.ascontiguousarray(X_batch_imputed[route_mask], dtype=np.float32)
                s2_labels, s2_confs = _decode_hgbc_predictions(
                    hgbc_model=hgbc_model,
                    hgbc_target_classes=hgbc_target_classes,
                    X_routed=X_routed,
                )
                for local_i, row_i in enumerate(routed_indices):
                    final_batch_preds[row_i] = s2_labels[local_i]
                    final_batch_confs[row_i] = s2_confs[local_i]
                    batch_stages[row_i] = "Stage 2: HGBC (g0.5)"
                    batch_routed[row_i] = True

        # 4. Unsupervised Anomaly Scoring & Thresholding (Unchanged)
        scores = iso_model.decision_function(X_batch_imputed)
        flags = np.where(scores <= threshold, "Anomaly", "Normal")

        for idx_in_batch, (pred, conf, score, flag) in enumerate(
            zip(final_batch_preds, final_batch_confs, scores, flags)
        ):
            pred_classes.append(str(pred))
            pred_confidences.append(float(conf))
            iso_scores.append(float(score))
            anomaly_flags.append(str(flag))
            if use_cascade:
                dt_orig_preds.append(str(dt_preds[idx_in_batch]))
                dt_orig_confs.append(float(batch_dt_conf[idx_in_batch]))
                stage_labels.append(batch_stages[idx_in_batch])
                routed_flags.append(batch_routed[idx_in_batch])

            # Combined Analyst Assessment Rule (preserving both native outputs)
            if str(pred) != "Normal":
                if str(flag) == "Anomaly":
                    combined_statuses.append(f"Confirmed Attack ({pred}) [High Severity]")
                else:
                    combined_statuses.append(f"Attack Signature ({pred})")
            else:
                if str(flag) == "Anomaly":
                    combined_statuses.append("Suspicious Anomaly (Potential Zero-Day / Novelty)")
                else:
                    combined_statuses.append("Benign Traffic")

    # 5. Risk scoring and severity assessment
    risk_scores, severity_levels = batch_compute_risk(
        pred_classes=pred_classes,
        confidences=pred_confidences,
        iso_scores=iso_scores,
        anomaly_flags=anomaly_flags,
        threshold=threshold,
    )

    results_dict: dict[str, Any] = {}

    # Attach metadata if available
    if metadata_df is not None and not metadata_df.empty:
        for col in metadata_df.columns:
            results_dict[col] = metadata_df[col].values

    # Core dual-engine outputs (100% preserved across both modes)
    results_dict["Supervised Prediction"] = pred_classes
    results_dict["Prediction Confidence"] = [f"{c * 100:.1f}%" for c in pred_confidences]
    results_dict["Confidence_Value"] = pred_confidences
    results_dict["Isolation Forest Score"] = [round(s, 5) for s in iso_scores]
    results_dict["Anomaly Score Raw"] = iso_scores
    results_dict["Anomaly Flag"] = anomaly_flags
    results_dict["Risk Score"] = risk_scores
    results_dict["Severity"] = severity_levels
    results_dict["Analyst Triage Status"] = combined_statuses

    # Backward-compatible cascade provenance columns (opt-in mode only)
    if use_cascade:
        results_dict["Classification Mode"] = ["Experimental Hybrid Cascade"] * n_flows
        results_dict["Supervised Decision Stage"] = stage_labels
        results_dict["Stage 2 Routed"] = routed_flags
        results_dict["Decision Tree Prediction"] = dt_orig_preds
        results_dict["Decision Tree Confidence"] = dt_orig_confs

    # Attach ground truth if present
    if ground_truth is not None:
        results_dict["Actual Label"] = ground_truth.values
        results_dict["Supervised Match"] = [
            "Match" if str(p).lower() == str(t).lower() else "Mismatch"
            for p, t in zip(pred_classes, ground_truth.values)
        ]

    results_df = pd.DataFrame(results_dict, index=X_df.index)
    return results_df


def compute_dashboard_summary_metrics(
    results_df: pd.DataFrame,
    calibrated_threshold: float,
) -> dict[str, Any]:
    """Compute high-level summary telemetry for the dashboard metrics cards.

    Parameters
    ----------
    results_df : pd.DataFrame
        Inference results DataFrame.
    calibrated_threshold : float
        Isolation Forest decision threshold.

    Returns
    -------
    dict[str, Any]
        Summary dictionary with counts, percentages, and score statistics.
    """
    total_flows = len(results_df)
    if total_flows == 0:
        return {}

    supervised_series = results_df["Supervised Prediction"]
    normal_count = int((supervised_series == "Normal").sum())
    attack_count = total_flows - normal_count

    anomaly_series = results_df["Anomaly Flag"]
    anomaly_count = int((anomaly_series == "Anomaly").sum())
    anomaly_rate_pct = (anomaly_count / total_flows) * 100.0

    class_counts = {str(k): int(v) for k, v in supervised_series.value_counts().items()}

    raw_scores = results_df["Anomaly Score Raw"].to_numpy()

    metrics = {
        "total_flows": total_flows,
        "supervised_attacks": attack_count,
        "supervised_normal": normal_count,
        "unsupervised_anomalies": anomaly_count,
        "anomaly_rate_pct": anomaly_rate_pct,
        "class_distribution": class_counts,
        "calibrated_threshold": calibrated_threshold,
        "score_stats": {
            "min": float(np.min(raw_scores)),
            "median": float(np.median(raw_scores)),
            "mean": float(np.mean(raw_scores)),
            "max": float(np.max(raw_scores)),
        },
    }

    # Severity distribution and risk score statistics
    if "Severity" in results_df.columns:
        metrics["severity_distribution"] = get_severity_counts(results_df["Severity"].tolist())

    if "Risk Score" in results_df.columns:
        r_scores = results_df["Risk Score"].to_numpy()
        metrics["risk_score_stats"] = {
            "min": float(np.min(r_scores)),
            "median": float(np.median(r_scores)),
            "mean": float(np.mean(r_scores)),
            "max": float(np.max(r_scores)),
        }

    # Accuracy if ground truth is present
    if "Actual Label" in results_df.columns:
        matches = (results_df["Supervised Match"] == "Match").sum()
        metrics["accuracy_pct"] = (matches / total_flows) * 100.0

    # Optional Hybrid Cascade telemetry
    if "Stage 2 Routed" in results_df.columns:
        routed_cnt = int(results_df["Stage 2 Routed"].astype(bool).sum())
        metrics["classification_mode"] = (
            str(results_df["Classification Mode"].iloc[0])
            if "Classification Mode" in results_df.columns
            else "Experimental Hybrid Cascade"
        )
        metrics["cascade_routed_count"] = routed_cnt
        metrics["cascade_routed_pct"] = (routed_cnt / total_flows) * 100.0
        if "Decision Tree Prediction" in results_df.columns:
            reclassified = int(
                (results_df["Supervised Prediction"].astype(str) != results_df["Decision Tree Prediction"].astype(str)).sum()
            )
            metrics["cascade_reclassified_count"] = reclassified
    else:
        metrics["classification_mode"] = "Standard Production (Decision Tree)"

    return metrics
