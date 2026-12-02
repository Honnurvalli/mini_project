"""Preprocessing and dataset preparation pipeline for XAI-NIDS.

This module implements the verified preprocessing strategy specified in
docs/preprocessing_plan.md for the CICIDS2017 five-class supervised dataset:
- Five-class mapping separation and held-out attack family isolation (Dataset C).
- 76-feature primary baseline enforcement without metadata leakage.
- Conversion of positive and negative infinities to NaN.
- Training-partition-only median imputation fitting (zero data leakage).
- Application of the fitted imputer to validation, test, and held-out evaluation sets.
- Stratified 70/15/15 partitioning preserving exact class distributions.
- Serialization and loading of fitted preprocessing artifacts with joblib.
"""

from __future__ import annotations

import gc
import logging
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split

from src.data_loader import (
    DEFAULT_RAW_DIR,
    FIVE_CLASS_MAPPING,
    HELD_OUT_ATTACK_FAMILIES,
    LABEL_COLUMN,
    METADATA_COLUMNS,
    PRIMARY_FEATURE_COLUMNS,
    clean_raw_chunk,
    discover_raw_files,
    is_supervised_class,
    map_labels,
    read_cicids2017_csv,
    separate_features_and_metadata,
)

logger = logging.getLogger(__name__)

# Default artifact and dataset storage paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACT_PATH = PROJECT_ROOT / "models" / "preprocessor.joblib"
DEFAULT_PROCESSED_DIR = PROJECT_ROOT / "dataset" / "processed"


@dataclass(frozen=True)
class PreprocessedSplits:
    """Container holding preprocessed train, validation, and test partitions."""

    X_train: pd.DataFrame
    y_train: pd.Series
    meta_train: pd.DataFrame

    X_val: pd.DataFrame
    y_val: pd.Series
    meta_val: pd.DataFrame

    X_test: pd.DataFrame
    y_test: pd.Series
    meta_test: pd.DataFrame

    @property
    def train_size(self) -> int:
        return len(self.X_train)

    @property
    def val_size(self) -> int:
        return len(self.X_val)

    @property
    def test_size(self) -> int:
        return len(self.X_test)

    @property
    def total_size(self) -> int:
        return self.train_size + self.val_size + self.test_size

    @property
    def feature_names(self) -> list[str]:
        return list(self.X_train.columns)

    @property
    def class_distribution_train(self) -> dict[str, int]:
        return {str(k): int(v) for k, v in self.y_train.value_counts().items()}

    @property
    def class_distribution_val(self) -> dict[str, int]:
        return {str(k): int(v) for k, v in self.y_val.value_counts().items()}

    @property
    def class_distribution_test(self) -> dict[str, int]:
        return {str(k): int(v) for k, v in self.y_test.value_counts().items()}

    def summary_dict(self) -> dict[str, Any]:
        """Return a structured summary of split dimensions and class counts."""
        return {
            "total_size": self.total_size,
            "train_size": self.train_size,
            "val_size": self.val_size,
            "test_size": self.test_size,
            "num_features": len(self.feature_names),
            "class_distribution_train": self.class_distribution_train,
            "class_distribution_val": self.class_distribution_val,
            "class_distribution_test": self.class_distribution_test,
        }


def sanitize_infinities(df: pd.DataFrame) -> pd.DataFrame:
    """Convert positive and negative infinities to NaN across numeric columns.

    Parameters
    ----------
    df : pd.DataFrame
        Input DataFrame.

    Returns
    -------
    pd.DataFrame
        DataFrame with infinities replaced by NaN.
    """
    df_clean = df.copy(deep=False)
    numeric_cols = df_clean.select_dtypes(include=[np.number]).columns
    if len(numeric_cols) > 0:
        # Check if infinities exist to avoid unnecessary copying
        values = df_clean[numeric_cols]
        has_inf = np.isinf(values.to_numpy())
        if has_inf.any():
            df_clean = df_clean.copy()
            df_clean[numeric_cols] = df_clean[numeric_cols].replace([np.inf, -np.inf], np.nan)
    return df_clean


def separate_supervised_and_heldout(
    X: pd.DataFrame,
    y: pd.Series,
    meta: pd.DataFrame,
) -> tuple[
    tuple[pd.DataFrame, pd.Series, pd.DataFrame],
    tuple[pd.DataFrame, pd.Series, pd.DataFrame],
]:
    """Separate records into the 5-class supervised dataset (Dataset A) and held-out attack families (Dataset C).

    Parameters
    ----------
    X : pd.DataFrame
        Feature matrix.
    y : pd.Series
        Target label Series.
    meta : pd.DataFrame
        Metadata DataFrame.

    Returns
    -------
    tuple[tuple[pd.DataFrame, pd.Series, pd.DataFrame], tuple[pd.DataFrame, pd.Series, pd.DataFrame]]
        ((X_sup, y_sup, meta_sup), (X_heldout, y_heldout, meta_heldout))
    """
    supervised_mask = is_supervised_class(y)

    X_sup = X.loc[supervised_mask].copy()
    y_sup = y.loc[supervised_mask].copy()
    meta_sup = meta.loc[supervised_mask].copy()

    X_heldout = X.loc[~supervised_mask].copy()
    y_heldout = y.loc[~supervised_mask].copy()
    meta_heldout = meta.loc[~supervised_mask].copy()

    return (X_sup, y_sup, meta_sup), (X_heldout, y_heldout, meta_heldout)


def stratified_train_val_test_split(
    X: pd.DataFrame,
    y: pd.Series,
    meta: pd.DataFrame,
    train_size: float = 0.70,
    val_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
) -> tuple[
    tuple[pd.DataFrame, pd.Series, pd.DataFrame],
    tuple[pd.DataFrame, pd.Series, pd.DataFrame],
    tuple[pd.DataFrame, pd.Series, pd.DataFrame],
]:
    """Partition dataset into Train (70%), Validation (15%), and Test (15%) using stratified sampling.

    Maintains identical class proportions and index alignment across X, y, and metadata.

    Parameters
    ----------
    X : pd.DataFrame
        Feature matrix.
    y : pd.Series
        Target labels.
    meta : pd.DataFrame
        Metadata DataFrame.
    train_size : float, default=0.70
        Proportion for training partition.
    val_size : float, default=0.15
        Proportion for validation partition.
    test_size : float, default=0.15
        Proportion for test partition.
    random_state : int, default=42
        Reproducible random seed.

    Returns
    -------
    tuple[tuple, tuple, tuple]
        ((X_train, y_train, meta_train), (X_val, y_val, meta_val), (X_test, y_test, meta_test))

    Raises
    ------
    ValueError
        If split fractions do not sum to 1.0 or if indices are misaligned.
    """
    total_frac = train_size + val_size + test_size
    if not np.isclose(total_frac, 1.0, atol=1e-5):
        raise ValueError(
            f"Split sizes must sum to 1.0, got train={train_size}, val={val_size}, test={test_size} (sum={total_frac})"
        )

    if not (X.index.equals(y.index) and X.index.equals(meta.index)):
        raise ValueError("Indices of X, y, and meta must be identical prior to splitting.")

    # Step 1: Split into Train (70%) and Temp (30%)
    temp_size = val_size + test_size
    X_train, X_temp, y_train, y_temp, meta_train, meta_temp = train_test_split(
        X,
        y,
        meta,
        test_size=temp_size,
        stratify=y,
        random_state=random_state,
    )

    # Step 2: Split Temp (30%) into Validation (15%) and Test (15%)
    # Relative fraction of test within temp is test_size / temp_size = 0.15 / 0.30 = 0.50
    relative_test_frac = test_size / temp_size
    X_val, X_test, y_val, y_test, meta_val, meta_test = train_test_split(
        X_temp,
        y_temp,
        meta_temp,
        test_size=relative_test_frac,
        stratify=y_temp,
        random_state=random_state,
    )

    logger.info(
        "Stratified split complete: Train=%d, Val=%d, Test=%d (Total=%d)",
        len(X_train),
        len(X_val),
        len(X_test),
        len(X),
    )

    return (
        (X_train, y_train, meta_train),
        (X_val, y_val, meta_val),
        (X_test, y_test, meta_test),
    )


def fit_median_imputer(
    X_train: pd.DataFrame,
    expected_feature_count: int = 76,
) -> SimpleImputer:
    """Fit a median imputer strictly on the training partition features.

    Parameters
    ----------
    X_train : pd.DataFrame
        Training feature matrix.
    expected_feature_count : int, default=76
        Expected feature count (defensive validation against metadata leakage).

    Returns
    -------
    SimpleImputer
        Fitted SimpleImputer configured to return pandas DataFrames.

    Raises
    ------
    ValueError
        If X_train feature count does not match expected_feature_count or contains metadata.
    """
    if len(X_train.columns) != expected_feature_count:
        raise ValueError(
            f"Expected {expected_feature_count} features in X_train, got {len(X_train.columns)}"
        )

    # Defensive check: ensure no metadata columns leaked into X_train
    leaked = set(METADATA_COLUMNS).intersection(set(X_train.columns))
    if leaked:
        raise ValueError(f"Metadata column(s) detected in training feature matrix: {leaked}")

    # Ensure infinities are replaced by NaN before fitting
    X_train_clean = sanitize_infinities(X_train)

    imputer = SimpleImputer(strategy="median")
    imputer.set_output(transform="pandas")
    imputer.fit(X_train_clean)

    logger.info("Median imputer fitted successfully on %d training rows.", len(X_train))
    return imputer


def impute_features(
    imputer: SimpleImputer,
    X: pd.DataFrame,
) -> pd.DataFrame:
    """Transform a feature matrix using a pre-fitted imputer.

    Replaces infinities with NaN first, then applies the learned median values.
    Preserves index and column names, and asserts that no NaN or inf values remain.

    Parameters
    ----------
    imputer : SimpleImputer
        Fitted SimpleImputer instance.
    X : pd.DataFrame
        Feature matrix to transform.

    Returns
    -------
    pd.DataFrame
        Fully imputed, finite feature matrix.

    Raises
    ------
    ValueError
        If any NaN or infinite values remain after imputation.
    """
    X_clean = sanitize_infinities(X)
    X_imputed = imputer.transform(X_clean)

    # In scikit-learn >= 1.2, set_output transforms to DataFrame.
    # If returned as ndarray, convert back to DataFrame preserving index and columns.
    if not isinstance(X_imputed, pd.DataFrame):
        X_imputed = pd.DataFrame(X_imputed, index=X.index, columns=X.columns)

    # Verification: Assert no NaNs or infinities remain
    nan_count = int(X_imputed.isna().sum().sum())
    inf_count = int(np.isinf(X_imputed.to_numpy()).sum())

    if nan_count > 0 or inf_count > 0:
        raise ValueError(
            f"Post-imputation integrity failure: {nan_count} NaNs and {inf_count} infinities remain."
        )

    return X_imputed


def save_preprocessor_artifacts(
    imputer: SimpleImputer,
    feature_names: Sequence[str],
    output_path: str | Path = DEFAULT_ARTIFACT_PATH,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Serialize the fitted imputer and associated schema metadata to disk using joblib.

    Parameters
    ----------
    imputer : SimpleImputer
        Fitted median imputer.
    feature_names : Sequence[str]
        List of feature column names.
    output_path : str or Path, default='models/preprocessor.joblib'
        Target artifact destination.
    metadata : dict, optional
        Additional metadata (e.g., class distributions, training sizes).

    Returns
    -------
    Path
        Resolved path to the saved artifact.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "imputer": imputer,
        "feature_names": list(feature_names),
        "num_features": len(feature_names),
        "metadata": metadata or {},
    }

    joblib.dump(payload, path, compress=3)
    logger.info("Saved preprocessor artifacts to %s", path.resolve())
    return path


def load_preprocessor_artifacts(
    artifact_path: str | Path = DEFAULT_ARTIFACT_PATH,
) -> dict[str, Any]:
    """Load preprocessor artifacts from disk using joblib.

    Parameters
    ----------
    artifact_path : str or Path
        Path to the saved artifact.

    Returns
    -------
    dict
        Dictionary containing 'imputer', 'feature_names', 'num_features', and 'metadata'.

    Raises
    ------
    FileNotFoundError
        If the artifact file does not exist.
    """
    path = Path(artifact_path)
    if not path.is_file():
        raise FileNotFoundError(f"Preprocessor artifact not found: {path.resolve()}")

    payload = joblib.load(path)
    logger.info("Loaded preprocessor artifact from %s", path.resolve())
    return payload


def preprocess_five_class_pipeline(
    X: pd.DataFrame,
    y: pd.Series,
    meta: pd.DataFrame,
    random_state: int = 42,
    artifact_path: str | Path | None = DEFAULT_ARTIFACT_PATH,
) -> tuple[
    PreprocessedSplits,
    tuple[pd.DataFrame, pd.Series, pd.DataFrame] | None,
]:
    """Execute the complete memory-conscious preprocessing pipeline for the 5-class CICIDS2017 dataset.

    Pipeline Steps:
    1. Separate Dataset A (5-class supervised) and Dataset C (held-out attack families).
    2. Partition Dataset A into Train (70%), Validation (15%), and Test (15%) using stratified sampling.
    3. Fit median imputer STRICTLY on X_train (zero data leakage).
    4. Transform X_train, X_val, and X_test using the learned training medians.
    5. If held-out Dataset C is present, impute X_heldout using the same training imputer.
    6. Verify that zero NaNs, infinities, or metadata columns exist in transformed features.
    7. Optionally save the fitted imputer and metadata artifacts using joblib.

    Parameters
    ----------
    X : pd.DataFrame
        Raw or cleaned feature matrix (76 features).
    y : pd.Series
        Target label Series.
    meta : pd.DataFrame
        Metadata DataFrame (7 columns).
    random_state : int, default=42
        Reproducible random seed for splitting.
    artifact_path : str or Path or None, optional
        Path to save fitted preprocessor artifacts. If None, saving is skipped.

    Returns
    -------
    tuple[PreprocessedSplits, tuple[pd.DataFrame, pd.Series, pd.DataFrame] | None]
        (preprocessed_splits, held_out_dataset_c_or_None)
    """
    # 1. Separate 5-class supervised records from held-out attack families
    (X_sup, y_sup, meta_sup), (X_held, y_held, meta_held) = separate_supervised_and_heldout(X, y, meta)

    if len(X_sup) == 0:
        raise ValueError("No supervised 5-class records found in dataset.")

    # 2. Perform stratified 70/15/15 split on supervised records
    (X_tr, y_tr, meta_tr), (X_v, y_v, meta_v), (X_te, y_te, meta_te) = stratified_train_val_test_split(
        X_sup,
        y_sup,
        meta_sup,
        train_size=0.70,
        val_size=0.15,
        test_size=0.15,
        random_state=random_state,
    )

    # 3. Fit median imputer STRICTLY on X_train
    imputer = fit_median_imputer(X_tr, expected_feature_count=len(PRIMARY_FEATURE_COLUMNS))

    # 4. Transform train, validation, and test sets
    X_tr_imp = impute_features(imputer, X_tr)
    X_v_imp = impute_features(imputer, X_v)
    X_te_imp = impute_features(imputer, X_te)

    # 5. Process held-out dataset if present
    heldout_tuple = None
    if len(X_held) > 0:
        X_held_imp = impute_features(imputer, X_held)
        heldout_tuple = (X_held_imp, y_held, meta_held)

    # Construct PreprocessedSplits container
    splits = PreprocessedSplits(
        X_train=X_tr_imp,
        y_train=y_tr,
        meta_train=meta_tr,
        X_val=X_v_imp,
        y_val=y_v,
        meta_val=meta_v,
        X_test=X_te_imp,
        y_test=y_te,
        meta_test=meta_te,
    )

    # 6. Save preprocessor artifacts if requested
    if artifact_path is not None:
        save_preprocessor_artifacts(
            imputer=imputer,
            feature_names=splits.feature_names,
            output_path=artifact_path,
            metadata=splits.summary_dict(),
        )

    return splits, heldout_tuple


def load_processed_split(
    split: str,
    processed_dir: str | Path = DEFAULT_PROCESSED_DIR,
) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
    """Load a preprocessed partition (features, labels, metadata) from disk.

    Parameters
    ----------
    split : {'train', 'val', 'test', 'heldout'}
        Partition name.
    processed_dir : str or Path, default='dataset/processed'
        Directory containing processed Parquet files.

    Returns
    -------
    tuple[pd.DataFrame, pd.Series, pd.DataFrame]
        (X, y, meta) tuple.
    """
    valid_splits = {"train", "val", "test", "heldout"}
    if split not in valid_splits:
        raise ValueError(
            f"Invalid split name '{split}'. Expected one of {sorted(valid_splits)}."
        )

    base = Path(processed_dir)
    feat_path = base / f"{split}_features.parquet"
    lbl_path = base / f"{split}_labels.parquet"
    meta_path = base / f"{split}_metadata.parquet"

    for p in (feat_path, lbl_path, meta_path):
        if not p.is_file():
            raise FileNotFoundError(f"Processed artifact not found: {p.resolve()}")

    X = pd.read_parquet(feat_path)
    y = pd.read_parquet(lbl_path)["Label"]
    meta = pd.read_parquet(meta_path)

    return X, y, meta


def execute_full_preprocessing_pipeline(
    raw_dir: str | Path = DEFAULT_RAW_DIR,
    output_dir: str | Path = DEFAULT_PROCESSED_DIR,
    artifact_path: str | Path = DEFAULT_ARTIFACT_PATH,
    chunksize: int = 100000,
    random_state: int = 42,
    clean_staging: bool = True,
    expected_total: int | None = 2830743,
    expected_sup: int | None = 2575855,
    expected_heldout: int | None = 254888,
) -> dict[str, Any]:
    """Execute memory-conscious preprocessing pipeline on the complete CICIDS2017 dataset.

    Processes all 2,830,743 valid flow records across all 8 raw CSV files:
    1. Pass 1: Streaming chunk ingestion with infinity-to-NaN sanitization, saving
       clean chunks to temporary staging Parquet files, and collecting label series.
    2. Exact class reconciliation and validation against docs/preprocessing_plan.md.
    3. Stratified 70/15/15 partitioning on Dataset A (2,575,855 rows).
    4. Fit median imputer STRICTLY on training partition features (zero data leakage)
       using disk-backed column-wise median computation (<25 MB peak RAM).
    5. Pass 2: Streaming feature imputation and incremental writing into 12 dedicated
       final Parquet files (features, labels, and metadata for train, val, test, heldout).
    6. Complete post-processing integrity verification.

    Parameters
    ----------
    raw_dir : str or Path, default='dataset/raw/cicids2017/GeneratedLabelledFlows'
        Path to extracted raw CSV directory.
    output_dir : str or Path, default='dataset/processed'
        Destination directory for final Parquet partition files.
    artifact_path : str or Path, default='models/preprocessor.joblib'
        Path to save fitted preprocessor and metadata manifest.
    chunksize : int, default=100000
        Number of rows per ingestion chunk for memory safety.
    random_state : int, default=42
        Reproducible random seed for stratified splitting.
    clean_staging : bool, default=True
        Whether to remove temporary staging directory after execution.
    expected_total : int or None, default=2830743
        Expected total records for defensive verification (None skips check).
    expected_sup : int or None, default=2575855
        Expected supervised records for defensive verification (None skips check).
    expected_heldout : int or None, default=254888
        Expected held-out records for defensive verification (None skips check).

    Returns
    -------
    dict[str, Any]
        Structured audit dictionary with split sizes, class counts, and file details.
    """
    raw_path = Path(raw_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    staging_dir = out_path / ".staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    art_path = Path(artifact_path)
    art_path.parent.mkdir(parents=True, exist_ok=True)

    raw_files = discover_raw_files(raw_path)
    logger.info("Starting complete preprocessing pipeline on %d raw files...", len(raw_files))

    # -------------------------------------------------------------------------
    # Stage 1: Streaming Chunk Ingestion and Clean Staging
    # -------------------------------------------------------------------------
    all_labels_list: list[pd.Series] = []
    chunk_files: list[Path] = []
    current_global_idx = 0
    chunk_id = 0

    for file_path in raw_files:
        logger.info("Ingesting raw file: %s", file_path.name)
        for X_chunk, y_chunk, meta_chunk in read_cicids2017_csv(file_path, chunksize=chunksize):
            if len(X_chunk) == 0:
                continue

            n_rows = len(X_chunk)
            idx_range = pd.RangeIndex(current_global_idx, current_global_idx + n_rows)

            # Defensive type normalization
            X_clean = X_chunk.apply(pd.to_numeric, errors="coerce")
            X_clean = sanitize_infinities(X_clean)
            X_clean.index = idx_range

            y_clean = y_chunk.astype(str)
            y_clean.index = idx_range

            meta_clean = meta_chunk.copy()
            meta_clean["Flow ID"] = meta_clean["Flow ID"].astype(str)
            meta_clean["Source IP"] = meta_clean["Source IP"].astype(str)
            meta_clean["Source Port"] = pd.to_numeric(meta_clean["Source Port"], errors="coerce").fillna(0).astype("int64")
            meta_clean["Destination IP"] = meta_clean["Destination IP"].astype(str)
            meta_clean["Destination Port"] = pd.to_numeric(meta_clean["Destination Port"], errors="coerce").fillna(0).astype("int64")
            meta_clean["Protocol"] = pd.to_numeric(meta_clean["Protocol"], errors="coerce").fillna(0).astype("int64")
            meta_clean["Timestamp"] = meta_clean["Timestamp"].astype(str)
            meta_clean.index = idx_range

            # Combine and stage to temporary Parquet file
            staged_df = pd.concat([X_clean, y_clean.to_frame(name=LABEL_COLUMN), meta_clean], axis=1)
            chunk_file = staging_dir / f"staged_chunk_{chunk_id:04d}.parquet"
            staged_df.to_parquet(chunk_file, engine="pyarrow", compression="snappy")

            chunk_files.append(chunk_file)
            all_labels_list.append(y_clean)
            current_global_idx += n_rows
            chunk_id += 1

            del X_clean, y_clean, meta_clean, staged_df
            gc.collect()

    all_y = pd.concat(all_labels_list, axis=0)
    total_valid_records = len(all_y)
    logger.info("Pass 1 complete. Total valid records ingested: %d", total_valid_records)

    # -------------------------------------------------------------------------
    # Stage 2: Audit Counts and Execute Stratified Splitting
    # -------------------------------------------------------------------------
    is_sup = is_supervised_class(all_y)
    n_sup = int(is_sup.sum())
    n_held = int((~is_sup).sum())

    logger.info("Dataset A (Supervised 5-class): %d records", n_sup)
    logger.info("Dataset C (Held-out attack families): %d records", n_held)

    if expected_total is not None and total_valid_records != expected_total:
        raise ValueError(
            f"Total records ({total_valid_records}) does not match expected {expected_total}"
        )
    if expected_sup is not None and n_sup != expected_sup:
        raise ValueError(
            f"Supervised records ({n_sup}) does not match expected {expected_sup}"
        )
    if expected_heldout is not None and n_held != expected_heldout:
        raise ValueError(
            f"Held-out records ({n_held}) does not match expected {expected_heldout}"
        )

    # Stratified 70/15/15 split on Dataset A
    sup_indices = np.where(is_sup.to_numpy())[0]
    sup_labels = all_y.iloc[sup_indices]

    train_indices, temp_indices = train_test_split(
        sup_indices,
        test_size=0.30,
        stratify=sup_labels,
        random_state=random_state,
    )
    val_indices, test_indices = train_test_split(
        temp_indices,
        test_size=0.50,
        stratify=all_y.iloc[temp_indices],
        random_state=random_state,
    )
    heldout_indices = np.where((~is_sup).to_numpy())[0]

    # Build partition map: 0=train, 1=val, 2=test, 3=heldout
    partition_map = np.empty(total_valid_records, dtype=np.uint8)
    partition_map[train_indices] = 0
    partition_map[val_indices] = 1
    partition_map[test_indices] = 2
    partition_map[heldout_indices] = 3

    # -------------------------------------------------------------------------
    # Stage 3: Fit Median Imputer STRICTLY on Training Partition
    # -------------------------------------------------------------------------
    logger.info("Computing training medians for %d features across %d training rows...", len(PRIMARY_FEATURE_COLUMNS), len(train_indices))
    feature_medians: dict[str, float] = {}

    # Read column-by-column across staged parquet dataset (peak RAM < 25 MB per column)
    staged_dataset = pq.ParquetDataset(chunk_files)
    for col in PRIMARY_FEATURE_COLUMNS:
        col_table = staged_dataset.read(columns=[col])
        col_vals = col_table.column(0).to_numpy()
        train_vals = col_vals[train_indices]
        col_med = float(np.nanmedian(train_vals))
        feature_medians[col] = col_med

    # Initialize SimpleImputer with learned medians
    dummy_df = pd.DataFrame(np.zeros((1, len(PRIMARY_FEATURE_COLUMNS))), columns=PRIMARY_FEATURE_COLUMNS)
    imputer = SimpleImputer(strategy="median")
    imputer.set_output(transform="pandas")
    imputer.fit(dummy_df)
    imputer.statistics_ = np.array([feature_medians[c] for c in PRIMARY_FEATURE_COLUMNS], dtype=np.float64)

    assert len(imputer.statistics_) == len(PRIMARY_FEATURE_COLUMNS)
    assert np.all(np.isfinite(imputer.statistics_))
    logger.info("Median imputer fitted successfully. All 76 feature medians are finite.")

    # -------------------------------------------------------------------------
    # Stage 4: Streaming Imputation and Incremental Parquet Writing
    # -------------------------------------------------------------------------
    logger.info("Streaming imputed partitions to final Parquet files...")
    dummy_idx = pd.Index([0], dtype="int64")
    dummy_feat = pd.DataFrame(
        np.zeros((1, len(PRIMARY_FEATURE_COLUMNS)), dtype=np.float64),
        columns=PRIMARY_FEATURE_COLUMNS,
        index=dummy_idx,
    )
    schema_feat = pa.Schema.from_pandas(dummy_feat, preserve_index=True)

    dummy_lbl = pd.DataFrame({LABEL_COLUMN: ["Normal"]}, index=dummy_idx)
    schema_lbl = pa.Schema.from_pandas(dummy_lbl, preserve_index=True)

    dummy_meta = pd.DataFrame(
        {
            "Flow ID": ["id"],
            "Source IP": ["1.1.1.1"],
            "Source Port": np.int64(80),
            "Destination IP": ["2.2.2.2"],
            "Destination Port": np.int64(443),
            "Protocol": np.int64(6),
            "Timestamp": ["07/07/2017 00:00:00"],
        },
        index=dummy_idx,
    )
    schema_meta = pa.Schema.from_pandas(dummy_meta, preserve_index=True)

    splits_config = [
        ("train", 0),
        ("val", 1),
        ("test", 2),
        ("heldout", 3),
    ]

    writers: dict[str, dict[str, pq.ParquetWriter]] = {}
    for split_name, _ in splits_config:
        writers[split_name] = {
            "features": pq.ParquetWriter(out_path / f"{split_name}_features.parquet", schema=schema_feat, compression="snappy"),
            "labels": pq.ParquetWriter(out_path / f"{split_name}_labels.parquet", schema=schema_lbl, compression="snappy"),
            "metadata": pq.ParquetWriter(out_path / f"{split_name}_metadata.parquet", schema=schema_meta, compression="snappy"),
        }

    # Stream through staged chunks and route to writers
    for chunk_file in chunk_files:
        df_staged = pd.read_parquet(chunk_file)
        chunk_idx = df_staged.index
        chunk_part = partition_map[chunk_idx]

        for split_name, code in splits_config:
            mask = (chunk_part == code)
            if not mask.any():
                continue

            sub_df = df_staged.loc[mask]
            X_sub = sub_df[list(PRIMARY_FEATURE_COLUMNS)]
            X_sub_imp = impute_features(imputer, X_sub)

            y_sub = sub_df[[LABEL_COLUMN]]
            meta_sub = sub_df[list(METADATA_COLUMNS)]

            writers[split_name]["features"].write_table(pa.Table.from_pandas(X_sub_imp, schema=schema_feat, preserve_index=True))
            writers[split_name]["labels"].write_table(pa.Table.from_pandas(y_sub, schema=schema_lbl, preserve_index=True))
            writers[split_name]["metadata"].write_table(pa.Table.from_pandas(meta_sub, schema=schema_meta, preserve_index=True))

            del sub_df, X_sub, X_sub_imp, y_sub, meta_sub

        del df_staged
        gc.collect()

    # Close all writers
    for split_name, _ in splits_config:
        for w in writers[split_name].values():
            w.close()

    logger.info("All final Parquet partitions written successfully.")

    # Clean up staging directory
    if clean_staging and staging_dir.is_dir():
        shutil.rmtree(staging_dir)
        logger.info("Cleaned temporary staging directory: %s", staging_dir)

    # -------------------------------------------------------------------------
    # Stage 5: Post-Processing Validation and Telemetry Assembly
    # -------------------------------------------------------------------------
    logger.info("Executing comprehensive post-processing verification...")
    split_summaries: dict[str, Any] = {}
    total_written = 0

    for split_name, _ in splits_config:
        X_p, y_p, meta_p = load_processed_split(split_name, processed_dir=out_path)
        row_count = len(X_p)
        total_written += row_count

        assert len(y_p) == row_count
        assert len(meta_p) == row_count
        assert X_p.index.equals(y_p.index)
        assert X_p.index.equals(meta_p.index)
        assert X_p.shape[1] == len(PRIMARY_FEATURE_COLUMNS)
        assert list(X_p.columns) == list(PRIMARY_FEATURE_COLUMNS)
        assert meta_p.shape[1] == len(METADATA_COLUMNS)
        assert list(meta_p.columns) == list(METADATA_COLUMNS)

        nan_count = int(X_p.isna().sum().sum())
        inf_count = int(np.isinf(X_p.to_numpy()).sum())
        assert nan_count == 0, f"NaNs found in {split_name}_features"
        assert inf_count == 0, f"Infinities found in {split_name}_features"

        class_dist = {str(k): int(v) for k, v in y_p.value_counts().items()}
        feat_bytes = (out_path / f"{split_name}_features.parquet").stat().st_size
        lbl_bytes = (out_path / f"{split_name}_labels.parquet").stat().st_size
        meta_bytes = (out_path / f"{split_name}_metadata.parquet").stat().st_size

        split_summaries[split_name] = {
            "records": row_count,
            "features": X_p.shape[1],
            "metadata_columns": meta_p.shape[1],
            "nan_count": nan_count,
            "inf_count": inf_count,
            "class_distribution": class_dist,
            "disk_bytes": {
                "features": feat_bytes,
                "labels": lbl_bytes,
                "metadata": meta_bytes,
                "total": feat_bytes + lbl_bytes + meta_bytes,
            },
        }
        del X_p, y_p, meta_p
        gc.collect()

    if expected_total is not None:
        assert total_written == expected_total, f"Total written ({total_written}) != {expected_total}"

    # Build and save preprocessor artifact
    manifest = {
        "total_records": total_written,
        "supervised_records": n_sup,
        "heldout_records": n_held,
        "train_size": split_summaries["train"]["records"],
        "val_size": split_summaries["val"]["records"],
        "test_size": split_summaries["test"]["records"],
        "heldout_size": split_summaries["heldout"]["records"],
        "feature_names": list(PRIMARY_FEATURE_COLUMNS),
        "num_features": len(PRIMARY_FEATURE_COLUMNS),
        "metadata_columns": list(METADATA_COLUMNS),
        "split_summaries": split_summaries,
    }

    save_preprocessor_artifacts(
        imputer=imputer,
        feature_names=PRIMARY_FEATURE_COLUMNS,
        output_path=art_path,
        metadata=manifest,
    )

    logger.info("Complete preprocessing pipeline finished with ZERO defects.")
    return manifest
