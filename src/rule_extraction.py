"""Native Decision Tree Rule Extraction module for XAI-NIDS.

This module extracts the exact decision path used by the frozen Decision Tree classifier
for an individual prediction, providing:
- Step-by-step decision conditions (feature, operator, threshold, observed value).
- Leaf node identifier, sample count, and leaf class distribution.
- Formal IF-THEN rule representation.
- Plain-language narrative summary for security analysts and non-technical reviewers.
- Strict input validation against the canonical 76-feature schema.
"""

from __future__ import annotations

import logging
from typing import Any, Sequence

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

from src.data_loader import PRIMARY_FEATURE_COLUMNS

logger = logging.getLogger(__name__)


def validate_single_flow_input(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
) -> np.ndarray:
    """Validate and sanitize a single flow feature vector against the canonical schema.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow input data.
    feature_names : Sequence[str], default=PRIMARY_FEATURE_COLUMNS
        Expected canonical feature names.

    Returns
    -------
    np.ndarray
        Contiguous float64 1D array of length len(feature_names).

    Raises
    ------
    ValueError
        If input shape, feature count, or values are invalid.
    """
    expected_dim = len(feature_names)

    if isinstance(x_input, pd.DataFrame):
        if len(x_input) != 1:
            raise ValueError(f"Expected exactly 1 flow record, got {len(x_input)} rows.")
        # If columns match feature_names, reorder to guarantee alignment
        if set(feature_names).issubset(set(x_input.columns)):
            arr = x_input[list(feature_names)].to_numpy(dtype=np.float64)[0]
        else:
            if x_input.shape[1] != expected_dim:
                raise ValueError(
                    f"Expected {expected_dim} features, got {x_input.shape[1]} columns."
                )
            arr = x_input.to_numpy(dtype=np.float64)[0]
    elif isinstance(x_input, pd.Series):
        if set(feature_names).issubset(set(x_input.index)):
            arr = x_input[list(feature_names)].to_numpy(dtype=np.float64)
        else:
            if len(x_input) != expected_dim:
                raise ValueError(
                    f"Expected {expected_dim} features, got {len(x_input)} elements in Series."
                )
            arr = x_input.to_numpy(dtype=np.float64)
    else:
        arr = np.asarray(x_input, dtype=np.float64)
        if arr.ndim == 2:
            if arr.shape[0] != 1:
                raise ValueError(f"Expected 1 sample row, got {arr.shape[0]} rows.")
            arr = arr[0]
        elif arr.ndim != 1:
            raise ValueError(f"Expected 1D or 2D array of shape (1, {expected_dim}), got {arr.shape}.")

        if len(arr) != expected_dim:
            raise ValueError(f"Expected {expected_dim} features, got {len(arr)}.")

    # Check for NaN / Inf
    if np.isnan(arr).any():
        raise ValueError("Input feature vector contains NaN values; imputation required.")
    if np.isinf(arr).any():
        raise ValueError("Input feature vector contains infinite values; sanitization required.")

    return np.ascontiguousarray(arr, dtype=np.float64)


def extract_decision_tree_rules(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    model: DecisionTreeClassifier | dict[str, Any],
    feature_names: Sequence[str] | None = None,
    class_names: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Extract the exact deterministic decision path followed by the frozen Decision Tree.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector.
    model : DecisionTreeClassifier or dict
        Fitted Decision Tree estimator or model dictionary artifact.
    feature_names : Sequence[str] or None, default=None
        Feature names corresponding to input indices. If None, derived from model or PRIMARY_FEATURE_COLUMNS.
    class_names : Sequence[str] or None, default=None
        Target class names. If None, derived from model.classes_.

    Returns
    -------
    dict[str, Any]
        Structured rule extraction dictionary containing:
        - 'predicted_class': Class predicted by the model.
        - 'leaf_node_id': Index of the reached leaf node.
        - 'path_length': Number of decision conditions evaluated.
        - 'leaf_sample_count': Unweighted training sample count in the leaf node.
        - 'leaf_weighted_sample_count': Weighted training sample count in the leaf node.
        - 'leaf_class_proportions': Normalized weighted class proportions at the leaf.
        - 'leaf_weighted_probabilities': Class probability distribution at the leaf.
        - 'leaf_unweighted_counts_available': Boolean indicating raw class counts are not in tree_.value.
        - 'leaf_samples': Backward-compatibility alias for leaf_sample_count.
        - 'leaf_class_distribution': Backward-compatibility alias for leaf_class_proportions.
        - 'leaf_class_probabilities': Backward-compatibility alias for leaf_weighted_probabilities.
        - 'decision_path': List of detailed step dictionaries.
        - 'rule_sequence': Human-readable list of step conditions.
        - 'if_then_rule': Formal IF-THEN rule string.
        - 'plain_language_summary': Clear narrative summary for analysts.
    """
    # 1. Unpack model artifact if provided as dict
    actual_model: DecisionTreeClassifier
    if isinstance(model, dict):
        if "model" not in model:
            raise KeyError("Model dictionary missing required 'model' key.")
        actual_model = model["model"]
        if feature_names is None:
            feature_names = model.get("feature_names", PRIMARY_FEATURE_COLUMNS)
        if class_names is None:
            class_names = model.get("target_classes", None)
    else:
        actual_model = model

    if not isinstance(actual_model, DecisionTreeClassifier):
        raise TypeError(
            f"Expected DecisionTreeClassifier, received {type(actual_model).__name__}."
        )
    if not hasattr(actual_model, "tree_"):
        raise ValueError("Provided Decision Tree is not fitted.")

    if feature_names is None:
        feature_names = PRIMARY_FEATURE_COLUMNS
    feature_names = list(feature_names)

    # 2. Extract and validate model classes
    tree_classes = list(actual_model.classes_)
    if class_names is not None:
        # Verify alignment
        if len(class_names) != len(tree_classes):
            logger.warning("class_names length mismatch with model.classes_; using model.classes_.")
            classes_to_use = [str(c) for c in tree_classes]
        else:
            classes_to_use = [str(c) for c in tree_classes]
    else:
        classes_to_use = [str(c) for c in tree_classes]

    # 3. Validate input flow
    x_row = validate_single_flow_input(x_input, feature_names=feature_names)
    x_2d = x_row.reshape(1, -1)

    # 4. Model prediction
    raw_pred = actual_model.predict(x_2d)[0]
    predicted_class = str(raw_pred)

    # 5. Tree traversal
    tree = actual_model.tree_
    children_left = tree.children_left
    children_right = tree.children_right
    feature_indices = tree.feature
    thresholds = tree.threshold
    values = tree.value
    n_node_samples = tree.n_node_samples

    current_node = 0
    step_number = 1
    decision_path: list[dict[str, Any]] = []
    rule_sequence: list[str] = []

    while children_left[current_node] != children_right[current_node]:
        feat_idx = int(feature_indices[current_node])
        feat_name = feature_names[feat_idx]
        thresh = float(thresholds[current_node])
        observed_val = float(x_row[feat_idx])

        if observed_val <= thresh:
            operator_str = "<="
            next_node = int(children_left[current_node])
            condition_str = f"{feat_name} <= {thresh:.6g}"
            step_desc = f"{feat_name} <= {thresh:.6g} (observed: {observed_val:.6g})"
        else:
            operator_str = ">"
            next_node = int(children_right[current_node])
            condition_str = f"{feat_name} > {thresh:.6g}"
            step_desc = f"{feat_name} > {thresh:.6g} (observed: {observed_val:.6g})"

        decision_path.append(
            {
                "step": step_number,
                "node_id": int(current_node),
                "feature_name": feat_name,
                "feature_index": feat_idx,
                "threshold": thresh,
                "observed_value": observed_val,
                "operator": operator_str,
                "condition": condition_str,
                "description": step_desc,
                "next_node_id": next_node,
            }
        )
        rule_sequence.append(f"Step {step_number}: {step_desc}")

        current_node = next_node
        step_number += 1

    leaf_node_id = int(current_node)

    # 6. Extract leaf node distribution & semantics
    # In scikit-learn 1.9.1 (with class_weight='balanced'), tree_.value holds normalized
    # weighted class proportions summing to 1.0. Unweighted training sample count is in
    # tree_.n_node_samples, and weighted training sample count is in tree_.weighted_n_node_samples.
    leaf_val = values[leaf_node_id][0] if values[leaf_node_id].ndim == 2 else values[leaf_node_id]
    total_weighted_leaf = float(np.sum(leaf_val))
    leaf_sample_count = int(n_node_samples[leaf_node_id])
    leaf_weighted_sample_count = float(tree.weighted_n_node_samples[leaf_node_id])

    leaf_class_proportions: dict[str, float] = {}
    leaf_weighted_probabilities: dict[str, float] = {}

    for i, cls_name in enumerate(classes_to_use):
        prop = float(leaf_val[i])
        leaf_class_proportions[cls_name] = prop
        prob = prop / total_weighted_leaf if total_weighted_leaf > 0 else 0.0
        leaf_weighted_probabilities[cls_name] = float(prob)

    # Verification: leaf argmax must match model prediction
    leaf_argmax_idx = int(np.argmax(leaf_val))
    leaf_pred_class = classes_to_use[leaf_argmax_idx]
    if leaf_pred_class != predicted_class:
        logger.warning(
            "Leaf argmax class (%s) differs from model predict (%s). Preserving model predict.",
            leaf_pred_class,
            predicted_class,
        )

    # 7. Format IF-THEN rule and plain-language narrative
    conditions_joined = " AND ".join([f"({step['condition']})" for step in decision_path])
    if_then_rule = f"IF {conditions_joined} THEN Class = '{predicted_class}'"

    leaf_prob_str = f"{leaf_weighted_probabilities.get(predicted_class, 1.0):.1%}"
    plain_language_summary = (
        f"The flow was classified as '{predicted_class}' because its packet and connection "
        f"statistics satisfied the sequence of {len(decision_path)} decision conditions evaluated "
        f"by the model. The path terminated at leaf node {leaf_node_id} containing "
        f"{leaf_sample_count:,} unweighted training samples ({leaf_weighted_sample_count:.1f} weighted; "
        f"{leaf_prob_str} weighted probability for '{predicted_class}')."
    )

    return {
        "predicted_class": predicted_class,
        "leaf_node_id": leaf_node_id,
        "path_length": len(decision_path),
        "leaf_sample_count": leaf_sample_count,
        "leaf_weighted_sample_count": leaf_weighted_sample_count,
        "leaf_class_proportions": leaf_class_proportions,
        "leaf_weighted_probabilities": leaf_weighted_probabilities,
        "leaf_unweighted_counts_available": False,
        # Backward-compatibility aliases
        "leaf_samples": leaf_sample_count,
        "leaf_class_distribution": leaf_class_proportions,
        "leaf_class_probabilities": leaf_weighted_probabilities,
        "decision_path": decision_path,
        "rule_sequence": rule_sequence,
        "if_then_rule": if_then_rule,
        "plain_language_summary": plain_language_summary,
    }
