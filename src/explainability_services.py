"""Unified Explainability Services module for XAI-NIDS.

This module coordinates and provides a uniform, serializable API for local explanations
across both Standard Production (Decision Tree) and Experimental Hybrid Cascade modes:
1. Native Decision Tree Rule Extraction (exact deterministic tree path, conditions, and leaf stats).
2. Dual-Scale SHAP Explanations (Stage-1 DT probability attributions ΔP and Stage-2 HGBC raw log-odds Δz).
3. Isolation Forest Path-Deviation Profile (descriptive tree path traversal diagnostics).

All services adhere to:
- The canonical 76-feature netflow schema.
- Strict input validation and non-causal language.
- Zero modification to underlying models, predictions, or anomaly thresholds.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd
import shap
from sklearn.ensemble import IsolationForest
from sklearn.tree import DecisionTreeClassifier

from src.anomaly_detection import compute_isolation_forest_path_profile
from src.data_loader import PRIMARY_FEATURE_COLUMNS
from src.rule_extraction import extract_decision_tree_rules, validate_single_flow_input
from src.shap_explainability import (
    generate_hgbc_raw_shap_explanation,
    generate_plain_language_shap_explanation,
)

logger = logging.getLogger(__name__)


def explain_decision_tree_rule(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_model: DecisionTreeClassifier | dict[str, Any],
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    class_names: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Extract deterministic Decision Tree decision path and rule sequence for a single flow.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector.
    dt_model : DecisionTreeClassifier or dict
        Fitted Decision Tree model or loaded artifact dictionary.
    feature_names : Sequence[str], default=PRIMARY_FEATURE_COLUMNS
        List of 76 feature names in canonical order.
    class_names : Sequence[str] or None, default=None
        Target class names.

    Returns
    -------
    dict[str, Any]
        Rule extraction explanation dictionary.
    """
    return extract_decision_tree_rules(
        x_input=x_input,
        model=dt_model,
        feature_names=feature_names,
        class_names=class_names,
    )


def explain_decision_tree_shap(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_model: DecisionTreeClassifier | dict[str, Any],
    explainer: shap.TreeExplainer,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    top_k: int = 5,
) -> dict[str, Any]:
    """Generate plain-language SHAP explanation for a single flow prediction.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector.
    dt_model : DecisionTreeClassifier or dict
        Fitted Decision Tree model or loaded artifact dictionary.
    explainer : shap.TreeExplainer
        Loaded TreeExplainer fitted with the training background distribution.
    feature_names : Sequence[str], default=PRIMARY_FEATURE_COLUMNS
        List of 76 feature names in canonical order.
    top_k : int, default=5
        Number of top positive and negative features to highlight.

    Returns
    -------
    dict[str, Any]
        Plain-language SHAP explanation dictionary.
    """
    return generate_plain_language_shap_explanation(
        x_input=x_input,
        dt_model=dt_model,
        explainer=explainer,
        feature_names=feature_names,
        top_k=top_k,
    )


def explain_isolation_forest_deviation(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    if_model: IsolationForest | dict[str, Any],
    threshold: float | None = None,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    top_k: int = 10,
) -> dict[str, Any]:
    """Generate descriptive Isolation Forest Path-Deviation Profile for a single flow.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector.
    if_model : IsolationForest or dict
        Fitted Isolation Forest model or loaded artifact dictionary.
    threshold : float or None, default=None
        Anomaly decision threshold.
    feature_names : Sequence[str], default=PRIMARY_FEATURE_COLUMNS
        List of 76 feature names in canonical order.
    top_k : int, default=10
        Number of top frequently encountered features to include.

    Returns
    -------
    dict[str, Any]
        Isolation Forest Path-Deviation Profile dictionary containing harmonized
        anomaly_score, threshold (anomaly scale), raw_decision_function, raw_threshold,
        path traversal metrics, and ranked encounter features.
    """
    return compute_isolation_forest_path_profile(
        x_input=x_input,
        model=if_model,
        threshold=threshold,
        feature_names=feature_names,
        top_k=top_k,
    )


def explain_flow_comprehensive(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_model: DecisionTreeClassifier | dict[str, Any],
    explainer: shap.TreeExplainer | None,
    if_model: IsolationForest | dict[str, Any] | None = None,
    if_threshold: float | None = None,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    top_k_shap: int = 5,
    top_k_if: int = 10,
) -> dict[str, Any]:
    """Compute a multi-perspective explanation combining Rules, SHAP, and IF Profile.

    Parameters
    ----------
    x_input : np.ndarray, pd.DataFrame, pd.Series, or Sequence[float]
        Single flow feature vector.
    dt_model : DecisionTreeClassifier or dict
        Fitted Decision Tree model or loaded artifact.
    explainer : shap.TreeExplainer or None
        Fitted TreeExplainer. If None, SHAP explanation is omitted.
    if_model : IsolationForest or dict or None
        Fitted Isolation Forest. If None, IF profile is omitted.
    if_threshold : float or None, default=None
        Anomaly decision threshold.
    feature_names : Sequence[str], default=PRIMARY_FEATURE_COLUMNS
        Canonical feature names.
    top_k_shap : int, default=5
        Number of top features for SHAP.
    top_k_if : int, default=10
        Number of top features for IF profile.

    Returns
    -------
    dict[str, Any]
        Consolidated multi-service explanation dictionary.
    """
    # 1. Validate flow input once
    x_clean = validate_single_flow_input(x_input, feature_names=feature_names)

    # 2. Decision Tree rule extraction
    dt_rules = extract_decision_tree_rules(
        x_input=x_clean,
        model=dt_model,
        feature_names=feature_names,
    )

    # 3. Plain-language SHAP explanation (if explainer provided)
    shap_explanation: dict[str, Any] | None = None
    if explainer is not None:
        try:
            shap_explanation = generate_plain_language_shap_explanation(
                x_input=x_clean,
                dt_model=dt_model,
                explainer=explainer,
                feature_names=feature_names,
                top_k=top_k_shap,
            )
        except Exception as exc:
            logger.warning("SHAP explanation failed: %s", exc)
            shap_explanation = {"error": str(exc), "status": "unavailable"}

    # 4. Isolation Forest Path-Deviation Profile (if IF model provided)
    if_profile: dict[str, Any] | None = None
    if if_model is not None:
        try:
            if_profile = compute_isolation_forest_path_profile(
                x_input=x_clean,
                model=if_model,
                threshold=if_threshold,
                feature_names=feature_names,
                top_k=top_k_if,
            )
        except Exception as exc:
            logger.warning("Isolation Forest profile failed: %s", exc)
            if_profile = {"error": str(exc), "status": "unavailable"}

    summary_info = {
        "predicted_class": dt_rules.get("predicted_class") if isinstance(dt_rules, dict) else None,
        "anomaly_verdict": if_profile.get("verdict") if isinstance(if_profile, dict) and "verdict" in if_profile else "N/A",
        "feature_count": len(feature_names),
        "services_active": {
            "decision_tree_rules": dt_rules is not None and "error" not in dt_rules,
            "shap_attributions": shap_explanation is not None and "error" not in shap_explanation,
            "isolation_forest_profile": if_profile is not None and "error" not in if_profile,
        },
    }

    return {
        "flow_validation": {
            "feature_count": len(feature_names),
            "status": "validated_clean",
        },
        "summary": summary_info,
        "decision_tree_rule_extraction": dt_rules,
        "decision_tree_plain_language_shap": shap_explanation,
        "isolation_forest_path_deviation_profile": if_profile,
    }


def explain_cascade_flow_comprehensive(
    x_input: np.ndarray | pd.DataFrame | pd.Series | Sequence[float],
    dt_model: DecisionTreeClassifier | dict[str, Any],
    dt_explainer: shap.TreeExplainer | None,
    hgbc_artifact: dict[str, Any] | None,
    hgbc_explainer: shap.TreeExplainer | None = None,
    if_model: IsolationForest | dict[str, Any] | None = None,
    if_threshold: float | None = None,
    feature_names: Sequence[str] = PRIMARY_FEATURE_COLUMNS,
    routing_threshold: float = 1.0 - 1e-12,
    top_k_shap: int = 5,
    top_k_if: int = 10,
) -> dict[str, Any]:
    """Compute a two-stage hybrid cascade explanation preserving strict SHAP unit separation.

    Stage 1 (Decision Tree) non-routed flows (max_prob >= routing_threshold) retain exact
    probability-scale TreeSHAP attributions (ΔP) and active CART decision rules.
    Stage 2 (HGBC) routed flows (max_prob < routing_threshold) explicitly tag the DT rule path
    as a routing trigger only and compute Stage-2 raw log-odds/margin SHAP attributions (Δz).
    """
    x_clean = validate_single_flow_input(x_input, feature_names=feature_names)
    x_arr_f32 = np.ascontiguousarray(x_clean.reshape(1, -1), dtype=np.float32)

    dt_est = dt_model["model"] if isinstance(dt_model, dict) else dt_model
    dt_probs = np.asarray(dt_est.predict_proba(x_arr_f32)[0], dtype=np.float64)
    dt_max_prob = float(np.max(dt_probs))
    routed_to_stage2 = bool(dt_max_prob < routing_threshold)

    dt_rules = extract_decision_tree_rules(
        x_input=x_clean,
        model=dt_model,
        feature_names=feature_names,
    )
    dt_rules["rule_role"] = "routing_trigger" if routed_to_stage2 else "final_decision"

    dt_shap_explanation: dict[str, Any] | None = None
    hgbc_shap_explanation: dict[str, Any] | None = None

    if not routed_to_stage2:
        final_stage = "Stage 1: Decision Tree"
        final_pred = str(dt_rules.get("predicted_class", ""))
        final_prob = dt_max_prob
        if dt_explainer is not None:
            try:
                dt_shap_explanation = generate_plain_language_shap_explanation(
                    x_input=x_clean,
                    dt_model=dt_model,
                    explainer=dt_explainer,
                    feature_names=feature_names,
                    top_k=top_k_shap,
                )
            except Exception as exc:
                logger.warning("Stage-1 DT SHAP explanation failed: %s", exc)
                dt_shap_explanation = {"error": str(exc), "status": "unavailable"}
    else:
        final_stage = "Stage 2: HGBC (g0.5)"
        if hgbc_artifact is None or not isinstance(hgbc_artifact, dict) or "model" not in hgbc_artifact:
            hgbc_shap_explanation = {
                "error": "Stage-2 HGBC artifact is unavailable; routed flow cannot be explained.",
                "status": "unavailable",
                "attribution_scale": "raw_log_odds",
                "model_stage": final_stage,
            }
            final_pred = str(dt_rules.get("predicted_class", ""))
            final_prob = dt_max_prob
        else:
            try:
                hgbc_shap_explanation = generate_hgbc_raw_shap_explanation(
                    x_input=x_clean,
                    hgbc_artifact=hgbc_artifact,
                    explainer=hgbc_explainer,
                    feature_names=feature_names,
                    top_k=top_k_shap,
                )
                final_pred = str(hgbc_shap_explanation["predicted_class"])
                final_prob = float(hgbc_shap_explanation["predicted_probability"])
            except Exception as exc:
                logger.warning("Stage-2 HGBC SHAP explanation failed: %s", exc)
                hgbc_shap_explanation = {
                    "error": str(exc),
                    "status": "unavailable",
                    "attribution_scale": "raw_log_odds",
                    "model_stage": final_stage,
                }
                # Attempt safe Stage-2 prediction fallback without fabricating SHAP
                try:
                    hg_est = hgbc_artifact["model"]
                    t_classes = [str(c) for c in hgbc_artifact["target_classes"]]
                    raw_idx = int(hg_est.predict(x_arr_f32)[0])
                    final_pred = t_classes[raw_idx]
                    probs = hg_est.predict_proba(x_arr_f32)[0]
                    c_pos = list(hg_est.classes_).index(raw_idx)
                    final_prob = float(probs[c_pos])
                except Exception:
                    final_pred = "Unavailable"
                    final_prob = 0.0

    if_profile: dict[str, Any] | None = None
    if if_model is not None:
        try:
            if_profile = compute_isolation_forest_path_profile(
                x_input=x_clean,
                model=if_model,
                threshold=if_threshold,
                feature_names=feature_names,
                top_k=top_k_if,
            )
        except Exception as exc:
            logger.warning("Isolation Forest profile failed: %s", exc)
            if_profile = {"error": str(exc), "status": "unavailable"}

    cascade_context = {
        "engine_mode": "hybrid_cascade",
        "routed_to_stage2": routed_to_stage2,
        "routing_threshold": float(routing_threshold),
        "stage1_dt_prediction": str(dt_rules.get("predicted_class", "")),
        "stage1_dt_max_prob": dt_max_prob,
        "final_decision_stage": final_stage,
        "final_predicted_class": final_pred,
        "final_predicted_probability": final_prob,
        "attribution_scale": "raw_log_odds" if routed_to_stage2 else "probability",
    }

    summary_info = {
        "predicted_class": final_pred,
        "decision_stage": final_stage,
        "routed_to_stage2": routed_to_stage2,
        "anomaly_verdict": if_profile.get("verdict") if isinstance(if_profile, dict) and "verdict" in if_profile else "N/A",
        "feature_count": len(feature_names),
        "services_active": {
            "decision_tree_rules": dt_rules is not None and "error" not in dt_rules,
            "shap_attributions": (
                (hgbc_shap_explanation is not None and "error" not in hgbc_shap_explanation)
                if routed_to_stage2
                else (dt_shap_explanation is not None and "error" not in dt_shap_explanation)
            ),
            "isolation_forest_profile": if_profile is not None and "error" not in if_profile,
        },
    }

    return {
        "flow_validation": {
            "feature_count": len(feature_names),
            "status": "validated_clean",
        },
        "cascade_context": cascade_context,
        "summary": summary_info,
        "decision_tree_rule_extraction": dt_rules,
        "decision_tree_plain_language_shap": dt_shap_explanation,
        "hgbc_raw_margin_shap": hgbc_shap_explanation,
        "isolation_forest_path_deviation_profile": if_profile,
    }


def to_serializable_dict(data: Any) -> Any:
    """Recursively convert explanation payloads into native JSON-serializable Python structures.

    Converts NumPy integers, floats, booleans, and arrays into standard Python int, float,
    bool, and list types, and Path objects into str.

    Parameters
    ----------
    data : Any
        Arbitrary nested payload (dict, list, primitive, array).

    Returns
    -------
    Any
        Pure-Python serializable object preserving precision and structure.
    """
    if isinstance(data, dict):
        return {str(k): to_serializable_dict(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [to_serializable_dict(x) for x in data]
    if isinstance(data, np.ndarray):
        return [to_serializable_dict(x) for x in data.tolist()]
    if isinstance(data, (np.bool_, bool)):
        return bool(data)
    if isinstance(data, (np.integer, int)):
        return int(data)
    if isinstance(data, (np.floating, float)):
        return float(data)
    if isinstance(data, Path):
        return str(data)
    return data
