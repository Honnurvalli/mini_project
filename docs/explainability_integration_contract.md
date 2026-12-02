# Explainability Service Integration Contract

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Document Version:** 1.0.0 (Phase 2 Integration Baseline)  
**Status:** Approved for Phase 3 Dashboard Integration  
**Last Updated (UTC):** `2026-11-14T08:45:00+00:00`  
**File Location:** [docs/explainability_integration_contract.md](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/docs/explainability_integration_contract.md)

---

## 1. Overview of the Three Explanation Services

The XAI-NIDS explainability framework exposes three distinct, complementary explainability services designed for on-demand local inspection of network flows during SOC investigations:

```
                            ┌───────────────────────────────────────┐
                            │      Single Flow Feature Vector       │
                            │      (1, 76) Canonical Schema         │
                            └───────────────────┬───────────────────┘
                                                │
                 ┌──────────────────────────────┼──────────────────────────────┐
                 ▼                              ▼                              ▼
    ┌─────────────────────────┐    ┌─────────────────────────┐    ┌─────────────────────────┐
    │  Decision Tree Native   │    │  Plain-Language SHAP    │    │ Isolation Forest Path   │
    │     Rule Extraction     │    │  Feature Attributions   │    │    Deviation Profile    │
    ├─────────────────────────┤    ├─────────────────────────┤    ├─────────────────────────┤
    │ • Deterministic path    │    │ • Cooperative Shapley   │    │ • 100-tree depth stats  │
    │ • Split thresholds (<=) │    │   additive values       │    │ • Leaf-size correction  │
    │ • Leaf sample counts    │    │ • Baseline probability  │    │ • Harmonised threshold  │
    │ • Balanced proportions  │    │ • Directionality labels │    │ • Diagnostic ranking    │
    │ • Formal IF-THEN rule   │    │ • Non-causal disclosure │    │ • Descriptive narrative │
    └─────────────────────────┘    └─────────────────────────┘    └─────────────────────────┘
                 │                              │                              │
                 └──────────────────────────────┼──────────────────────────────┘
                                                │
                                                ▼
                            ┌───────────────────────────────────────┐
                            │      Unified Multi-Perspective        │
                            │        Explanation Payload            │
                            │     `explain_flow_comprehensive`      │
                            └───────────────────────────────────────┘
```

1. **Native Decision Tree Rule Extraction (`src.rule_extraction`):**  
   Traces the exact deterministic branch traversal taken by the champion Decision Tree classifier through its binary split hierarchy down to the terminating leaf node. It reveals the exact feature thresholds, boolean branching directions, leaf sample counts, and normalized class proportions.
2. **Plain-Language SHAP Explanations (`src.shap_explainability`):**  
   Computes exact interventional Shapley additive feature attributions ($\phi_i$) decomposing the prediction probability shift from the background expectation ($\phi_0 \approx 20\%$) to the model's final confidence ($f(x)$). Attributions are translated into structured, plain-language statements without making unverified causal claims.
3. **Isolation Forest Path-Deviation Profile (`src.anomaly_detection`):**  
   Traverses all 100 random isolation trees in the frozen Isolation Forest to compute the corrected path length $h_i(x) = e_i(x) + c(n_{\text{leaf}})$, normalized path ratio $R(x)$, anomaly score $A(x) = -\text{decision\_function}(x)$, and harmonised positive threshold $\tau_{\text{anom}} = +0.134832$, highlighting features most frequently encountered along isolation trajectories.

---

## 2. Function Entry Points and Input Requirements

### 2.1 Public Service Entry Points

| Service Component | Function Name | Module | Primary Parameters |
| :--- | :--- | :--- | :--- |
| **Unified 3-in-1** | `explain_flow_comprehensive` | `src.explainability_services` | `(x_input, dt_model, explainer, if_model, if_threshold, ...)` |
| **Rule Extraction** | `explain_decision_tree_rule` | `src.explainability_services` | `(x_input, dt_model, feature_names, class_names)` |
| **SHAP Explanation** | `explain_decision_tree_shap` | `src.explainability_services` | `(x_input, dt_model, explainer, top_k)` |
| **IF Profile** | `explain_isolation_forest_deviation` | `src.explainability_services` | `(x_input, if_model, threshold, top_k)` |
| **Serialization** | `to_serializable_dict` | `src.explainability_services` | `(data)` |

### 2.2 Input Requirements
- **Vector Dimension:** Exactly 76 statistical netflow features.
- **Allowed Formats:**
  - `pd.DataFrame` with shape `(1, 76)`. (If column names match `PRIMARY_FEATURE_COLUMNS`, columns are automatically reordered to guarantee model alignment).
  - `pd.Series` with length 76.
  - `np.ndarray` of shape `(1, 76)` or `(76,)` (contiguous `float64`).
  - Python `Sequence[float]` of length 76.
- **Data Quality:** Must not contain `NaN`, `None`, `+inf`, or `-inf`. (Upstream imputer `sanitize_infinities` must be called if handling raw input).
- **Batch Size:** Strictly $N=1$ (single-flow on-demand explanation). Bulk inference is handled separately by `predict_anomaly` and `model.predict`.

---

## 3. Output Structures and Field Descriptions

### 3.1 Decision Tree Rule Extraction Payload
```typescript
interface DecisionTreeRulePayload {
  predicted_class: string;                  // e.g. "Normal", "DDoS", "Port Scan"
  leaf_node_id: number;                     // Zero-indexed leaf node ID in tree_
  path_length: number;                      // Number of decision splits evaluated
  leaf_sample_count: number;                // Unweighted training sample count (n_node_samples)
  leaf_weighted_sample_count: number;       // Weighted training sample count (weighted_n_node_samples)
  leaf_class_proportions: Record<string, number>; // Normalized class proportions summing to 1.0
  leaf_weighted_probabilities: Record<string, number>; // Class probabilities at leaf
  leaf_unweighted_counts_available: boolean; // Always false for balanced tree_
  decision_path: Array<{
    step: number;                           // 1-indexed split sequence
    node_id: number;                        // Internal node ID
    feature_name: string;                   // Canonical feature name
    feature_index: number;                  // Index [0..75]
    threshold: number;                      // Model split threshold
    observed_value: number;                 // Flow's actual value
    operator: "<=" | ">";                   // Condition operator evaluated
    condition: string;                      // e.g. "Bwd Packet Length Std <= 12.5"
    description: string;                    // Formatted condition with observed value
    next_node_id: number;                   // Destination node index
  }>;
  rule_sequence: string[];                  // Human-readable step conditions
  if_then_rule: string;                     // Formal IF (cond1) AND (cond2) ... THEN Class = '...'
  plain_language_summary: string;           // Formatted summary narrative
}
```

### 3.2 Plain-Language SHAP Explanation Payload
```typescript
interface SHAPExplanationPayload {
  predicted_class: string;                  // Class explained
  predicted_class_index: number;            // Class index [0..4]
  predicted_probability: number;            // f(x), model output probability [0..1]
  base_value: number;                       // phi_0, baseline expectation (~0.20)
  explained_model_output: number;           // Alias for predicted_probability
  probability_delta: number;                // f(x) - phi_0
  additivity_holds: boolean;                // true if |f(x) - (phi_0 + sum(phi))| <= 1e-4
  additivity_error: number;                 // Absolute efficiency error (< 1e-7)
  top_contributing_features: Array<{
    rank: number;                           // Ranking [1..top_k]
    feature_name: string;                   // Feature name
    feature_index: number;                  // Feature index [0..75]
    observed_value: number;                 // Flow value
    shap_value: number;                     // Signed attribution (+ or -)
    absolute_shap: number;                  // |phi|
    direction: "towards_predicted_class" | "away_from_predicted_class" | "neutral";
    direction_label: string;                // e.g. "Pushes towards predicted class"
    sentence: string;                       // Plain-language sentence
  }>;
  top_positive_features: Array<any>;        // Filtered features with phi > 0
  top_negative_features: Array<any>;        // Filtered features with phi < 0
  plain_language_sentences: string[];       // Top sentences
  plain_language_narrative: string;         // Synthesized paragraph narrative
  non_causal_disclaimer: string;            // Standard non-causal notice
}
```

### 3.3 Isolation Forest Path-Deviation Payload
```typescript
interface IsolationForestPathPayload {
  anomaly_score: number;                    // A(x) = -decision_function(x), higher = more anomalous
  threshold: number;                        // +0.134832 (harmonised anomaly scale)
  anomaly_threshold: number;                // Explicit alias for threshold
  raw_decision_function: number;            // scikit-learn decision_function(x) (< 0 is outlier)
  raw_threshold: number;                    // -0.134832 (scikit-learn raw scale)
  is_anomaly: boolean;                      // true if anomaly_score >= threshold (dfunc <= raw_th)
  verdict: "ANOMALOUS" | "NORMAL";          // Classification verdict
  mean_path_length: number;                 // Mean corrected path length h(x) across 100 trees
  mean_raw_depth: number;                   // Mean raw split depth e(x) before leaf correction
  min_path_length: number;                  // Min tree path
  max_path_length: number;                  // Max tree path
  std_path_length: number;                  // Standard deviation of path lengths
  expected_path_length: number;             // c(256) = 10.24869
  normalized_path_ratio: number;            // R(x) = mean_h / c(256)
  isolation_depth_ratio: number;            // Alias for normalized_path_ratio
  standard_anomaly_score: number;           // s(x) = 2^(-R(x))
  total_estimators: number;                 // Always 100
  ranked_path_features: Array<{
    rank: number;                           // Rank by encounter frequency
    feature_name: string;                   // Canonical feature name
    feature_index: number;                  // Index [0..75]
    observed_value: number;                 // Flow value
    tree_encounter_count: number;           // Number of trees featuring this feature
    tree_encounter_frequency: number;       // Fraction [0..1] of trees
    total_split_count: number;              // Total split nodes encountered
    mean_split_depth: number;               // Average depth feature was tested
    min_split_depth: number;                // Shallowest depth
  }>;
  path_characteristics_summary: string;     // Narrative with score, threshold, comparison, features
  methodological_notice: string;            // Non-attribution diagnostic disclosure
}
```

### 3.4 Unified 3-in-1 Payload (`explain_flow_comprehensive`)
```typescript
interface ComprehensiveExplanationPayload {
  flow_validation: {
    feature_count: 76;
    status: "validated_clean";
  };
  summary: {
    predicted_class: string;                // e.g. "Normal"
    anomaly_verdict: "NORMAL" | "ANOMALOUS" | "N/A";
    feature_count: 76;
    services_active: {
      decision_tree_rules: boolean;
      shap_attributions: boolean;
      isolation_forest_profile: boolean;
    };
  };
  decision_tree_rule_extraction: DecisionTreeRulePayload;
  decision_tree_plain_language_shap: SHAPExplanationPayload | null;
  isolation_forest_path_deviation_profile: IsolationForestPathPayload | null;
}
```

---

## 4. Feature Schema Requirements

All three services strictly enforce the canonical 76 statistical netflow features established in Phase 1:

- **Strict Exclusion:** The following 8 columns and 1 duplicate are strictly excluded from inputs and explanations:
  `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`, `Label`, `Fwd Header Length.1`.
- **Order Alignment:** Features are mapped in the exact canonical order specified by `src.data_loader.PRIMARY_FEATURE_COLUMNS`.
- **Isolation Forest Tree Mapping:** Features in Isolation Forest estimators are mapped from tree-local indices through `estimators_features_` to guarantee canonical index alignment across all 100 trees.

---

## 5. Error Handling Conventions

| Error Scenario | Service Behavior | Raised Exception / Return Status |
| :--- | :--- | :--- |
| **Row Count $\ne 1$** | Rejected immediately | `ValueError: "Expected exactly 1 flow record, got N rows."` |
| **Feature Count $\ne 76$** | Rejected immediately | `ValueError: "Expected 76 features, got N columns."` |
| **Contains `NaN`** | Rejected immediately | `ValueError: "Input feature vector contains NaN values; imputation required."` |
| **Contains $\pm\infty$** | Rejected immediately | `ValueError: "Input feature vector contains infinite values; sanitization required."` |
| **Unfitted Model** | Rejected immediately | `ValueError: "Provided ... is not fitted."` |
| **Missing Model Key** | Dict without `"model"` | `KeyError: "Model dictionary missing required 'model' key."` |
| **Optional SHAP Failure** | Caught gracefully | Logged as warning; payload returns `{"status": "unavailable", "error": "..."}` |
| **Optional IF Failure** | Caught gracefully | Logged as warning; payload returns `{"status": "unavailable", "error": "..."}` |

---

## 6. Serialization Requirements

Streamlit sessions require pure-Python objects to display tables, cards, and JSON widgets without raising `TypeError: Object of type int64 is not JSON serializable`.

The utility `to_serializable_dict(data)` is provided in `src.explainability_services`:
```python
from src.explainability_services import to_serializable_dict

raw_explanation = explain_flow_comprehensive(flow_row, dt_model, explainer, if_model)
clean_payload = to_serializable_dict(raw_explanation)

# Guaranteed safe for:
import json
json_string = json.dumps(clean_payload)
st.json(clean_payload)
```
- Converts `np.integer` $\to$ Python `int`.
- Converts `np.floating` $\to$ Python `float` (preserving 64-bit float precision).
- Converts `np.bool_` $\to$ Python `bool`.
- Converts `np.ndarray` $\to$ Python `list`.
- Converts `pathlib.Path` $\to$ Python `str`.

---

## 7. Example Outputs (Empirically Measured on Test Partition)

### 7.1 Extreme Outlier Flow (Test Partition Row 266)
- **Decision Tree Rule:**
  ```
  IF (Bwd Packet Length Std <= 12.5) AND (Subflow Bwd Bytes <= 18) AND (Init_Win_bytes_forward <= 0) THEN Class = 'Normal'
  ```
- **SHAP Probability Decomposition:**
  ```
  Predicted Class: 'Normal' (Probability: 100.00%, Baseline: 20.02%, Net Shift: +79.98%)
  Top Positive Feature: 'Init_Win_bytes_forward' (observed: 0.0) -> +0.3120 attribution
  Additivity Error: 1.20e-08 (Efficiency holds: True)
  ```
- **Isolation Forest Path Profile:**
  ```
  Anomaly Score: +0.1759 (Calibrated Threshold: +0.1348, Comparison: +0.1759 >= +0.1348, Verdict: ANOMALOUS)
  Mean Corrected Path: 7.93 (Raw Depth: 7.62, c(256): 10.25, Normalized Ratio R(x): 0.77)
  Top Encountered Feature: 'Init_Win_bytes_forward' (in 87/100 trees, mean depth: 3.1)
  ```

### 7.2 Port Scan Attack Flow (Test Partition Row 34110)
- **Decision Tree Rule:**
  ```
  IF (Bwd Packet Length Std <= 12.5) AND (Subflow Bwd Bytes <= 18) AND (Init_Win_bytes_forward > 0) AND (Total Length of Fwd Packets <= 12) ... THEN Class = 'Port Scan'
  ```
- **SHAP Probability Decomposition:**
  ```
  Predicted Class: 'Port Scan' (Probability: 93.47%, Baseline: 19.99%, Net Shift: +73.48%)
  Top Positive Feature: 'Total Length of Fwd Packets' (observed: 0.0) -> +0.2845 attribution
  Additivity Error: 2.36e-08 (Efficiency holds: True)
  ```
- **Isolation Forest Path Profile:**
  ```
  Anomaly Score: -0.1289 (Calibrated Threshold: +0.1348, Comparison: -0.1289 < +0.1348, Verdict: NORMAL)
  ```

---

## 8. Guidance for Future Streamlit Integration (Phase 3)

When integrating these services into `dashboard/app.py` in Phase 3:

1. **Artifact Reuse:** Use the already cached artifacts from `dashboard.inference.load_all_dashboard_artifacts()`.
2. **On-Demand Execution:** Only call `explain_flow_comprehensive` when an analyst clicks "Explain Selected Flow" or selects a specific row from the alerts/traffic table.
3. **Execution Latency:**
   - Single-flow execution takes $\approx 32\text{ ms}$ total ($\approx 1.8\text{ ms}$ for Rules, $\approx 5.2\text{ ms}$ for SHAP, $\approx 32.6\text{ ms}$ for Isolation Forest).
   - Display a lightweight `st.spinner("Generating multi-perspective explanation...")`.
4. **UI Presentation Recommendations:**
   - **Tab 1: Decision Logic (Rules):** Display the formal IF-THEN rule in an `st.code()` block, with traversal steps in an interactive `st.dataframe()`.
   - **Tab 2: Feature Attribution (SHAP):** Display probability delta metrics (`base_value`, `predicted_probability`, `probability_delta`), followed by a horizontal bar chart of `top_contributing_features`.
   - **Tab 3: Anomaly Deviation (Isolation Forest):** Display metric cards for `anomaly_score`, `threshold`, and `verdict`, followed by the `path_characteristics_summary` and diagnostic tree encounter table.
5. **Session State:** Store `st.session_state["selected_flow_explanation"] = to_serializable_dict(payload)` so changing tabs does not recompute SHAP or tree traversals.

---

## 9. Known Limitations

1. **Balanced Class Proportions:** Decision Tree leaf class distributions represent normalized balanced weights summing to 1.0, not raw unweighted sample counts per class.
2. **Diagnostic vs Causal:** SHAP attributions and Isolation Forest encounter frequencies reflect statistical split boundary contributions within trained trees. They do not prove physical causality or attack intent.
3. **Single-Flow Optimization:** Services are optimized for single-flow on-demand inspection ($N=1$) and do not perform batch-vectorized matrix explanations.
