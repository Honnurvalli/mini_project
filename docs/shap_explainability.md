# SHAP Explainability Architecture & Methodology

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Implementation Modules:** [`src/shap_explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/shap_explainability.py), [`dashboard/explainability.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/explainability.py)  
**Target Classifier:** Champion CART Decision Tree (`DecisionTreeClassifier`, `max_depth=20`, `class_weight='balanced'`)  
**Input Dimension:** 76 statistical netflow features (all 7 metadata fields strictly excluded)  
**Target Classes:** 5 Supervised Categories (`Normal`, `Port Scan`, `DDoS`, `Brute Force`, `Botnet`)  
**Audit Status:** Mathematically Verified within Numerical Tolerance ($1.0 \times 10^{-4}$)  
**Date:** November 2026  

---

## 1. What SHAP Explains in this Project

SHAP (SHapley Additive exPlanations) is a game-theoretic framework that explains individual model predictions by computing the fair marginal contribution of each input feature. In the XAI-NIDS architecture:

1. **Game Analogy:** A network flow classification is modeled as a cooperative game where each of the 76 statistical netflow features acts as a "player" cooperating to determine the model's output.
2. **Prediction Space:** Explanations operate directly in predicted class probability space ($P(Y = c \mid X)$). For each class $c \in \{0, \dots, 4\}$, SHAP attributes an additive credit or penalty $\phi_{i, j, c}$ to each feature $j$.
3. **Efficiency / Additivity Axiom:** For every flow instance $i$ and class $c$, the sum of feature attributions plus the background expected value equals the model's exact predicted probability:
   $$\sum_{j=1}^{76} \phi_{i, j, c} + E[P(Y = c \mid X_{\text{background}})] = P(Y = c \mid X_i)$$

> [!IMPORTANT]
> **Explainer Scope Boundary:**  
> SHAP explainability is coupled exclusively to **Engine 1 (the Champion CART Decision Tree)**. It explains supervised class probabilities. SHAP does **not** generate or explain Isolation Forest anomaly scores; the Isolation Forest operates independently using average path lengths across random isolation trees.

---

## 2. Why TreeExplainer is Appropriate for the Champion Decision Tree

The champion classifier is a CART Decision Tree. TreeExplainer provides critical theoretical and computational advantages over model-agnostic alternatives (such as Kernel SHAP or LIME):

1. **Exact Polynomial-Time Evaluation:** While Kernel SHAP requires combinatorial sampling perturbations ($O(2^{|F|})$), TreeExplainer evaluates exact conditional expectations in polynomial time:
   $$O(T \cdot L \cdot D^2)$$
   where $T$ is the number of trees ($T = 1$ for a single Decision Tree), $L$ is the number of leaves, and $D$ is the tree depth ($D = 20$). Computation executes in mere milliseconds per flow instance.
2. **Deterministic Additivity (Zero Sampling Variance):** Kernel SHAP suffers from stochastic approximation variance. TreeExplainer computes Shapley values directly from the decision tree structure, ensuring that additivity holds strictly within numerical tolerance.
3. **Interventional Perturbation with Masking:** By configuring TreeExplainer with `feature_perturbation='interventional'` using an empirical background dataset, the explainer breaks dependencies between correlated features, grounding attributions in true network baseline distributions.

---

## 3. Stratified Sampling Architecture

To compute baseline expectations and evaluate feature attributions without partition leakage, two representative datasets were sampled:

### 3.1 Background Reference Sample (200 Records from Training Data)
- **Role:** Anchors the baseline expected value ($E[f(X)]$) of network behavior.
- **Partition Isolation:** Drawn **strictly from the training partition** (`train_features.parquet` and `train_labels.parquet`). Neither validation nor test flows were touched.
- **Stratified Composition:** To prevent baseline probabilities from being dominated by the 88.2% normal majority class, the 200 background rows were stratified equally across all five supervised classes:
  - 40 records: `Normal`
  - 40 records: `Port Scan`
  - 40 records: `DDoS`
  - 40 records: `Brute Force`
  - 40 records: `Botnet`
- **Reproducibility:** Seeded with fixed `random_state=42` and serialized to `models/shap_explainer.joblib`.

### 3.2 Evaluation Sample (500 Records from Validation Data)
- **Role:** Generates global feature importance rankings and verifies the efficiency axiom.
- **Partition Isolation:** Drawn **strictly from the validation partition** (`val_features.parquet` and `val_labels.parquet`). The test partition was kept completely untouched.
- **Stratified Composition:** Exactly 100 validation records per class:
  - 100 records: `Normal`
  - 100 records: `Port Scan`
  - 100 records: `DDoS`
  - 100 records: `Brute Force`
  - 100 records: `Botnet`
- **Feature Hygiene:** All 500 rows contain exactly the approved 76 statistical features in `float32`. Metadata columns (IPs, ports, timestamps) are completely excluded.

---

## 4. Mathematical Verification of the Additivity Axiom

The efficiency (additivity) axiom was audited across all 500 evaluation instances and all 5 classes using the reconstruction error metric:

$$\epsilon_{i, c} = \left| \left( \sum_{j=1}^{76} \phi_{i, j, c} + E[P(c)] \right) - P(Y = c \mid X_i) \right|$$

Table 4.1 presents the verified audit results recorded in `results/shap/shap_execution_audit.json`:

| Verification Metric | Empirical Value | Numerical Tolerance | Verification Status |
| :--- | :---: | :---: | :--- |
| **Maximum Absolute Error ($\max \epsilon$)** | **$1.4567 \times 10^{-7}$** | $1.0 \times 10^{-4}$ | **PASSED (Within Tolerance)** |
| **Mean Absolute Error ($\bar{\epsilon}$)** | **$1.8510 \times 10^{-8}$** | $1.0 \times 10^{-4}$ | **PASSED (Within Tolerance)** |
| **Evaluated Flow Instances** | 500 flows (100 per class) | Complete Sample | **All 500 Samples Satisfied Tolerance** |
| **Additivity Axiom Holds** | **True** | Boolean Check | **Zero Axiomatic Violations** |

**Table 4.1:** Additivity Axiom Verification Audit Across 500 Validation Flows.

The maximum observed discrepancy ($1.46 \times 10^{-7}$) and mean error ($1.85 \times 10^{-8}$) fall three orders of magnitude below the specified $1.0 \times 10^{-4}$ numerical tolerance threshold, confirming that all 500 stratified validation instances satisfy the efficiency axiom within numerical tolerance.

---

## 5. Multiclass Feature Attribution Interpretation

For each evaluated flow vector $X_i$, SHAP outputs a matrix $\Phi_i \in \mathbb{R}^{76 \times 5}$:

$$\Phi_i = \begin{bmatrix} \phi_{i, 1, \text{Normal}} & \phi_{i, 1, \text{Port Scan}} & \dots & \phi_{i, 1, \text{Botnet}} \\ \vdots & \vdots & \ddots & \vdots \\ \phi_{i, 76, \text{Normal}} & \phi_{i, 76, \text{Port Scan}} & \dots & \phi_{i, 76, \text{Botnet}} \end{bmatrix}$$

### Directionality of Attributions
- **Positive SHAP Value ($\phi_{i, j, c} > 0$):** Indicates that feature $j$ with observed value $x_{i, j}$ shifted the prediction **towards** class $c$, increasing $P(Y = c \mid X_i)$ relative to the background expectation.
- **Negative SHAP Value ($\phi_{i, j, c} < 0$):** Indicates that feature $j$ with observed value $x_{i, j}$ shifted the prediction **away** from class $c$, decreasing $P(Y = c \mid X_i)$ relative to the background expectation.

### Top 10 Global Features Learned by Champion Decision Tree

Global feature importance is calculated as the mean absolute Shapley value across all $N = 500$ evaluation instances and $C = 5$ classes:

| Rank | Feature Name | Mean Absolute SHAP ($\bar{|\phi|}$) | Relative Importance | Protocol & Cyber Significance |
| :---: | :--- | :---: | :---: | :--- |
| **1** | `min_seg_size_forward` | 0.080308 | **15.64%** | Minimum forward TCP header size; captures scan probes and anomalous options. |
| **2** | `Bwd Packet Length Min` | 0.041348 | **8.05%** | Minimum server response packet length; separates empty ACKs from data replies. |
| **3** | `Init_Win_bytes_forward` | 0.037656 | **7.33%** | Initial TCP window advertisement (client OS/tool fingerprint). |
| **4** | `Total Length of Bwd Packets`| 0.033656 | **6.55%** | Cumulative server outbound data payload volume. |
| **5** | `Fwd Packets/s` | 0.029534 | **5.75%** | Client transmission frequency; separates DoS/PortScan from browsing. |
| **6** | `Init_Win_bytes_backward`| 0.029531 | **5.75%** | Server TCP window scale advertisement under stress. |
| **7** | `Flow Bytes/s` | 0.026938 | **5.24%** | Aggregate bandwidth throughput rate across the flow duration. |
| **8** | `ACK Flag Count` | 0.024171 | **4.71%** | Total TCP ACK packets; characterizes completed handshakes vs. scan probes. |
| **9** | `Total Length of Fwd Packets`| 0.022440 | **4.37%** | Cumulative client payload volume; identifies request flood sizes. |
| **10**| `Fwd Packet Length Max` | 0.021714 | **4.23%** | Maximum client packet size; identifies buffer probe packets. |

---

## 6. Streamlit SOC Dashboard Integration (`dashboard/explainability.py`)

The explainability module is fully integrated into the interactive SOC dashboard:

1. **Interactive Flow Selection:** Analysts select any individual flow from a dropdown selector, populated from preloaded sample flows or newly uploaded CSV batches.
2. **Local Probability Decomposition:** Computes on-demand Shapley values, rendering the predicted class probability ($P$), expected background base value ($E[P]$), and probability delta ($\Delta P$).
3. **Dynamic Attribution Visualizations:**
   - **Plotly Waterfall Plot:** Sequentially visualizes how individual feature measurements shift the predicted probability from the base value to the final prediction.
   - **Horizontal Attribution Bar Chart:** Displays positive (pushing toward alert) and negative (mitigating) feature contributions.
4. **Top Contributing Feature Breakdown:** Presents an interactive data table detailing the top 5 positive and negative features, their observed raw values, their numerical SHAP values, and protocol-level cyber interpretations.
5. **Plain-Language Explanatory Narrative:** An automated template engine translates numerical Shapley values into a coherent, non-causal natural-language briefing tailored for SOC incident responders.
6. **Global Feature Importance Views:** Renders precomputed global beeswarm summary plots and mean $|SHAP|$ bar charts across all five classes.

---

## 7. Dedicated Automated Test Coverage (15 Tests)

The SHAP explainability subsystem is validated by **15 dedicated automated tests** across two pytest suites:

### Suite 1: `tests/test_shap_explainability.py` (6 Tests)
- `test_load_champion_model_validation`: Asserts champion Decision Tree model validation and attribute extraction.
- `test_synthetic_tree_explainer_and_additivity`: Verifies exact additivity on synthetic tree models within tolerance.
- `test_multiclass_shap_normalization_shapes`: Asserts attribution matrix dimensions ($\mathbb{R}^{N \times 76 \times 5}$).
- `test_global_and_per_class_importance_calculation`: Verifies mean absolute SHAP formulas and ranking orders.
- `test_local_explanation_structure`: Asserts dictionary schema and key presence for local explanation objects.
- `test_reproducible_stratified_sampling_synthetic`: Tests fixed-seed stratified background sampling.

### Suite 2: `tests/test_dashboard_explainability.py` (9 Tests)
- `test_feature_descriptions_completeness`: Asserts that all 76 features have human-readable cyber descriptions.
- `test_load_global_shap_reports_success`: Verifies loading of precomputed global and class-wise CSV reports.
- `test_missing_shap_reports_handling`: Asserts graceful fallback when report files are missing.
- `test_explain_single_flow_shapes_and_dimensions`: Validates single-flow inference and output array shapes.
- `test_base_value_and_additivity_consistency`: Validates that single-flow additivity holds within tolerance.
- `test_positive_and_negative_contribution_sorting`: Tests separation and sorting of positive vs. negative features.
- `test_metadata_and_labels_exclusion_single_flow`: Asserts that metadata and labels are stripped before explanation.
- `test_render_local_attribution_figure`: Tests Plotly figure generation and bar layout.
- `test_dashboard_explanatory_narrative_generation`: Validates human-readable narrative generation.

---

## 8. Critical Limitations and Operational Boundaries

1. **Non-Causal Mathematical Attribution:**  
   SHAP values quantify **how the trained decision tree responds to statistical inputs**. They describe paths through tree splits; they do **not** prove physical causality or guarantee that a flow is malicious in the real world.
2. **Netflow Aggregation vs. Payload Inspection:**  
   Because features are statistical netflow aggregates, SHAP cannot explain Layer-7 payload contents (such as SQL injection syntax, cross-site scripting tags, or TLS certificate chains).
3. **Explainer Boundary:**  
   SHAP explains the supervised Decision Tree only. It does not evaluate Isolation Forest anomaly decisions.
4. **Reference Sample Dependency:**  
   Attributions are computed relative to the 200-sample balanced background reference. Shifting the reference distribution shifts baseline values, though relative feature rankings remain stable.
