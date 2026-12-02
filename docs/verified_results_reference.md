# Canonical Empirical Results Reference

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Document Purpose:** Single source of truth for all verified empirical metrics, evaluation datasets, and architectural parameters.  
**Audit Status:** Reconciled and Verified against JSON/CSV Evaluation Artifacts (Phase 8.2)  
**Date:** November 2026  

---

## 1. Evaluation Dataset Partitions and Scope

All models were evaluated on the Canadian Institute for Cybersecurity **CICIDS2017** benchmark dataset. Following data cleaning and removal of empty padding rows, the full dataset contains **2,830,743 valid network flow records** across 8 capture files collected over 5 calendar days.

```
Total Valid Dataset: 2,830,743 flows (100%)
├── Dataset A (5 Modeled Classes): 2,575,855 flows (90.9957%)
│   ├── Training Partition (70%): 1,803,098 flows
│   ├── Validation Partition (15%): 386,378 flows
│   └── Test Partition (15%, Untouched): 386,379 flows
└── Dataset C (9 Held-Out Unmodeled Attack Families): 254,888 flows (9.0043%)
    └── Strictly reserved for held-out novelty/anomaly detection evaluation
```

### Partition Sizing and Target Distributions

| Class Label | Total Valid Flows | Train (70%) | Validation (15%) | Test (15%) | Source File / Capture Window |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Normal** | 2,273,097 | 1,591,167 | 340,965 | 340,965 | All 5 days (Mon–Fri) |
| **Port Scan** | 158,930 | 111,251 | 23,839 | 23,840 | Friday Afternoon |
| **DDoS** | 128,027 | 89,619 | 19,204 | 19,204 | Friday Afternoon |
| **Brute Force** | 13,835 | 9,685 | 2,075 | 2,075 | Tuesday (`FTP-Patator`, `SSH-Patator`) |
| **Botnet** | 1,966 | 1,376 | 295 | 295 | Friday Morning (`ARES` botnet) |
| **Total Modeled (Dataset A)** | **2,575,855** | **1,803,098** | **386,378** | **386,379** | Stratified 70/15/15 Split |

- **Primary Feature Dimension:** Exactly **76 statistical netflow features**.
- **Metadata Protection Policy:** 7 metadata attributes (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`) and ground truth labels are **strictly isolated from model training and inference**. Excluding metadata prevents environmental identifiers from directly serving as model features, significantly reducing the risk of metadata-based shortcut learning (such as memorizing specific IP addresses). However, input exclusion alone does not eliminate every possible source of data leakage or shortcut behavior, such as cross-split duplicate feature vectors inherent in automated traffic captures.
- **Untouched Test Partition vs. Independent Generalization:** The test partition ($N = 386,379$ flows) was held out untouched during training and imputer fitting. However, as documented in our empirical leakage audit (`results/experiments/cross_split_duplicate_leakage_audit.md`), random row-level splitting of automated network testbed captures results in shared feature vectors (23.06% of test records have identical feature twins in the training partition due to microsecond flow bursts) and overlapping Flow IDs. These findings reflect the inherent structural characteristics of the CICIDS2017 benchmark, distinguishing an untouched test partition from a fully independent external evaluation and constraining out-of-distribution generalization claims without invalidating the reported benchmark results.

*Source Evidence:* `docs/preprocessing_plan.md`, `results/reports/model_evaluation_metrics.json`, `results/experiments/cross_split_duplicate_leakage_audit.md`.

---

## 2. Supervised Classification Benchmarks

Two supervised classifiers were trained on the full 1.80M training partition using `class_weight='balanced'` and evaluated across both the Validation ($N=386,378$) and Test ($N=386,379$) partitions:

1. **Decision Tree (Champion):** `DecisionTreeClassifier(max_depth=20, class_weight='balanced', random_state=42)`
2. **Random Forest (Benchmark):** `RandomForestClassifier(n_estimators=30, max_depth=15, class_weight='balanced', random_state=42)`

### Overall Model Performance Comparison

| Metric | Decision Tree (Validation) | Decision Tree (Test) | Random Forest (Validation) | Random Forest (Test) | Discrepancy Reconciliation Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Total Samples ($N$)** | 386,378 | 386,379 | 386,378 | 386,379 | Exact stratified 15% partitions |
| **Accuracy** | **0.998789 (99.88%)** | **0.998649 (99.86%)** | 0.989531 (98.95%) | 0.989037 (98.90%) | Full precision preserved |
| **Macro Precision** | **0.917740 (91.77%)** | **0.912421 (91.24%)** | 0.775940 (77.59%) | 0.775884 (77.59%) | RF lower due to Botnet false alarms |
| **Macro Recall** | **0.987185 (98.72%)** | **0.986791 (98.68%)** | 0.997086 (99.71%) | 0.993301 (99.33%) | Both models maintain > 98% recall |
| **Macro F1-Score** | **0.947124 (94.71%)** | **0.943336 (94.33%)** | 0.806331 (80.63%) | 0.805042 (80.50%) | **Resolved:** 94.71% / 80.63% are Validation; 94.33% / 80.50% are Test |
| **Weighted Precision** | **0.998925 (99.89%)** | **0.998810 (99.88%)** | 0.997754 (99.78%) | 0.997677 (99.77%) | High across all models |
| **Weighted Recall** | **0.998789 (99.88%)** | **0.998649 (99.86%)** | 0.989531 (98.95%) | 0.989037 (98.90%) | Tracks overall accuracy |
| **Weighted F1-Score** | **0.998832 (0.9988)** | **0.998701 (0.9987)** | 0.993259 (0.9933) | 0.992976 (0.9930) | DT exceeds RF by ~0.0056 |
| **Normal False Positive Rate** | **0.001290 (0.13%)** | **0.001417 (0.14%)** | 0.011828 (1.18%) | 0.012339 (1.23%) | **DT has ~10x fewer false alarms** |
| **Normal False Alarm Count** | **440** / 340,965 | **483** / 340,965 | 4,033 / 340,965 | 4,207 / 340,965 | Verified against confusion matrices |
| **Prediction Latency (batch)**| **0.0801 s** | **0.0794 s** | 1.3519 s | 1.3540 s | DT is ~17x faster than RF |
| **Throughput (offline batch)** | **4,823,850 fps** | **4,863,616 fps** | 285,813 fps | 285,362 fps | Memory-cached NumPy array evaluation |

*Source Evidence:* `results/reports/model_evaluation_metrics.json` (lines 6–191 for Decision Tree; lines 193–380 for Random Forest).

---

## 3. Class-Wise Metrics & Conflict Resolution

### Reconciled Metrics on the Untouched Test Partition ($N = 386,379$)

| Class | Support | DT Precision | DT Recall | DT F1-Score | RF Precision | RF Recall | RF F1-Score | Performance Delta (DT - RF F1) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal** | 340,965 | 99.9891% | 99.8583% | **0.999237** | 99.9920% | 98.7661% | 0.993753 | +0.55% |
| **Port Scan** | 23,840 | 99.2876% | 99.9748% | **0.996301** | 99.2877% | 99.9790% | 0.996322 | -0.00% |
| **DDoS** | 19,204 | 99.8907% | 99.9531% | **0.999219** | 99.7972% | 99.9375% | 0.998673 | +0.05% |
| **Brute Force** | 2,075 | 94.0882% | 99.7108% | **0.968180** | 81.2574% | 99.6627% | 0.895238 | +7.29% |
| **Botnet** | 295 | 62.9545% | 93.8983% | **0.753741** | 7.6076% | 98.3051% | 0.141222 | **+61.25%** |

### Reconciliation of Reported Discrepancies

1. **Decision Tree Test Macro F1 (94.33% vs 94.71%):**
   - **Validation Split Macro F1:** `0.9471236286828155` (**94.71%**)
   - **Test Split Macro F1:** `0.943335571531448` (**94.33%**)
   - *Resolution:* Both values are exact and correct for their respective partitions. The project report will report 94.71% on Validation and 94.33% on Test.

2. **Random Forest Test Macro F1 (80.50% vs 80.63%):**
   - **Validation Split Macro F1:** `0.8063314069046156` (**80.63%**)
   - **Test Split Macro F1:** `0.8050415746710045` (**80.50%**)
   - *Resolution:* 80.63% is the Validation metric; 80.50% is the Test metric.

3. **Random Forest Botnet Precision (7.61% vs 8.09%):**
   - **Validation Split Botnet Precision:** `0.08086622807017543` (**8.09%**)
   - **Test Split Botnet Precision:** `0.07607555089192025` (**7.61%**)
   - *Resolution:* 8.09% was measured on Validation; 7.61% was measured on Test.

4. **Random Forest Botnet F1-Score (14.12% vs 14.96%):**
   - **Validation Split Botnet F1:** `0.1496322597007355` (**14.96%**)
   - **Test Split Botnet F1:** `0.14122230338446554` (**14.12%**)
   - *Resolution:* 14.96% belongs to the Validation split; 14.12% belongs to the Test split.

*Source Evidence:* `results/reports/model_evaluation_metrics.json` (Validation lines 193–286; Test lines 287–380).

---

## 4. Confusion Matrix Analysis

### Champion Decision Tree — Test Partition ($N = 386,379$)

```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total (Actual)
Actual Normal              340,482                  171               21                    128                163          340,965
Actual PortScan                  4               23,834                0                      2                  0           23,840
Actual DDoS                      9                    0           19,195                      0                  0           19,204
Actual BruteForce                6                    0                0                  2,069                  0            2,075
Actual Botnet                   18                    0                0                      0                277              295
Total (Predicted)          340,519               24,005           19,216                  2,199                440          386,379
```

- **True Positives (Correct Attacks):** $23,834 + 19,195 + 2,069 + 277 = 45,375$ out of $45,414$ actual attack flows (**99.91% attack recall**).
- **False Negatives (Missed Attacks):** $4 + 9 + 6 + 18 = 37$ attack flows misclassified as Normal (**0.081% miss rate**).
- **False Positives (Benign Alarms):** $171 + 21 + 128 + 163 = 483$ Normal flows misclassified as attacks (**0.1417% benign FPR**).
- **Botnet Precision Derivation:** $277 / (163 + 277) = 277 / 440 = 0.629545$ (**62.95%**).

*Source Evidence:* `results/reports/confusion_matrix_selected_test.csv`.

### Random Forest — Test Partition ($N = 386,379$)

```
                  Predicted Normal   Predicted PortScan   Predicted DDoS   Predicted BruteForce   Predicted Botnet   Total (Actual)
Actual Normal              336,758                  171               39                    476              3,521          340,965
Actual PortScan                  4               23,835                0                      1                  0           23,840
Actual DDoS                     11                    0           19,192                      0                  1           19,204
Actual BruteForce                7                    0                0                  2,068                  0            2,075
Actual Botnet                    5                    0                0                      0                290              295
Total (Predicted)          336,785               24,006           19,231                  2,545              3,812          386,379
```

- **True Positives (Correct Attacks):** $23,835 + 19,192 + 2,068 + 290 = 45,385$ out of $45,414$ actual attack flows (**99.94% attack recall**).
- **False Negatives (Missed Attacks):** $4 + 11 + 7 + 5 = 27$ attack flows misclassified as Normal (**0.059% miss rate**).
- **False Positives (Benign Alarms):** $171 + 39 + 476 + 3,521 = 4,207$ Normal flows misclassified as attacks (**1.2338% benign FPR**).
- **Botnet False Positives:** **3,522 flows** incorrectly classified as Botnet (3,521 Normal flows + 1 DDoS flow).
- **Botnet Precision Derivation:** $290 / (3,522 + 290) = 290 / 3,812 = 0.07607555$ (**7.61%**).
- **Root Cause of RF Botnet Failure:** Random Forest severely over-predicts the rare Botnet class ($13\times$ inflation), generating **3,522 false positives** (3,521 benign + 1 DDoS) compared to only **163 false positives** (all benign) for the Decision Tree.
- **Empirical Rationale for DT Selection:** Despite being an ensemble, Random Forest over-predicts Botnet to an extent that cripples SOC operations with 3,522 false alarms, yielding an unacceptable Botnet precision of only 7.61% and F1 of 14.12%, whereas the Decision Tree achieves 62.95% precision and 75.37% F1.

*Source Evidence:* `results/reports/model_evaluation_metrics.json` (lines 332–372).

---

## 5. Unsupervised Anomaly Detection Benchmarks

The anomaly detection engine uses an **Isolation Forest** trained strictly on normal traffic to detect zero-day deviations without attack signatures:

- **Model Specification:** `IsolationForest(n_estimators=100, max_samples=256, contamination='auto', random_state=42)`
- **Training Population:** 100,000 normal flows stratified across all 5 collection days (Monday: 23,344; Tuesday: 19,020; Wednesday: 19,359; Thursday: 20,065; Friday: 18,212).
- **Calibrated Decision Threshold:** **`-0.13483178615570068`** ($\approx \mathbf{-0.134832}$), locked at the 1.0% percentile of benign validation scores.

### Stratum A: Normal Test Set False Alarm Verification ($N = 340,965$)

| Evaluation Metric | Exact Value | Operational Meaning |
| :--- | :---: | :--- |
| **Total Untouched Normal Records** | 340,965 | Test partition benign traffic |
| **True Negatives (Inliers)** | 337,727 | Successfully recognized as normal baseline ($Score > -0.134832$) |
| **False Positives (Outliers / Alarms)** | 3,238 | Flagged as anomalous ($Score \le -0.134832$) |
| **Empirical False Positive Rate (FPR)** | **0.009497 (0.95%)** | **Strictly respects the 1.0% operational false alarm budget** |
| **Evaluation Latency / Throughput** | 2.764 s / 123,352 fps | Memory-cached scoring throughput |

*Source Evidence:* `results/reports/isolation_forest_metrics.json` (lines 64–88).

---

## 6. Held-Out Attack-Family Novelty Detection (Dataset C)

Dataset C consists of **254,888 flow records** across 9 attack families that were **completely excluded from supervised training**. This evaluates the Isolation Forest's ability to detect unmodeled attacks through statistical deviations alone:

### Breakdown by Attack Family

| Attack Family | Total Held-Out Records | Flagged as Anomalous | Detection Rate (Exact) | Detection Rate (%) | Volumetric & Structural Behavior |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Heartbleed** | 11 | 11 | 1.000000 | **100.00%** | Massive payload size anomaly (exploits OpenSSL buffer over-read) |
| **Infiltration** | 36 | 10 | 0.277778 | **27.78%** | Port scan and breakout traffic produces timing outliers |
| **DoS Hulk** | 231,073 | 56,024 | 0.242452 | **24.25%** | High-volume HTTP request flood shifts inter-arrival timing |
| **DoS slowloris** | 5,796 | 1,191 | 0.205487 | **20.55%** | Persistent partial HTTP headers hold connections open |
| **DoS Slowhttptest** | 5,499 | 1,060 | 0.192762 | **19.28%** | Slow HTTP body transmissions create duration anomalies |
| **DoS GoldenEye** | 10,293 | 10 | 0.000972 | **0.10%** | Randomized headers blend into normal HTTP packet distributions |
| **Web Attack – Brute Force** | 1,507 | 0 | 0.000000 | **0.00%** | Single low-rate HTTP POST requests; volumetric inliers |
| **Web Attack – XSS** | 652 | 0 | 0.000000 | **0.00%** | Standard HTTP GET requests; payload anomaly invisible in netflow |
| **Web Attack – Sql Injection**| 21 | 0 | 0.000000 | **0.00%** | Single HTTP requests indistinguishable from normal browsing |
| **Total Dataset C** | **254,888** | **58,306** | **0.228751** | **22.88%** | **Overall unmodeled novelty detection rate** |

### Critical Academic Framing & Evaluation Semantics
- **Attack-Only Benchmark Semantics:** Dataset C consists exclusively of unmodeled attack records ($N = 254,888$). Its detection rate measures the proportion of attack flows flagged as statistical outliers by the unsupervised Isolation Forest. It must **never** be conflated with classification accuracy, precision, recall, or F1 scores (which require both positive and negative evaluation populations).
- **Correct Terminology:** This must strictly be reported as **"held-out attack-family novelty detection rate"**.
- **Prohibited Claim:** Do **NOT** claim that Dataset C represents "real-world zero-day detection". These flows are historical captures from CICIDS2017 generated under controlled testbed conditions.
- **Application-Layer Limitation:** The **0.00% detection rate** on Web Attacks demonstrates a fundamental boundary of flow-level statistical NIDS: attacks that operate purely at Layer 7 (payload strings) without altering packet sizes or inter-arrival rates are invisible to netflow statistics.

### Reconciliation of Calibration Protocols (58,306 vs. 58,566 Detections)

The minor 260-flow difference documented between evaluation reports is completely reconciled by threshold calibration protocols:

| Dimension | Protocol A: Full-Validation Operational Baseline (Canonical) | Protocol B: Split-Validation Research Benchmark (Sensitivity) |
| :--- | :--- | :--- |
| **Calibration Population** | Entire validation normal partition ($N = 340,965$) | Stratified 50% calibration subset $\mathcal{V}_{\text{cal\_normal}}$ ($N = 170,482$) |
| **Out-of-Sample FPR Eval**| Untouched test normal partition ($N = 340,965$) | Stratified 50% evaluation subset $\mathcal{V}_{\text{eval\_normal}}$ ($N = 170,483$) |
| **Calibrated Threshold $\tau_{\text{raw}}$** | **`-0.13483178615570068`** (Harmonised: `+0.134832`) | **`-0.13431595265865326`** (Harmonised: `+0.134316`) |
| **Dataset C Detections** | **58,306 / 254,888 flows (22.8751% $\approx$ 22.88%)** | **58,566 / 254,888 flows (22.9772% $\approx$ 22.98%)** |
| **Primary Artifact Location** | `models/isolation_forest.joblib`, `dashboard/inference.py`, `results/reports/isolation_forest_metrics.json` | `results/experiments/baseline_validation_reference.json`, `h9_heldout_evaluation.json` |
| **Role in Project** | **Primary Canonical Metric:** Serialized in model artifact and operationalized in Streamlit dashboard. | **Comparative Sensitivity Benchmark:** Established during Stage 2 model selection funnel. |

**Mathematical Boundary Trace:**  
Exactly 260 flows in Dataset C possess anomaly scores falling within the narrow interval $[+0.13431595, +0.13483179)$:
- `DoS Hulk`: +240 flows ($56,024 \to 56,264$)
- `DoS Slowhttptest`: +19 flows ($1,060 \to 1,079$)
- `DoS GoldenEye`: +1 flow ($10 \to 11$)
- Remaining 6 categories: 0 flow change ($\sum \Delta = 260$ flows).

*Source Evidence:* `results/reports/isolation_forest_metrics.json` (lines 89–270), `results/reports/isolation_forest_heldout_breakdown.csv`, `results/experiments/baseline_if_discrepancy_reconciliation.md`.

---

## 7. Cooperative SHAP Explainability Verification

SHAP explainability connects game theory to network flow classification. It explains the decision boundaries of the Champion Decision Tree:

- **Explainer Engine:** Exact `shap.TreeExplainer`
- **Perturbation Mode:** `interventional` (using an empirical background reference)
- **Output Space:** Direct class probability space ($P(Y = c \mid X)$)
- **Background Reference Sample:** **200 records** drawn strictly from the Training partition (stratified equally: 40 flows per class across all 5 classes).
- **Validation Evaluation Sample:** **500 records** drawn strictly from the Validation partition (100 flows per class across all 5 classes).

### Mathematical Additivity Axiom Verification

$$\sum_{j=1}^{76} \phi_{i, j, c} + E[P(c)] = P(Y = c \mid X_i)$$

| Verification Metric | Value | Threshold / Tolerance | Verification Status |
| :--- | :---: | :---: | :---: |
| **Maximum Absolute Error** | **$1.4567 \times 10^{-7}$** | $1.0 \times 10^{-4}$ | **PASSED (Lossless Additivity)** |
| **Mean Absolute Error** | **$1.8510 \times 10^{-8}$** | $1.0 \times 10^{-4}$ | **PASSED** |
| **Additivity Axiom Holds** | **True** | Boolean | **Lossless probability decomposition verified** |

### Top 10 Global Features Learned by Champion Decision Tree

| Rank | Feature Name | Mean Absolute SHAP ($\bar{|\phi|}$) | Relative Impact (%) | Technical & Protocol Meaning |
| :---: | :--- | :---: | :---: | :--- |
| **1** | `min_seg_size_forward` | 0.080308 | 15.64% | Forward TCP minimum header size; identifies anomalous options |
| **2** | `Bwd Packet Length Min` | 0.041348 | 8.05% | Server response minimum size; separates empty ACKs from data |
| **3** | `Init_Win_bytes_forward`| 0.037656 | 7.33% | Initial TCP window advertisement (client OS/tool fingerprint) |
| **4** | `Total Length of Bwd Packets`| 0.033656 | 6.55% | Cumulative server outbound data payload volume |
| **5** | `Fwd Packets/s` | 0.029534 | 5.75% | Transmission frequency; separates DoS/PortScan from browsing |
| **6** | `Init_Win_bytes_backward`| 0.029531 | 5.75% | Server initial TCP window scale advertisement |
| **7** | `Flow Bytes/s` | 0.026938 | 5.24% | Aggregate bandwidth throughput rate |
| **8** | `ACK Flag Count` | 0.024171 | 4.71% | Frequency of TCP ACK flags; identifies scan/handshake dynamics |
| **9** | `Total Length of Fwd Packets`| 0.022440 | 4.37% | Client outbound payload volume |
| **10**| `Fwd Packet Length Max` | 0.021714 | 4.23% | Maximum client packet size; identifies buffer probes |

*Source Evidence:* `results/shap/shap_execution_audit.json`, `results/shap/global_feature_importance.csv`.

---

## 8. Technical Clarifications and Operational Boundaries

To ensure strict academic and engineering accuracy, the project documentation adheres to these technical principles:

1. **Role of SHAP:** SHAP is a **post-hoc explainability framework**, not an independent intrusion detection engine. It decomposes the probability outputs of the Decision Tree; it does not output standalone detection alerts.
2. **Operational Dashboard Modules vs ML Models:** Continuous risk scoring ($0.0 - 100.0$), alert management (`New`, `Investigating`, `Confirmed Threat`, `False Positive`), repeated offender tracking, and logical network topology are **SOC operations components**. They process and structure the outputs of Engines 1 and 2; they are not separate machine learning models.
3. **Offline Batch Throughput vs Production Line-Rate:** Decision Tree prediction throughput of **4.86M flows/sec** measures CPU matrix evaluation over pre-extracted NumPy arrays in RAM. It does **not** represent production line-rate performance on a 10Gbps physical network interface card (which requires packet parsing, flow reassembly, and feature extraction).
4. **Logical Network Topology Implementation & Order:** As implemented in [`dashboard/topology.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/dashboard/topology.py), the interactive Sankey diagram visualizes observed logical communication flows across a strict **3-stage node hierarchy**:
   - **Stage 1 (Left / Ingress Source):** `Source IP & Scope` — formatted as `{Source IP} [{Scope}]` (e.g., `192.168.10.50 [Private LAN]`, `8.8.8.8 [Public WAN]`, `127.0.0.1 [Loopback]`), with long-tail sources beyond the display threshold aggregated into `Other Sources ({N} IPs)`.
   - **Stage 2 (Center / Target Host):** `Destination IP` — formatted as `{Destination IP}` (e.g., `192.168.10.3`, `192.168.10.51`), with long-tail destination hosts aggregated into `Other Targets ({N} IPs)`.
   - **Stage 3 (Right / Egress Service):** `Destination Port` — formatted as `Port {num} ({Service})` (e.g., `Port 80 (HTTP)`, `Port 22 (SSH)`, `Port 443 (HTTPS)`) or `Port {num}` for dynamic/unassigned ports, with long-tail ports aggregated into `Other Ports ({N} Ports)`.
   - **Two-Level Link Sequence:**
     - Level 1 Links: Stage 1 (`Source IP & Scope`) $\to$ Stage 2 (`Destination IP`)
     - Level 2 Links: Stage 2 (`Destination IP`) $\to$ Stage 3 (`Destination Port`)
   - **Figure Layout Title:** `"Observed Logical Flow Paths: Source IP & Scope → Destination Host → Target Port"`.
   - **Physical Coordinates & Geolocation Boundary:** Private RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are non-routable internal boundaries and possess no physical coordinates. The system strictly rejects inventing fictitious geographic coordinates (latitudes/longitudes), modeling network interactions purely as logical topological flow paths.
5. **Absence of Browser Emulation:** System verification used HTTP-level socket checks and automated unit/integration tests (`pytest`). It must not be claimed that automated headless browser rendering (Selenium/Playwright) was performed.

---

## 9. Source Artifact Cross-Reference Index

| Metric / Parameter Category | Canonical Source File on Disk | SHA-256 / Checksum Status |
| :--- | :--- | :---: |
| Decision Tree Validation & Test Metrics | [`results/reports/model_evaluation_metrics.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/model_evaluation_metrics.json) | Verified Intact |
| Random Forest Validation & Test Metrics | [`results/reports/model_evaluation_metrics.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/model_evaluation_metrics.json) | Verified Intact |
| Champion Decision Tree Test Confusion Matrix | [`results/reports/confusion_matrix_selected_test.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/confusion_matrix_selected_test.csv) | Verified Intact |
| Decision Tree Validation Confusion Matrix | [`results/reports/confusion_matrix_decision_tree_val.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/confusion_matrix_decision_tree_val.csv) | Verified Intact |
| Random Forest Validation Confusion Matrix | [`results/reports/confusion_matrix_random_forest_val.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/confusion_matrix_random_forest_val.csv) | Verified Intact |
| Isolation Forest Calibration & FPR Results | [`results/reports/isolation_forest_metrics.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/isolation_forest_metrics.json) | Verified Intact |
| Held-Out Dataset C Attack-Family Breakdown | [`results/reports/isolation_forest_heldout_breakdown.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/reports/isolation_forest_heldout_breakdown.csv) | Verified Intact |
| SHAP Explainer Configuration & Additivity Audit | [`results/shap/shap_execution_audit.json`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/shap/shap_execution_audit.json) | Verified Intact |
| Global Feature Importance Rankings | [`results/shap/global_feature_importance.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/shap/global_feature_importance.csv) | Verified Intact |
| Class-Wise Feature Importance Rankings | [`results/shap/per_class_feature_importance.csv`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/shap/per_class_feature_importance.csv) | Verified Intact |
| Serialized Model Artifacts | [`models/`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/) | All 5 artifacts verified intact |
| Test Suite Results (191 tests) | [`tests/`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/tests/) | 191/191 tests passing |
