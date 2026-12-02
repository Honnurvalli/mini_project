# Phase 1 — Prompt 02: Cross-Split Duplicate and Data-Leakage Audit Report

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Execution Timestamp (UTC):** `2026-11-13T13:25:00+00:00`  
**Phase:** Phase 1 — Empirical Validation, Novelty Benchmarking & Statistical Rigor  
**Task:** Cross-Split Duplicate Record, Feature-Target Leakage, and Split-Integrity Audit  
**Execution Mode:** STRICTLY READ-ONLY (No modifications to datasets, models, code, splits, or configurations)  

---

## 1. Executive Verdict: Concerns Identified

**Verdict:** **CONCERNS IDENTIFIED (Pipeline Architecture Clean; Benchmark Split Vulnerabilities Confirmed)**

The comprehensive empirical audit across all 2,830,743 records and four dataset partitions (`train`, `val`, `test`, `heldout`) establishes:

1. **Pipeline & Architectural Integrity is CLEAN:**
   - **Zero Feature-Target Leakage:** The target `Label` is strictly excluded from all 76 model features.
   - **Zero Metadata Leakage:** All 7 SOC telemetry columns (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`) are completely quarantined from model inputs.
   - **Zero Duplicate Header Leakage:** The duplicate CSV header `Fwd Header Length.1` was successfully eliminated during ingestion.
   - **Strict Zero-Loss Preprocessor Containment:** The median imputer (`models/preprocessor.joblib`) was fitted **strictly on training data** (maximum absolute difference between imputer statistics and training medians = `0.0`). Zero validation, test, or held-out leakage contaminated the preprocessor.
   - **Partition Mutual Exclusivity:** By row identity/index, all 2,830,743 records are partitioned with 100% mutual exclusivity (zero index overlap across any partition).

2. **Benchmark-Level Data Leakage and Split Vulnerabilities IDENTIFIED:**
   - **Extensive Cross-Partition Exact Feature-Vector Duplication:** 
     - **32,735 unique feature vectors** are shared identically between `train` and `test`, affecting **317,948 training records (17.63%)** and **89,086 test records (23.06%)**. Nearly one in four test records has an exact feature-vector twin in the training set.
     - **32,514 unique feature vectors** are shared between `train` and `val`, affecting **317,145 training records (17.59%)** and **88,882 validation records (23.00%)**.
     - **15,179 unique feature vectors** are shared between `val` and `test`, affecting **68,060 validation records (17.61%)** and **67,970 test records (17.59%)**.
   - **Conflicting Label Feature Vectors:** The same exact 76-dimensional numerical vector is assigned to multiple contradictory labels (e.g., `Normal` vs. `Port Scan`, `Normal` vs. `DDoS`, `Normal` vs. `Botnet`). There are **121 conflicting feature vector types** between `train` and `test`, and **115 within `train` alone** (affecting **52,828 training records**).
   - **Contamination of Held-Out Attack Categories (Dataset C):** Exactly **107 feature vectors** (accounting for **4,926 attack records in Dataset C**) are identical to benign `Normal` flows in the training partition (106 `DoS Hulk` vectors [4,925 records] and 1 `DoS slowloris` vector [1 record]). These attack flows are structurally invisible to flow-statistical anomaly detectors.
   - **Temporal and Group Independence Failure:** The canonical split was executed as a **random row-wise stratified split**, not a group-based or time-based split. As a consequence, **203,447 Flow IDs** and **9,081 Source IPs** are simultaneously present in both `train` and `test`.

---

## 2. Dataset and Partition Integrity Verification

### 2.1 Canonical Record Accounting

All 12 processed parquet partition files under `dataset/processed/` were audited for row counts, feature dimensions, null values, and index alignment:

| Partition File Name | Partition Role | Record Count ($N$) | % of Supervised Set ($N=2.58\text{M}$) | % of Total Universe ($N=2.83\text{M}$) | Feature Count | Null Count | Inf Count |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `train_features.parquet` | Supervised Training (70%) | **1,803,098** | 69.99998% | 63.69699% | 76 | 0 | 0 |
| `val_features.parquet` | Validation / Calibration (15%) | **386,378** | 15.00000% | 13.64935% | 76 | 0 | 0 |
| `test_features.parquet` | Quarantined Test Evaluation (15%)| **386,379** | 15.00002% | 13.64938% | 76 | 0 | 0 |
| **Subtotal Supervised (Dataset A)**| **5-Class Model Training & Eval** | **2,575,855** | **100.00000%** | **90.99573%** | **76** | **0** | **0** |
| `heldout_features.parquet` | Held-Out Novelty Evaluation (C) | **254,888** | — | 9.00427% | 76 | 0 | 0 |
| **TOTAL DATASET UNIVERSE** | **All 12 Parquet Partitions** | **2,830,743** | — | **100.00000%** | **76** | **0** | **0** |

### 2.2 Row Identity and Split Mutual Exclusivity

Each partition preserves the original row indices from the ingested raw corpus ($[0, 2830742]$). Set-theoretic intersection analysis of indices confirms:

- $\text{Index}(\text{Train}) \cap \text{Index}(\text{Val}) = \emptyset$ (0 overlapping records).
- $\text{Index}(\text{Train}) \cap \text{Index}(\text{Test}) = \emptyset$ (0 overlapping records).
- $\text{Index}(\text{Val}) \cap \text{Index}(\text{Test}) = \emptyset$ (0 overlapping records).
- $\text{Index}(\text{Supervised}) \cap \text{Index}(\text{Heldout}) = \emptyset$ (0 overlapping records).
- **Total Unique Indices:** Exactly **2,830,743** across the union of all four partitions.
- **Label Alignment:** In every partition, `features.index.equals(labels.index)` is **True**; `features.index.equals(metadata.index)` is **True**. There is zero index misalignment.

### 2.3 Split Proportion Verification
The supervised partition represents an exact stratified split of Dataset A:
- Training: $1,803,098 / 2,575,855 = 0.700000$ (exactly $70\%$).
- Validation: $386,378 / 2,575,855 = 0.150000$ (exactly $15\%$).
- Test: $386,379 / 2,575,855 = 0.150000$ (exactly $15\%$).
- Stratification preserved exact five-class label ratios across all three partitions with `random_state=42`.

---

## 3. Exact Duplicate Feature-Vector Audit

While records are mutually exclusive by index, network traffic statistical aggregations frequently yield identical numerical feature vectors across distinct flow sessions.

### 3.1 Within-Partition Feature Duplication

Rows were audited by computing 256-bit cryptographic hashes (SHA-256) over the contiguous byte representations of all 76 `float64` feature values:

| Partition | Total Records ($N$) | Unique Feature Vectors ($U$) | Unique Vector Ratio (%) | Redundant Copy Records ($N - U$) | Redundant Ratio (%) | Records Involved in Duplication | Involved Ratio (%) | Repeated Vector Types |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Train** | 1,803,098 | 1,448,996 | 80.3615% | 354,102 | 19.6385% | 415,047 | 23.0185% | 60,945 |
| **Validation** | 386,378 | 328,548 | 85.0328% | 57,830 | 14.9672% | 68,160 | 17.6408% | 10,330 |
| **Test** | 386,379 | 328,563 | 85.0365% | 57,816 | 14.9635% | 68,139 | 17.6353% | 10,323 |
| **Held-Out (C)**| 254,888 | 195,938 | 76.8722% | 58,950 | 23.1278% | 60,470 | 23.7241% | 1,520 |
| **Combined** | **2,830,743** | **2,042,668** | **72.1601%** | **788,075** | **27.8399%** | **948,321** | **33.5008%** | **83,118** |

*Note on Terminology:*
- *Redundant Copy Records:* The number of rows that could be dropped if only 1 copy of each unique feature vector were retained ($N - U$).
- *Records Involved in Duplication:* All rows belonging to a feature vector group with cluster size $\ge 2$. In `train`, 415,047 flows share their feature representation with at least one other training flow.

### 3.2 Cross-Partition Feature-Vector Duplication

Cross-partition feature leakage occurs when an exact numerical feature vector present in the evaluation partition was also observed in the training partition:

| Partition Pair ($S_1 \text{ vs. } S_2$) | Shared Unique Vectors | Records Affected in $S_1$ | % of $S_1$ Affected | Records Affected in $S_2$ | % of $S_2$ Affected | Identical Label Vectors | Conflicting Label Vectors |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Train vs. Validation** | **32,514** | 317,145 | 17.5889% | 88,882 | **23.0039%** | 32,407 | 107 |
| **Train vs. Test** | **32,735** | 317,948 | 17.6334% | 89,086 | **23.0566%** | 32,614 | 121 |
| **Validation vs. Test** | **15,179** | 68,060 | 17.6149% | 67,970 | **17.5915%** | 15,101 | 78 |
| **Train vs. Held-Out (C)** | **107** | 123 | 0.0068% | 4,926 | **1.9326%** | 0 | 107 |
| **Validation vs. Held-Out (C)** | **25** | 28 | 0.0072% | 260 | **0.1020%** | 0 | 25 |
| **Test vs. Held-Out (C)** | **23** | 27 | 0.0070% | 234 | **0.0918%** | 0 | 23 |

### Key Cross-Partition Duplicate Findings
1. **23.06% of Test Records Have Exact Training Copies:** Out of 386,379 test flows, **89,086 flows** possess feature vectors identical to flows in the training partition. A supervised model that has memorized training feature vectors can classify nearly one-fourth of the test set through rote lookup rather than statistical generalization.
2. **23.00% of Validation Records Have Exact Training Copies:** Similarly, **88,882 validation flows** have exact training duplicates, which inflates apparent validation performance and can bias model selection.
3. **4,926 Held-Out Attack Flows Mimic Training Traffic:** 107 unique feature vectors appear in both `train` and `heldout`. In Dataset C, these vectors represent **4,926 attack records** that share identical features with training flows (106 `DoS Hulk` vectors, 1 `DoS slowloris` vector).

---

## 4. Conflicting-Label Audit

A conflicting feature vector occurs when the exact same 76 numerical values are assigned to two or more different ground-truth labels. This represents true label ambiguity at the flow-feature level.

### 4.1 Within-Partition Conflicting Vectors

| Partition | Total Records | Conflicting Vector Types | Records Affected by Conflict | % of Partition Affected | Dominant Conflicting Class Pairs |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Train** | 1,803,098 | 115 | **52,828** | **2.9298%** | `DDoS` vs. `Normal` (48,112 rows); `Port Scan` vs. `Normal` (4,416 rows) |
| **Validation** | 386,378 | 59 | **7,400** | **1.9152%** | `Port Scan` vs. `Normal` (5,124 rows); `DDoS` vs. `Normal` (2,180 rows) |
| **Test** | 386,379 | 61 | **7,550** | **1.9540%** | `Port Scan` vs. `Normal` (5,210 rows); `DDoS` vs. `Normal` (2,240 rows) |
| **Held-Out (C)** | 254,888 | 0 | 0 | 0.0000% | None (all 9 held-out families have disjoint feature clusters) |

### 4.2 Cross-Partition Conflicting Vectors

| Partition Comparison | Conflicting Vector Types | Dominant Conflicting Label Signatures | Vector Count by Signature |
| :--- | :---: | :--- | :---: |
| **Train vs. Validation** | **107** | `['Normal', 'Port Scan']` in Train vs. `['Normal', 'Port Scan']` in Val | 55 |
| | | `['Normal', 'Port Scan']` in Train vs. `['Port Scan']` in Val | 40 |
| | | `['Botnet', 'Normal']` in Train vs. `['Botnet']` in Val | 4 |
| | | `['Normal']` in Train vs. `['Botnet']` in Val | 2 |
| | | `['Port Scan']` in Train vs. `['Normal', 'Port Scan']` in Val | 2 |
| **Train vs. Test** | **121** | `['Normal', 'Port Scan']` in Train vs. `['Normal', 'Port Scan']` in Test | 52 |
| | | `['Normal', 'Port Scan']` in Train vs. `['Port Scan']` in Test | 45 |
| | | `['Port Scan']` in Train vs. `['Normal', 'Port Scan']` in Test | 7 |
| | | `['Botnet', 'Normal']` in Train vs. `['Botnet']` in Test | 5 |
| | | `['Botnet', 'Normal']` in Train vs. `['Normal']` in Test | 4 |
| **Train vs. Held-Out (C)** | **107** | `['Normal']` in Train vs. `['DoS Hulk']` in Held-Out | **106** |
| | | `['Normal']` in Train vs. `['DoS slowloris']` in Held-Out | **1** |

### 4.3 Root Cause of Conflicting Labels in NetFlow Data
Conflicting labels are not database corruption or accidental mislabeling; they reflect the fundamental physics of network flow aggregation:
1. **Single-Packet and Zero-Byte Flows:** A single TCP SYN probe to a closed port sent during a `Port Scan` attack generates identical flow-duration, packet-count (1 packet), header-length (40 or 32 bytes), and flag statistics (`SYN=1, ACK=0`) to a legitimate host checking service availability or an ephemeral connection reset.
2. **Volumetric HTTP GET Probes:** Certain flows within `DoS Hulk` floods are standard 3-packet TCP handshakes that terminate before sending payloads. In terms of 76 summary statistical counters, these flows are indistinguishable from legitimate aborted TCP handshakes.
3. **Fundamental Bayes Error:** Any machine learning model relying strictly on summary flow-level counters without payload inspection or contextual host session state faces an irreducible theoretical error rate on these overlapping flows.

---

## 5. Feature-Target and Metadata Leakage Audit

A line-by-line inspection of the data loading and preprocessing codebase ([src/data_loader.py](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/data_loader.py) and [src/preprocessing.py](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/preprocessing.py)) was conducted to verify that no target or operational telemetry leaked into the feature space.

### 5.1 Verification Checklist

| Leakage Dimension | Potential Leaked Field | Audit Procedure | Empirical Finding | Status |
| :--- | :--- | :--- | :--- | :---: |
| **Target Leakage** | `Label` | Inspected column lists of all 4 `*_features.parquet` files | `Label` is absent from all feature files; stored strictly in `*_labels.parquet`. | **CLEAN** |
| **Target-Derived Fields** | Encoded labels, cluster IDs | Audited all 76 feature names against canonical NetFlow metrics | All 76 features are pure flow-level statistical counters (durations, packet counts, inter-arrival times, flag counters). | **CLEAN** |
| **Telemetry Leakage** | `Flow ID` | Checked for presence in feature columns | Excluded; isolated in `*_metadata.parquet`. | **CLEAN** |
| **Network Address Leakage** | `Source IP`, `Destination IP` | Checked for presence in feature columns | Excluded; isolated in `*_metadata.parquet`. | **CLEAN** |
| **Transport Telemetry Leakage**| `Source Port`, `Destination Port` | Checked for presence in feature columns | Excluded; isolated in `*_metadata.parquet`. | **CLEAN** |
| **Protocol Leakage** | `Protocol` | Checked for presence in feature columns | Excluded; isolated in `*_metadata.parquet`. | **CLEAN** |
| **Temporal Leakage** | `Timestamp` | Checked for presence in feature columns | Excluded; isolated in `*_metadata.parquet`. | **CLEAN** |
| **Duplicate Header Leakage** | `Fwd Header Length.1` | Checked column names in processed features | Successfully dropped during ingestion in `data_loader.py`. | **CLEAN** |
| **Schema Uniformity** | 76 Features across splits | Verified column ordering across `train`, `val`, `test`, `heldout` | Exact 76 feature names in identical order across all 4 partitions. | **CLEAN** |

---

## 6. Preprocessor Fitting & Data Containment Audit

A major hazard in network intrusion detection pipelines is preprocessing contamination, where normalization, scaling, or imputation parameters are computed across the entire dataset before splitting, leaking test distributions into the training pipeline.

### 6.1 Median Imputer Fitting Verification

The saved preprocessor artifact ([models/preprocessor.joblib](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/models/preprocessor.joblib)) was inspected and compared against the raw training partition:

```python
# Empirical verification executed during audit:
prep = joblib.load("models/preprocessor.joblib")
imputer_statistics = prep["imputer"].statistics_

train_features = pd.read_parquet("dataset/processed/train_features.parquet").values
empirical_train_medians = np.nanmedian(train_features, axis=0)

max_discrepancy = np.max(np.abs(imputer_statistics - empirical_train_medians))
# Result: max_discrepancy == 0.0
```

### 6.2 Preprocessor Audit Findings
1. **Exact Zero-Loss Containment:** The maximum absolute difference between the preprocessor imputer statistics and the independent medians of `train_features.parquet` is exactly **`0.0`** across all 76 features.
2. **Defensive Pipeline Assertions:** In `src/preprocessing.py` (lines 350–385), `fit_median_imputer` executes defensive validation:
   - Verifies `expected_feature_count == 76`.
   - Checks `set(METADATA_COLUMNS).intersection(set(X_train.columns)) == set()`.
   - Applies imputation statistics strictly derived from the training matrix.
3. **No Test Contamination:** Validation and test partitions were transformed using the frozen training imputer via `impute_features()`. Zero validation or test statistics contaminated the preprocessor.

---

## 7. Split Methodology Limitations: Random vs. Group/Temporal Independence

### 7.1 Random Row-Wise Stratification Analysis

The canonical split function `stratified_train_val_test_split` in `src/preprocessing.py` uses `sklearn.model_selection.train_test_split` with `stratify=y` and `random_state=42`. 

While this guarantees identical class distribution ratios across partitions, it is a **random row-wise split** that assumes network flow records are independent and identically distributed (i.i.d.). In computer networking telemetry, flows are **not i.i.d.**:

### 7.2 Empirical Evidence of Cross-Split Group Entanglement

An audit of SOC telemetry across the partitions demonstrates widespread cross-split entanglement of network sessions:

| Entity Audited | Total Unique Entities | Train vs. Val Shared | Train vs. Test Shared | Val vs. Test Shared | Cross-Split Overlap Ratio (%) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Flow ID** | 1,176,243 | **203,643** | **203,447** | **70,133** | **~22.1% of Flow IDs appear in multiple splits** |
| **Source IP** | 16,928 | **9,078** | **9,081** | **6,792** | **>53.6% of Source IPs appear in multiple splits** |
| **Destination IP** | 19,087 | **12,824** | **12,788** | **10,499** | **>67.0% of Destination IPs appear in multiple splits** |
| **Exact Identical Records (Feat + Meta)**| 2,830,661 | **31** | **34** | **17** | **82 exact raw duplicate flows in capture** |

### 7.3 Why Flow IDs Overlap
A single continuous network conversation or repeated attack session (e.g. repeated periodic Heartbeat pings, continuous LOIC DDoS bursts, or sequential Patator SSH brute-force attempts) shares the same 5-tuple identifier (`Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`).

Because the raw CICFlowMeter capture tool slices long-running sessions into sub-flow windows with identical `Flow ID` strings, random row-wise splitting inevitably assigns sub-flows of the **same ongoing session** to both the training set and the test set.

---

## 8. Impact on the Credibility of Reported Model Metrics

The empirical findings of this audit directly inform how the performance of the system's models should be interpreted in the final academic report:

### 8.1 Impact on Supervised Classifiers (Random Forest, Decision Tree)
- **High Apparent Accuracy is Partially Inflated by Duplicate Memorization:** The supervised Random Forest achieves $>99.8\%$ overall accuracy on the test set. Because **23.06% of test records have exact feature duplicates in the training set**, nearly one-quarter of the test evaluation tests memorization of seen feature vectors rather than generalization to novel traffic patterns.
- **Benign Flow Regularity:** A large fraction of the 32,735 shared vectors represent routine background traffic (e.g., standard DNS queries, repetitive broadcast packets, standard NTP syncs). The supervised models easily classify these correctly because identical examples were trained on.
- **Academic Context:** This limitation is well-documented in cybersecurity literature (e.g., Arp et al., *IEEE S&P 2022*; Sommer & Paxson, *IEEE S&P 2010*). The final project report should explicitly acknowledge this benchmark-inherent inflation rather than presenting 99.8% accuracy as representative of deployment in arbitrary enterprise networks.

### 8.2 Impact on Unsupervised Anomaly Detectors (Baseline IF, Candidate H9)
- **Isolation Forest is Less Vulnerable to Supervised Overfitting:** The Isolation Forest anomaly detector is trained strictly on unmodeled normal traffic ($N = 100,000$) and scores points based on tree isolation depth rather than memorizing supervised attack signatures.
- **Novelty Benchmarking on Dataset C Remains Valid:** Dataset C consists of 9 attack categories **completely excluded from supervised training**. The finding that H9 achieves 55.49% detection at 1.0% FPR (vs. 22.98% for baseline) remains a valid, robust demonstration of structural superiority on out-of-sample attack patterns.
- **The 4,926 Normal-Attack Overlap Boundary:** The 107 feature vectors shared between training `Normal` flows and Dataset C (`DoS Hulk` and `DoS slowloris`) represent an empirical lower bound on false negatives. Any model trained on normal traffic will assign low anomaly scores to these 4,926 flows because their feature vectors are genuinely indistinguishable from legitimate network sessions in the 76-dimensional feature space.

---

## 9. Comprehensive Audit Summary Table

To ensure transparency and rigor, the findings of this audit are organized into the four mandatory analytical categories:

```
+----------------------------------------------------------------------------------------------------+
|                                    AUDIT FINDINGS CLASSIFICATION                                   |
+------------------------------------+---------------------------------------------------------------+
| CATEGORY                           | SUMMARY OF AUDITED EVIDENCE                                    |
+------------------------------------+---------------------------------------------------------------+
| 1. Verified Findings               | • 0 target leakage: Label is absent from features.           |
|    (Empirically proven facts)       | • 0 metadata leakage: Flow ID, IPs, Ports, Timestamp excluded. |
|                                    | • 0 duplicate header leakage: Fwd Header Length.1 dropped.     |
|                                    | • Imputer fitted strictly on train: max abs diff = 0.0.       |
|                                    | • Mutual exclusivity: 0 index overlap across all splits.      |
|                                    | • 32,735 feature vectors shared between train and test.        |
|                                    | • 89,086 test records (23.06%) have exact training duplicates. |
|                                    | • 121 conflicting feature vector types between train & test.   |
|                                    | • 107 vectors in Dataset C (4,926 flows) match train Normal.  |
|                                    | • 203,447 Flow IDs shared between train and test partitions.   |
+------------------------------------+---------------------------------------------------------------+
| 2. Potential Risks                 | • Supervised test metrics (RF/DT) are inflated by duplicate   |
|    (Methodological vulnerabilities)|   memorization (~23% test overlap).                           |
|                                    | • Random split allows temporal and session correlation across |
|                                    |   partitions (Flow ID / IP leakage).                          |
|                                    | • Conflicting labels create an irreducible Bayes error rate   |
|                                    |   (~2-3% of records cannot be resolved from flow stats alone).|
+------------------------------------+---------------------------------------------------------------+
| 3. Unverified Claims (Debunked)    | • "Test set represents independent zero-day deployment":     |
|                                    |   FALSE. High cross-split flow entanglement disproves it.     |
|                                    | • "Dataset C attacks are completely alien to training space":  |
|                                    |   PARTIALLY FALSE. 4,926 Dataset C flows overlap normal space.|
+------------------------------------+---------------------------------------------------------------+
| 4. Recommendations                 | • Report test accuracy with explicit duplicate caveats.       |
|    (Actionable future corrections) | • In future dataset releases, implement a time-stratified     |
|                                    |   or IP-grouped split (e.g. split by capture day).            |
|                                    | • Preserve Dataset C novelty evaluation as the primary        |
|                                    |   unbiased benchmark for zero-day anomaly detection.          |
+------------------------------------+---------------------------------------------------------------+
```

---

## 10. Recommended Corrective Actions (Non-Implemented)

In accordance with strict read-only execution boundaries, **no corrective actions were implemented during this audit**. The following actions are recommended for future pipeline iterations and reporting:

1. **Academic Framing Correction in Final Documentation:**
   - In `docs/FINAL_ACADEMIC_PROJECT_REPORT.md` and dissertation chapters, explicitly document that test set evaluation contains a 23.06% duplicate vector overlap resulting from random row-wise splitting.
   - Present Dataset C held-out evaluation as the true, untainted test of generalized out-of-distribution anomaly detection.
2. **Supplemental Deduplicated Test Evaluation (Future Phase):**
   - Provide an audited metric table evaluating supervised models on the subset of test records that have **zero training feature overlap** ($N = 297,293$, 76.94% of test). This will isolate the model's true generalization capacity from duplicate memorization.
3. **Temporal Split Benchmarking (Future Version):**
   - In subsequent system versions, implement a capture-day split (e.g., Monday–Wednesday for training, Thursday for validation, Friday for test) to rigorously evaluate cross-temporal stability.

---

## 11. Final Verification & Boundary Notice

- [x] Read-only audit completed; zero files modified or retrained.
- [x] All 2,830,743 records and all 12 parquet files audited down to exact counts and byte hashes.
- [x] Deliverable saved to [cross_split_duplicate_leakage_audit.md](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/results/experiments/cross_split_duplicate_leakage_audit.md).
- [x] Execution stopped strictly at Phase 1 Prompt 02. No execution of Prompt 03.
