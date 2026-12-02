# Preprocessing and Feature Selection Specification: CICIDS2017 for XAI-NIDS

**Project:** Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)  
**Document Purpose:** Executed and Verified Technical Specification for Data Ingestion, Cleaning, and Partitioning  
**Reference Dataset:** Canadian Institute for Cybersecurity — CICIDS2017  
**Implementation Modules:** [`src/preprocessing.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/preprocessing.py), [`src/data_loader.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/data_loader.py)  
**Processed Output Artifacts:** `dataset/processed/` (12 Apache Parquet Partitions, ~429.4 MB)  
**Date:** November 2026  

---

## 1. Executive Summary & Specification Purpose

This document establishes the verified technical design, mathematical justifications, and architectural rules governing the preprocessing of tabular network-flow data from CICIDS2017. Following rigorous dataset integrity verification across all 2,830,743 valid flow records, this specification establishes:

1. **A verified 5-class label mapping** (`Normal`, `DDoS`, `Port Scan`, `Brute Force`, `Botnet`) comprising **2,575,855 records** (90.9957% of valid data), partitioned into a stratified 70/15/15 split.
2. **A formal holding strategy for 254,888 records** (9.0043%) across 9 unmodeled attack categories, designated as **Held-Out Attack-Family Evaluation Data (Dataset C)**. These records evaluate the detection of attack categories excluded from supervised training without mislabeling them as real-world zero-day traffic.
3. **A zero-loss imputation protocol** replacing positive and negative infinities with `NaN` and fitting statistical imputations (median) **strictly on training partitions**. Median imputation preserves **100% of records** across Datasets A and C, retaining every single flow of rare classes (`Botnet` with 1,966 records and `Brute Force` with 13,835 records). Exactly zero records are discarded.
4. **An audited feature accounting establishing exactly 76 candidate statistical flow features**, after removing the verified duplicate `Fwd Header Length.1` column and isolating **7 SOC dashboard metadata columns** (`Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`).
5. **Full training partition supervised modeling ($N = 1,803,098$) using `class_weight='balanced'`** to handle class imbalance directly during tree optimization, without artificial undersampling.
6. **A verified SHAP explainability architecture** using fast, exact `shap.TreeExplainer` on the champion Decision Tree, calibrated on a 200-sample training background reference (40/class) and audited on a 500-sample validation evaluation reference (100/class).
7. **A calibrated Isolation Forest anomaly detection architecture**, trained on a multi-session benign sample ($N = 100,000$ from training benign flows) and calibrated at an explicit 1.0% operational false alarm budget ($\tau = -0.134832$).

---

## 2. Dataset Verification Overview

### 2.1 Archive Inventory and Dual-Schema Structure

The raw dataset contains two official ZIP archives in `dataset/raw/cicids2017/`:
- `GeneratedLabelledFlows.zip` (283,876,488 bytes, SHA-256: `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a`)
- `MachineLearningCSV.zip` (235,102,953 bytes, SHA-256: `c3f26274b36c837ccf28ffd2dbf4582941c30b3ee70a635c6e5b2f87c4727928`)

Each archive extracts into eight daily CSV files. Their schemas differ fundamentally:

| Dimension / Attribute | `GeneratedLabelledFlows` (GLF) | `MachineLearningCSV` (ML) | Impact & Architectural Decision |
| :--- | :--- | :--- | :--- |
| **Total Columns** | **85 columns** | **79 columns** | GLF retains 6 additional network telemetry columns. |
| **Network Telemetry Columns** | `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Protocol`, `Timestamp` | Stripped (Omitted) | **GLF is required** to supply SOC dashboard metadata. |
| **Common Telemetry Column** | `Destination Port` | `Destination Port` | Available in both archives. |
| **Total Raw Rows** | 3,119,345 | 2,830,743 | GLF Thursday Morning has 288,602 trailing empty padding rows. |
| **Total Valid Data Rows** | **2,830,743** | **2,830,743** | **100% row-for-row match** on valid data. |
| **Character Encoding** | Windows-1252 (`cp1252`) | UTF-8 with `\xef\xbf\xbd` | GLF preserves byte `0x96` (en-dash `–`). ML replaces it with `\ufffd`. |
| **Duplicate Rows** | 202 (0.007%) | 253,493 (8.95%) | Stripping IPs/ports causes identical flow stats to collapse into duplicates. |

### 2.2 Verified Capture Schedule Across Five Days (Eight Files)

The dataset was collected over **5 calendar days (Monday, July 3, 2017 to Friday, July 7, 2017)** and serialized into **8 capture files**:

1. **Monday, July 3, 2017 (Full Day Session):**
   - File: `Monday-WorkingHours.pcap_ISCX.csv` (268.6 MB GLF / 176.9 MB ML)
   - Traffic: 529,918 records (`BENIGN`: 529,918)
2. **Tuesday, July 4, 2017 (Full Day Session):**
   - File: `Tuesday-WorkingHours.pcap_ISCX.csv` (174.7 MB GLF / 135.1 MB ML)
   - Traffic: 445,909 records (`BENIGN`: 432,074; `FTP-Patator`: 7,938; `SSH-Patator`: 5,897)
3. **Wednesday, July 5, 2017 (Full Day Session):**
   - File: `Wednesday-workingHours.pcap_ISCX.csv` (285.6 MB GLF / 225.2 MB ML)
   - Traffic: 692,703 records (`BENIGN`: 440,031; `DoS Hulk`: 231,073; `DoS GoldenEye`: 10,293; `DoS slowloris`: 5,796; `DoS Slowhttptest`: 5,499; `Heartbleed`: 11)
4. **Thursday, July 6, 2017 (Morning Window):**
   - File: `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` (92.0 MB GLF / 52.0 MB ML)
   - Traffic: 170,366 valid records (`BENIGN`: 168,186; `Web Attack – Brute Force`: 1,507; `Web Attack – XSS`: 652; `Web Attack – Sql Injection`: 21) + *288,602 trailing empty padding rows in GLF*.
5. **Thursday, July 6, 2017 (Afternoon Window):**
   - File: `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (108.7 MB GLF / 83.1 MB ML)
   - Traffic: 288,602 records (`BENIGN`: 288,566; `Infiltration`: 36)
6. **Friday, July 7, 2017 (Morning Window):**
   - File: `Friday-WorkingHours-Morning.pcap_ISCX.csv` (75.4 MB GLF / 58.3 MB ML)
   - Traffic: 191,033 records (`BENIGN`: 189,067; `Bot`: 1,966)
7. **Friday, July 7, 2017 (Early Afternoon Window):**
   - File: `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (101.9 MB GLF / 76.9 MB ML)
   - Traffic: 286,467 records (`PortScan`: 158,930; `BENIGN`: 127,537)
8. **Friday, July 7, 2017 (Late Afternoon Window):**
   - File: `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (96.1 MB GLF / 77.1 MB ML)
   - Traffic: 225,745 records (`DDoS`: 128,027; `BENIGN`: 97,718)

---

## 3. Five-Class Label Mapping & Held-Out Attack Families

### 3.1 Mapping Definition and Included Counts (Dataset A)

The primary detection engine targets five operational traffic categories for supervised classification:

| Operational Class Label | Raw Dataset Labels Included | Valid Record Count | % of Dataset A (2.58M) | % of Valid Total (2.83M) |
| :--- | :--- | :---: | :---: | :---: |
| **Normal** | `BENIGN` | 2,273,097 | 88.2463% | 80.3004% |
| **Port Scan** | `PortScan` | 158,930 | 6.1699% | 5.6144% |
| **DDoS** | `DDoS` | 128,027 | 4.9703% | 4.5227% |
| **Brute Force** | `FTP-Patator` (7,938) + `SSH-Patator` (5,897) | 13,835 | 0.5371% | 0.4887% |
| **Botnet** | `Bot` | 1,966 | 0.0763% | 0.0695% |
| **TOTAL DATASET A** | **6 Raw Labels** | **2,575,855** | **100.0000%** | **90.9957%** |

### 3.2 Held-Out Attack-Family Evaluation Data (Dataset C)

A total of **254,888 records (9.0043%)** across 9 attack categories are strictly excluded from supervised training:

> [!IMPORTANT]
> **Academic Integrity Requirement:**  
> These 254,888 records represent **known, documented, and fully labeled CICIDS2017 attack categories**. They are **NOT real-world zero-day attacks**. They serve as an objective evaluation benchmark to test whether the unsupervised Isolation Forest anomaly detector flags attacks outside the supervised training repertoire.

| Excluded Raw Label | Valid Record Count | % of Valid Dataset | Capture Session | Rationale for Exclusion & Non-Merge |
| :--- | :---: | :---: | :--- | :--- |
| `DoS Hulk` | 231,073 | 8.1630% | Wednesday | Volumetric application HTTP flood; structurally distinct from LOIC network DDoS. |
| `DoS GoldenEye` | 10,293 | 0.3636% | Wednesday | HTTP Keep-Alive / No-Cache exhaustion. |
| `DoS slowloris` | 5,796 | 0.2048% | Wednesday | Slow-and-low HTTP header exhaustion; microscopic bandwidth footprint. |
| `DoS Slowhttptest` | 5,499 | 0.1943% | Wednesday | Slow-and-low HTTP read/body exhaustion. |
| `Web Attack – Brute Force` | 1,507 | 0.0532% | Thursday Morning | Application-layer form authentication; distinct from Patator L4 network service brute-force. |
| `Web Attack – XSS` | 652 | 0.0230% | Thursday Morning | Application-layer Cross-Site Scripting; payload exploit within standard HTTP sessions. |
| `Infiltration` | 36 | 0.0013% | Thursday Afternoon | Multi-stage lateral movement; tiny sample size. |
| `Web Attack – Sql Injection` | 21 | 0.0007% | Thursday Morning | SQL parameter manipulation; tiny sample size. |
| `Heartbleed` | 11 | 0.0004% | Wednesday | OpenSSL TLS heartbeat buffer over-read (CVE-2014-0160). |
| **TOTAL DATASET C** | **254,888** | **9.0043%** | | **9 Held-Out Attack Categories** |

---

## 4. Preprocessing Solutions & Executed Workflow

### 4.1 Leading and Trailing Whitespace in Column Names
Raw CSV headers in CICIDS2017 contain inconsistent leading whitespace in 77 of 85 columns (e.g., `' Destination Port'`, `' Flow Duration'`). Ingestion in [`src/data_loader.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/data_loader.py) applies `.str.strip()` to all column names upon load.

### 4.2 Duplicate Header Resolution
The header in both GLF and ML contains the duplicate string `' Fwd Header Length'` twice (positions 40 and 61 in GLF). The duplicate column (`Fwd Header Length.1`) is identical in 100% of rows and is dropped during ingestion, retaining a single canonical `Fwd Header Length` feature.

### 4.3 Trailing Empty Padding Rows in Thursday Morning GLF
`Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` contains 288,602 trailing rows of empty commas. Ingestion eliminates these rows via `df[df['Label'].notna()]`, preserving all 170,366 valid records.

### 4.4 Disjoint Defect Inventory and Zero-Loss Imputation Protocol

Invalid numerical values occur exclusively in two rate attributes (`Flow Bytes/s` and `Flow Packets/s`) due to zero-duration flows (`bytes / 0` or `packets / 0`). To ensure strict accounting precision, cell-level and row-level counts are formally distinguished:

- **Total NaN Cells:** Exactly **1,358 cells** across the entire corpus. Missing values occur exclusively in `Flow Bytes/s`; no other feature column contains NaNs.
- **Rows Containing NaN Values:** Exactly **1,358 rows** (409 in `BENIGN` / Dataset A, 949 in `DoS Hulk` / Dataset C). Each of these 1,358 rows contains exactly one NaN cell in `Flow Bytes/s` and simultaneously contains an infinite value in `Flow Packets/s`.
- **Rows Containing Infinite Values (`inf` / `-inf`):** Exactly **2,867 rows** containing at least one infinite value in `Flow Bytes/s` or `Flow Packets/s` (1,918 in Dataset A; 949 in Dataset C).
  - *Cell-Level Precision Note:* The historical audit established that 2,867 rows contain at least one infinite value. The exact total count of individual infinite cells across all columns was not separately established in historical logs (as infinite-only rows may contain infinity in `Flow Bytes/s`, `Flow Packets/s`, or both). Therefore, 2,867 is strictly a count of affected rows, not an established total count of infinite cells.
- **Rows Containing Both NaN and Infinite Values (Overlap):** Exactly **1,358 rows** (409 in Dataset A; 949 in Dataset C). These 1,358 rows simultaneously contain a NaN cell in `Flow Bytes/s` and an infinite cell in `Flow Packets/s`.
- **Rows Containing Only Infinite Values:** Exactly **1,509 rows** (all 1,509 in Dataset A; 0 in Dataset C).
- **Total Unique Affected Rows:** $1,358 + 1,509 = \mathbf{2,867}$ **unique affected rows**.
  - **Dataset A unique affected rows:** $409 + 1,509 = \mathbf{1,918}$ **rows**.
  - **Dataset C unique affected rows:** $949 + 0 = \mathbf{949}$ **rows**.
- **Zero Completely NaN Rows:** In all 2,867 unique affected rows, invalid values occur in at most 2 rate features. The remaining 74 features are completely valid, finite numerical measurements.
- **Rows Lost During Preprocessing:** Exactly **0 rows lost** (100% of all 2,830,743 valid flows preserved across all partitions).

```python
# Executed Imputation Workflow in src/preprocessing.py
# 1. Replace infinities with NaN
X_train = sanitize_infinities(X_train)

# 2. Fit median imputer STRICTLY on training partition
imputer = SimpleImputer(strategy='median')
X_train_imputed = imputer.fit_transform(X_train)

# 3. Transform validation, test, and heldout partitions without refitting
X_val_imputed = imputer.transform(sanitize_infinities(X_val))
X_test_imputed = imputer.transform(sanitize_infinities(X_test))
X_heldout_imputed = imputer.transform(sanitize_infinities(X_heldout))
```

**Preservation Result:** Because all 2,867 affected rows retain 74 completely valid, finite numerical features, median imputation successfully preserves **100% of records** across all partitions. Exactly **zero rows were lost during preprocessing**, protecting rare classes (`Botnet` and `Brute Force`).

---

## 5. Feature Accounting & Metadata Isolation Architecture

Every raw column is categorized into one of three distinct roles:

```mermaid
flowchart TD
    A["Raw Extracted Record (85 Columns in GLF)"] --> B["SOC Dashboard Metadata (7 Columns)"]
    A --> C["Target Labels (1 Column)"]
    A --> D["Candidate Flow Features (77 Columns)"]

    B --> B1["Flow ID\nSource IP\nDestination IP\nSource Port\nDestination Port\nProtocol\nTimestamp"]
    B1 --> B2["Stored in parallel metadata Parquet files\nJoined by row index for dashboard display"]

    C --> C1["Label"] --> C2["Mapped to 5-Class Target (y)"]

    D --> D1["1 Duplicate Feature: Fwd Header Length.1 (Dropped)"]
    D --> D2["76 Pure Statistical Network Flow Metrics (Primary Baseline X)"]
```

### 5.1 Exact Feature Accounting
- **Total Raw Columns in GLF:** 85 columns.
- **Excluded Metadata Columns (7 columns):** `Flow ID`, `Source IP`, `Source Port`, `Destination IP`, `Destination Port`, `Protocol`, `Timestamp`.
- **Target Variable (1 column):** `Label`.
- **Dropped Duplicate (1 column):** `Fwd Header Length.1`.
- **Primary Statistical Baseline ($X$):** Exactly **76 statistical netflow features** (float32).

### 5.2 Metadata Protection Policy
Metadata columns (IP addresses, ports, protocols, timestamps) are **strictly isolated from model inputs**. Models learn statistical flow behaviors (packet moments, inter-arrival times, window sizes) rather than memorizing IP blocklists or victim server addresses. Metadata is stored in parallel files (`train_metadata.parquet`, `test_metadata.parquet`) and queried solely for SOC dashboard contextualization.

---

## 6. Dataset Partitions and Reconciled Counts

### 6.1 Stratified 70 / 15 / 15 Partition Sizing (Dataset A)

| Class Label | Total Valid Flows | Train (70%) | Validation (15%) | Test (15%) | Capture Day |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Normal** | 2,273,097 | 1,591,168 | 340,964 | 340,965 | Monday–Friday |
| **Port Scan** | 158,930 | 111,251 | 23,839 | 23,840 | Friday Afternoon |
| **DDoS** | 128,027 | 89,619 | 19,204 | 19,204 | Friday Afternoon |
| **Brute Force** | 13,835 | 9,685 | 2,075 | 2,075 | Tuesday |
| **Botnet** | 1,966 | 1,376 | 295 | 295 | Friday Morning |
| **Dataset A Total** | **2,575,855** | **1,803,098** | **386,378** | **386,379** | Stratified Random Split |

### 6.2 Processed Parquet Storage Manifest (12 Files in `dataset/processed/`)
- `train_features.parquet` (230.4 MB), `train_labels.parquet` (10.8 MB), `train_metadata.parquet` (44.5 MB)
- `val_features.parquet` (52.8 MB), `val_labels.parquet` (2.3 MB), `val_metadata.parquet` (11.5 MB)
- `test_features.parquet` (52.9 MB), `test_labels.parquet` (2.3 MB), `test_metadata.parquet` (11.5 MB)
- `heldout_features.parquet` (26.8 MB), `heldout_labels.parquet` (1.5 MB), `heldout_metadata.parquet` (3.0 MB)

---

## 7. Data Splitting Analysis & Leakage Considerations

### 7.1 Day-Aware Splitting Structural Impossibility
In CICIDS2017, attack campaigns were scheduled on specific days (Tuesday: Brute Force; Wednesday: DoS; Friday Morning: Botnet; Friday Afternoon: PortScan and DDoS). A day-based split (e.g., train Mon–Thu, test Fri) results in zero training examples for DDoS, PortScan, and Botnet, making multi-class classification mathematically impossible.

### 7.2 Stratified Random Splitting & Burst Correlation Warning
Stratified random splitting preserves class proportions across partitions. However, because automated tools generate flow bursts with microscopic timing variations, flows from the same burst appear in both training and test sets. To mitigate this risk, models were evaluated not only on the test partition, but also on **Held-Out Dataset C (254,888 unmodeled flows)** to assess genuine novelty detection.

---

## 8. Isolation Forest Architecture & Executed Preprocessing

1. **Training Sample:** Exactly **100,000 normal flows** drawn strictly from `train_features.parquet` (stratified across Monday–Friday: Mon 23,344; Tue 19,020; Wed 19,359; Thu 20,065; Fri 18,212).
2. **Preprocessing Simplification:** Tree-based Isolation Forest operates directly on unscaled float32 arrays with median imputation. Feature scaling (e.g., `RobustScaler`) was evaluated during initial planning but omitted from production execution to prevent unnecessary distortion of tree path lengths.
3. **Threshold Calibration:** The threshold $\tau = -0.134832$ was calibrated at the 1.0% percentile of benign validation flows (`val_features.parquet`), achieving an empirical false alarm rate of **0.95%** on normal test flows.

---

## 9. Explainability Strategy (SHAP Architecture)

1. **Explainer:** Fast, exact `shap.TreeExplainer` on the champion Decision Tree (`max_depth=20`).
2. **Background Reference:** **200 training flows** (40 per class across all 5 classes) drawn strictly from `train_features.parquet`.
3. **Evaluation Reference:** **500 validation flows** (100 per class across all 5 classes) drawn strictly from `val_features.parquet`. The test partition was kept completely untouched during explanation generation.
4. **Efficiency / Additivity Verification:** Verified across all 500 validation instances within a $1.0 \times 10^{-4}$ tolerance threshold ($\max \epsilon = 1.4567 \times 10^{-7}$, $\bar{\epsilon} = 1.8510 \times 10^{-8}$).

---

## 10. Design Decisions vs. Final Executed Implementation

The following table documents where the executed implementation evolved from the initial design plan:

| Architecture Component | Initial Design Plan | Executed Implementation | Technical Rationale |
| :--- | :--- | :--- | :--- |
| **Implementation Module** | Planned in `src/data_preprocessing.py` | Executed in [`src/preprocessing.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/preprocessing.py) and [`src/data_loader.py`](file:///C:/Users/User/OneDrive/Documents/Explainable_AI_NIDS/src/data_loader.py) | Separation of data ingestion from transformation routines. |
| **Supervised Training Partition** | Discussed feature-level deduplication | Full 1,803,098 training rows with `class_weight='balanced'` | Preserves all minority-class examples (`Botnet` and `Brute Force`). |
| **Isolation Forest Feature Scaling** | Planned `RobustScaler` on benign flows | Unscaled float32 features with median imputation | Tree-based models are monotonic and invariant to scale; avoids distortion. |
| **SHAP Evaluation Partition** | Planned 500–1,000 flows from test set | 500 flows drawn strictly from **Validation partition** | Preserves untouched test partition for unbiased final benchmarking. |
| **Storage Serialization** | CSV / Feather formats | 12 Apache Parquet files (~429.4 MB) | Columnar compression, fast chunked loading, and native schema preservation. |
